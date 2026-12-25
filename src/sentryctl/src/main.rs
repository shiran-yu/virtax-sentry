mod doctor;
mod text;
mod vx;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{ArgGroup, Args, Parser, Subcommand};
use sentry_common::DEFAULT_CTRL_SOCK;
use sentry_common::ctrl::{
    ArmPolicy, AuditEventRow, BudgetRow, BudgetSpec, CtrlRequest, CtrlResponse, PortRule,
    VmStatusRow,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::{Instant, sleep, timeout};

use crate::doctor::Level;
use crate::text::{esc, quoted, shell};

#[derive(Parser)]
#[command(
    name = "sentryctl",
    about = "Operator CLI for Virtax Sentry & Meter (eBPF tcx FQDN+SNI firewall & per-VM metering)"
)]
struct Cli {
    /// Path to sentryd Unix control socket.
    #[arg(long, global = true, default_value = DEFAULT_CTRL_SOCK)]
    ctrl_sock: PathBuf,
    /// Output raw JSON responses.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show every machine's state, policy, bytes, drops and tcx chain.
    Status,
    /// Check that every TAP on this node enforces the policy its machine was given.
    ///
    /// Exit code 0: all do, or no machine runs here yet. 1: something is not enforced, not
    /// protected or not known. 3: nothing is broken, but some machines have no policy.
    Doctor {
        /// Machines without a policy are meant to be: exit 0 instead of 3.
        #[arg(long)]
        allow_monitor_only: bool,
    },
    /// Put a machine under a policy, read back that the kernel enforces it, and only then open its
    /// egress in virtax if that is `none`.
    ///
    /// All forks of an armed machine, and theirs, are under its policy and spend its one budget, also
    /// once it is removed. A fork that is armed with --max-tx-bytes or --max-rx-bytes gets a budget of
    /// its own, and so do the forks made of it from then on. Without these, `arm` changes the rules of
    /// that fork alone, and refuses a --rate-bps.
    Arm(Arm),
    /// Take a machine's policy off: it is only watched from then on, and so are its forks. Its egress in
    /// virtax stays as it is, so a machine that `arm` opened then reaches everything. A fork that
    /// spends the budget of another machine cannot be disarmed alone.
    Disarm(Target),
    /// Set the spent bytes of a machine's budget back to 0, for all forks that spend it; the limits
    /// stay, and a breach's egress is undone. Until then they stay shut, also if their egress is opened
    /// in virtax.
    ResetBudget(Target),
    /// The exit gate, which drops what left a TAP unjudged. The policies hold either way.
    Gate {
        #[arg(value_parser = ["on", "off"])]
        to: String,
    },
    /// Whether this node drops what its policies refuse, or only counts it. What a breach shut in virtax
    /// stays shut either way, until `reset-budget`.
    Mode {
        #[arg(value_parser = ["enforce", "observe"])]
        to: String,
    },
    /// Show recent audit events (drops, breaches).
    Events {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Show audit events as they come. The name of the guest process may still be missing here; `events`
    /// shows it.
    Watch,
}

#[derive(Args)]
struct Target {
    /// Virtax machine id.
    machine: String,
    /// The machine's net; needed only if it has several.
    #[arg(long)]
    net: Option<String>,
}

#[derive(Args)]
#[command(group = ArgGroup::new("names").required(true).args(["allow", "policy"]))]
#[command(group = ArgGroup::new("bytes").multiple(true).args(["max_tx_bytes", "max_rx_bytes"]))]
struct Arm {
    #[command(flatten)]
    target: Target,
    /// Names it may reach, and no others: example.com, *.example.com (comma-separated or repeated).
    #[arg(long, value_delimiter = ',')]
    allow: Vec<String>,
    /// A policy of /etc/virtax-sentry/policies.toml instead.
    #[arg(long)]
    policy: Option<String>,
    /// Ports usable without TLS, beside those of the policy, as 5432/tcp.
    #[arg(long = "port", value_delimiter = ',', value_parser = port)]
    ports: Vec<PortRule>,
    /// Bytes it may send in all (0 = no limit). Beside --policy, limits take the place of all limits of
    /// the policy, so --max-tx-bytes, --max-rx-bytes, --rate-bps and --quota-action go together there.
    #[arg(long)]
    max_tx_bytes: Option<u64>,
    /// Bytes it may receive in all (0 = no limit).
    #[arg(long)]
    max_rx_bytes: Option<u64>,
    /// Bytes per second (0 = no limit).
    #[arg(long)]
    rate_bps: Option<u64>,
    /// Bytes at once (0 = one second's worth).
    #[arg(long, requires = "rate_bps")]
    burst_bytes: Option<u64>,
    /// What a spent budget does; egress_none if left out.
    #[arg(long, requires = "bytes", value_parser = ["none", "drop", "egress_none", "pause"])]
    quota_action: Option<String>,
    /// Seconds to wait until the kernel enforces the policy.
    #[arg(long, default_value_t = 15)]
    timeout_secs: u64,
    /// Leave the machine's egress in virtax as it is.
    #[arg(long)]
    no_lift_egress: bool,
    /// The `vx` to run. Under sudo it runs as the user who called sudo, with their session.
    #[arg(long, default_value = "vx")]
    vx_bin: PathBuf,
}

fn port(word: &str) -> Result<PortRule, String> {
    let (port, proto) = word.split_once('/').unwrap_or((word, "tcp"));
    match port.parse() {
        Ok(port) if port != 0 && ["tcp", "udp"].contains(&proto) => Ok(PortRule {
            port,
            proto: proto.into(),
        }),
        _ => Err("give a port as 5432/tcp or 123/udp".into()),
    }
}

/// What sentryd answered with `Error`.
#[derive(Debug)]
struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sentryd: {}", self.0)
    }
}

impl std::error::Error for Refused {}

/// An answer of `Error` is an error here.
async fn ask(sock: &Path, req: &CtrlRequest) -> Result<CtrlResponse> {
    let talk = async {
        let stream = UnixStream::connect(sock).await.with_context(|| {
            format!(
                "cannot reach sentryd at {} (it answers root only: use sudo)",
                sock.display()
            )
        })?;
        let (r, mut w) = stream.into_split();
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        w.write_all(line.as_bytes()).await?;
        w.shutdown().await?;
        let mut answer = String::new();
        if BufReader::new(r).read_line(&mut answer).await? == 0 {
            bail!("sentryd closed the connection without an answer");
        }
        Ok(serde_json::from_str(&answer)?)
    };
    // sentryd itself waits up to 15 s for virtax to open the nets again.
    let resets = matches!(req, CtrlRequest::ResetBudget { .. });
    let wait = Duration::from_secs(if resets { 25 } else { 15 });
    match timeout(wait, talk).await {
        Ok(Ok(CtrlResponse::Error { error })) => Err(Refused(error).into()),
        Ok(answer) => answer,
        Err(_) if resets => bail!(
            "sentryd does not answer. The budget may be reset already: see `sentryctl status`"
        ),
        Err(_) => bail!("sentryd does not answer"),
    }
}

struct Node {
    gateway: String,
    sentry_gw: Option<String>,
    mode: String,
    gate: Option<bool>,
    vms: Vec<VmStatusRow>,
}

async fn status(sock: &Path) -> Result<Node> {
    match ask(sock, &CtrlRequest::GetStatus).await? {
        CtrlResponse::Status {
            gateway_ip,
            sentry_gw_ip,
            vms,
            mode,
            gate,
        } => Ok(Node {
            gateway: gateway_ip,
            sentry_gw: sentry_gw_ip,
            mode,
            gate,
            vms,
        }),
        other => bail!("unexpected answer: {other:?}"),
    }
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", text::ascii(&serde_json::to_string_pretty(value)?));
    Ok(())
}

/// For requests that sentryd answers with one message.
async fn tell(cli: &Cli, req: CtrlRequest) -> Result<()> {
    let answer = ask(&cli.ctrl_sock, &req).await?;
    match answer {
        _ if cli.json => print_json(&answer)?,
        CtrlResponse::Ok { message } => println!("ok: {}", esc(&message)),
        other => bail!("unexpected answer: {other:?}"),
    }
    Ok(())
}

fn budget_text(budget: Option<&BudgetRow>) -> String {
    budget.map_or("-".to_string(), |b| {
        let part = |spent, limit| match limit {
            0 => "-".to_string(),
            _ => format!("{}/{}", text::bytes(spent), text::bytes(limit)),
        };
        let spent = if b.tripped { " SPENT" } else { "" };
        format!(
            "tx {} rx {}{spent}",
            part(b.spent_tx, b.limit_tx),
            part(b.spent_rx, b.limit_rx)
        )
    })
}

/// The budget and whose it is, if more than one machine spends it.
fn shared_text(vm: &VmStatusRow) -> String {
    let gone = if vm.head_gone { " (removed)" } else { "" };
    let whose = vm
        .head
        .as_ref()
        .map(|head| format!(" of {}{gone}", esc(head)));
    let sharers = match vm.sharers {
        0 | 1 => String::new(),
        n => format!(" shared by {n}"),
    };
    let whose = whose.unwrap_or_default();
    format!("{}{whose}{sharers}", budget_text(vm.budget.as_ref()))
}

fn print_status(node: &Node) {
    let or = |s: &str, none: &str| if s.is_empty() { none.into() } else { esc(s) };
    println!(
        "gateway {}  sentry-gw {}  mode {}  gate {}",
        esc(&node.gateway),
        or(node.sentry_gw.as_deref().unwrap_or(""), "none"),
        or(&node.mode, "unknown"),
        match node.gate {
            Some(true) => "on",
            Some(false) => "OFF or not whole",
            None => "unknown",
        }
    );
    println!(
        "{:<24} {:<8} {:<15} {:<11} {:<12} {:>10} {:>10} {:>8} {:>10} {:<20} TCX_INGRESS",
        "MACHINE", "NET", "VM_IP", "STATE", "POLICY", "TX", "RX", "DROPS", "WOULD_DROP", "BUDGET"
    );
    for vm in &node.vms {
        let drops = match vm.drops.is_empty() {
            true => vm.drops_policy + vm.drops_quota + vm.drops_dns + vm.drops_sni,
            false => vm.drops.values().sum(),
        };
        println!(
            "{:<24} {:<8} {:<15} {:<11} {:<12} {:>10} {:>10} {:>8} {:>10} {:<20} {}",
            or(vm.machine_id.as_deref().unwrap_or(""), "-"),
            or(vm.net.as_deref().unwrap_or(""), "-"),
            esc(&vm.vm_ip),
            or(&vm.state, "unknown"),
            or(vm.policy.as_deref().unwrap_or(""), "-"),
            text::bytes(vm.tx_bytes),
            text::bytes(vm.rx_bytes),
            drops,
            vm.would_drop.values().sum::<u64>(),
            shared_text(vm),
            esc(&vm.ingress_chain.join(" -> "))
        );
        if let Some(why) = &vm.why {
            println!("  everything is dropped: {}", esc(why));
        }
    }
}

fn event_line(e: &AuditEventRow) -> String {
    let mut line = format!(
        "[{}] {} {} {}:{} -> {}:{} proto={} reason={} action={} bytes={}",
        e.ts_ns,
        esc(&e.kind),
        esc(e.machine_id.as_deref().unwrap_or("-")),
        esc(&e.vm_ip),
        e.src_port,
        esc(&e.dst_ip),
        e.dst_port,
        e.proto,
        esc(&e.reason),
        esc(&e.action),
        e.bytes,
    );
    if e.suppressed > 0 {
        line += &format!(" and {} more like it", e.suppressed);
    }
    if let Some(memory) = &e.guest_kernel_memory {
        line += &format!(" guest memory: {}", esc(&memory.state));
        if let Some(why) = &memory.why {
            line += &format!(" ({})", esc(why));
        }
        for p in &memory.processes {
            let name = quoted(p.exe.as_deref().unwrap_or(&p.comm));
            line += &format!(" pid={} {name}", p.pid);
        }
    }
    line
}

async fn events(sock: &Path, limit: usize) -> Result<Vec<AuditEventRow>> {
    match ask(sock, &CtrlRequest::GetEvents { limit }).await? {
        CtrlResponse::Events { events } => Ok(events),
        other => bail!("unexpected answer: {other:?}"),
    }
}

async fn watch(cli: &Cli) -> Result<()> {
    let mut last_ts = 0u64;
    let mut lost = false;
    loop {
        match events(&cli.ctrl_sock, 512).await {
            Ok(events) => {
                lost = false;
                let seen = last_ts;
                for e in events.iter().filter(|e| e.ts_ns > seen) {
                    last_ts = last_ts.max(e.ts_ns);
                    match cli.json {
                        true => println!("{}", text::ascii(&serde_json::to_string(e)?)),
                        false => println!("{}", event_line(e)),
                    }
                }
            }
            Err(e) if !lost => {
                lost = true;
                eprintln!("sentryctl: {}; trying on", esc(&format!("{e:#}")));
            }
            Err(_) => {}
        }
        sleep(Duration::from_millis(500)).await;
    }
}

async fn run_doctor(cli: &Cli, allow_monitor_only: bool) -> Result<u8> {
    let mut again = true;
    loop {
        // The TAPs first: one that comes later may be missing in sentryd's list, not the other way.
        let taps = doctor::live_taps(Path::new("/sys/class/net")).context("read /sys/class/net")?;
        let node = status(&cli.ctrl_sock).await?;
        let checks = match ask(&cli.ctrl_sock, &CtrlRequest::Doctor).await? {
            CtrlResponse::Doctor { checks } => checks,
            other => bail!("unexpected answer: {other:?}"),
        };
        let found = doctor::examine((&node.mode, node.gate), &node.vms, &checks, &taps);
        let code = doctor::exit_code(&found, allow_monitor_only);
        // A TAP that was just made is not attached for a moment: only what lasts counts.
        if code == doctor::code::BROKEN && again {
            again = false;
            sleep(Duration::from_secs(1)).await;
            continue;
        }
        match cli.json {
            true => print_json(&serde_json::json!({ "exit": code, "found": found }))?,
            false => doctor::print(&found),
        }
        return Ok(code);
    }
}

struct Armed {
    machine: String,
    net: String,
    policy: String,
    epoch: u32,
}

/// The policy and the epoch to wait for. An answer without a policy is from before sentryd knew whose
/// budget the machine spends: the order is saved, and holds with the next epoch.
fn awaited(args: &Arm, policy: String, epoch: u32) -> (String, u32) {
    match policy.is_empty() {
        true => (args.policy.clone().unwrap_or("allow".into()), epoch + 1),
        false => (policy, epoch),
    }
}

fn row_of<'a>(node: &'a Node, armed: &Armed) -> Option<&'a VmStatusRow> {
    node.vms.iter().find(|vm| {
        vm.machine_id.as_ref() == Some(&armed.machine) && vm.net.as_ref() == Some(&armed.net)
    })
}

/// The machine's row, or why the node does not yet enforce what `Arm` was answered with.
fn enforced<'a>(node: &'a Node, armed: &Armed) -> Result<&'a VmStatusRow, String> {
    let switches = doctor::judge_node(&node.mode, node.gate);
    if let Some(off) = switches.iter().find(|f| f.level != Level::Ok) {
        return Err(format!("this node's {} is {}", off.what, off.detail));
    }
    let Some(vm) = row_of(node, armed) else {
        return Err("it has no TAP on this node".into());
    };
    match doctor::judge(vm) {
        // A later epoch is this order too, after a change of the policy file or of its tree.
        (Level::Ok, _) if vm.policy.as_ref() != Some(&armed.policy) || vm.epoch < armed.epoch => {
            Err(format!(
                "the kernel holds policy {} epoch {}, given was {} epoch {}",
                vm.policy.as_deref().unwrap_or("-"),
                vm.epoch,
                armed.policy,
                armed.epoch
            ))
        }
        (Level::Ok, _) => Ok(vm),
        (_, why) => Err(why),
    }
}

/// An order replaces all limits, which is easily forgotten.
fn limit_gone_of(answer: &CtrlResponse) -> Option<String> {
    let CtrlResponse::Armed {
        machine,
        sharers,
        gone,
        limit_gone: true,
        ..
    } = answer
    else {
        return None;
    };
    let forks = sharers.saturating_sub(usize::from(!gone));
    let forks = match forks {
        0 => String::new(),
        1 => " and its fork".into(),
        n => format!(" and its {n} forks"),
    };
    Some(format!("no byte limit any more for {machine}{forks}"))
}

/// `None`: no limit was named. A named policy then keeps its own, but a fork that spends another's budget
/// keeps the limits of that one, bytes and rate.
fn budget_of(args: &Arm) -> Result<Option<BudgetSpec>> {
    let limits = [args.max_tx_bytes, args.max_rx_bytes, args.rate_bps];
    let given = limits.iter().flatten().count();
    if given == 0 {
        return Ok(None);
    }
    if args.policy.is_some() && (given < limits.len() || args.quota_action.is_none()) {
        bail!(
            "not armed: limits given beside --policy take the place of all its limits, so name each of --max-tx-bytes, --max-rx-bytes, --rate-bps (0 = no limit) and --quota-action, or none of them"
        );
    }
    Ok(Some(BudgetSpec {
        tx_bytes: args.max_tx_bytes.unwrap_or(0),
        rx_bytes: args.max_rx_bytes.unwrap_or(0),
        action: args.quota_action.clone().unwrap_or("egress_none".into()),
        rate_bytes_per_sec: args.rate_bps.unwrap_or(0),
        burst_bytes: args.burst_bytes.unwrap_or(0),
    }))
}

async fn arm(cli: &Cli, args: &Arm) -> Result<()> {
    let req = CtrlRequest::Arm {
        machine: args.target.machine.clone(),
        net: args.target.net.clone(),
        policy: match &args.policy {
            Some(name) => ArmPolicy::Named(name.clone()),
            None => ArmPolicy::Allow(args.allow.clone()),
        },
        ports: args.ports.clone(),
        budget: budget_of(args)?,
    };
    let before = status(&cli.ctrl_sock).await.context("not armed")?;
    let answer = match ask(&cli.ctrl_sock, &req).await {
        Ok(answer) => answer,
        Err(e) => {
            // sentryd begins with "saved" once the policy is on its disk.
            let refused = e.downcast_ref::<Refused>();
            if refused.is_some_and(|Refused(why)| !why.starts_with("saved")) {
                return Err(e.context("not armed"));
            }
            let machine = shell(&args.target.machine);
            bail!(
                "it is not known whether the machine is armed: {e:#}. sentryd may have stored the policy and may still apply it. Its egress in virtax was not touched. `sentryctl status` shows what holds, `sentryctl disarm {machine}` takes the policy back"
            );
        }
    };
    let unlimited = limit_gone_of(&answer);
    // Before anything that can fail: it holds already.
    if let Some(said) = &unlimited {
        eprintln!("{}", esc(said));
    }
    let (armed, mut egress) = match answer {
        // No TAP to wait for, and no egress to open.
        CtrlResponse::Armed {
            machine,
            net,
            policy,
            sharers,
            gone: true,
            ..
        } if !cli.json => {
            println!(
                "armed {}/{} policy={}: it is not there now; {sharers} machines spend its budget",
                esc(&machine),
                esc(&net),
                esc(&policy)
            );
            return Ok(());
        }
        CtrlResponse::Armed { gone: true, .. } => return print_json(&answer),
        CtrlResponse::Armed {
            machine,
            net,
            policy,
            epoch,
            egress,
            ..
        } => {
            let (policy, epoch) = awaited(args, policy, epoch);
            let armed = Armed {
                machine,
                net,
                policy,
                epoch,
            };
            (armed, egress)
        }
        other => bail!("unexpected answer: {other:?}"),
    };
    let name = format!("{}/{}", armed.machine, armed.net);
    let vx_args = format!("-- {} {}", shell(&armed.machine), shell(&armed.net));
    let show = format!("vx machine get -- {}", shell(&armed.machine));

    // What sentryd answered is its own word; the rows are read back from the kernel.
    let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);
    let row = loop {
        let why = match status(&cli.ctrl_sock).await {
            Ok(node) => match enforced(&node, &armed) {
                Ok(vm) => break vm.clone(),
                Err(why) => why,
            },
            Err(e) => format!("{e:#}"),
        };
        if Instant::now() >= deadline {
            let open = if egress.starts_with("nothing") {
                "virtax lets nothing out of it".to_string()
            } else if egress == "everything" || egress.starts_with("rules") {
                format!(
                    "ITS EGRESS IN VIRTAX IS OPEN ({egress}); close it with: vx machine egress --none {vx_args}"
                )
            } else {
                format!("Its egress in virtax is not known; see it with: {show}")
            };
            bail!("{name} is not enforced: {why}. {open}");
        }
        sleep(Duration::from_millis(100)).await;
    };

    let budget = &row.budget;
    let reset = format!(
        "sentryctl reset-budget --net={} -- {}",
        shell(&armed.net),
        shell(&armed.machine)
    );
    if budget.as_ref().is_some_and(|b| b.tripped) {
        bail!(
            "{name} is armed, but its budget is spent ({}), so nothing gets through. Its egress in virtax was left as it is. This sets the spent bytes to 0 and puts back the egress from before the breach: {reset}",
            shared_text(&row)
        );
    }
    // A breach closed it, and only sentryd knows what it was before: `--all` could open too much.
    let was = row_of(&before, &armed).and_then(|vm| vm.budget.as_ref());
    let by_breach = was.is_some_and(|b| b.tripped && b.action == "egress_none")
        || (egress.starts_with("nothing") && egress != "nothing");
    if by_breach && egress.starts_with("nothing") && !args.no_lift_egress {
        bail!(
            "{name} is armed, but a spent budget had closed its egress in virtax, and it was left so. This puts back the egress from before the breach and sets the spent bytes to 0: {reset}"
        );
    }

    // Rules of the operator's own are left alone: `--all` would take them away.
    if egress == "nothing" && !args.no_lift_egress {
        let hint = format!(
            "Sign in with vx login, or run it yourself, without sudo: vx machine egress --all {vx_args}"
        );
        match vx::lift_egress(&args.vx_bin, &armed.machine, &armed.net) {
            Err(e) => bail!(
                "{name} is armed, but virtax still lets nothing out of it, since vx did not run: {e:#}. {hint}"
            ),
            // It may have failed after virtax took the change.
            Ok(said) if !said.status.success() => bail!(
                "{name} is armed, but it is not known whether its egress in virtax is open now: vx machine egress failed: {}. See it with: {show}. {hint}",
                String::from_utf8_lossy(&said.stderr).trim()
            ),
            Ok(_) => egress = "everything".into(),
        }
    }
    if egress == "unknown" {
        eprintln!(
            "sentryd does not know its egress in virtax, so it was left as it is. See it with: {}",
            esc(&show)
        );
    }
    if cli.json {
        return print_json(&serde_json::json!({
            "machine": armed.machine, "net": armed.net, "policy": armed.policy, "epoch": row.epoch,
            "egress": egress, "budget": budget, "head": row.head, "sharers": row.sharers,
            "limit_gone": unlimited.is_some(),
        }));
    }
    println!(
        "armed {} policy={} epoch={} egress={} budget={}",
        esc(&name),
        esc(&armed.policy),
        row.epoch,
        esc(&egress),
        shared_text(&row)
    );
    Ok(())
}

async fn run(cli: &Cli) -> Result<u8> {
    match &cli.cmd {
        Cmd::Status if cli.json => {
            print_json(&ask(&cli.ctrl_sock, &CtrlRequest::GetStatus).await?)?;
        }
        Cmd::Status => print_status(&status(&cli.ctrl_sock).await?),
        Cmd::Doctor { allow_monitor_only } => return run_doctor(cli, *allow_monitor_only).await,
        Cmd::Arm(args) => arm(cli, args).await?,
        Cmd::Disarm(Target { machine, net }) => {
            let (machine, net) = (machine.clone(), net.clone());
            let close = format!(
                "vx machine egress --none -- {} {}",
                shell(&machine),
                net.as_deref().map_or("NET".into(), shell)
            );
            tell(cli, CtrlRequest::Disarm { machine, net }).await?;
            eprintln!(
                "Its egress in virtax was not changed: if `arm` opened it, it is still open. Close it with: {}",
                esc(&close)
            );
        }
        Cmd::ResetBudget(Target { machine, net }) => {
            let (machine, net) = (machine.clone(), net.clone());
            tell(cli, CtrlRequest::ResetBudget { machine, net }).await?;
        }
        Cmd::Gate { to } => {
            let (mode, gate) = (None, Some(to == "on"));
            tell(cli, CtrlRequest::SetNode { mode, gate }).await?;
        }
        Cmd::Mode { to } => {
            let (mode, gate) = (Some(to.clone()), None);
            tell(cli, CtrlRequest::SetNode { mode, gate }).await?;
        }
        Cmd::Events { limit } => {
            let events = events(&cli.ctrl_sock, *limit).await?;
            if cli.json {
                print_json(&CtrlResponse::Events { events })?;
            } else {
                events.iter().for_each(|e| println!("{}", event_line(e)));
            }
        }
        Cmd::Watch => watch(cli).await?,
    }
    Ok(0)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(&Cli::parse()).await {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("sentryctl: {}", esc(&format!("{e:#}")));
            ExitCode::from(doctor::code::BROKEN)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_says_when_it_takes_a_limit_away() {
        let said = |sharers, gone, limit_gone| {
            limit_gone_of(&CtrlResponse::Armed {
                machine: "mch_1".into(),
                net: "eth0".into(),
                policy: "web".into(),
                epoch: 3,
                state: "enforce".into(),
                egress: "everything".into(),
                head: None,
                sharers,
                gone,
                limit_gone,
            })
        };
        let no = |of: &str| Some(format!("no byte limit any more for {of}"));
        assert_eq!(said(5, false, true), no("mch_1 and its 4 forks"));
        assert_eq!(said(1, true, true), no("mch_1 and its fork"));
        assert_eq!(said(1, false, true), no("mch_1"));
        assert_eq!(said(5, false, false), None);
    }

    #[test]
    fn arm_takes_names_or_a_policy_and_never_guesses_the_net() {
        let parse = |words: &str| {
            let cli = Cli::try_parse_from(format!("sentryctl arm {words}").split(' '));
            cli.map(|cli| match cli.cmd {
                Cmd::Arm(arm) => arm,
                _ => panic!("expected arm"),
            })
        };
        let arm = parse("mch_1 --allow a.com,*.b.com --port 5432/tcp,123/udp").unwrap();
        assert_eq!(arm.allow, ["a.com", "*.b.com"]);
        assert_eq!(arm.target.net, None);
        assert_eq!(
            (arm.ports[1].port, arm.ports[1].proto.as_str()),
            (123, "udp")
        );
        assert!(parse("mch_1 --policy web --net lan").is_ok());
        for wrong in [
            "mch_1",
            "mch_1 --policy web --allow a.com",
            "mch_1 --policy web --port 0/tcp",
            "mch_1 --policy web --port 1/icmp",
            "mch_1 --policy web --max-tx-bytes 1 --quota-action explode",
            // Neither would do anything.
            "mch_1 --policy web --quota-action pause",
            "mch_1 --policy web --max-tx-bytes 1 --burst-bytes 5",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn limits_never_drop_those_of_a_policy_unsaid() {
        let budget = |words: &str| {
            let cli = Cli::parse_from(format!("sentryctl arm mch_1 {words}").split(' '));
            match cli.cmd {
                Cmd::Arm(arm) => budget_of(&arm),
                _ => panic!("expected arm"),
            }
        };
        assert_eq!(budget("--policy web").unwrap(), None);
        assert!(budget("--policy web --rate-bps 5").is_err());
        assert!(budget("--policy web --max-tx-bytes 1 --max-rx-bytes 0 --rate-bps 5").is_err());
        let all = "--max-tx-bytes 1 --max-rx-bytes 0 --rate-bps 5 --quota-action pause";
        let given = budget(&format!("--policy web {all}")).unwrap().unwrap();
        assert_eq!((given.tx_bytes, given.rate_bytes_per_sec), (1, 5));
        assert_eq!(given.action, "pause");
        let given = budget("--allow a.com --rate-bps 5").unwrap().unwrap();
        assert_eq!((given.tx_bytes, given.action.as_str()), (0, "egress_none"));
    }

    #[test]
    fn an_answer_from_before_the_tree_is_known_is_waited_out() {
        let wait = |words: &str, policy: &str| {
            let cli = Cli::parse_from(format!("sentryctl arm mch_1 {words}").split(' '));
            match cli.cmd {
                Cmd::Arm(args) => awaited(&args, policy.into(), 1),
                _ => panic!("expected arm"),
            }
        };
        assert_eq!(wait("--policy web", "web"), ("web".into(), 1));
        assert_eq!(wait("--policy web", ""), ("web".into(), 2));
        assert_eq!(wait("--allow a.com", ""), ("allow".into(), 2));
    }

    #[test]
    fn egress_waits_for_this_policy_on_this_net() {
        let armed = Armed {
            machine: "mch_1".into(),
            net: "lan".into(),
            policy: "web".into(),
            epoch: 3,
        };
        let on = |mode: &str, gate, change: fn(&mut VmStatusRow)| {
            let mut vm = doctor::tests::armed();
            change(&mut vm);
            let node = Node {
                gateway: String::new(),
                sentry_gw: None,
                mode: mode.into(),
                gate,
                vms: vec![vm],
            };
            enforced(&node, &armed).map(|_| ())
        };
        let with = |mode: &str, change| on(mode, Some(true), change);
        assert_eq!(with("enforce", |_| ()), Ok(()));
        assert_eq!(with("enforce", |vm| vm.epoch = 4), Ok(()));
        for waits in [
            with("observe", |_| ()),
            with("", |_| ()),
            on("enforce", Some(false), |_| ()),
            on("enforce", None, |_| ()),
            with("enforce", |vm| vm.epoch = 2),
            with("enforce", |vm| vm.policy = Some("allow".into())),
            with("enforce", |vm| vm.net = Some("eth0".into())),
            with("enforce", |vm| vm.machine_id = Some("mch_2".into())),
            with("enforce", |vm| vm.state = "observe".into()),
            // Restored with weaker flags than were given.
            with("enforce", |vm| {
                (vm.flags, vm.applied_flags) = (4, Some(0x1f))
            }),
        ] {
            assert!(waits.is_err());
        }
    }

    #[test]
    fn a_row_says_whose_budget_it_is_and_who_else_spends_it() {
        let budget = BudgetRow {
            limit_tx: 2048,
            limit_rx: 0,
            spent_tx: 1024,
            spent_rx: 0,
            action: "egress_none".into(),
            tripped: false,
        };
        let row = |head: Option<&str>, head_gone, sharers| VmStatusRow {
            budget: Some(budget.clone()),
            head: head.map(Into::into),
            head_gone,
            sharers,
            ..VmStatusRow::default()
        };
        let its = "tx 1.0 KiB/2.0 KiB rx -";
        for (row, more) in [
            (row(None, false, 1), ""),
            (row(None, false, 3), " shared by 3"),
            (row(Some("mch_1"), false, 2), " of mch_1 shared by 2"),
            (row(Some("mch_1"), true, 1), " of mch_1 (removed)"),
        ] {
            assert_eq!(shared_text(&row), format!("{its}{more}"));
        }
    }

    #[test]
    fn an_event_is_one_line_whatever_the_guest_calls_itself() {
        let row = AuditEventRow {
            guest_kernel_memory: Some(sentry_common::ctrl::MemoryAnswer {
                state: "held".into(),
                why: None,
                processes: vec![
                    sentry_common::ctrl::MemoryProcess {
                        pid: 7,
                        comm: "\u{9b}2J".into(),
                        exe: None,
                    },
                    sentry_common::ctrl::MemoryProcess {
                        pid: 8,
                        comm: "x".into(),
                        exe: Some("x\n[1] drop\x1b[2J \" exe=\"/bin/true".into()),
                    },
                ],
            }),
            ..AuditEventRow::default()
        };
        let line = event_line(&row);
        assert!(line.bytes().all(|b| (0x20..0x7f).contains(&b)), "{line}");
        assert!(line.contains(r#"\" exe=\"/bin/true""#), "{line}");
    }
}
