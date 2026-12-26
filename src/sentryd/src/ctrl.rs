//! The control socket: who may ask what, and the answers.

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sentry_common::ctrl::{CtrlRequest, CtrlResponse, DoctorCheck, RefusedIp, VmStatusRow};
use sentry_common::quota_action;
use sentry_common::v2::{NodeCfg, node_mode};
use sentry_proto::virtax::machine::egress::Egress;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, timeout};
use tracing::{info, warn};

use crate::identity::{Choice, Input, Machines, MapWrite, Net, Outside, change, state_name};
use crate::links::devices;
use crate::maps_io::{self, monotonic_ns, read_virtax_taps};
use crate::{DaemonState, enforce, sources};

/// For a peer to send its request, and to take the answer.
const PATIENCE: Duration = match cfg!(test) {
    true => Duration::from_millis(100),
    false => Duration::from_secs(5),
};
/// For the answer whose budget a machine spends, before an order is refused for the lack of it.
const ANSWER_WAITS: Duration = Duration::from_millis(1500);
/// Bytes of one request.
const MOST_BYTES: u64 = 1 << 20;
/// Connections of gateways at one time. Root is not counted, so nobody can lock the operator out.
const MOST_PEERS: usize = 256;

/// Resolve a Linux username's `(uid, gid)` from `/etc/passwd` without external crates.
pub fn lookup_user_uid_gid(username: &str) -> Option<(u32, u32)> {
    user_in(&std::fs::read_to_string("/etc/passwd").ok()?, username)
}

/// Lines of other users are not judged: an empty one or the `+` of NIS may stand before.
fn user_in(passwd: &str, username: &str) -> Option<(u32, u32)> {
    let mut users = passwd.lines().map(|line| line.split(':'));
    let mut fields = users.find_map(|mut f| (f.next() == Some(username)).then_some(f))?;
    let uid = fields.nth(1)?.parse().ok()?;
    Some((uid, fields.next()?.parse().ok()?))
}

/// Kernel `SO_PEERCRED` RBAC policy for `/run/virtax-sentry/ctrl.sock`:
/// - UID 0 (root / operator `sentryctl`): authorized for all operations.
/// - Authorized gateway UID (`virtax-sentry-gw` or `--allow-gw-uid`): ONLY
///   `GrantFqdn`, `GetStatus` and `MayResolve`. Never what decides a policy, a budget or the node's
///   mode, nor audit reads (`GetEvents`).
/// - All other local UIDs: denied.
fn is_request_authorized(peer_uid: u32, gw_uids: &[u32], req: &CtrlRequest) -> bool {
    if peer_uid == 0 {
        return true;
    }
    if may_ask(peer_uid, gw_uids) {
        return matches!(
            req,
            CtrlRequest::GrantFqdn { .. } | CtrlRequest::GetStatus | CtrlRequest::MayResolve { .. }
        );
    }
    false
}

/// Whether anything this uid sends is read at all.
fn may_ask(peer_uid: u32, gw_uids: &[u32]) -> bool {
    peer_uid == 0 || gw_uids.contains(&peer_uid)
}

fn denied(peer_uid: u32) -> CtrlResponse {
    error(format!(
        "permission denied: peer uid {peer_uid} is not authorized for this operation"
    ))
}

fn error(error: impl std::fmt::Display) -> CtrlResponse {
    CtrlResponse::Error {
        error: format!("{error:#}"),
    }
}

fn ok(message: impl Into<String>) -> CtrlResponse {
    CtrlResponse::Ok {
        message: message.into(),
    }
}

/// What requests of the version before are told.
fn gone(op: &str, instead: &str) -> CtrlResponse {
    error(format!("{op} is no longer there: {instead}"))
}

async fn may_resolve(
    state: &DaemonState,
    vm_ip: &str,
    machine: &str,
    name: &str,
    qtype: u16,
) -> Result<CtrlResponse> {
    let ip = vm_ip
        .parse()
        .with_context(|| format!("invalid vm_ip {vm_ip:?}"))?;
    let machines = state.machines.read().await;
    let bpf = state.bpf.lock().await;
    let owner = machines.of(0, ip);
    let outside = owner.map_or(Ok(Outside::default()), |owner| bpf.outside(owner.root, ip));
    Ok(machines.decide(ip, machine, name, qtype, outside))
}

async fn grant(
    state: &DaemonState,
    vm_ip: &str,
    machine: &str,
    name: &str,
    ips: &[String],
    ttl: u64,
) -> Result<CtrlResponse> {
    let ip = vm_ip
        .parse()
        .with_context(|| format!("invalid vm_ip {vm_ip:?}"))?;
    let mut refused = Vec::new();
    let mut parsed = Vec::<Ipv4Addr>::new();
    for text in ips {
        match text.parse() {
            Ok(ip) => parsed.push(ip),
            Err(_) => refused.push(RefusedIp {
                ip: text.clone(),
                reason: "not an IPv4 address".into(),
            }),
        }
    }
    let mut machines = state.machines.write().await;
    let mut bpf = state.bpf.lock().await;
    machines.own = Some(bpf.own()?);
    let owner = machines.of(0, ip);
    let outside = owner.map_or(Ok(Outside::default()), |owner| bpf.outside(owner.root, ip));
    let now = monotonic_ns();
    let mut granted = machines.grant(ip, machine, name, &parsed, ttl, now, outside)?;
    for write in &granted.writes {
        match (bpf.write(write), write) {
            (Ok(()), _) => machines.kernel.did(write),
            (Err(e), MapWrite::Grant(key, _)) => {
                let to = Ipv4Addr::from(key.dst_ip);
                granted.accepted.retain(|ip| *ip != to);
                granted.refused.push((to, format!("not written: {e:#}")));
            }
            (Err(e), _) => return Err(e),
        }
    }
    refused.extend(granted.refused.into_iter().map(|(ip, reason)| RefusedIp {
        ip: ip.to_string(),
        reason,
    }));
    Ok(CtrlResponse::Granted {
        ttl_secs: granted.ttl_secs,
        accepted: granted.accepted.iter().map(ToString::to_string).collect(),
        refused,
    })
}

/// Has `choice` hold for the net and says what the kernel has afterwards.
async fn choose(
    state: &DaemonState,
    machine: &str,
    net: Option<&str>,
    choice: Choice,
) -> Result<CtrlResponse> {
    let began = Instant::now();
    loop {
        {
            let machines = state.machines.read().await;
            let soon = machines.soon(machines.named(machine, net)?, &choice);
            if !soon || began.elapsed() >= ANSWER_WAITS {
                break;
            }
        }
        sleep(Duration::from_millis(25)).await;
    }
    let mut machines = state.machines.write().await;
    let mut bpf = state.bpf.lock().await;
    let vid = machines.named(machine, net)?;
    if let Choice::Arm {
        policy,
        ports,
        budget,
    } = &choice
    {
        machines.policies().armed(policy, ports, budget.as_ref())?;
    }
    if let Err(refusal) = machines.ordered(vid, &choice) {
        bail!(refusal.why);
    }
    let mut store = state.store.lock().await;
    let has_limit = |machines: &Machines| {
        let nets = &machines.kept.nets;
        let root = nets.get(&vid).and_then(|net| nets.get(&net.owner.root));
        root.is_some_and(|root| root.limits().bytes())
    };
    let had_limit = has_limit(&machines);
    let input = Input::Choose(vid, choice);
    let mut failed = change(&mut machines, &mut bpf, &mut store, input)?;
    sources::look();
    let net = machines
        .kept
        .nets
        .get(&vid)
        .context("saved, but the machine is gone")?;
    if let Some(e) = failed
        .remove(&vid)
        .or_else(|| failed.remove(&net.owner.root))
    {
        return Err(e.context("saved, but not all of it is in the kernel yet; sentryd tries on"));
    }
    let there = bpf.kernel_tap(vid);
    let there = there.context("saved, but it cannot be read back")?;
    let mut bound = machines.bound.iter();
    let ifindex = bound
        .find(|(_, of)| **of == vid)
        .map(|(ifindex, _)| ifindex);
    let state = match (ifindex, there) {
        (Some(ifindex), _) if bpf.refused.contains_key(ifindex) => "unprotected",
        (Some(_), Some(meta)) => state_name(meta.state),
        _ => "no_tap",
    };
    // Another machine may have the address of a net that is not there.
    let egress = match net.address.filter(|_| !net.gone).map(|ip| bpf.egress(ip)) {
        // Closed by sentryd itself: `sentryctl arm` must not open that again.
        Some(Ok("nothing"))
            if store
                .saved_egress(&net.owner.machine, &net.owner.net)
                .is_some() =>
        {
            "nothing (breach)"
        }
        Some(Ok(egress)) => egress,
        _ => "unknown",
    };
    let root = net.owner.root;
    let head = machines.kept.nets.get(&root).map(|net| &net.owner.machine);
    Ok(CtrlResponse::Armed {
        head: head.filter(|head| **head != net.owner.machine).cloned(),
        sharers: machines.sharers(root),
        gone: net.gone,
        limit_gone: had_limit && !has_limit(&machines),
        machine: net.owner.machine.clone(),
        net: net.owner.net.clone(),
        policy: net.policy().unwrap_or_default().into(),
        epoch: net.epoch,
        state: state.into(),
        egress: egress.into(),
    })
}

/// `still`: the other nets of the machine that are armed.
fn disarmed(done: &CtrlResponse, still: &[&str]) -> String {
    let CtrlResponse::Armed {
        machine,
        net,
        head,
        sharers,
        gone,
        ..
    } = done
    else {
        return String::new();
    };
    let said = match (gone, sharers.saturating_sub(usize::from(!gone))) {
        // A member, whose head was disarmed before.
        _ if head.is_some() => format!("{machine}/{net} is only watched"),
        (true, 0) => format!("{machine}/{net} is disarmed; it is not there now"),
        (true, n) => format!(
            "{machine}/{net} is disarmed; it is not there now, and {n} forks of it on {net} are only watched"
        ),
        (_, 0) => format!("{machine}/{net} is only watched"),
        (_, n) => format!("{machine}/{net} is only watched, and so are {n} forks of it"),
    };
    match still {
        [] => said,
        still => format!(
            "{said}. Forks made from now on are only watched on {net} too, until {machine} is disarmed on {} as well",
            still.join(", ")
        ),
    }
}

/// virtax's own egress setting for the net, if virtax answers. Not under a lock: it may take a while.
async fn egress_of(state: &DaemonState, machine: &str, net: &str) -> Option<String> {
    let now = state.virtax_api.as_ref()?.get(machine).await.ok()??;
    Some(match &now.egress(net)?.egress {
        Some(Egress::Everything(true)) => "everything".into(),
        Some(Egress::Rules(rules)) => format!("rules({})", rules.rules.len()),
        None | Some(Egress::Everything(false)) => {
            let store = state.store.lock().await;
            let asked = store.pending().iter().any(|a| {
                a.machine == machine && a.net == net && a.action == quota_action::EGRESS_NONE
            });
            if asked || store.saved_egress(machine, net).is_some() {
                "nothing (breach)".into()
            } else {
                "nothing".into()
            }
        }
    })
}

async fn reset_budget(state: &DaemonState, machine: &str, net: Option<&str>) -> Result<String> {
    let began = Instant::now();
    loop {
        let payer = state.machines.read().await.payer(machine, net);
        if !payer.is_err_and(|refusal| refusal.soon) || began.elapsed() >= ANSWER_WAITS {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }
    enforce::reset(state, machine, net).await
}

async fn set_node(state: &DaemonState, mode: Option<&str>, gate: Option<bool>) -> Result<String> {
    let observe = match mode {
        None => None,
        Some("enforce") => Some(false),
        Some("observe") => Some(true),
        Some(other) => bail!("invalid mode {other:?}; expected enforce|observe"),
    };
    let node = state.bpf.lock().await.set_node(observe, gate)?;
    let gate = if node.gate_off == 0 { "on" } else { "off" };
    let said = format!("mode {}, exit gate {gate}", mode_name(&node));
    warn!("the operator switched the node: {said}");
    Ok(said)
}

fn mode_name(node: &NodeCfg) -> &'static str {
    match node.mode {
        node_mode::OBSERVE => "observe",
        _ => "enforce",
    }
}

async fn status(state: &DaemonState) -> Result<CtrlResponse> {
    let vms = maps_io::status(state).await?;
    let bpf = state.bpf.lock().await;
    let node = bpf.node()?;
    Ok(CtrlResponse::Status {
        gateway_ip: bpf.gateway_ip.to_string(),
        sentry_gw_ip: bpf.sentry_gw_ip.map(|ip| ip.to_string()),
        vms,
        mode: mode_name(&node).into(),
        gate: Some(node.gate_off == 0 && bpf.no_gate.is_none()),
    })
}

/// Upstream's TAPs that are there and have no row: sentry finds a TAP by its name, and one with another
/// name runs nothing of sentry. An entry can outlive its device while the worker is down.
fn without_row(
    listed: &[(u32, Ipv4Addr)],
    devices: &[(u32, String)],
    rows: &[VmStatusRow],
) -> Vec<String> {
    let bare = listed
        .iter()
        .filter(|(ifindex, _)| !rows.iter().any(|row| row.ifindex == *ifindex));
    bare.filter_map(|(ifindex, ip)| {
        let (_, name) = devices.iter().find(|(index, _)| index == ifindex)?;
        Some(format!("TAP {name} if={ifindex} ({ip}) is not guarded"))
    })
    .collect()
}

/// Those of no machine: what `mode observe` let through is what `mode enforce` will drop.
fn frames(none: &VmStatusRow) -> String {
    let one = |(why, n): (&String, &u64)| format!("{why} {n}");
    let mut said: Vec<String> = none.drops.iter().map(one).collect();
    let would = none.would_drop.iter().map(one);
    said.extend(would.map(|row| format!("would drop {row}")));
    match said.is_empty() {
        true => "frames: none".into(),
        false => format!("frames: {}", said.join(", ")),
    }
}

async fn doctor(state: &DaemonState) -> Result<CtrlResponse> {
    let rows = maps_io::status(state).await?;
    let machines = state.machines.read().await;
    let bpf = state.bpf.lock().await;
    let node = bpf.node()?;
    let mut checks = Vec::new();
    // Good when the list of what is wrong is empty.
    let mut check = |name: &str, wrong: Vec<String>, fine: String| {
        checks.push(DoctorCheck {
            name: name.into(),
            ok: wrong.is_empty(),
            detail: if wrong.is_empty() {
                fine
            } else {
                wrong.join("; ")
            },
        });
    };
    let name = |row: &VmStatusRow| match &row.machine_id {
        Some(machine) => format!("{machine} ({})", row.vm_ip),
        None => format!("TAP {} ({})", row.ifindex, row.vm_ip),
    };
    let all = |wrong: fn(&VmStatusRow) -> bool| -> Vec<String> {
        rows.iter().filter(|row| wrong(row)).map(name).collect()
    };
    let mut unguarded = all(|row| row.state == "unprotected");
    match read_virtax_taps(&bpf.virtax_pin_dir).and_then(|taps| Ok((taps, devices()?))) {
        Ok((taps, devices)) => unguarded.extend(without_row(&taps, &devices, &rows)),
        Err(e) => unguarded.push(format!("cannot tell which TAPs there are: {e:#}")),
    }
    check(
        "links",
        unguarded,
        format!("both programs on each of {} TAPs", rows.len()),
    );
    let first = |row: &VmStatusRow| {
        let first = row.ingress_chain.first();
        first.is_some_and(|program| !program.starts_with("sentry_ingress"))
    };
    check("order", all(first), "sentry runs before virtax".into());
    check(
        "machines",
        all(|row| row.state == "unresolved"),
        "every TAP belongs to a known machine".into(),
    );
    // Those that only an order helps are wrong; the others get their answer once they run.
    let (stuck, wait): (Vec<_>, Vec<_>) = machines.unknown().into_iter().partition(|m| m.2);
    let each = |all: Vec<(&str, &str, bool)>| -> Vec<String> {
        let all = all.into_iter();
        all.map(|(id, why, _)| format!("{id}: {why}")).collect()
    };
    let wait = each(wait);
    let mut wrong = sources::trouble();
    wrong.extend(each(stuck));
    let mut fine = "it is known of each machine whose budget it spends".to_string();
    if !wait.is_empty() {
        fine = format!(
            "not known yet whose budget these spend: {}",
            wait.join("; ")
        );
    }
    if !wrong.is_empty() {
        wrong.extend(wait);
    }
    check("lineage", wrong, fine);
    let missing = machines.plan().len();
    check(
        "maps",
        (missing > 0)
            .then(|| format!("{missing} writes are missing"))
            .into_iter()
            .collect(),
        "the kernel has what sentryd wants".into(),
    );
    check(
        "exit_gate",
        bpf.no_gate.iter().cloned().collect(),
        "on every way out".into(),
    );
    let mut switches = Vec::new();
    if node.mode != node_mode::ENFORCE {
        switches.push("observe: nothing is dropped".into());
    }
    if node.gate_off != 0 {
        switches.push("the exit gate is off".into());
    }
    if node.sentry_gw_ip == 0 {
        switches.push("no sentry-gw: names are not answered".into());
    }
    if node.skb.csum_start_at == 0 {
        switches.push(
            "no offsets of sk_buff: every IPv4 frame of an enforced machine is dropped".into(),
        );
    }
    check("node", switches, "enforcing, no switch is off".into());
    check(
        "control_api",
        match &state.virtax_api {
            None => vec!["not configured: new machines stay unknown and are dropped".into()],
            Some(api) => api.in_touch().err().into_iter().collect(),
        },
        "machines and events come in".into(),
    );
    let pending = state.store.lock().await.pending().len();
    let standing = enforce::standing();
    let mut owed = Vec::new();
    if pending > 0 {
        owed.push(format!("{pending} not shown by virtax yet"));
    }
    if standing.failing > 0 {
        owed.push(format!("virtax has not taken {}", standing.failing));
    }
    // What cannot be stored is only in memory.
    owed.extend(standing.why);
    let mut fine = "nothing is owed to virtax".to_string();
    if !standing.by_hand.is_empty() {
        let nets = standing.by_hand.join(", ");
        fine += &format!(
            "; opened by hand and shut again, their budget is spent (sentryctl reset-budget): {nets}"
        );
    }
    if !standing.left.is_empty() {
        let nets = standing.left.join(", ");
        fine += &format!(
            "; still shut in virtax from a breach, though nothing asks for it now (sentryctl reset-budget opens them): {nets}"
        );
    }
    check("enforcement", owed, fine);
    checks.push(DoctorCheck {
        name: "dropped_for_no_machine".into(),
        ok: true,
        detail: frames(&bpf.node_drops()?),
    });
    // Not wrong, but `uninstall.sh` has to know: these come back unfiltered once sentry is gone.
    let name = |net: &&Net| {
        let policy = net.policy().unwrap_or("nobody said what holds");
        format!("{}/{}: {policy}", net.owner.machine, net.owner.net)
    };
    let away: Vec<String> = machines.away().iter().map(name).collect();
    checks.push(DoctorCheck {
        name: "armed_without_tap".into(),
        ok: true,
        detail: away.join("; "),
    });
    Ok(CtrlResponse::Doctor { checks })
}

pub async fn handle_ctrl_request(state: &Arc<DaemonState>, req: CtrlRequest) -> CtrlResponse {
    let done = match req {
        CtrlRequest::GrantFqdn {
            vm_ip,
            machine_id,
            fqdn,
            ips,
            ttl_secs,
        } => grant(state, &vm_ip, &machine_id, &fqdn, &ips, ttl_secs).await,
        CtrlRequest::MayResolve {
            vm_ip,
            machine_id,
            name,
            qtype,
        } => may_resolve(state, &vm_ip, &machine_id, &name, qtype).await,
        CtrlRequest::Arm {
            machine,
            net,
            policy,
            ports,
            budget,
        } => {
            let choice = Choice::Arm {
                policy,
                ports,
                budget,
            };
            let mut done = choose(state, &machine, net.as_deref(), choice).await;
            if let Ok(CtrlResponse::Armed {
                machine,
                net,
                egress,
                ..
            }) = &mut done
                && let Some(now) = egress_of(state, machine, net).await
            {
                *egress = now;
            }
            done
        }
        CtrlRequest::Disarm { machine, net } => {
            let done = choose(state, &machine, net.as_deref(), Choice::Disarm).await;
            let machines = state.machines.read().await;
            done.map(|done| ok(disarmed(&done, &machines.still_armed(&machine))))
        }
        CtrlRequest::ResetBudget { machine, net } => {
            let done = reset_budget(state, &machine, net.as_deref()).await;
            done.map(ok)
        }
        CtrlRequest::SetNode { mode, gate } => set_node(state, mode.as_deref(), gate).await.map(ok),
        CtrlRequest::GetStatus => status(state).await,
        CtrlRequest::Doctor => doctor(state).await,
        CtrlRequest::GetEvents { limit } => {
            let evs = state.events.lock().await;
            let skip = evs.len().saturating_sub(limit);
            Ok(CtrlResponse::Events {
                events: evs.iter().skip(skip).cloned().collect(),
            })
        }
        CtrlRequest::ApplyPolicy { .. } => Ok(gone("apply_policy", "use arm")),
        CtrlRequest::SetQuota { .. } => Ok(gone("set_quota", "use arm with a budget")),
        CtrlRequest::ResetVmEpoch { .. } => {
            Ok(gone("reset_vm_epoch", "a fork starts anew by itself"))
        }
    };
    done.unwrap_or_else(error)
}

/// One request, one line.
async fn read_request(from: impl AsyncRead + Unpin) -> Result<CtrlRequest> {
    let mut line = String::new();
    let mut from = BufReader::new(from.take(MOST_BYTES));
    let read = timeout(PATIENCE, from.read_line(&mut line)).await;
    read.context("no whole request in time")?
        .context("read the request")?;
    if !line.ends_with('\n') && line.len() as u64 >= MOST_BYTES {
        bail!("the request is too long");
    }
    serde_json::from_str(&line).context("invalid json request")
}

/// Unix control socket listener with kernel SO_PEERCRED UID RBAC.
pub fn serve(
    state: &Arc<DaemonState>,
    ctrl_sock: &Path,
    discovered_gw: Option<(u32, u32)>,
) -> Result<()> {
    let allow_gw_uids = &state.gw_uids;
    if let Some(parent) = ctrl_sock.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
        }
    }
    let _ = std::fs::remove_file(ctrl_sock);
    let unix_listener = UnixListener::bind(ctrl_sock)
        .with_context(|| format!("bind control socket {}", ctrl_sock.display()))?;
    // Allow connect() so kernel SO_PEERCRED can enforce UID RBAC (root + authorized gateway UIDs).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // If no extra --allow-gw-uid was supplied and virtax-sentry-gw group exists, restrict mode to 0660
        // and chgrp the socket; otherwise rely on kernel SO_PEERCRED UID enforcement.
        let mode = if let Some((_, gw_gid)) = discovered_gw
            && allow_gw_uids.len() == 1
        {
            let cpath = std::ffi::CString::new(ctrl_sock.as_os_str().as_encoded_bytes()).ok();
            let chgrp_ok = cpath
                .map(|p| unsafe { libc_chown(p.as_ptr(), u32::MAX, gw_gid) } == 0)
                .unwrap_or(false);
            if chgrp_ok { 0o660 } else { 0o666 }
        } else {
            0o666
        };
        let _ = std::fs::set_permissions(ctrl_sock, std::fs::Permissions::from_mode(mode));
    }
    info!(
        sock = %ctrl_sock.display(),
        gw_uids = ?allow_gw_uids,
        "sentryd control socket listening (SO_PEERCRED RBAC enabled)"
    );

    let ctrl_state = state.clone();
    let places = Arc::new(Semaphore::new(MOST_PEERS));
    tokio::spawn(async move {
        loop {
            let stream = match unix_listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    warn!(error = %e, "cannot accept on ctrl.sock");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let peer_uid = match stream.peer_cred() {
                Ok(cred) => cred.uid(),
                Err(e) => {
                    warn!(error = %e, "rejected ctrl.sock peer without SO_PEERCRED");
                    continue;
                }
            };
            // Nothing is read from anybody else, and no task or descriptor is kept for them.
            if !may_ask(peer_uid, &ctrl_state.gw_uids) {
                // It does not block, and an empty socket takes one line at once.
                if let Ok(said) = serde_json::to_string(&denied(peer_uid))
                    && let Ok(mut stream) = stream.into_std()
                {
                    let _ = stream.write_all(format!("{said}\n").as_bytes());
                }
                continue;
            }
            let place = match peer_uid {
                0 => None,
                _ => match places.clone().try_acquire_owned() {
                    Ok(place) => Some(place),
                    Err(_) => continue,
                },
            };
            let st = ctrl_state.clone();
            tokio::spawn(async move {
                let _place = place;
                let (r, mut w) = stream.into_split();
                let resp = match read_request(r).await {
                    Ok(req) if is_request_authorized(peer_uid, &st.gw_uids, &req) => {
                        handle_ctrl_request(&st, req).await
                    }
                    Ok(_) => {
                        warn!(
                            peer_uid,
                            "denied unauthorized ctrl.sock request via SO_PEERCRED"
                        );
                        denied(peer_uid)
                    }
                    Err(e) => error(e),
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = timeout(PATIENCE, w.write_all(out.as_bytes())).await;
                }
            });
        }
    });
    Ok(())
}

unsafe extern "C" {
    #[link_name = "chown"]
    fn libc_chown(path: *const std::ffi::c_char, owner: u32, group: u32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_is_found_behind_lines_that_are_no_users() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\n# text\n+::::::\ngwx:x:1:2::/:\ngw:x:999:998::/:/bin/false\n";
        assert_eq!(user_in(passwd, "gw"), Some((999, 998)));
        assert_eq!(user_in(passwd, "nobody"), None);
        assert_eq!(user_in("gw:x::998::/:\n", "gw"), None);
    }

    /// Every local user can connect when no group could be given to the socket.
    #[tokio::test]
    async fn a_request_has_to_come_whole_soon_and_short() {
        for (uid, want) in [(0, true), (999, true), (1000, false)] {
            assert_eq!(may_ask(uid, &[999]), want);
        }
        let whole = &b"{\"op\":\"get_status\"}\n"[..];
        assert!(matches!(
            read_request(whole).await,
            Ok(CtrlRequest::GetStatus)
        ));
        let why = |read: Result<CtrlRequest>| format!("{:#}", read.unwrap_err());
        let long = tokio::io::repeat(b'x');
        assert!(why(read_request(long).await).contains("too long"));
        let (mut ours, theirs) = tokio::io::duplex(64);
        ours.write_all(b"{\"op\"").await.unwrap();
        assert!(why(read_request(theirs).await).contains("in time"));
        assert!(read_request(&b""[..]).await.is_err());
    }

    #[test]
    fn doctor_names_what_only_watching_let_through() {
        let mut none = VmStatusRow::default();
        assert_eq!(frames(&none), "frames: none");
        none.would_drop.insert("exit_gate".into(), 3);
        assert_eq!(frames(&none), "frames: would drop exit_gate 3");
        none.drops.insert("unknown_tap".into(), 2);
        let both = "frames: unknown_tap 2, would drop exit_gate 3";
        assert_eq!(frames(&none), both);
    }

    #[test]
    fn doctor_names_a_tap_that_virtax_calls_otherwise() {
        let ip = Ipv4Addr::new(10, 64, 0, 2);
        let devices = [(6, "virtax-xabc".to_string()), (7, "vtx-abc".to_string())];
        let row = VmStatusRow {
            ifindex: 6,
            ..VmStatusRow::default()
        };
        // 8 is an entry whose device is gone.
        let said = without_row(&[(6, ip), (7, ip), (8, ip)], &devices, &[row]);
        assert_eq!(said, ["TAP vtx-abc if=7 (10.64.0.2) is not guarded"]);
    }

    #[test]
    fn disarm_says_for_whom_the_rules_end() {
        let with = |head: Option<&str>, sharers, gone, still: &[&str]| {
            let done = CtrlResponse::Armed {
                machine: "mch_1".into(),
                net: "eth0".into(),
                policy: String::new(),
                epoch: 3,
                state: "observe".into(),
                egress: "everything".into(),
                head: head.map(Into::into),
                sharers,
                gone,
                limit_gone: false,
            };
            disarmed(&done, still)
        };
        let said = |head, sharers, gone| with(head, sharers, gone, &[]);
        assert!(said(None, 5, false).ends_with("and so are 4 forks of it"));
        assert!(said(None, 2, true).contains("is not there now, and 2 forks of it"));
        assert!(said(None, 0, true).ends_with("is disarmed; it is not there now"));
        assert!(
            with(None, 1, false, &["eth1"]).ends_with("until mch_1 is disarmed on eth1 as well")
        );
        // Its head was disarmed before: those who share are not its forks.
        assert_eq!(said(Some("mch_0"), 5, false), "mch_1/eth0 is only watched");
    }

    #[test]
    fn peercred_rbac_enforces_root_gateway_and_untrusted_uid_boundaries() {
        let gw_uids = vec![999u32];
        let grant = CtrlRequest::GrantFqdn {
            vm_ip: "10.64.0.2".into(),
            machine_id: "mch_1".into(),
            fqdn: "example.com".into(),
            ips: vec!["93.184.216.34".into()],
            ttl_secs: 60,
        };
        let policy = CtrlRequest::ApplyPolicy {
            policy_id: 1,
            allowed_fqdns: vec!["evil.com".into()],
            vm_ips: vec!["10.64.0.2".into()],
            enforce_fqdn: false,
            enforce_sni: false,
            dns_redirect: false,
            drop_ext_dns: false,
            sni_fail_closed: false,
        };
        let quota = CtrlRequest::SetQuota {
            vm_ip: "10.64.0.2".into(),
            machine_id: None,
            max_tx_bytes: 0,
            max_rx_bytes: 0,
            rate_bytes_per_sec: 0,
            burst_bytes: 0,
            action: "none".into(),
        };

        // UID 0 (operator) allowed everything
        assert!(is_request_authorized(0, &gw_uids, &grant));
        assert!(is_request_authorized(0, &gw_uids, &policy));
        assert!(is_request_authorized(0, &gw_uids, &quota));
        assert!(is_request_authorized(
            0,
            &gw_uids,
            &CtrlRequest::GetEvents { limit: 10 }
        ));

        // Authorized gateway UID allowed GrantFqdn/GetStatus, DENIED ApplyPolicy/SetQuota/ResetVmEpoch/GetEvents
        assert!(is_request_authorized(999, &gw_uids, &grant));
        assert!(is_request_authorized(
            999,
            &gw_uids,
            &CtrlRequest::GetStatus
        ));
        assert!(!is_request_authorized(999, &gw_uids, &policy));
        assert!(!is_request_authorized(999, &gw_uids, &quota));
        assert!(!is_request_authorized(
            999,
            &gw_uids,
            &CtrlRequest::ResetVmEpoch {
                vm_ip: "10.64.0.2".into(),
                machine_id: "mch_other".into(),
                restore_seq: 1,
            }
        ));
        assert!(!is_request_authorized(
            999,
            &gw_uids,
            &CtrlRequest::GetEvents { limit: 10 }
        ));

        // v2: the gateway may ask, only root may arm.
        let resolve = CtrlRequest::MayResolve {
            vm_ip: "10.64.0.2".into(),
            machine_id: "mch_1".into(),
            name: "example.com".into(),
            qtype: 1,
        };
        let disarm = CtrlRequest::Disarm {
            machine: "mch_1".into(),
            net: None,
        };
        let reset = CtrlRequest::ResetBudget {
            machine: "mch_1".into(),
            net: None,
        };
        let gate_off = CtrlRequest::SetNode {
            mode: None,
            gate: Some(false),
        };
        for (req, gw) in [
            (&resolve, true),
            (&disarm, false),
            (&reset, false),
            (&gate_off, false),
            (&CtrlRequest::Doctor, false),
        ] {
            assert!(is_request_authorized(0, &gw_uids, req));
            assert_eq!(is_request_authorized(999, &gw_uids, req), gw, "{req:?}");
            assert!(!is_request_authorized(1000, &gw_uids, req));
        }

        // Arbitrary local user UID denied EVERYTHING
        assert!(!is_request_authorized(1000, &gw_uids, &grant));
        assert!(!is_request_authorized(1000, &gw_uids, &policy));
        assert!(!is_request_authorized(
            1000,
            &gw_uids,
            &CtrlRequest::GetStatus
        ));
    }
}
