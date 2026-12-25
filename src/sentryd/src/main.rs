mod attrib;
mod btf;
mod ctrl;
mod enforce;
mod events;
mod failpoint;
#[cfg(all(test, feature = "failpoints"))]
mod failpoint_check;
mod identity;
mod links;
mod maps_io;
mod metrics;
mod netlink;
mod policy;
mod sources;
mod store;
mod sweep;
mod virtax_api;

use std::collections::{BTreeSet, VecDeque};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sentry_common::ctrl::AuditEventRow;
use sentry_common::{DEFAULT_CTRL_SOCK, SENTRY_PIN_DIR, SENTRY_PIN_DIR_V2, VIRTAX_PIN_DIR};
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::{info, warn};

use crate::events::MAX_EVENT_HISTORY;
use crate::identity::Machines;
use crate::links::{detach_all, query_chains};
use crate::maps_io::{SentryBpf, read_virtax_taps};
use crate::policy::Policies;
use crate::store::Store;
use crate::sweep::PolicyFile;
use crate::virtax_api::VirtaxControl;

#[derive(Parser)]
#[command(name = "sentryd", about = "Virtax Sentry & Meter eBPF tcx host daemon")]
struct Cli {
    #[arg(long, default_value = "/usr/local/lib/virtax-sentry/sentry-ebpf")]
    ebpf_obj: PathBuf,
    #[arg(long, default_value = SENTRY_PIN_DIR_V2)]
    pin_dir: PathBuf,
    #[arg(long, default_value = VIRTAX_PIN_DIR)]
    virtax_pin_dir: PathBuf,
    /// Who is armed with what, on disk.
    #[arg(long, default_value = "/var/lib/virtax-sentry")]
    state_dir: PathBuf,
    #[arg(long, default_value = "/etc/virtax-sentry/policies.toml")]
    policies: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Subcommand)]
enum Cmd {
    /// Run full daemon: TAP watcher, RingBuf consumer, Unix ctrl sock, Prometheus /metrics, Control API enforcement.
    Run {
        #[arg(long, default_value = DEFAULT_CTRL_SOCK)]
        ctrl_sock: PathBuf,
        #[arg(long, default_value = "127.0.0.1:9464")]
        metrics_listen: String,
        #[arg(long)]
        sentry_gw_ip: Option<Ipv4Addr>,
        #[arg(long)]
        virtax_api: Option<String>,
        #[arg(long)]
        virtax_api_key_file: Option<PathBuf>,
        /// Additional local UID(s) authorized for gateway-tier RPCs (`GrantFqdn`, `MayResolve`,
        /// `GetStatus`). UID 0 is always admin; `virtax-sentry-gw` UID is auto-discovered.
        #[arg(long = "allow-gw-uid")]
        allow_gw_uids: Vec<u32>,
        #[command(flatten)]
        lineage: sources::Paths,
    },
    /// One-shot attach to all currently live virtax-x* TAPs, by what is on disk. A machine that is not
    /// known there is dropped until `run` learns of it.
    AttachAll {
        #[arg(long)]
        sentry_gw_ip: Option<Ipv4Addr>,
        /// Where a sentryd that runs would answer.
        #[arg(long, default_value = DEFAULT_CTRL_SOCK)]
        ctrl_sock: PathBuf,
    },
    /// Print live tcx chain order and pinned counters.
    Status,
    /// Detach all pinned links under --pin-dir.
    DetachAll,
}

struct DaemonState {
    bpf: Mutex<SentryBpf>,
    machines: RwLock<Machines>,
    /// Never held while waiting for `machines` or `bpf`.
    store: Mutex<Store>,
    events: Mutex<VecDeque<AuditEventRow>>,
    virtax_api: Option<VirtaxControl>,
    gw_uids: Vec<u32>,
}

/// Everything from before is in place again when this returns, except the links.
fn start(
    cli: &Cli,
    sentry_gw_ip: Option<Ipv4Addr>,
) -> Result<(Machines, SentryBpf, Store, PolicyFile)> {
    let mut store = Store::open(&cli.state_dir)?;
    let mut file = PolicyFile::new(cli.policies.clone());
    let read = file.read(&mut store);
    let policies = read.unwrap_or_else(|| {
        Policies::parse(store.policies()).unwrap_or_else(|e| {
            warn!(error = %format!("{e:#}"), "the policies kept on disk are no good: who has one keeps it");
            Policies::default()
        })
    });
    let mut bpf = SentryBpf::load(
        &cli.ebpf_obj,
        &cli.pin_dir,
        &cli.virtax_pin_dir,
        sentry_gw_ip,
    )?;
    let kept = store.kept().clone();
    let mut machines = Machines::new(kept, bpf.kernel()?, policies, bpf.hash_key);
    if cli.pin_dir == Path::new(SENTRY_PIN_DIR_V2) {
        match maps_io::armed_before(Path::new(SENTRY_PIN_DIR)) {
            Ok(armed) => machines.hold(armed),
            Err(e) => {
                warn!(error = %format!("{e:#}"), "cannot tell who was armed before: new machines are dropped until armed");
                machines.kept.record.install(&BTreeSet::new(), true);
            }
        }
    }
    match bpf.own() {
        Ok(own) => machines.own = Some(own),
        Err(e) => {
            warn!(error = %format!("{e:#}"), "the addresses of the cluster are not known yet")
        }
    }
    // Killed after a limit was raised and before that was all.
    for (vid, budget) in machines.kernel.budget.clone() {
        bpf.untrip(vid, &budget)?;
    }
    Ok((machines, bpf, store, file))
}

#[allow(clippy::too_many_arguments)]
async fn run_daemon(
    cli: &Cli,
    ctrl_sock: &Path,
    metrics_listen: &str,
    sentry_gw_ip: Option<Ipv4Addr>,
    virtax_api: Option<String>,
    virtax_api_key_file: Option<PathBuf>,
    mut allow_gw_uids: Vec<u32>,
    lineage: sources::Paths,
) -> Result<()> {
    let discovered_gw = ctrl::lookup_user_uid_gid("virtax-sentry-gw");
    if let Some((gw_uid, _)) = discovered_gw
        && !allow_gw_uids.contains(&gw_uid)
    {
        allow_gw_uids.push(gw_uid);
    }
    let (mut machines, mut bpf, mut store, policies) = start(cli, sentry_gw_ip)?;
    sweep::look_at(&mut machines, &mut bpf, &mut store)?;
    info!(
        gateway = %bpf.gateway_ip,
        sentry_gw = ?bpf.sentry_gw_ip,
        taps = bpf.attached.len(),
        known = machines.bound.len(),
        "sentryd eBPF dataplane initialized"
    );

    let (input_tx, inputs) = mpsc::channel(64);
    let virtax_ctrl = if let Some(ref ep) = virtax_api {
        let key = match virtax_api_key_file {
            Some(ref p) => {
                Some(std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?)
            }
            None => std::env::var("VIRTAX_API_KEY").ok(),
        };
        match VirtaxControl::connect(ep, key.as_deref()).await {
            Ok(c) => {
                let watcher = c.clone();
                tokio::spawn(watcher.watch_loop(input_tx));
                Some(c)
            }
            Err(e) => {
                warn!(error = %e, "continuing without Virtax Control API auto-enforcement");
                None
            }
        }
    } else {
        warn!(
            "no --virtax-api: machines not known from before cannot be told apart and are dropped"
        );
        None
    };

    let state = Arc::new(DaemonState {
        bpf: Mutex::new(bpf),
        machines: RwLock::new(machines),
        store: Mutex::new(store),
        events: Mutex::new(VecDeque::with_capacity(MAX_EVENT_HISTORY)),
        virtax_api: virtax_ctrl,
        gw_uids: allow_gw_uids,
    });

    ctrl::serve(&state, ctrl_sock, discovered_gw)?;
    metrics::serve(&state, metrics_listen).await?;
    let (change_tx, changes) = mpsc::channel(256);
    netlink::spawn(change_tx);
    identity::spawn(&state, inputs);
    sweep::spawn(&state, changes, policies);
    events::spawn_consumer(&state);
    sources::spawn(&state, lineage);

    tokio::signal::ctrl_c().await?;
    info!("sentryd shutting down (pinned tcx links remain active)");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let cli = Cli::parse();
    match cli.cmd.clone() {
        Cmd::Run {
            ctrl_sock,
            metrics_listen,
            sentry_gw_ip,
            virtax_api,
            virtax_api_key_file,
            allow_gw_uids,
            lineage,
        } => {
            run_daemon(
                &cli,
                &ctrl_sock,
                &metrics_listen,
                sentry_gw_ip,
                virtax_api,
                virtax_api_key_file,
                allow_gw_uids,
                lineage,
            )
            .await
        }
        Cmd::AttachAll {
            sentry_gw_ip,
            ctrl_sock,
        } => {
            // It would write what was on disk a moment ago over what the daemon has written since.
            if std::os::unix::net::UnixStream::connect(&ctrl_sock).is_ok() {
                bail!("sentryd is running and attaches by itself");
            }
            let (mut machines, mut bpf, mut store, _) = start(&cli, sentry_gw_ip)?;
            sweep::look_at(&mut machines, &mut bpf, &mut store)?;
            let rows = bpf.collect_status(&machines)?;
            println!(
                "attached to {} TAP(s); {} live:",
                bpf.attached.len(),
                rows.len()
            );
            for r in rows {
                println!(
                    "if={} vm={} state={} ingress=[{}] egress=[{}]",
                    r.ifindex,
                    r.vm_ip,
                    r.state,
                    r.ingress_chain.join(" -> "),
                    r.egress_chain.join(" -> ")
                );
            }
            Ok(())
        }
        Cmd::Status => {
            let taps = read_virtax_taps(&cli.virtax_pin_dir)?;
            for (ifindex, ip) in taps {
                let (in_c, eg_c) = query_chains(ifindex);
                println!(
                    "tcx chain ifindex={ifindex} ip={ip}: ingress=[{}] egress=[{}]",
                    in_c.join(" -> "),
                    eg_c.join(" -> ")
                );
            }
            Ok(())
        }
        Cmd::DetachAll => {
            detach_all(&cli.pin_dir)?;
            println!("detached pinned links under {}", cli.pin_dir.display());
            Ok(())
        }
    }
}
