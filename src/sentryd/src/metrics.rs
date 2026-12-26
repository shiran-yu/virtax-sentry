use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use sentry_common::ctrl::VmStatusRow;
use sentry_common::v2::node_mode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Instant, sleep, timeout};
use tracing::{info, warn};

use crate::maps_io::read_virtax_taps;
use crate::{DaemonState, enforce, events, maps_io, virtax_api};

/// Any local user can connect, so what a connection may cost is bounded.
const MOST_CONNECTIONS: usize = 16;
const CONNECTION: Duration = Duration::from_secs(2);
/// Reading the chains and counters of every TAP holds the maps, so it is done once a second at most.
const FRESH: Duration = Duration::from_secs(1);
/// An action that virtax has not taken for this long is a failure and no longer a delay.
const ENFORCED_WITHIN: Duration = Duration::from_secs(10);
const DRAINED_WITHIN: Duration = Duration::from_secs(5);

/// What the node looks like, for both pages.
#[derive(Clone, Default)]
struct Look {
    vms: Vec<VmStatusRow>,
    /// TAPs of virtax that sentryd has no row for.
    bare_taps: Vec<u32>,
    /// Why the exit gate is not in place.
    no_gate: Option<String>,
    /// `sentryctl mode observe`: the kernel drops nothing on the whole node.
    observing: bool,
    /// `sentryctl gate off`.
    gate_off: bool,
    /// `Err`: why virtax cannot be heard. `None`: no control API is set.
    control: Option<Result<(), String>>,
    enforcement: enforce::Standing,
    last_drain: Option<Duration>,
    events_left_out: u64,
}

async fn look(state: &DaemonState) -> Result<Look> {
    let vms = maps_io::status(state).await?;
    let (pin_dir, no_gate, node) = {
        let bpf = state.bpf.lock().await;
        (bpf.virtax_pin_dir.clone(), bpf.no_gate.clone(), bpf.node()?)
    };
    let taps = read_virtax_taps(&pin_dir)?;
    let known = |ifindex: &u32| vms.iter().any(|vm| vm.ifindex == *ifindex);
    let bare_taps = taps.into_iter().map(|t| t.0).filter(|i| !known(i));
    Ok(Look {
        bare_taps: bare_taps.collect(),
        no_gate,
        observing: node.mode != node_mode::ENFORCE,
        gate_off: node.gate_off != 0,
        control: match &state.virtax_api {
            Some(api) => Some(api.in_touch()),
            None => virtax_api::refused().map(Err),
        },
        enforcement: enforce::standing(),
        last_drain: events::last_drain(),
        events_left_out: events::left_out(),
        vms,
    })
}

fn chain_ok(vm: &VmStatusRow) -> bool {
    let has = |chain: &[String], name| chain.iter().any(|p| p.starts_with(name));
    let first = vm.ingress_chain.first();
    first.is_some_and(|p| p.starts_with("sentry_ingress"))
        && has(&vm.ingress_chain, "at_the_machine")
        && has(&vm.egress_chain, "sentry_egress")
}

/// Whether the kernel holds what was last applied; true if nothing was.
fn as_applied(vm: &VmStatusRow) -> bool {
    vm.applied_policy_id.is_none_or(|id| id == vm.policy_id)
        && vm.applied_flags.is_none_or(|flags| flags == vm.flags)
}

/// Whether the kernel drops what no policy allows. `state` is empty from the old datapath.
fn enforcing(vm: &VmStatusRow) -> bool {
    match vm.state.as_str() {
        "" => vm.flags != 0,
        state => state == "enforce",
    }
}

/// One line per check; false if one of them fails.
fn health(look: &Look) -> (bool, String) {
    let mut healthy = true;
    let mut lines = String::new();
    let mut check = |name: &str, found: Result<String, String>| {
        healthy &= found.is_ok();
        let (word, detail) = match found {
            Ok(detail) => ("ok", detail),
            Err(detail) => ("FAIL", detail),
        };
        let _ = writeln!(lines, "{word} {name}: {detail}");
    };
    check(
        "control_api",
        match &look.control {
            None => Ok("none set: a breach is only dropped in the kernel".into()),
            Some(Ok(())) => Ok("machines and events come in".into()),
            Some(Err(why)) => Err(why.clone()),
        },
    );
    let bad: Vec<_> = look.vms.iter().filter(|vm| !chain_ok(vm)).collect();
    let bad = bad
        .iter()
        .map(|vm| vm.ifindex)
        .chain(look.bare_taps.clone());
    let bad: Vec<_> = bad.map(|ifindex| ifindex.to_string()).collect();
    let count = look.vms.len();
    check(
        "taps",
        match bad.is_empty() {
            true => Ok(format!("{count} with sentry in front")),
            false => Err(format!(
                "without sentry in front: ifindex {}",
                bad.join(", ")
            )),
        },
    );
    check(
        "node",
        match (look.observing, look.gate_off) {
            (false, false) => Ok("enforcing, the exit gate is on".into()),
            (true, false) => Err("observing: nothing is dropped".into()),
            (false, true) => Err("the exit gate is switched off".into()),
            (true, true) => Err("observing, and the exit gate is switched off".into()),
        },
    );
    check(
        "exit_gate",
        match &look.no_gate {
            None => Ok("in place on every way out".into()),
            Some(why) => Err(why.clone()),
        },
    );
    let other: Vec<_> = look.vms.iter().filter(|vm| !as_applied(vm)).collect();
    let other: Vec<_> = other.iter().map(|vm| vm.vm_ip.as_str()).collect();
    let armed = look
        .vms
        .iter()
        .filter(|vm| !look.observing && enforcing(vm))
        .count();
    let shut = look
        .vms
        .iter()
        .filter(|vm| !look.observing && vm.state == "unresolved")
        .count();
    let shut = match shut {
        0 => String::new(),
        n => format!("; {n} dropped until somebody says what holds"),
    };
    check(
        "policy",
        match other.is_empty() {
            true => Ok(format!(
                "{armed} of {count} machines enforced{shut}, the rest only watched"
            )),
            false => Err(format!(
                "the kernel holds another policy than the one applied: {}",
                other.join(", ")
            )),
        },
    );
    let enforce::Standing {
        failing,
        oldest,
        well,
        why,
        ..
    } = &look.enforcement;
    let late = oldest.map(|at| at.elapsed()).unwrap_or_default();
    // Without a control API nobody takes a turn.
    let sick = look.control.is_some() && well.is_none_or(|at| at.elapsed() > ENFORCED_WITHIN);
    check(
        "enforcement",
        match (late > ENFORCED_WITHIN, sick) {
            (true, _) => Err(format!(
                "virtax has not taken {failing} action(s), the oldest for {} s",
                late.as_secs()
            )),
            (_, true) => Err(format!(
                "the budgets are not read or an action is not stored: {}",
                why.as_deref().unwrap_or("no turn was taken")
            )),
            _ => Ok(format!("{failing} action(s) being tried again")),
        },
    );
    check(
        "events",
        match look.last_drain {
            Some(ago) if ago < DRAINED_WITHIN => Ok("the kernel's events are read".into()),
            Some(ago) => Err(format!("last read {} s ago", ago.as_secs())),
            None => Err("not read yet".into()),
        },
    );
    (healthy, lines)
}

/// For a label's value.
fn label(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Starts one metric.
fn family(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

/// Render Prometheus exposition format (0.0.4) for per-VM eBPF metering and tcx health.
fn render_prometheus(look: &Look) -> String {
    let mut out = String::with_capacity(2048);
    let vms = &look.vms;
    let who = |vm: &VmStatusRow| {
        let machine = label(vm.machine_id.as_deref().unwrap_or("unknown"));
        // Address and machine can be the same for two TAPs, and a series that comes twice spoils the page.
        let (ip, ifindex) = (&vm.vm_ip, vm.ifindex);
        format!("vm_ip=\"{ip}\",machine_id=\"{machine}\",ifindex=\"{ifindex}\"")
    };
    let mut each = |name: &str, kind: &str, help: &str, of: &dyn Fn(&VmStatusRow) -> u64| {
        family(&mut out, name, kind, help);
        for vm in vms {
            let _ = writeln!(out, "{name}{{{}}} {}", who(vm), of(vm));
        }
    };
    each(
        "virtax_sentry_tx_bytes_total",
        "counter",
        "Total egress bytes transmitted by a Virtax microVM.",
        &|vm| vm.tx_bytes,
    );
    each(
        "virtax_sentry_rx_bytes_total",
        "counter",
        "Total ingress bytes received by a Virtax microVM.",
        &|vm| vm.rx_bytes,
    );
    each(
        "virtax_sentry_tx_packets_total",
        "counter",
        "Total egress packets transmitted by a Virtax microVM.",
        &|vm| vm.tx_packets,
    );
    each(
        "virtax_sentry_rx_packets_total",
        "counter",
        "Total ingress packets received by a Virtax microVM.",
        &|vm| vm.rx_packets,
    );
    each(
        "virtax_sentry_dns_redirects_total",
        "counter",
        "DNS queries transparently DNATed to sentry-gw.",
        &|vm| vm.dns_redirects,
    );
    each(
        "virtax_sentry_sni_checked_total",
        "counter",
        "TLS ClientHello packets inspected in eBPF.",
        &|vm| vm.sni_checked,
    );
    each(
        "virtax_sentry_events_lost_total",
        "counter",
        "Events the kernel could not deliver because its ring was full.",
        &|vm| vm.events_lost,
    );
    each(
        "virtax_sentry_tcx_chain_healthy",
        "gauge",
        "1 if sentry_ingress precedes at_the_machine and sentry_egress is attached.",
        &|vm| u64::from(chain_ok(vm)),
    );
    each(
        "virtax_sentry_enforcing",
        "gauge",
        "1 if the kernel enforces a policy on the machine and it is the one last applied.",
        &|vm| u64::from(!look.observing && chain_ok(vm) && enforcing(vm) && as_applied(vm)),
    );
    let name = "virtax_sentry_drops_total";
    let help = "Packets dropped in kernel eBPF by Virtax Sentry.";
    family(&mut out, name, "counter", help);
    for vm in vms {
        let old = [
            ("policy", vm.drops_policy),
            ("quota", vm.drops_quota),
            ("dns_bypass", vm.drops_dns),
            ("sni", vm.drops_sni),
        ];
        let new = vm.drops.iter().map(|(reason, n)| (reason.as_str(), *n));
        // The new datapath fills both, so one of them alone counts each packet once.
        let drops: Vec<_> = match vm.state.as_str() {
            "" => old.to_vec(),
            _ => new.collect(),
        };
        for (reason, n) in drops {
            let _ = writeln!(out, "{name}{{{},reason=\"{reason}\"}} {n}", who(vm));
        }
    }
    let name = "virtax_sentry_would_drop_total";
    let help = "Packets a policy refused that went on, as the machine or the node only observes.";
    family(&mut out, name, "counter", help);
    for vm in vms {
        for (reason, n) in &vm.would_drop {
            let _ = writeln!(out, "{name}{{{},reason=\"{reason}\"}} {n}", who(vm));
        }
    }
    let control = matches!(look.control, Some(Ok(())));
    for (name, kind, help, value) in [
        (
            "virtax_sentry_control_api_up",
            "gauge",
            "1 if virtax's control API lists the machines and sends events.",
            u64::from(control),
        ),
        (
            "virtax_sentry_unprotected_taps",
            "gauge",
            "TAPs of virtax without sentry's programs in front.",
            (look.bare_taps.len() + vms.iter().filter(|vm| !chain_ok(vm)).count()) as u64,
        ),
        (
            "virtax_sentry_enforcement_failing",
            "gauge",
            "Control API actions after a breach that virtax has not taken yet.",
            look.enforcement.failing as u64,
        ),
        (
            "virtax_sentry_events_left_out_total",
            "counter",
            "Events that got no audit row because their machine caused too many.",
            look.events_left_out,
        ),
    ] {
        family(&mut out, name, kind, help);
        let _ = writeln!(out, "{name} {value}");
    }
    out
}

fn render_http_response(status: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

type Kept = Mutex<Option<(Instant, Look)>>;

async fn page(state: &DaemonState, kept: &Kept, path: &str) -> String {
    if !matches!(path, "/metrics" | "/healthz") {
        return render_http_response("404 Not Found", "text/plain", "not found\n");
    }
    let mut kept = kept.lock().await;
    let look = match &*kept {
        Some((at, look)) if at.elapsed() < FRESH => look.clone(),
        _ => match look(state).await {
            Ok(new) => kept.insert((Instant::now(), new)).1.clone(),
            Err(e) => {
                let why = format!("FAIL maps: {e:#}\n");
                return render_http_response("503 Service Unavailable", "text/plain", &why);
            }
        },
    };
    drop(kept);
    if path == "/metrics" {
        let body = render_prometheus(&look);
        return render_http_response("200 OK", "text/plain; version=0.0.4", &body);
    }
    render_health(&look)
}

fn render_health(look: &Look) -> String {
    match health(look) {
        (true, lines) => render_http_response("200 OK", "text/plain", &lines),
        (false, lines) => render_http_response("503 Service Unavailable", "text/plain", &lines),
    }
}

async fn answer<F: Future<Output = String>>(mut stream: TcpStream, page: impl FnOnce(String) -> F) {
    let mut buf = [0u8; 1024];
    let Ok(n) = stream.read(&mut buf).await else {
        return;
    };
    let request = String::from_utf8_lossy(&buf[..n]);
    let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
    let _ = stream.write_all(page(path).await.as_bytes()).await;
}

/// Takes connections for ever; never more than `MOST_CONNECTIONS` at once, each for `CONNECTION`.
async fn accept<P, F>(listener: TcpListener, page: P)
where
    P: Fn(String) -> F + Clone + Send + 'static,
    F: Future<Output = String> + Send,
{
    let room = Arc::new(Semaphore::new(MOST_CONNECTIONS));
    loop {
        let Ok(place) = room.clone().acquire_owned().await else {
            return;
        };
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                warn!(error = %e, "metrics listener");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let page = page.clone();
        tokio::spawn(async move {
            let _ = timeout(CONNECTION, answer(stream, page)).await;
            drop(place);
        });
    }
}

/// Prometheus /metrics + /healthz HTTP listener.
pub async fn serve(state: &Arc<DaemonState>, metrics_listen: &str) -> Result<()> {
    let listener = TcpListener::bind(metrics_listen)
        .await
        .with_context(|| format!("bind metrics listener {metrics_listen}"))?;
    info!(
        listen = metrics_listen,
        "Prometheus /metrics HTTP server listening"
    );
    let (state, kept) = (state.clone(), Arc::new(Kept::default()));
    tokio::spawn(accept(listener, move |path| {
        let (state, kept) = (state.clone(), kept.clone());
        async move { page(&state, &kept, &path).await }
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> VmStatusRow {
        VmStatusRow {
            ifindex: 6,
            vm_ip: "10.64.0.2".into(),
            machine_id: Some("mch_test".into()),
            policy_id: 1,
            flags: 0x1f,
            applied_policy_id: Some(1),
            applied_flags: Some(0x1f),
            tx_packets: 10,
            tx_bytes: 1234,
            rx_packets: 8,
            rx_bytes: 5678,
            drops_policy: 1,
            drops_quota: 2,
            drops_dns: 3,
            drops_sni: 4,
            dns_redirects: 5,
            sni_checked: 6,
            sni_allowed: 2,
            ingress_chain: vec!["sentry_ingress#95".into(), "at_the_machine#81".into()],
            egress_chain: vec!["sentry_egress#96".into()],
            ..VmStatusRow::default()
        }
    }

    fn good() -> Look {
        Look {
            vms: vec![row()],
            control: Some(Ok(())),
            last_drain: Some(Duration::from_millis(30)),
            enforcement: enforce::Standing {
                well: Some(std::time::Instant::now()),
                ..enforce::Standing::default()
            },
            ..Look::default()
        }
    }

    #[test]
    fn prometheus_output_includes_expected_metrics() {
        let mut look = good();
        let text = render_prometheus(&look);
        for line in [
            "virtax_sentry_tx_bytes_total{vm_ip=\"10.64.0.2\",machine_id=\"mch_test\",ifindex=\"6\"} 1234",
            "virtax_sentry_drops_total{vm_ip=\"10.64.0.2\",machine_id=\"mch_test\",ifindex=\"6\",reason=\"sni\"} 4",
            "virtax_sentry_tcx_chain_healthy{vm_ip=\"10.64.0.2\",machine_id=\"mch_test\",ifindex=\"6\"} 1",
            "virtax_sentry_enforcing{vm_ip=\"10.64.0.2\",machine_id=\"mch_test\",ifindex=\"6\"} 1",
            "virtax_sentry_control_api_up 1",
            "virtax_sentry_unprotected_taps 0",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        look.vms[0].would_drop = [("no_sni".to_string(), 7)].into();
        let text = render_prometheus(&look);
        let would = "virtax_sentry_would_drop_total{vm_ip=\"10.64.0.2\",machine_id=\"mch_test\",ifindex=\"6\",reason=\"no_sni\"} 7";
        assert!(text.lines().any(|l| l == would), "{text}");
        look.observing = true;
        let watched =
            "virtax_sentry_enforcing{vm_ip=\"10.64.0.2\",machine_id=\"mch_test\",ifindex=\"6\"} 0";
        assert!(render_prometheus(&look).lines().any(|l| l == watched));
        look.observing = false;
        // The programs are there, but they let everything pass.
        look.vms[0].flags = 0;
        look.bare_taps = vec![9];
        look.vms[0].machine_id = Some("a\"} 1\nx".into());
        let text = render_prometheus(&look);
        assert!(text.contains("virtax_sentry_enforcing{vm_ip=\"10.64.0.2\",machine_id=\"a\\\"} 1\\nx\",ifindex=\"6\"} 0\n"));
        assert!(text.contains("\nvirtax_sentry_unprotected_taps 1\n"));
    }

    #[test]
    fn no_series_comes_twice_and_no_drop_is_counted_twice() {
        let mut look = good();
        // The TAP of before is still there, or the address is one of two routed networks.
        let other = VmStatusRow {
            ifindex: 9,
            state: "enforce".into(),
            drops: [("budget".to_string(), 2)].into(),
            ..row()
        };
        look.vms.push(other);
        let text = render_prometheus(&look);
        let mut seen = std::collections::HashSet::new();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let series = line.rsplit_once(' ').unwrap().0;
            assert!(seen.insert(series), "{series} comes twice");
        }
        let drops = |ifindex: &str| -> Vec<&str> {
            let its = text
                .lines()
                .filter(|l| l.starts_with("virtax_sentry_drops_total{"));
            its.filter(|l| l.contains(ifindex)).collect()
        };
        assert_eq!(drops("ifindex=\"6\"").len(), 4);
        assert_eq!(drops("ifindex=\"9\"").len(), 1);
        assert!(drops("ifindex=\"9\"")[0].ends_with("reason=\"budget\"} 2"));
    }

    #[test]
    fn health_fails_for_each_thing_that_is_wrong_and_names_it() {
        assert!(health(&good()).0, "{}", health(&good()).1);
        let late = std::time::Instant::now() - ENFORCED_WITHIN * 2;
        type Spoil = fn(&mut Look, std::time::Instant);
        let wrongs: [(&str, Spoil); 16] = [
            ("exit_gate", |l, _| {
                l.no_gate = Some("no device virtax-net-tun".into());
            }),
            ("taps", |l, _| l.vms[0].egress_chain.clear()),
            ("taps", |l, _| l.vms[0].ingress_chain.truncate(1)),
            ("policy", |l, _| l.vms[0].policy_id = 7),
            // A TAP of a routed network, which sentry does not guard: it gets a row like this.
            ("taps", |l, _| {
                l.vms.push(VmStatusRow {
                    state: "unprotected".into(),
                    ..VmStatusRow::default()
                });
            }),
            ("node", |l, _| l.observing = true),
            ("node", |l, _| l.gate_off = true),
            ("control_api", |l, _| l.control = Some(Err("gone".into()))),
            ("taps", |l, _| l.bare_taps = vec![9]),
            ("taps", |l, _| l.vms[0].ingress_chain.reverse()),
            ("policy", |l, _| l.vms[0].flags = 0),
            ("enforcement", |l, late| {
                l.enforcement.failing = 1;
                l.enforcement.oldest = Some(late);
            }),
            ("enforcement", |l, _| l.enforcement.well = None),
            ("enforcement", |l, late| {
                l.enforcement.well = Some(late);
                l.enforcement.why = Some("No space left on device".into());
            }),
            ("events", |l, _| l.last_drain = None),
            ("events", |l, _| l.last_drain = Some(DRAINED_WITHIN)),
        ];
        for (name, spoil) in wrongs {
            let mut look = good();
            spoil(&mut look, late);
            let (healthy, lines) = health(&look);
            assert!(!healthy);
            let failed: Vec<_> = lines.lines().filter(|l| l.starts_with("FAIL")).collect();
            assert_eq!(failed.len(), 1, "{lines}");
            assert!(failed[0].starts_with(&format!("FAIL {name}: ")), "{lines}");
            assert!(render_health(&look).starts_with("HTTP/1.1 503 "));
        }
        assert!(render_health(&good()).starts_with("HTTP/1.1 200 "));
        let mut off = good();
        (off.observing, off.gate_off) = (true, true);
        let lines = health(&off).1;
        assert!(lines.contains("FAIL node: observing, and the exit gate is switched off\n"));
        assert!(
            lines.contains("ok policy: 0 of 1 machines enforced"),
            "{lines}"
        );
        off.vms[0].state = "unresolved".into();
        assert!(!health(&off).1.contains("dropped until"));
        // Nothing to talk to is said, but it is no fault.
        let alone = Look {
            control: None,
            enforcement: enforce::Standing::default(),
            ..good()
        };
        assert!(health(&alone).0);
        assert!(health(&alone).1.contains("none set"));
    }

    #[tokio::test]
    async fn silent_connections_do_not_keep_others_out_for_long() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(accept(
            listener,
            |path| async move { format!("page {path}") },
        ));
        let mut silent = Vec::new();
        for _ in 0..MOST_CONNECTIONS * 2 {
            silent.push(TcpStream::connect(address).await.unwrap());
        }
        let ask = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.unwrap();
            answer
        };
        let answer = timeout(CONNECTION * 4, ask).await.unwrap();
        assert_eq!(answer, "page /healthz");
    }
}
