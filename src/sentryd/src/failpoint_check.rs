//! sentryd killed between any two steps, on real maps, links and files. Needs root, `bpffs` and the object:
//!
//! `sudo SENTRY_EBPF=.../sentry-ebpf target/debug/deps/sentryd-* --ignored --nocapture failpoint_check::killed`
//!
//! The test runs itself once more as the daemon ([`child`]), which goes through [`script`] and notes each
//! step that it would have answered. It is killed at step 1, 2, 3 and so on until it gets through.

use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

use aya::maps::{Array, HashMap, MapData};
use sentry_common::VirtaxConfig;
use sentry_common::VirtaxTap;
use sentry_common::ctrl::{ArmPolicy, BudgetSpec, CtrlRequest, CtrlResponse, PortRule};
use sentry_common::v2::{
    self, Budget, Counters, FlowKey, FlowVal, GrantKey, GrantVal, HelloBuf, HelloKey, Spent,
    TapMeta, tap_state,
};

use crate::identity::{Choice, ClusterInput, Input, List, MachineRow, Outside, change, tap_name};
use crate::links::query_chains;
use crate::maps_io::{monotonic_ns, open};
use crate::policy::port_key;
use crate::*;

const PINS: &str = "/sys/fs/bpf/sentry-failpoint";
const FILES: &str = "/tmp/sentry-failpoint";
const A: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 2);
const B: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 3);
const SITE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const WILD: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 35);
/// Last step of [`script`] that changes nothing any more.
const STEPS: usize = 9;

fn cli() -> Cli {
    let object = std::env::var("SENTRY_EBPF").expect("SENTRY_EBPF: path of the eBPF object");
    let path = |dir: &str, name: &str| format!("{dir}/{name}");
    Cli::parse_from([
        "sentryd",
        "--ebpf-obj",
        &object,
        "--pin-dir",
        &path(PINS, "sentry"),
        "--virtax-pin-dir",
        &path(PINS, "virtax"),
        "--state-dir",
        &path(FILES, "state"),
        "--policies",
        &path(FILES, "none.toml"),
        "attach-all",
    ])
}

fn arm(names: &[&str], limit: u64) -> Choice {
    Choice::Arm {
        policy: ArmPolicy::Allow(names.iter().map(ToString::to_string).collect()),
        ports: vec![PortRule {
            port: 8443,
            proto: "tcp".into(),
        }],
        budget: Some(BudgetSpec {
            tx_bytes: limit,
            rx_bytes: 0,
            action: "egress_none".into(),
            rate_bytes_per_sec: 1 << 30,
            burst_bytes: 1 << 20,
        }),
    }
}

/// What the kernel would do.
fn spend(tx: u64, tripped: u32) -> Result<()> {
    let mut all = open::<u32, Spent>(&cli().pin_dir, v2::maps::SPENT)?;
    let spent = Spent {
        tx,
        tripped,
        ..all.get(&1, 0)?
    };
    Ok(all.insert(&1, &spent, 0)?)
}

fn script(step: usize, m: &mut Machines, bpf: &mut SentryBpf, store: &mut Store) -> Result<()> {
    let row = |machine: &str, ip| MachineRow {
        machine: machine.into(),
        net: "eth0".into(),
        network: "net".into(),
        address: Some(ip),
        answers: true,
        ..MachineRow::default()
    };
    let input = match step {
        1 => Input::Cluster(ClusterInput::List(List::of(vec![row("a", A), row("b", B)]))),
        2 => return sweep::look_at(m, bpf, store),
        3 => Input::Choose(1, arm(&["example.com", "*.w.com"], 1_000)),
        4 => return spend(600, 0),
        5 => {
            for (name, to) in [("example.com", SITE), ("x.w.com", WILD)] {
                let now = monotonic_ns();
                let granted = m.grant(A, "a", name, &[to], 300, now, Ok(Outside::default()))?;
                assert_eq!(granted.accepted, [to]);
                for write in granted.writes {
                    bpf.write(&write)?;
                    m.kernel.did(&write);
                }
            }
            return Ok(());
        }
        6 => Input::Choose(1, arm(&["example.com"], 1_000)),
        7 => {
            spend(1_500, 1)?;
            Input::Spent(bpf.spent_of(&m.limited()))
        }
        8 => Input::Choose(1, arm(&["example.com"], 5_000)),
        STEPS => Input::ResetBudget(1),
        _ => unreachable!(),
    };
    let failed = change(m, bpf, store, input)?;
    anyhow::ensure!(failed.is_empty(), "{failed:?}");
    Ok(())
}

fn answered() -> usize {
    let text = fs::read_to_string(format!("{FILES}/answered")).unwrap_or_default();
    text.parse().unwrap_or(0)
}

/// Not a test of its own: the daemon that `killed_between_any_two_steps` starts.
#[test]
#[ignore = "run by the tests below"]
fn child() {
    let Ok(until) = std::env::var("SENTRY_UNTIL") else {
        return println!("SKIPPED: only for the tests below");
    };
    let (mut m, mut bpf, mut store, _) = start(&cli(), None).unwrap();
    sweep::look_at(&mut m, &mut bpf, &mut store).unwrap();
    println!("refused {:?}", bpf.refused.keys());
    for step in answered() + 1..=until.parse().unwrap() {
        script(step, &mut m, &mut bpf, &mut store).unwrap();
        fs::write(format!("{FILES}/answered"), step.to_string()).unwrap();
    }
    assert_eq!(m.plan(), []);
}

/// Runs the daemon up to `until`; false if it was killed.
fn run(until: usize, abort_at: usize) -> bool {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "--nocapture",
            "failpoint_check::child",
        ])
        .env("SENTRY_UNTIL", until.to_string())
        .env("SENTRY_ABORT_AT", abort_at.to_string())
        .output()
        .unwrap();
    // Killed by abort() is no exit code; a failed assertion is 101.
    let killed = out.status.code().is_none();
    assert!(
        killed || out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    !killed
}

fn ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .output()
        .unwrap()
        .status
        .success()
}

fn upstreams_taps() -> HashMap<MapData, u32, VirtaxTap> {
    HashMap::create(v2::most::TAPS, 0).unwrap()
}

/// What the worker does when it starts: a new map with the same entries at the same pin.
fn worker_starts_again() {
    let pin = cli().virtax_pin_dir.join("VIRTAX_TAPS");
    let old = open::<u32, VirtaxTap>(&cli().virtax_pin_dir, "VIRTAX_TAPS").unwrap();
    let mut new = upstreams_taps();
    for entry in old.iter() {
        let (ifindex, tap) = entry.unwrap();
        new.insert(&ifindex, &tap, 0).unwrap();
    }
    fs::remove_file(&pin).unwrap();
    new.pin(&pin).unwrap();
}

/// Nothing of sentry, and upstream's maps with both TAPs. Returns their indexes.
fn fresh() -> [u32; 2] {
    clear();
    let cli = cli();
    fs::create_dir_all(&cli.virtax_pin_dir).unwrap();
    fs::create_dir_all(FILES).unwrap();
    let config = VirtaxConfig {
        gateway: [10, 64, 0, 1],
        mask: [255, 255, 0, 0],
        ..VirtaxConfig::default()
    };
    let mut configs = Array::<MapData, VirtaxConfig>::create(1, 0).unwrap();
    configs.set(0, &config, 0).unwrap();
    configs
        .pin(cli.virtax_pin_dir.join("VIRTAX_CONFIG"))
        .unwrap();
    let mut taps = upstreams_taps();
    let services = HashMap::<MapData, [u8; 4], u8>::create(v2::most::VIRTAX_SERVICES, 0).unwrap();
    services
        .pin(cli.virtax_pin_dir.join("VIRTAX_SERVICES"))
        .unwrap();
    let indexes = [("a", A), ("b", B)].map(|(machine, address)| {
        let name = tap_name(machine, "eth0");
        assert!(ip(&["link", "add", &name, "type", "dummy"]), "add {name}");
        let ifindex = fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).unwrap();
        let ifindex: u32 = ifindex.trim().parse().unwrap();
        let tap = VirtaxTap {
            address: address.octets(),
        };
        taps.insert(&ifindex, &tap, 0).unwrap();
        ifindex
    });
    taps.pin(cli.virtax_pin_dir.join("VIRTAX_TAPS")).unwrap();
    indexes
}

fn clear() {
    for machine in ["a", "b"] {
        ip(&["link", "del", &tap_name(machine, "eth0")]);
    }
    let _ = fs::remove_dir_all(PINS);
    let _ = fs::remove_dir_all(FILES);
}

struct Seen {
    tap: Option<TapMeta>,
    spent: Option<Spent>,
    budget: Option<Budget>,
    port: bool,
    counters: bool,
    grants: [bool; 2],
}

/// Reads the pins, with no sentryd there.
fn seen(ifindex: u32, vid: u32) -> Seen {
    let dir = cli().pin_dir;
    fn get<K: aya::Pod, V: aya::Pod>(dir: &Path, name: &str, key: K) -> Option<V> {
        open::<K, V>(dir, name).ok()?.get(&key, 0).ok()
    }
    let grant = |to: Ipv4Addr| {
        let key = GrantKey {
            vid,
            dst_ip: to.into(),
        };
        get::<_, GrantVal>(&dir, v2::maps::GRANTS, key).is_some()
    };
    let counters = MapData::from_pin(dir.join(v2::maps::COUNTERS))
        .ok()
        .and_then(|data| {
            let map = aya::maps::Map::PerCpuHashMap(data);
            let map = aya::maps::PerCpuHashMap::<_, u32, Counters>::try_from(map).ok()?;
            map.get(&vid, 0).ok()
        });
    Seen {
        tap: get(&dir, v2::maps::TAPS, ifindex),
        spent: get(&dir, v2::maps::SPENT, vid),
        budget: get(&dir, v2::maps::BUDGET, vid),
        port: get::<_, u8>(&dir, v2::maps::PORTS, port_key(&(vid, 8443, 6))).is_some(),
        counters: counters.is_some(),
        grants: [grant(SITE), grant(WILD)],
    }
}

/// What has to hold after `done` answered steps, wherever the next one stopped.
fn check([a, b]: [u32; 2], done: usize, at: &str) {
    let of_a = seen(a, 1);
    let state = |tap: Option<TapMeta>| tap.map(|tap| tap.state);
    if done >= 3 {
        assert_eq!(
            state(of_a.tap),
            Some(tap_state::ENFORCE),
            "{at}: a was armed"
        );
    }
    if state(of_a.tap) == Some(tap_state::ENFORCE) {
        let limit = of_a.budget.map(|budget| budget.limit_tx);
        assert!(limit.is_some_and(|limit| limit >= 1_000), "{at}: no limit");
        assert!(
            of_a.port && of_a.counters,
            "{at}: a port or the counters are missing"
        );
        let tx = of_a
            .spent
            .unwrap_or_else(|| panic!("{at}: a limit without a count"))
            .tx;
        let least = match done {
            0..=3 | 8.. => 0,
            4..=6 => 600,
            7 => 1_500,
        };
        assert!(tx >= least, "{at}: {tx} bytes left of {least}");
        if done >= 8 {
            assert_eq!(limit, Some(5_000), "{at}");
            assert_eq!(
                of_a.spent.unwrap().tripped,
                0,
                "{at}: raised, but still shut"
            );
        }
    }
    if done == 5 {
        assert!(of_a.grants[0], "{at}: a grant is lost");
    }
    if done >= 6 {
        assert_eq!(of_a.grants, [true, false], "{at}");
    }
    let of_b = seen(b, 2);
    assert_ne!(
        state(of_b.tap),
        Some(tap_state::ENFORCE),
        "{at}: nobody armed b"
    );
    assert_eq!(of_b.grants, [false; 2], "{at}");
    if done >= 2 {
        assert_eq!(state(of_b.tap), Some(tap_state::OBSERVE), "{at}");
        for ifindex in [a, b] {
            let (ingress, egress) = query_chains(ifindex);
            assert!(
                ingress.len() == 1 && egress.len() == 1,
                "{at}: {ingress:?} {egress:?}"
            );
        }
    }
}

#[test]
#[ignore = "needs root and the eBPF object"]
fn killed_between_any_two_steps() {
    let mut points = 0;
    for at in 1.. {
        let taps = fresh();
        if run(STEPS, at) {
            check(taps, STEPS, "all of it");
            break;
        }
        points = at;
        let done = answered();
        check(taps, done, &format!("killed at {at}, after step {done}"));
        assert!(run(done, 0));
        check(
            taps,
            done,
            &format!("killed at {at}, after step {done}, started again"),
        );
        assert!(run(STEPS, 0));
        check(taps, STEPS, &format!("killed at {at}, finished"));
        assert_eq!(seen(taps[0], 1).spent.unwrap().tx, 0, "reset");
    }
    // And the start itself, with everything there.
    let mut starts = 0;
    let taps = fresh();
    assert!(run(6, 0));
    for at in 1.. {
        let through = run(6, at);
        check(taps, 6, &format!("start killed at {at}"));
        if through {
            break;
        }
        starts = at;
    }
    clear();
    println!("killed at {points} points of the script and at {starts} of a start");
    assert!(points > 30 && starts > 3);
}

/// S4: a link that cannot be put in place holds up neither the start nor the other TAP.
#[test]
#[ignore = "needs root and the eBPF object"]
fn one_bad_tap_does_not_stop_the_others() {
    let [a, b] = fresh();
    let bad = cli().pin_dir.join(format!("ingress/if_{a}"));
    fs::create_dir_all(bad.parent().unwrap()).unwrap();
    let no_link = HashMap::<MapData, u32, u32>::create(1, 0).unwrap();
    no_link.pin(&bad).unwrap();
    assert!(run(2, 0));
    let (ingress, egress) = query_chains(b);
    assert!(
        ingress.len() == 1 && egress.len() == 1,
        "{ingress:?} {egress:?}"
    );
    // It is put right as soon as it can be.
    fs::remove_file(&bad).unwrap();
    assert!(run(3, 0));
    assert_eq!(query_chains(a).0.len(), 1);
    clear();
}

/// Flows that are over and those of machines that are gone go, and GONE is worked out, not added up.
#[test]
#[ignore = "needs root and the eBPF object"]
fn the_flow_sweep_leaves_what_lives_and_counts_the_rest() {
    fresh();
    let dir = cli().pin_dir;
    let (_, bpf, ..) = start(&cli(), None).unwrap();
    let mut flows = open::<FlowKey, FlowVal>(&dir, v2::maps::FLOWS).unwrap();
    let mut made = open::<u32, u64>(&dir, v2::maps::FLOWS_MADE).unwrap();
    let mut gone = open::<u32, u64>(&dir, v2::maps::FLOWS_GONE).unwrap();
    let mut hellos = open::<HelloKey, HelloBuf>(&dir, v2::maps::HELLO).unwrap();
    let now = monotonic_ns();
    let key = |vid, vm_port| FlowKey {
        vid,
        vm_port,
        peer_ip: SITE.into(),
        peer_port: 443,
        proto: 6,
        ..FlowKey::default()
    };
    // Port 1 to 3 are alive, 4 to 9 have been silent since the node started. From 3 on, so are the hellos.
    for (vid, port) in (1..=9).map(|port| (1, port)).chain([(2, 1), (9, 1)]) {
        let val = FlowVal {
            last_ns: if port <= 3 { now } else { 0 },
            ..FlowVal::default()
        };
        flows.insert(&key(vid, port), &val, 0).unwrap();
        let slot = HelloKey {
            vid,
            slot: port.into(),
        };
        let mut hello = HelloBuf {
            flow: key(vid, port),
            since_ns: if port < 3 { now } else { 1 },
            _p: [0; 2],
            bytes: [0; v2::HELLO_BYTES],
        };
        hellos.insert(&slot, &hello, 0).unwrap();
        // One that is just being taken.
        hello.since_ns = 0;
        hellos
            .insert(&HelloKey { vid, slot: 99 }, &hello, 0)
            .unwrap();
    }
    made.insert(&0, &30, 0).unwrap();
    for (vid, n) in [(1u32, 20u64), (2, 1)] {
        made.insert(&vid, &n, 0).unwrap();
        // Of a sweep that died half-way.
        gone.insert(&vid, &7, 0).unwrap();
    }
    // vid 9 was given out after `known` was read.
    for (last, ended) in [(8, 6), (9, 1), (9, 0)] {
        let done = sweep::sweep_flows(&dir, &[1, 2].into(), last).unwrap();
        assert_eq!(done.ended, ended, "last vid {last}");
        // Grants stay for these.
        let of_9 = done.peers.contains(&(9, SITE.into()));
        assert_eq!(
            (done.peers.len(), of_9),
            (if last == 8 { 3 } else { 2 }, last == 8)
        );
    }
    let mut left: Vec<_> = flows.keys().map(|key| key.unwrap()).collect();
    left.sort_by_key(|key| (key.vid, key.vm_port));
    assert_eq!(left, [key(1, 1), key(1, 2), key(1, 3), key(2, 1)]);
    // 0 is all machines: 30 made, 4 left.
    let gone = [0, 1, 2].map(|vid| gone.get(&vid, 0).unwrap());
    assert_eq!(gone, [26, 17, 0]);
    let mut slots: Vec<_> = hellos
        .keys()
        .map(|key| key.unwrap())
        .map(|key| (key.vid, key.slot))
        .collect();
    slots.sort();
    let taken = [(1, 1), (1, 2), (1, 99), (2, 1), (2, 99), (9, 1), (9, 99)];
    assert_eq!(slots, taken);
    drop(bpf);
    clear();
}

/// No outside name for a machine whose egress is shut, by hand or after a breach.
#[test]
#[ignore = "needs root and the eBPF object"]
fn a_shut_machine_gets_no_outside_name() {
    let taps = fresh();
    assert!(run(3, 0));
    let (mut m, mut bpf, ..) = start(&cli(), None).unwrap();
    let devices = maps_io::tap_devices().unwrap();
    let listed = vec![(taps[0], A), (taps[1], B)];
    m.step(Input::Taps { listed, devices });
    let may = |bpf: &SentryBpf| {
        let owner = m.of(0, A).unwrap();
        match m.decide(A, "a", "example.com", 1, bpf.outside(owner.root, A)) {
            CtrlResponse::Decision { allow, .. } => Some(allow),
            // sentry-gw asks again.
            _ => None,
        }
    };
    assert_eq!(may(&bpf), None, "VIRTAX_EGRESS cannot be read");
    let pin = cli().virtax_pin_dir;
    let egress = HashMap::<MapData, [u8; 4], [u8; 516]>::create(16, 0).unwrap();
    egress.pin(pin.join("VIRTAX_EGRESS")).unwrap();
    assert_eq!(may(&bpf), None, "no entry yet");
    let mut egress = open::<[u8; 4], [u8; 516]>(&pin, "VIRTAX_EGRESS").unwrap();
    for (verdict, want) in [(1, true), (2, false), (3, true)] {
        let mut value = [0; 516];
        value[0] = verdict;
        egress.insert(&A.octets(), &value, 0).unwrap();
        assert_eq!(may(&bpf), Some(want), "verdict {verdict}");
    }
    spend(1_001, 1).unwrap();
    assert_eq!(may(&bpf), Some(false), "after a breach");
    bpf.set_node(Some(true), None).unwrap();
    assert_eq!(may(&bpf), Some(true), "the node only observes");
    clear();
}

/// F1: while the programs are loaded again nobody waits for them, neither a question nor a new TAP.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and the eBPF object"]
async fn a_worker_that_starts_again_holds_nobody_up() {
    let [a, _] = fresh();
    assert!(run(3, 0));
    let (machines, bpf, store, mut file) = start(&cli(), None).unwrap();
    let state = Arc::new(DaemonState {
        bpf: Mutex::new(bpf),
        machines: RwLock::new(machines),
        store: Mutex::new(store),
        events: Mutex::default(),
        virtax_api: None,
        gw_uids: vec![],
    });
    sweep::look(&state).await.unwrap();
    let before = query_chains(a);
    let asking = state.clone();
    let asks = tokio::spawn(async move {
        let (mut asked, mut longest) = (0, Duration::ZERO);
        while Arc::strong_count(&asking) > 1 {
            let since = Instant::now();
            let request = CtrlRequest::MayResolve {
                vm_ip: A.to_string(),
                machine_id: "a".into(),
                name: "example.com".into(),
                qtype: 1,
            };
            ctrl::handle_ctrl_request(&asking, request).await;
            sweep::look(&asking).await.unwrap();
            asked += 1;
            longest = longest.max(since.elapsed());
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        (asked, longest)
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    worker_starts_again();
    let since = Instant::now();
    for round in 1..=5 {
        sweep::tidy(&state, &mut file, round).await.unwrap();
    }
    let took = since.elapsed();
    let after = query_chains(a);
    assert!(!state.bpf.lock().await.upstream_moved().unwrap());
    drop(state);
    let (asked, longest) = asks.await.unwrap();
    clear();
    println!("reload {took:?}; {asked} questions and looks, the longest {longest:?}");
    assert!(
        before.0 != after.0 && before.1 != after.1,
        "{before:?} {after:?}"
    );
    assert!(longest < Duration::from_millis(500), "{longest:?}");
}

/// F2: a start takes the programs that are in the kernel, if they are the same over the same maps.
#[test]
#[ignore = "needs root and the eBPF object"]
fn a_start_loads_only_what_is_not_there() {
    let [a, _] = fresh();
    let object = format!("{FILES}/object");
    fs::copy(cli().ebpf_obj, &object).unwrap();
    let starts = |what: &str| {
        let cli = Cli {
            ebpf_obj: PathBuf::from(&object),
            ..cli()
        };
        let since = Instant::now();
        let (mut m, mut bpf, mut store, _) = start(&cli, None).unwrap();
        let loaded = since.elapsed();
        sweep::look_at(&mut m, &mut bpf, &mut store).unwrap();
        println!("{what}: {loaded:?}, with the links {:?}", since.elapsed());
        assert!(!bpf.upstream_moved().unwrap(), "{what}");
        let (ingress, egress) = query_chains(a);
        assert_eq!((ingress.len(), egress.len()), (1, 1), "{what}");
        (ingress, egress)
    };
    let first = starts("first start");
    assert_eq!(starts("second start"), first);
    // An upgrade: other bytes. The end of the file is no part of any section.
    fs::write(&object, [fs::read(&object).unwrap(), vec![0; 8]].concat()).unwrap();
    let upgraded = starts("another object");
    assert!(upgraded.0 != first.0 && upgraded.1 != first.1);
    assert_eq!(starts("the same again"), upgraded);
    // The worker was started again while sentryd was down.
    worker_starts_again();
    let moved = starts("another map of the worker");
    assert!(moved.0 != upgraded.0 && moved.1 != upgraded.1);
    // Half of an earlier load.
    let programs = fs::read_dir(cli().pin_dir.join("programs")).unwrap();
    let programs: Vec<_> = programs.map(|entry| entry.unwrap().path()).collect();
    assert_eq!(programs.len(), 1, "those before are gone: {programs:?}");
    fs::remove_file(programs[0].join("sentry_egress")).unwrap();
    let half = starts("one program missing");
    assert_eq!(half.0, moved.0);
    assert_ne!(half.1, moved.1);
    clear();
}
