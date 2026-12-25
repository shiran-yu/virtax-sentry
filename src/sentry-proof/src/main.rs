//! Runs sentry's kernel programs with `BPF_PROG_TEST_RUN` and checks what they do with a frame, then
//! measures them. Loads its own copy of the object: private maps in a pin directory of its own, a network
//! namespace of its own, documentation addresses. Nothing of a running sentryd or of a machine is touched.
//!
//! `tests/live/` has the proofs with real guests, `sentry-tapwire` those with real frames.

// The same file as in sentryd.
#[allow(dead_code)]
mod btf;
mod frame;

use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aya::Ebpf;
use aya::maps::{Array, HashMap, MapData, PerCpuHashMap, PerCpuValues, ProgramArray, RingBuf};
use aya::programs::{ProgramFd, SchedClassifier};
use clap::Parser;
use sentry_common::v2::{self, *};
use sentry_common::{
    SentryEvent, SipHashKey, TCX_DROP, TCX_NEXT, TCX_PASS, drop_reason, quota_action,
    siphash_2_4_lower, tap_flags,
};
use serde::Serialize;

use frame::{ACK, PSH, SYN, Tcp};

/// The loopback device of the new namespace; test runs use it when no other is named.
const IFINDEX: u32 = 1;
const VM: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SENTRY_GW: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 253);
const SITE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const SHARED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 11);
const OTHER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const GOOD: &str = "example.com";
const ALSO: &str = "api.example.org";
const EVIL: &str = "denied.example.net";
const KEY: SipHashKey = SipHashKey { k0: 7, k1: 9 };
const FLAGS: u32 = tap_flags::ENFORCE_FQDN
    | tap_flags::ENFORCE_SNI
    | tap_flags::DNS_REDIRECT
    | tap_flags::DROP_EXT_DNS
    | tap_flags::SNI_FAIL_CLOSED;

#[derive(Parser)]
#[command(
    about = "Checks and measures sentry's kernel programs on private maps, away from every machine"
)]
struct Cli {
    #[arg(long, default_value = "/usr/local/lib/virtax-sentry/sentry-ebpf")]
    ebpf_obj: PathBuf,
    /// Runs of each measured path; 0 leaves the measurement out.
    #[arg(long, default_value_t = 50_000)]
    bench_iters: u32,
    #[arg(long)]
    json_out: Option<PathBuf>,
}

#[derive(Serialize)]
struct Proof {
    id: &'static str,
    name: &'static str,
    passed: bool,
    expected: String,
    observed: String,
}

#[derive(Serialize)]
struct BenchRow {
    datapath: &'static str,
    iterations: u32,
    mean_ns_per_pkt: f64,
    verdict: i32,
}

#[derive(Serialize)]
struct Report {
    kernel: String,
    object_siphash: String,
    proofs: Vec<Proof>,
    benchmarks: Vec<BenchRow>,
    all_passed: bool,
}

fn be(ip: Ipv4Addr) -> u32 {
    u32::from(ip)
}

/// `union bpf_attr`, the part for `BPF_PROG_TEST_RUN`.
#[repr(C)]
#[derive(Default)]
struct TestRun {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    rest: [u32; 4],
}

struct Ran {
    verdict: i32,
    ns: u32,
    frame: Vec<u8>,
}

/// `gso`: 0, or the size of a segment of a frame that the card would cut.
fn run(program: &ProgramFd, data: &[u8], gso: u32, repeat: u32) -> Result<Ran> {
    let mut out = vec![0u8; 65536];
    let mut skb = [0u8; 192]; // struct __sk_buff
    skb[40..44].copy_from_slice(&IFINDEX.to_ne_bytes());
    skb[176..180].copy_from_slice(&gso.to_ne_bytes());
    let mut attr = TestRun {
        prog_fd: program.as_fd().as_raw_fd() as u32,
        data_size_in: data.len() as u32,
        data_size_out: out.len() as u32,
        data_in: data.as_ptr() as u64,
        data_out: out.as_mut_ptr() as u64,
        repeat,
        ctx_size_in: skb.len() as u32,
        ctx_in: skb.as_ptr() as u64,
        ..TestRun::default()
    };
    // SAFETY: every pointer in `attr` outlives the call and has the length beside it.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, 10, &raw mut attr, size_of::<TestRun>()) };
    ensure!(
        rc >= 0,
        "BPF_PROG_TEST_RUN: {}",
        std::io::Error::last_os_error()
    );
    out.truncate(attr.data_size_out as usize);
    Ok(Ran {
        verdict: attr.retval as i32,
        ns: attr.duration,
        frame: out,
    })
}

struct Rig {
    ebpf: Ebpf,
    ingress: ProgramFd,
    egress: ProgramFd,
    vid: u32,
    port: u16,
}

impl Rig {
    fn load(object: &[u8], pins: &Path) -> Result<Self> {
        let mut ebpf = aya::EbpfLoader::new()
            .default_map_pin_directory(pins)
            .load(object)?;
        let mut fd = |name: &str| -> Result<ProgramFd> {
            let program = ebpf
                .program_mut(name)
                .with_context(|| format!("no {name}"))?;
            let program: &mut SchedClassifier = program.try_into()?;
            program.load().with_context(|| format!("load {name}"))?;
            Ok(program.fd()?.try_clone()?)
        };
        let (ingress, egress) = (fd("sentry_ingress")?, fd("sentry_egress")?);
        let hello = fd(v2::jump::HELLO_PROGRAM);
        let mut rig = Self {
            ebpf,
            ingress,
            egress,
            vid: 0,
            port: 40000,
        };
        match hello {
            Ok(hello) => {
                let map = rig.ebpf.map_mut(v2::maps::JUMP).context("no SENTRY_JUMP")?;
                ProgramArray::try_from(map)?.set(v2::jump::HELLO, &hello, 0)?;
            }
            Err(e) => println!("without the program behind the tail call: {e:#}"),
        }
        let node = NodeCfg {
            gateway_ip: be(GATEWAY),
            sentry_gw_ip: be(SENTRY_GW),
            mask: 0xffff_ff00,
            mark_value: 0x5e00_0000,
            mark_mask: 0xff00_0000,
            skb: btf::skb_offsets()?,
            ..NodeCfg::default()
        };
        rig.array(v2::maps::NODE)?.set(0, &node, 0)?;
        rig.count_from_zero(0)?; // what no machine is known for
        rig.array(sentry_common::maps::HASH_KEY)?.set(0, &KEY, 0)?;
        Ok(rig)
    }

    fn array<T: aya::Pod>(&mut self, name: &str) -> Result<Array<&mut MapData, T>> {
        let map = self
            .ebpf
            .map_mut(name)
            .with_context(|| format!("no {name}"))?;
        Ok(Array::try_from(map)?)
    }

    fn set<K: aya::Pod, V: aya::Pod>(&mut self, name: &str, key: K, value: V) -> Result<()> {
        let map = self
            .ebpf
            .map_mut(name)
            .with_context(|| format!("no {name}"))?;
        HashMap::try_from(map)?
            .insert(&key, &value, 0)
            .with_context(|| format!("write {name}"))
    }

    fn count_from_zero(&mut self, vid: u32) -> Result<()> {
        let cpus = aya::util::nr_cpus().map_err(|(_, e)| e)?.get() as usize;
        let map = self
            .ebpf
            .map_mut(v2::maps::COUNTERS)
            .context("no SENTRY_COUNTERS")?;
        // SAFETY: Counters is plain integers, for which zero is valid.
        let zero: Counters = unsafe { std::mem::zeroed() };
        PerCpuHashMap::try_from(map)?
            .insert(&vid, PerCpuValues::try_from(vec![zero; cpus])?, 0)
            .context("write SENTRY_COUNTERS")
    }

    /// A machine nobody has seen before takes the device over: no flows, grants or spent bytes.
    fn machine(&mut self, budget: Budget) -> Result<()> {
        self.vid += 1;
        let vid = self.vid;
        self.count_from_zero(vid)?;
        self.set(v2::maps::FLOWS_MADE, vid, 0u64)?;
        self.set(v2::maps::FLOWS_GONE, vid, 0u64)?;
        self.set(v2::maps::BUDGET, vid, budget)?;
        self.set(v2::maps::SPENT, vid, Spent::default())?;
        self.set(v2::maps::RATE, vid, Rate::default())?;
        for (ip, names) in [(SITE, &[GOOD][..]), (SHARED, &[GOOD, ALSO])] {
            let mut grant = GrantVal::default();
            for (slot, name) in grant.slot.iter_mut().zip(names) {
                slot.hash = siphash_2_4_lower(KEY, name.as_bytes());
                slot.expires_ns = u64::MAX;
            }
            let dst_ip = be(ip);
            self.set(v2::maps::GRANTS, GrantKey { vid, dst_ip }, grant)?;
        }
        let meta = v2::TapMeta {
            vid,
            vm_ip: be(VM),
            flags: FLAGS,
            epoch: 1,
            root: vid,
            state: tap_state::ENFORCE,
            ..v2::TapMeta::default()
        };
        self.set(v2::maps::TAPS, IFINDEX, meta)
    }

    fn counters(&mut self, vid: u32) -> Result<[u64; REASONS]> {
        let map = self
            .ebpf
            .map_mut(v2::maps::COUNTERS)
            .context("no SENTRY_COUNTERS")?;
        let map: PerCpuHashMap<_, u32, Counters> = PerCpuHashMap::try_from(map)?;
        let mut sum = [0; REASONS];
        if let Ok(cpus) = map.get(&vid, 0) {
            for cpu in cpus.iter() {
                sum.iter_mut().zip(&cpu.drops).for_each(|(s, n)| *s += n);
            }
        }
        Ok(sum)
    }

    /// What became of a frame the guest sent: "pass", or the reason it was dropped and counted for.
    fn out(&mut self, frame: &[u8]) -> Result<String> {
        self.out_gso(frame, 0)
    }

    fn out_gso(&mut self, frame: &[u8], gso: u32) -> Result<String> {
        let before = (self.counters(self.vid)?, self.counters(0)?);
        let verdict = run(&self.ingress, frame, gso, 1)?.verdict;
        let after = (self.counters(self.vid)?, self.counters(0)?);
        let why = (0..REASONS).find(|&r| after.0[r] + after.1[r] > before.0[r] + before.1[r]);
        let why = why.map(|r| drop_reason::NAMES.get(r).copied().unwrap_or("?"));
        Ok(match (verdict, why) {
            (TCX_NEXT, None) => "pass".into(),
            (TCX_DROP, Some(why)) => why.into(),
            (TCX_DROP, None) => "dropped, not counted".into(),
            (v, why) => format!("verdict {v}, counted as {why:?}"),
        })
    }

    /// A connection as far as the guest's ACK; the error is what stopped it.
    fn connect(&mut self, peer: Ipv4Addr, port: u16) -> Result<Result<Flow, String>> {
        self.port += 1;
        let flow = Flow {
            peer,
            ports: (self.port, port),
            next: 1001,
        };
        let syn = Tcp {
            ports: flow.ports,
            seq: 1000,
            ack: 0,
            flags: SYN,
        };
        let said = self.out(&frame::tcp(VM, peer, &syn, &[]))?;
        if said != "pass" {
            return Ok(Err(said));
        }
        let answer = Tcp {
            ports: (port, self.port),
            seq: 5000,
            ack: 1001,
            flags: SYN | ACK,
        };
        let verdict = run(&self.egress, &frame::tcp(peer, VM, &answer, &[]), 0, 1)?.verdict;
        if verdict != TCX_PASS {
            return Ok(Err(format!("SYN-ACK got verdict {verdict}")));
        }
        let said = self.out(&flow.segment(0, &[]))?;
        Ok(if said == "pass" { Ok(flow) } else { Err(said) })
    }

    /// Connects and sends these pieces one after the other; what became of the last one.
    fn say(&mut self, peer: Ipv4Addr, port: u16, pieces: &[&[u8]]) -> Result<String> {
        let flow = match self.connect(peer, port)? {
            Ok(flow) => flow,
            Err(why) => return Ok(format!("no connection: {why}")),
        };
        let (mut at, mut said) = (0, String::new());
        for piece in pieces {
            let gso = if piece.len() > 1448 { 1448 } else { 0 };
            said = self.out_gso(&flow.segment(at, piece), gso)?;
            at += piece.len() as u32;
        }
        Ok(said)
    }
}

struct Flow {
    peer: Ipv4Addr,
    ports: (u16, u16),
    next: u32,
}

impl Flow {
    fn segment(&self, at: u32, data: &[u8]) -> Vec<u8> {
        let flags = if data.is_empty() { ACK } else { ACK | PSH };
        let h = Tcp {
            ports: self.ports,
            seq: self.next + at,
            ack: 5001,
            flags,
        };
        frame::tcp(VM, self.peer, &h, data)
    }
}

/// Collects one line per claim; a claim holds if what was seen is what was expected.
#[derive(Default)]
struct Proofs(Vec<Proof>);

impl Proofs {
    fn add(&mut self, id: &'static str, name: &'static str, want: &str, got: String) {
        self.0.push(Proof {
            id,
            name,
            passed: want == got,
            expected: want.into(),
            observed: got,
        });
    }

    /// Any reason will do, but it has to be dropped and counted.
    fn refused(&mut self, id: &'static str, name: &'static str, got: String) {
        let passed = drop_reason::NAMES.contains(&got.as_str());
        self.0.push(Proof {
            id,
            name,
            passed,
            expected: "a counted refusal".into(),
            observed: got,
        });
    }
}

fn prove(rig: &mut Rig) -> Result<Vec<Proof>> {
    let mut p = Proofs::default();
    let (good, evil) = (frame::hello(Some(GOOD), 0), frame::hello(Some(EVIL), 0));
    rig.machine(Budget::default())?;

    let query = frame::dns_query(GOOD);
    let said = rig.out(&frame::udp(VM, OTHER, (40000, 53), &query))?;
    p.add(
        "P1",
        "A DNS question to another resolver is refused",
        "direct_dns_bypass",
        said,
    );

    let asked = run(
        &rig.ingress,
        &frame::udp(VM, GATEWAY, (40001, 53), &query),
        0,
        1,
    )?;
    let answer = frame::udp(SENTRY_GW, VM, (53, 40001), &query);
    let told = run(&rig.egress, &answer, 0, 1)?;
    let seen = |r: &Ran| {
        let (src, dst) = frame::src_dst(&r.frame);
        format!(
            "{src}>{dst} sums {}",
            if frame::checksums_right(&r.frame) {
                "right"
            } else {
                "wrong"
            }
        )
    };
    p.add(
        "P2",
        "DNS to the gateway goes to sentry-gw, the answer comes back from the gateway",
        &format!("{TCX_NEXT} {VM}>{SENTRY_GW} sums right, {TCX_PASS} {GATEWAY}>{VM} sums right"),
        format!(
            "{} {}, {} {}",
            asked.verdict,
            seen(&asked),
            told.verdict,
            seen(&told)
        ),
    );

    let said = rig.say(OTHER, 443, &[&good])?;
    p.add(
        "P3",
        "No connection to an address no lookup gave",
        "no connection: fqdn_not_granted",
        said,
    );
    let said = rig.say(SITE, 443, &[&good])?;
    p.add("P4", "The allowed name passes at its address", "pass", said);
    let said = rig.say(SITE, 443, &[&evil])?;
    p.refused("P5", "Another name at the allowed address is refused", said);
    let said = rig.say(SITE, 443, &[&frame::hello(Some(ALSO), 0)])?;
    p.refused(
        "P6",
        "An allowed name at an address given for another one is refused",
        said,
    );
    let said = rig.say(SITE, 443, &[&frame::hello(None, 0)])?;
    p.refused("P7", "A hello without a name is refused", said);

    let l4 = frame::udp(VM, SITE, (40002, 443), &[7; 64]).split_off(34);
    let said = rig.out(&frame::ipv4(VM, SITE, 17, 3, &l4))?;
    p.add(
        "P7b",
        "A later IP fragment is refused",
        "ipv4_fragment_evasion",
        said,
    );
    let mut said = vec![];
    for port in [53, 853] {
        said.push(rig.say(OTHER, port, &[&good])?);
    }
    let want = ["no connection: direct_dns_bypass"; 2].join(", ");
    p.add(
        "P7c",
        "DNS over TCP and TLS to another resolver is refused",
        &want,
        said.join(", "),
    );
    let mut said = vec![];
    for name in [GOOD, ALSO] {
        said.push(rig.say(SHARED, 443, &[&frame::hello(Some(name), 0)])?);
    }
    p.add(
        "P7d",
        "Two allowed names at one address both pass",
        "pass, pass",
        said.join(", "),
    );
    let said = rig.say(SHARED, 443, &[&evil])?;
    p.refused("P7d2", "A third name at that address is refused", said);

    let mut said = vec![];
    for cut in [1, 5, 16, good.len() - 3] {
        said.push(rig.say(SITE, 443, &[&good[..cut], &good[cut..]])?);
    }
    let want = ["pass"; 4].join(", ");
    p.add(
        "P7e",
        "The allowed hello in two segments passes, wherever it is cut",
        &want,
        said.join(", "),
    );
    let mut said = vec![];
    for cut in [1, 5, 16, evil.len() - 3] {
        said.push(rig.say(SITE, 443, &[&evil[..cut], &evil[cut..]])?);
    }
    let all = said
        .iter()
        .all(|s| drop_reason::NAMES.contains(&s.as_str()));
    let got = if all {
        "all refused".into()
    } else {
        said.join(", ")
    };
    p.add(
        "P7e2",
        "Another name cut the same way is refused",
        "all refused",
        got,
    );
    let said = rig.say(SITE, 443, &[&frame::hello(Some(GOOD), 1216)])?;
    p.add(
        "P7e3",
        "A post-quantum hello of the allowed name in one GSO frame passes",
        "pass",
        said,
    );
    let said = rig.say(SITE, 443, &[&frame::hello(Some(EVIL), 1216)])?;
    p.refused("P7e4", "The same with another name is refused", said);

    let said = rig.say(SITE, 8443, &[&good])?;
    p.add(
        "P7f",
        "The allowed name passes on port 8443 too",
        "pass",
        said,
    );
    let said = rig.say(SITE, 8443, &[&evil])?;
    p.refused("P7f2", "Another name on port 8443 is refused", said);
    let mut six = frame::udp(VM, SITE, (40003, 443), &[7; 64]);
    six[12..15].copy_from_slice(&[0x86, 0xdd, 0x60]);
    let said = rig.out(&six)?;
    p.add("P7g", "IPv6 is refused", "non_ipv4_blocked", said);
    let hidden = [&[0x16, 3, 1, 0, 0][..], &evil].concat();
    let said = rig.say(SITE, 443, &[&hidden])?;
    p.refused(
        "P7h",
        "Another name behind an empty handshake record is refused",
        said,
    );
    let said = rig.say(
        SITE,
        443,
        &[b"GET / HTTP/1.1\r\nHost: denied.example.net\r\n\r\n"],
    )?;
    p.refused("P7i", "Plain HTTP to the allowed address is refused", said);

    let ports = (8080, 50001);
    let called = Tcp {
        ports: (50001, 8080),
        seq: 9000,
        ack: 0,
        flags: SYN,
    };
    run(&rig.egress, &frame::tcp(OTHER, VM, &called, &[]), 0, 1)?;
    let mut said = vec![];
    for (flags, seq, data) in [
        (SYN | ACK, 1000, &b""[..]),
        (ACK | PSH, 1001, b"HTTP/1.0 200 OK\r\n\r\n"),
    ] {
        said.push(rig.out(&frame::tcp(
            VM,
            OTHER,
            &Tcp {
                ports,
                seq,
                ack: 9001,
                flags,
            },
            data,
        ))?);
    }
    p.add(
        "P7j",
        "The guest may answer a call to a published port",
        "pass, pass",
        said.join(", "),
    );
    let stray = Tcp {
        ports: (8080, 50002),
        seq: 1000,
        ack: 9001,
        flags: ACK | PSH,
    };
    let said = rig.out(&frame::tcp(VM, OTHER, &stray, b"nobody asked"))?;
    p.refused("P7k", "An answer nobody asked for is refused", said);
    let said = rig.out(&frame::udp(
        Ipv4Addr::new(192, 0, 2, 77),
        GATEWAY,
        (40004, 53),
        &query,
    ))?;
    p.add(
        "P7l",
        "A frame with another machine's address is refused",
        "spoofed",
        said,
    );

    let limited = Budget {
        limit_tx: 1500,
        action: quota_action::EGRESS_NONE,
        ..Budget::default()
    };
    rig.machine(limited)?;
    let flow = rig.connect(SITE, 443)?;
    let mut said = vec![];
    if let Ok(flow) = flow {
        said.push(rig.out(&flow.segment(0, &good))?);
        said.push(rig.out(&flow.segment(good.len() as u32, &[0x17; 1400]))?);
        said.push(rig.out(&flow.segment(good.len() as u32, &[0x17; 10]))?);
    }
    let want = format!(
        "pass, {0}, {0}",
        drop_reason::NAMES[drop_reason::TX_BYTE_QUOTA as usize]
    );
    p.add(
        "P8",
        "Bytes over the budget are refused, and what follows them",
        &want,
        said.join(", "),
    );

    let mut kinds = [0u32; 2];
    for (n, name) in kinds
        .iter_mut()
        .zip([sentry_common::maps::EVENTS, v2::maps::BREACH])
    {
        let mut ring = RingBuf::try_from(
            rig.ebpf
                .map_mut(name)
                .with_context(|| format!("no {name}"))?,
        )?;
        while let Some(item) = ring.next() {
            ensure!(
                item.len() == size_of::<SentryEvent>(),
                "an event of {} B",
                item.len()
            );
            *n += 1;
        }
    }
    let got = format!(
        "drops {}, breaches {}",
        if kinds[0] >= 10 { "told" } else { "missing" },
        kinds[1]
    );
    p.add(
        "P9",
        "Refusals are told as events, the breach once in its own ring",
        "drops told, breaches 1",
        got,
    );

    let map = rig
        .ebpf
        .map_mut(v2::maps::TAPS)
        .context("no SENTRY_TAPS_V2")?;
    HashMap::<_, u32, v2::TapMeta>::try_from(map)?.remove(&IFINDEX)?;
    let said = rig.out(&frame::udp(VM, GATEWAY, (40005, 53), &query))?;
    p.add(
        "P13",
        "A device sentry knows nothing of sends nothing",
        "unknown_tap",
        said,
    );
    Ok(p.0)
}

fn bench(rig: &mut Rig, times: u32) -> Result<Vec<BenchRow>> {
    let mut rows = vec![];
    let good = frame::hello(Some(GOOD), 0);
    rig.machine(Budget::default())?;
    let Ok(flow) = rig.connect(SITE, 443)? else {
        bail!("no connection to measure");
    };
    rig.out(&flow.segment(0, &good))?;
    let ack = Tcp {
        ports: (443, flow.ports.0),
        seq: 5001,
        ack: flow.next + good.len() as u32,
        flags: ACK,
    };
    let ack = frame::tcp(SITE, VM, &ack, &[]);
    run(&rig.egress, &ack, 0, 1)?;
    let data = flow.segment(good.len() as u32, &[0x17; 1400]);
    rig.out(&data)?; // the first bytes behind the hello are judged once more
    for (datapath, program, frame) in [
        (
            "sentry_ingress: 1400 B on an open connection",
            &rig.ingress,
            &data,
        ),
        (
            "sentry_egress: an ACK on an open connection",
            &rig.egress,
            &ack,
        ),
    ] {
        let r = run(program, frame, 0, times)?;
        rows.push(BenchRow {
            datapath,
            iterations: times,
            mean_ns_per_pkt: r.ns.into(),
            verdict: r.verdict,
        });
    }

    // Once a frame was rewritten or a hello has passed, the next run would measure something else.
    let once = times.min(2000);
    let mut each = |datapath, one: &mut dyn FnMut(&mut Rig) -> Result<Ran>| -> Result<()> {
        let (mut ns, mut verdict) = (0u64, 0);
        for _ in 0..once {
            let r = one(rig)?;
            ensure!(
                r.verdict != TCX_DROP,
                "{datapath}: refused while it was measured"
            );
            (ns, verdict) = (ns + u64::from(r.ns), r.verdict);
        }
        let mean_ns_per_pkt = ns as f64 / f64::from(once);
        rows.push(BenchRow {
            datapath,
            iterations: once,
            mean_ns_per_pkt,
            verdict,
        });
        Ok(())
    };
    each(
        "sentry_ingress: a hello of 200 B, read and judged",
        &mut |rig| match rig.connect(SITE, 443)? {
            Ok(flow) => run(&rig.ingress, &flow.segment(0, &good), 0, 1),
            Err(why) => bail!("no connection to measure: {why}"),
        },
    )?;
    let query = frame::dns_query(GOOD);
    let asks = frame::udp(VM, GATEWAY, (40001, 53), &query);
    let mut asked = 0;
    each("sentry_ingress: a DNS question, redirected", &mut |rig| {
        // A machine may ask so many at once; what is refused costs less.
        if asked % sentry_common::meter::DNS_BURST == 0 {
            rig.machine(Budget::default())?;
        }
        asked += 1;
        run(&rig.ingress, &asks, 0, 1)
    })?;
    let tells = frame::udp(SENTRY_GW, VM, (53, 40001), &query);
    each(
        "sentry_egress: a DNS answer, source rewritten",
        &mut |rig| run(&rig.egress, &tells, 0, 1),
    )?;
    Ok(rows)
}

/// Takes the pins away on every way out.
struct Pins(PathBuf);

impl Drop for Pins {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let object =
        std::fs::read(&cli.ebpf_obj).with_context(|| format!("read {}", cli.ebpf_obj.display()))?;
    // SAFETY: plain syscalls; no other thread exists yet.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    ensure!(
        rc == 0,
        "a network namespace of my own: {}",
        std::io::Error::last_os_error()
    );
    let pins = Pins(format!("/sys/fs/bpf/sentry-proof-{}", std::process::id()).into());
    std::fs::create_dir(&pins.0).with_context(|| format!("create {}", pins.0.display()))?;

    let mut rig = Rig::load(&object, &pins.0)?;
    let proofs = prove(&mut rig)?;
    for p in &proofs {
        println!(
            "{}  [{}] {}",
            if p.passed { "PASS" } else { "FAIL" },
            p.id,
            p.name
        );
        println!("      expected {}; observed {}", p.expected, p.observed);
    }
    let failed = proofs.iter().filter(|p| !p.passed).count();
    println!("{} of {} proofs hold", proofs.len() - failed, proofs.len());
    // A path that does not work has no speed worth a number.
    let benchmarks = match cli.bench_iters {
        0 => vec![],
        _ if failed > 0 => vec![],
        times => bench(&mut rig, times)?,
    };
    for b in &benchmarks {
        println!(
            "{:>7.0} ns  {} (n={}, verdict {})",
            b.mean_ns_per_pkt, b.datapath, b.iterations, b.verdict
        );
    }
    let report = Report {
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")?
            .trim()
            .into(),
        object_siphash: format!("{:016x}", sentry_common::siphash_2_4_raw(KEY, &object)),
        all_passed: failed == 0,
        proofs,
        benchmarks,
    };
    if let Some(path) = &cli.json_out {
        std::fs::write(path, serde_json::to_string_pretty(&report)?)?;
    }
    ensure!(failed == 0, "{failed} proofs failed");
    Ok(())
}
