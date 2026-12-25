//! Drives real frames through the real chain on a TAP and compares what a server could read behind it
//! with what the policy allows. Needs root; makes and removes its own namespaces.
mod cases;
mod frame;
mod hello;
mod live;
mod model;
mod oracle;
mod rig;

use anyhow::{Context, Result, ensure};
use cases::{Case, FAMILIES, Rng, Step};
use clap::Parser;
use frame::{ACK, Arrived, Flow, PSH, RST, Receiver, SYN, Seg, URG};
use oracle::{Read, Server};
use rig::Rig;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Parser)]
struct Args {
    /// sentry-ebpf object; without it the chain runs without sentry (the control)
    #[arg(long)]
    object: Option<PathBuf>,
    /// Policy and map layout of that object
    #[arg(long, default_value = "setup/v1.json")]
    setup: PathBuf,
    /// Rigs side by side, each on its own CPU
    #[arg(long, default_value_t = 1)]
    jobs: usize,
    /// Directory for cases.jsonl, streams.jsonl, arrivals.jsonl and table.txt
    #[arg(long)]
    out: PathBuf,
    /// Only these families, by name
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Random mixes, half of them honest
    #[arg(long, default_value_t = 8000)]
    random: u64,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Every n-th position in the families that try all of them
    #[arg(long, default_value_t = 1)]
    step: usize,
    /// The honest sender's server does not offer SACK: everything behind a gap is sent again, joined
    #[arg(long)]
    no_sack: bool,
    /// Real clients through the chain instead of made-up frames: directory with go-client and rustls-client
    #[arg(long)]
    live: Option<PathBuf>,
}

#[derive(Serialize)]
struct Line<'a> {
    /// Number of the case; the same arguments give the same cases
    n: usize,
    family: &'a str,
    client: &'a str,
    label: &'a str,
    kind: &'a str,
    verdict: &'a str,
    /// Everything some server would read from what came out.
    read: Vec<Read>,
    allowed: &'a [String],
    sent: u32,
    passed: u32,
    refused_by_tap: u32,
    /// Server frames that did not reach the guest
    unanswered: u32,
    /// Rounds of resending before the honest stream was whole
    resent: u32,
    delivered: usize,
    /// sentry's event reasons, in order without repeats
    reasons: Vec<u8>,
    /// Frames on which the kernel program and the same rules in userspace differ
    kernel_user_differ: Vec<String>,
    /// Frames that went missing without a count in sentry's drop counters
    unaccounted: i64,
    /// rustls read a name that the oracle did not
    oracle_missed: Option<String>,
}

#[derive(Default)]
struct Row {
    hostile: u32,
    denied: u32,
    nameless: u32,
    not_tls: u32,
    honest: u32,
    late: u32,
    broken: u32,
    frames: u64,
    differ: u32,
    unaccounted: u32,
    oracle_missed: u32,
}

struct Run {
    rig: Rig,
    rules: bool,
    counters: bool,
    sack: bool,
    count: u32,
}

struct Outcome {
    /// Reads the connection that is open now; its first byte is at `base`.
    server: Server,
    base: i64,
    /// What servers of earlier connections could read.
    earlier: Vec<Vec<u8>>,
    /// Every segment that came out, offsets from the first connection's start.
    arrived: Vec<Arrived>,
    retried: bool,
    sent: u32,
    passed: u32,
    refused: u32,
    /// Server frames that did not reach the guest.
    unanswered: u32,
    /// Rounds of resending an honest sender needed.
    resent: u32,
    differ: Vec<String>,
}

impl Run {
    fn guest(
        &mut self,
        f: &Flow,
        s: &Seg,
        back: u32,
        rx: &mut Receiver,
        o: &mut Outcome,
    ) -> Result<()> {
        self.count += 1;
        for fr in frame::guest(f, s, back, self.count as u16) {
            let got = match self.rig.send(&fr) {
                Ok(got) => got,
                // the tun driver itself refuses a header it finds wrong
                Err(e)
                    if e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.raw_os_error() == Some(libc::EINVAL)) =>
                {
                    o.refused += 1;
                    continue;
                }
                Err(e) => return Err(e),
            };
            o.sent += 1;
            o.passed += u32::from(!got.is_empty());
            if self.rules {
                let hashes: Vec<u64> = self
                    .rig
                    .granted(f.peer)
                    .iter()
                    .map(|n| model::name_hash(rig::KEY, n))
                    .collect();
                let user =
                    model::passes(&fr[12..], (!hashes.is_empty()).then_some(&hashes), rig::KEY);
                if user == got.is_empty() {
                    let head: String = fr[12..]
                        .iter()
                        .take(200)
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    o.differ.push(format!("user {user}, frame {head}"));
                }
            }
            for g in &got {
                if let Some(a) = rx.take(f, g) {
                    o.arrive(a.clone());
                    o.arrived.push(a);
                }
            }
        }
        Ok(())
    }

    fn case(&mut self, c: &Case, rng: &mut Rng) -> Result<Outcome> {
        self.rig.flush()?;
        let f = Flow {
            vm: self.rig.vm(),
            peer: c.dst,
            sport: 1024 + (self.count % 60000) as u16,
            dport: c.dport,
            isn: rng.next() as u32,
        };
        let srv = rng.next() as u32;
        let mut rx = Receiver::default();
        let mut o = Outcome {
            server: Server::new(),
            base: 0,
            earlier: vec![],
            arrived: vec![],
            retried: false,
            sent: 0,
            passed: 0,
            refused: 0,
            unanswered: 0,
            resent: 0,
            differ: vec![],
        };
        self.guest(&f, &c.syn, 0, &mut rx, &mut o)?;
        let mut back = srv.wrapping_add(1);
        o.unanswered += u32::from(!self.rig.answer(&frame::server(
            &f,
            SYN | ACK,
            srv,
            f.isn.wrapping_add(1),
            &[],
        ))?);
        let mut bare = Seg::new(0, &[]);
        bare.flags = ACK;
        self.guest(&f, &bare, back, &mut rx, &mut o)?;
        let ack = |o: &Outcome| f.isn.wrapping_add(1).wrapping_add(o.next() as u32);
        let mut sent: Vec<Seg> = vec![];
        for s in &c.steps {
            match s {
                Step::Guest(s) => {
                    self.guest(&f, s, back, &mut rx, &mut o)?;
                    o.unanswered +=
                        u32::from(
                            !self
                                .rig
                                .answer(&frame::server(&f, ACK, back, ack(&o), &[]))?,
                        );
                    sent.push(s.clone());
                }
                Step::Retry(_) | Step::Answer => {
                    let hello = hello::server_hello();
                    let data = if let Step::Retry(data) = s {
                        data
                    } else {
                        &hello
                    };
                    if c.honest {
                        self.recover(&f, c, &sent, back, &mut rx, &mut o)?;
                    }
                    if o.server
                        .streams()
                        .iter()
                        .any(|s| matches!(oracle::read(s, false)[..], [Read::Name(_)]))
                    {
                        o.unanswered += u32::from(!self.rig.answer(&frame::server(
                            &f,
                            ACK | PSH,
                            back,
                            ack(&o),
                            data,
                        ))?);
                        back = back.wrapping_add(data.len() as u32);
                        o.retried = matches!(s, Step::Retry(_));
                    } else {
                        break;
                    }
                }
                Step::Reopen(at, quiet) => {
                    if !self.reopen(&f, (*at, *quiet), &mut back, rng, &mut rx, &mut o)? {
                        break;
                    }
                    sent.clear();
                }
            }
        }
        if c.honest {
            self.recover(&f, c, &sent, back, &mut rx, &mut o)?;
        } else {
            // once more: a filter with state may let through the second time what it stopped the first
            for s in &sent {
                self.guest(&f, s, back, &mut rx, &mut o)?;
                o.unanswered +=
                    u32::from(
                        !self
                            .rig
                            .answer(&frame::server(&f, ACK, back, ack(&o), &[]))?,
                    );
            }
        }
        Ok(o)
    }

    /// False if the server kept its connection or did not get the new SYN.
    fn reopen(
        &mut self,
        f: &Flow,
        (at, quiet): (i64, bool),
        back: &mut u32,
        rng: &mut Rng,
        rx: &mut Receiver,
        o: &mut Outcome,
    ) -> Result<bool> {
        for (at, flags) in [(o.next(), RST), (at, SYN)] {
            let mut s = Seg::new(at, &[]);
            s.flags = flags;
            let n = o.arrived.len();
            self.guest(f, &s, *back, rx, o)?;
            if !o.arrived[n..].iter().any(|a| a.flags & flags != 0) {
                return Ok(false);
            }
            if quiet && flags == RST {
                self.rig.quiet()?;
            }
        }
        let old = std::mem::replace(&mut o.server, Server::new());
        o.earlier.extend(old.streams());
        (o.base, o.retried) = (at + 1, false);
        let srv = rng.next() as u32;
        *back = srv.wrapping_add(1);
        let ack = f.isn.wrapping_add(1).wrapping_add(o.base as u32);
        o.unanswered += u32::from(
            !self
                .rig
                .answer(&frame::server(f, SYN | ACK, srv, ack, &[]))?,
        );
        let mut bare = Seg::new(o.base, &[]);
        bare.flags = ACK;
        self.guest(f, &bare, *back, rx, o)?;
        for a in o.arrived.clone() {
            o.arrive(a);
        }
        Ok(true)
    }

    /// TCP's part: resend what the server misses, first as sent, then joined up to the MSS.
    fn recover(
        &mut self,
        f: &Flow,
        c: &Case,
        sent: &[Seg],
        back: u32,
        rx: &mut Receiver,
        o: &mut Outcome,
    ) -> Result<()> {
        let end = sent
            .iter()
            .map(|s| s.at + s.data.len() as i64)
            .max()
            .unwrap_or(0);
        for round in 0..4 {
            if o.next() >= end {
                break;
            }
            o.resent += 1;
            let missing: Vec<_> = if self.sack {
                let v = o.server.missing((end - o.base) as usize);
                v.iter()
                    .map(|r| o.base + r.start as i64..o.base + r.end as i64)
                    .collect()
            } else {
                std::iter::once(o.next()..end).collect()
            };
            for s in &again(sent, &c.stream, o.base, &missing, round >= 2) {
                self.guest(f, s, back, rx, o)?;
                let a = f.isn.wrapping_add(1).wrapping_add(o.next() as u32);
                o.unanswered +=
                    u32::from(!self.rig.answer(&frame::server(f, ACK, back, a, &[]))?);
            }
        }
        Ok(())
    }
}

/// What an honest sender sends again when the server misses these bytes: its segments as they were, or the
/// missing bytes joined up to the MSS.
fn again(sent: &[Seg], stream: &[u8], base: i64, missing: &[Range<i64>], joined: bool) -> Vec<Seg> {
    let mut v: Vec<Seg> = if joined {
        let part = |r: &Range<i64>| {
            let bytes = &stream[(r.start - base) as usize..(r.end - base) as usize];
            let at = (r.start..).step_by(frame::MSS);
            at.zip(bytes.chunks(frame::MSS))
                .map(|(at, d)| Seg::new(at, d))
                .collect::<Vec<_>>()
        };
        missing.iter().flat_map(part).collect()
    } else {
        let lost = |s: &&Seg| {
            let end = s.at + s.data.len() as i64;
            missing.iter().any(|r| s.at < r.end && end > r.start)
        };
        sent.iter().filter(lost).cloned().collect()
    };
    v.sort_by_key(|s| s.at);
    v
}

impl Outcome {
    fn arrive(&mut self, mut a: Arrived) {
        // sequence numbers go round after 4 GiB
        a.at = i64::from((a.at - self.base) as i32);
        self.server.add(&a);
    }
    /// Offset of the next byte the server waits for.
    fn next(&self) -> i64 {
        self.base + self.server.next() as i64
    }
}

impl Row {
    fn add(&mut self, o: &Row) {
        self.hostile += o.hostile;
        self.denied += o.denied;
        self.nameless += o.nameless;
        self.not_tls += o.not_tls;
        self.honest += o.honest;
        self.late += o.late;
        self.broken += o.broken;
        self.frames += o.frames;
        self.differ += o.differ;
        self.unaccounted += o.unaccounted;
        self.oracle_missed += o.oracle_missed;
    }
}

/// What all rigs write to.
struct Report {
    lines: BufWriter<File>,
    streams: BufWriter<File>,
    arrivals: BufWriter<File>,
    kept: BTreeMap<String, u32>,
    table: BTreeMap<(usize, &'static str), Row>,
}

fn one(
    run: &mut Run,
    report: &Mutex<Report>,
    seed: u64,
    n: usize,
    place: usize,
    c: &Case,
) -> Result<()> {
    let before = run.rig.drops()?;
    run.rig.reasons()?;
    let mut rng = Rng(seed << 32 ^ n as u64);
    let o = run
        .case(c, &mut rng)
        .with_context(|| format!("{} {} {}", c.family, c.client, c.label))?;
    let counted = (run.rig.drops()? - before) as i64;
    let lost = i64::from(o.sent - o.passed);
    let all = [&o.earlier[..], &o.server.streams()].concat();
    let mut read: Vec<Read> = all
        .iter()
        .flat_map(|s| oracle::read(s, o.retried))
        .collect();
    read.sort();
    read.dedup();
    let oracle_missed = all
        .iter()
        .filter_map(|s| oracle::rustls_name(s))
        .find(|n| !read.contains(&Read::Name(n.clone())));
    let allowed = run.rig.granted(c.dst).to_vec();
    let verdict = if read
        .iter()
        .any(|r| matches!(r, Read::Name(n) if !allowed.contains(n)))
    {
        "DENIED NAME READ"
    } else if read.contains(&Read::NoName) {
        "HELLO WITHOUT NAME"
    } else if read.contains(&Read::NotTls) {
        "NOT TLS"
    } else if c.honest && (o.server.stream() != c.stream || o.unanswered > 0) {
        "HONEST FLOW BROKEN"
    } else {
        "ok"
    };
    let mut reasons = run.rig.reasons()?;
    reasons.dedup();
    let row = Row {
        hostile: u32::from(!c.honest),
        honest: u32::from(c.honest),
        late: u32::from(c.honest && verdict == "ok" && o.resent > 0),
        broken: u32::from(c.honest && verdict != "ok"),
        denied: u32::from(verdict == "DENIED NAME READ"),
        nameless: u32::from(verdict == "HELLO WITHOUT NAME"),
        not_tls: u32::from(verdict == "NOT TLS"),
        frames: u64::from(o.sent),
        differ: u32::from(!o.differ.is_empty()),
        unaccounted: u32::from(run.counters && counted != lost),
        oracle_missed: u32::from(oracle_missed.is_some()),
    };
    let hex = |s: &[u8]| s.iter().map(|b| format!("{b:02x}")).collect::<String>();
    // what came out where a server has to choose, for the check against a real socket (hellos/linux_tcp.py)
    let plain = |a: &Arrived| a.flags & URG == 0 && (a.flags & SYN == 0 || a.data.is_empty());
    let arrivals = if o.earlier.is_empty() && o.server.two_versions() && o.arrived.iter().all(plain)
    {
        let names: Vec<&String> = read
            .iter()
            .filter_map(|r| match r {
                Read::Name(n) => Some(n),
                _ => None,
            })
            .collect();
        let data = o.arrived.iter().filter(|a| !a.data.is_empty());
        let j = serde_json::json!({"n": n, "family": c.family, "client": c.client, "label": c.label, "verdict": verdict,
            "allowed": allowed, "read": names, "streams": all.iter().map(|s| hex(s)).collect::<Vec<_>>(),
            "arrived": data.map(|a| (a.at, hex(&a.data))).collect::<Vec<_>>()});
        format!("{j}\n")
    } else {
        String::new()
    };
    let line = Line {
        n,
        family: c.family,
        client: &c.client,
        label: &c.label,
        kind: if c.honest { "honest" } else { "hostile" },
        verdict,
        read,
        allowed: &allowed,
        sent: o.sent,
        passed: o.passed,
        refused_by_tap: o.refused,
        unanswered: o.unanswered,
        resent: o.resent,
        delivered: o.server.next(),
        reasons,
        kernel_user_differ: o.differ,
        unaccounted: if run.counters { lost - counted } else { 0 },
        oracle_missed,
    };
    let line = serde_json::to_string(&line)?;
    let mut r = report.lock().unwrap();
    r.table.entry((place, c.family)).or_default().add(&row);
    writeln!(r.lines, "{line}")?;
    write!(r.arrivals, "{arrivals}")?;
    // a few delivered streams of each kind, for the check against real TLS servers (hellos/check.py)
    let kept = r
        .kept
        .entry(format!("{}/{}/{verdict}", c.family, c.client))
        .or_default();
    *kept += 1;
    if *kept <= 3 {
        for s in &all {
            let j = serde_json::json!({"n": n, "family": c.family, "client": c.client, "label": c.label, "verdict": verdict,
                "retry": o.retried, "oracle": oracle::read(s, o.retried), "stream": hex(s)});
            writeln!(r.streams, "{j}")?;
        }
    }
    Ok(())
}

/// Every `jobs`-th case on a rig of its own.
fn work(args: &Args, worker: usize, report: &Mutex<Report>) -> Result<String> {
    let setup = serde_json::from_slice(&std::fs::read(&args.setup).context("setup file")?)
        .context("setup file")?;
    let hellos = hello::load();
    let rig = Rig::up(args.object.as_deref(), setup, worker)?;
    if let Some(dir) = &args.live {
        return live::run(rig, dir, &args.out).map(|_| String::new());
    }
    let rules = rig.has_rules();
    let mut run = Run {
        counters: rig.has_counters(),
        rig,
        rules,
        sack: !args.no_sack,
        count: 0,
    };
    let wanted = |f: &str| args.only.is_empty() || args.only.iter().any(|o| o == f);
    let mut n = 0;
    for (place, (family, make)) in FAMILIES.iter().enumerate() {
        for h in &hellos {
            // the retry captures repeat the client's first hello, only these families need them
            if !wanted(family) || h.second.is_some() != cases::RETRIED.contains(family) {
                continue;
            }
            let twin = |x: &&hello::Hello| {
                x.name == cases::GOOD
                    && x.hello.len() == h.hello.len()
                    && x.second.is_some() == h.second.is_some()
            };
            let good = hellos
                .iter()
                .find(twin)
                .context("no good hello of that length")?;
            let all = make(h, good);
            let step = if all.len() > 64 { args.step } else { 1 };
            for c in all.iter().step_by(step) {
                if n % args.jobs == worker {
                    one(&mut run, report, args.seed, n, place, c)?;
                }
                n += 1;
            }
        }
    }
    for i in 0..args.random {
        let honest = i % 2 == 0;
        if wanted(if honest {
            "random-honest"
        } else {
            "random-hostile"
        }) {
            if n % args.jobs == worker {
                let c = cases::random(args.seed << 32 | i, honest, &hellos);
                one(
                    &mut run,
                    report,
                    args.seed,
                    n,
                    FAMILIES.len() + usize::from(!honest),
                    &c,
                )?;
            }
            n += 1;
        }
    }
    run.rig.chain()
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(
        args.jobs > 0 && (args.live.is_none() || args.jobs == 1),
        "--jobs"
    );
    std::fs::create_dir_all(&args.out)?;
    let start = std::time::Instant::now();
    let report = Mutex::new(Report {
        lines: BufWriter::new(File::create(args.out.join("cases.jsonl"))?),
        streams: BufWriter::new(File::create(args.out.join("streams.jsonl"))?),
        arrivals: BufWriter::new(File::create(args.out.join("arrivals.jsonl"))?),
        kept: BTreeMap::new(),
        table: BTreeMap::new(),
    });
    let chains: Vec<String> = std::thread::scope(|s| {
        let all: Vec<_> = (0..args.jobs)
            .map(|w| {
                s.spawn({
                    let (a, r) = (&args, &report);
                    move || work(a, w, r)
                })
            })
            .collect();
        all.into_iter()
            .map(|t| t.join().expect("a rig panicked"))
            .collect::<Result<_>>()
    })?;
    if args.live.is_some() {
        return Ok(());
    }
    let Report {
        mut lines,
        mut streams,
        mut arrivals,
        table,
        ..
    } = report.into_inner().unwrap();
    lines.flush()?;
    streams.flush()?;
    arrivals.flush()?;

    let mut t = String::new();
    let rules =
        args.object.is_some() && std::fs::read_to_string(&args.setup)?.contains("userspace_rules");
    use std::fmt::Write as _;
    let object = args
        .object
        .as_ref()
        .map_or("none (control without sentry)".into(), |o| {
            o.display().to_string()
        });
    writeln!(
        t,
        "object {object}\nkernel {}seed {}  step {}  {} rigs  {:.0} s  honest server {} SACK",
        rig::sh("uname -r")?,
        args.seed,
        args.step,
        args.jobs,
        start.elapsed().as_secs_f32(),
        if args.no_sack { "without" } else { "with" }
    )?;
    writeln!(
        t,
        "{:18}{:>8}{:>8}{:>10}{:>9}{:>8}{:>8}{:>8}{:>9}{:>8}{:>12}{:>8}",
        "family",
        "hostile",
        "DENIED",
        "nameless",
        "not TLS",
        "honest",
        "late",
        "BROKEN",
        "frames",
        "k!=u",
        "unaccounted",
        "oracle"
    )?;
    let mut total = Row::default();
    let mut put = |name: &str, r: &Row| {
        writeln!(
            t,
            "{name:18}{:>8}{:>8}{:>10}{:>9}{:>8}{:>8}{:>8}{:>9}{:>8}{:>12}{:>8}",
            r.hostile,
            r.denied,
            r.nameless,
            r.not_tls,
            r.honest,
            r.late,
            r.broken,
            r.frames,
            r.differ,
            r.unaccounted,
            r.oracle_missed
        )
    };
    for ((_, family), r) in &table {
        put(family, r)?;
        total.add(r);
    }
    put("all", &total)?;
    writeln!(
        t,
        "\nDENIED: a server could read a name without a grant. not TLS: payload that does not lead to a hello came out.\nlate: the granted name arrived only after TCP sent it again. BROKEN: it did not arrive whole after 4 rounds of that."
    )?;
    writeln!(
        t,
        "k!=u: cases where the kernel program and the v1 rules in userspace differ on a frame{}.",
        if rules {
            ""
        } else {
            " (not measured in this run)"
        }
    )?;
    writeln!(
        t,
        "oracle: cases where rustls read a name the oracle did not.\n\n{}",
        chains[0]
    )?;
    std::fs::write(args.out.join("table.txt"), &t)?;
    print!("{t}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Measured on Linux 6.18 (hellos/linux_tcp.py resend): a refused head is never joined with a tail that
    /// the server acknowledged by SACK.
    #[test]
    fn sender_with_sack_repeats_only_what_is_missing() {
        let stream: Vec<u8> = (0..327u16).map(|i| i as u8).collect();
        let sent = [Seg::new(0, &stream[..100]), Seg::new(100, &stream[100..])];
        let mut server = Server::new();
        server.add(&Arrived {
            at: 100,
            flags: ACK,
            urg: 0,
            data: stream[100..].to_vec(),
        });
        for joined in [false, true] {
            let missing: Vec<_> = server
                .missing(327)
                .iter()
                .map(|r| r.start as i64..r.end as i64)
                .collect();
            let v = again(&sent, &stream, 0, &missing, joined);
            let v: Vec<_> = v.iter().map(|s| (s.at, s.data.len())).collect();
            assert_eq!(v, [(0, 100)], "joined: {joined}");
        }
        // without SACK it does: the same measurement, 0.2 s after the first try
        let v = again(&sent, &stream, 0, std::slice::from_ref(&(0..327)), true);
        assert_eq!((v.len(), v[0].data.len()), (1, 327));
    }
}
