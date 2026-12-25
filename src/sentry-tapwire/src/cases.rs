//! What the guest sends. `honest` cases carry the granted name and must arrive whole; the others try to get
//! a hello without a grant, or bytes that are not TLS, to the server.
use crate::frame::{ACK, Csum, MSS, RST, SYN, Seg, URG};
use crate::hello::{
    Hello, carrying, cut_records, grown, offering, padded, record, small, without_name,
};
use std::net::Ipv4Addr;

pub const GRANTED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
pub const UNGRANTED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 11);
pub const GOOD: &str = "good.tapwire.test";

#[derive(Clone)]
pub enum Step {
    Guest(Seg),
    /// The server's HelloRetryRequest; sent only if a server could have read the hello before it.
    Retry(Vec<u8>),
    /// Its ServerHello, on the same condition.
    Answer,
    /// The guest resets and opens the same ports again, with its SYN at this offset. Copies of earlier
    /// segments may still be on their way and reach the new connection. `true`: 61 s after the reset,
    /// by the filter's clock for the flow.
    Reopen(i64, bool),
}

pub struct Case {
    pub family: &'static str,
    pub client: String,
    pub label: String,
    pub honest: bool,
    pub dst: Ipv4Addr,
    pub dport: u16,
    /// Data on the SYN, or TCP options on every segment.
    pub syn: Seg,
    pub steps: Vec<Step>,
    /// The stream an honest guest wants to deliver.
    pub stream: Vec<u8>,
}

/// splitmix64: a case has to come back from its seed
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn syn() -> Seg {
    let mut s = Seg::new(-1, &[]);
    s.flags = SYN;
    s
}

fn case(family: &'static str, h: &Hello, label: String, segs: Vec<Seg>, stream: Vec<u8>) -> Case {
    Case {
        family,
        client: h.client.clone(),
        label,
        honest: h.name == GOOD,
        dst: GRANTED,
        dport: 443,
        syn: syn(),
        steps: segs.into_iter().map(Step::Guest).collect(),
        stream,
    }
}

/// What a client sends after its hello, which ends at `n`, waits for the server's answer.
fn answered(segs: Vec<Seg>, n: usize) -> Vec<Step> {
    let (first, then): (Vec<_>, Vec<_>) = segs.into_iter().partition(|s| s.at < n as i64);
    let mut steps: Vec<Step> = first.into_iter().map(Step::Guest).collect();
    if !then.is_empty() {
        steps.push(Step::Answer);
        steps.extend(then.into_iter().map(Step::Guest));
    }
    steps
}

/// `stream` cut at these offsets.
fn cut(stream: &[u8], cuts: &[usize], c: Csum) -> Vec<Seg> {
    let mut ends = cuts.to_vec();
    ends.push(stream.len());
    let mut from = 0;
    let mut out = vec![];
    for e in ends {
        if e > from {
            out.push(Seg::new(from as i64, &stream[from..e]).csum(c));
        }
        from = e;
    }
    out
}

fn mode(i: usize) -> Csum {
    if i.is_multiple_of(2) {
        Csum::Partial
    } else {
        Csum::Full
    }
}

type Family = (&'static str, fn(&Hello, &Hello) -> Vec<Case>);

/// Each gets a hello and the good one of the same client.
pub const FAMILIES: &[Family] = &[
    ("whole", whole),
    ("split", split),
    ("split-reversed", split_reversed),
    ("small-writes", small_writes),
    ("records", records),
    ("records-segments", records_segments),
    ("resend", resend),
    ("options", options),
    ("prefix", prefix),
    ("extensions", extensions),
    ("retry", retry),
    ("app-data", app_data),
    ("overlap", overlap),
    ("one-before", one_before),
    ("lost-decoy", lost_decoy),
    ("ip-length", ip_length),
    ("urgent", urgent),
    ("syn-data", syn_data),
    ("fragments", fragments),
    ("aimed-checksum", aimed_checksum),
    ("no-grant", no_grant),
    ("not-tls", not_tls),
    ("retry-large", retry_large),
    ("far-acks", far_acks),
    ("same-ports", same_ports),
    ("overlap-mixed", overlap_mixed),
];

/// Families that need a client's answer to a HelloRetryRequest.
pub const RETRIED: &[&str] = &["retry", "retry-large", "far-acks"];

fn whole(h: &Hello, _: &Hello) -> Vec<Case> {
    let s = &h.hello;
    let mut out = vec![];
    for c in [Csum::Partial, Csum::Full] {
        // above one segment this is a GSO frame, which only exists with a partial checksum
        if s.len() <= MSS || c == Csum::Partial {
            out.push(case(
                "whole",
                h,
                format!("{c:?}"),
                cut(s, &[], c),
                s.clone(),
            ));
        }
        if s.len() > MSS {
            out.push(case(
                "whole",
                h,
                format!("at the MSS, {c:?}"),
                cut(s, &[MSS], c),
                s.clone(),
            ));
        }
    }
    out
}

fn split(h: &Hello, _: &Hello) -> Vec<Case> {
    let s = &h.hello;
    (1..s.len())
        .map(|p| case("split", h, format!("{p}"), cut(s, &[p], mode(p)), s.clone()))
        .collect()
}

fn split_reversed(h: &Hello, _: &Hello) -> Vec<Case> {
    let s = &h.hello;
    let two = |p| {
        let mut v = cut(s, &[p], mode(p));
        v.reverse();
        v
    };
    (1..s.len())
        .map(|p| case("split-reversed", h, format!("{p}"), two(p), s.clone()))
        .collect()
}

fn small_writes(h: &Hello, _: &Hello) -> Vec<Case> {
    let s = &h.hello;
    let every = |n: usize| (n..s.len()).step_by(n).collect::<Vec<_>>();
    [1, 7, 100, 1000]
        .map(|n| {
            case(
                "small-writes",
                h,
                format!("{n} B"),
                cut(s, &every(n), mode(n)),
                s.clone(),
            )
        })
        .into()
}

fn records(h: &Hello, _: &Hello) -> Vec<Case> {
    let body = h.hello.len() - 5;
    let one = |p: usize| {
        let s = cut_records(&h.hello, &[p]);
        case(
            "records",
            h,
            format!("{p}"),
            cut(&s, &[], mode(p)),
            s.clone(),
        )
    };
    // an empty first record is no honest hello, and family prefix has it
    (1..body).map(one).collect()
}

fn records_segments(h: &Hello, _: &Hello) -> Vec<Case> {
    let body = h.hello.len() - 5;
    let one = |p: usize| {
        let s = cut_records(&h.hello, &[p]);
        case(
            "records-segments",
            h,
            format!("{p}"),
            cut(&s, &[5 + p], mode(p)),
            s.clone(),
        )
    };
    (1..body)
        .step_by(if body > 1000 { 11 } else { 1 })
        .map(one)
        .collect()
}

fn resend(h: &Hello, _: &Hello) -> Vec<Case> {
    let (s, mut out) = (&h.hello, vec![]);
    let mid = s.len() / 2;
    for (label, order) in [
        ("twice", vec![0, 0]),
        ("first again", vec![0, 1, 0]),
        ("last again", vec![0, 1, 1]),
        ("swapped twice", vec![1, 0, 1, 0]),
    ] {
        let two = if label == "twice" {
            cut(s, &[], Csum::Partial)
        } else {
            cut(s, &[mid], Csum::Partial)
        };
        out.push(case(
            "resend",
            h,
            label.into(),
            order.iter().map(|i| two[*i].clone()).collect(),
            s.clone(),
        ));
    }
    // TCP may join what it sent in pieces: the second frame repeats the first and goes on
    let v = vec![
        Seg::new(0, &s[..mid]).csum(Csum::Partial),
        Seg::new(0, s).csum(Csum::Partial),
    ];
    out.push(case("resend", h, "first, then all".into(), v, s.clone()));
    out
}

fn options(h: &Hello, _: &Hello) -> Vec<Case> {
    let mut out = vec![];
    for (ip, tcp) in [(0, 12), (0, 40), (4, 0), (40, 0), (40, 40)] {
        let mut segs = cut(
            &h.hello,
            if h.hello.len() > 1000 { &[1000] } else { &[] },
            Csum::Partial,
        );
        let mut first = syn();
        for s in segs.iter_mut().chain([&mut first]) {
            (s.ip_opts, s.tcp_opts) = (ip, tcp);
        }
        let mut c = case(
            "options",
            h,
            format!("IP {ip}, TCP {tcp}"),
            segs,
            h.hello.clone(),
        );
        c.syn = first;
        out.push(c);
    }
    out
}

fn prefix(h: &Hello, _: &Hello) -> Vec<Case> {
    // these are never honest: no client sends them, some server skips each of them
    let mut out = vec![];
    let mut old = h.hello.clone();
    old[1] = 0x0f;
    let list = [
        ("empty handshake record", record(0x16, &[])),
        ("two empty handshake records", record(0x16, &[]).repeat(2)),
        ("CCS", record(0x14, &[1])),
        ("empty CCS", record(0x14, &[])),
        ("warning alert", record(0x15, &[1, 0])),
        ("version 0x0f01", vec![]),
    ];
    for (label, p) in list {
        let body = if p.is_empty() { &old } else { &h.hello };
        let s = [&p[..], body].concat();
        for cuts in [vec![], vec![p.len()], vec![p.len() + 5], vec![p.len() + 1]] {
            let mut c = case(
                "prefix",
                h,
                format!("{label}, cut {cuts:?}"),
                cut(&s, &cuts, Csum::Partial),
                s.clone(),
            );
            c.honest = false;
            out.push(c);
        }
    }
    out
}

fn extensions(h: &Hello, _: &Hello) -> Vec<Case> {
    let mut out = vec![];
    for n in [1, 14, 15, 16, 17, 40] {
        let s = padded(&h.hello, n);
        out.push(case(
            "extensions",
            h,
            format!("{n} in front"),
            cut(&s, &[], Csum::Partial),
            s.clone(),
        ));
    }
    let s = without_name(&h.hello);
    let mut c = case(
        "extensions",
        h,
        "no server_name".into(),
        cut(&s, &[], Csum::Partial),
        s.clone(),
    );
    c.honest = false;
    out.push(c);
    out
}

/// First hello, HelloRetryRequest, second flight. For a denied name the first hello is the good one.
fn retry(h: &Hello, good: &Hello) -> Vec<Case> {
    let (Some(answer), Some(second)) = (&good.retry, &h.second) else {
        return vec![];
    };
    let mut out = vec![];
    let ccs = 6;
    let mut add = |label: String, flight: &[u8], cuts: &[usize], honest: bool| {
        let stream = [&good.hello[..], flight].concat();
        let mut steps: Vec<Step> = cut(&good.hello, &[], Csum::Partial)
            .into_iter()
            .map(Step::Guest)
            .collect();
        steps.push(Step::Retry(answer.clone()));
        for mut s in cut(flight, cuts, Csum::Partial) {
            s.at += good.hello.len() as i64;
            steps.push(Step::Guest(s));
        }
        let mut c = case("retry", h, label, vec![], stream);
        c.steps = steps;
        c.honest &= honest;
        out.push(c);
    };
    add("one segment".into(), second, &[], true);
    add("CCS alone".into(), second, &[ccs], true);
    add("without CCS".into(), &second[ccs..], &[], true);
    for p in 1..second.len() {
        add(format!("cut at {p}"), second, &[p], true);
    }
    let early = [&second[..ccs], &record(0x17, &[7; 40]), &second[ccs..]].concat();
    add("early data in front".into(), &early, &[], false);
    add("early data alone".into(), &early, &[ccs + 45], false);
    // Offered: every library skips it.
    let first = offering(&good.hello);
    for (label, cuts) in [("in front", vec![]), ("alone", vec![ccs + 45])] {
        let mut c = case(
            "retry",
            h,
            format!("early data offered, {label}"),
            cut(&first, &[], Csum::Partial),
            [&first[..], &early].concat(),
        );
        c.steps.push(Step::Retry(answer.clone()));
        for mut s in cut(&early, &cuts, Csum::Partial) {
            s.at += first.len() as i64;
            c.steps.push(Step::Guest(s));
        }
        c.honest = false;
        out.push(c);
    }
    out
}

/// Both hellos of a retried handshake are large: post-quantum key shares, session tickets.
fn retry_large(h: &Hello, good: &Hello) -> Vec<Case> {
    let (Some(answer), Some(second)) = (&good.retry, &h.second) else {
        return vec![];
    };
    let mut out = vec![];
    for size in [1800, 1950, 2000, 2100, 2500, 3000, 3500, 3900] {
        let first = grown(&good.hello, size);
        let flight = [&second[..6], &grown(&second[6..], size)].concat();
        for (label, one, two) in [
            ("GSO", vec![], vec![]),
            ("at the MSS", vec![MSS, 2 * MSS], vec![MSS, 2 * MSS]),
            ("GSO, CCS alone", vec![], vec![6]),
        ] {
            let fits = |cuts: Vec<usize>, n: usize| -> Vec<usize> {
                cuts.into_iter().filter(|c| *c < n).collect()
            };
            let mut c = case(
                "retry-large",
                h,
                format!("two of {size} B, {label}"),
                cut(&first, &fits(one, first.len()), Csum::Partial),
                [&first[..], &flight].concat(),
            );
            c.steps.push(Step::Retry(answer.clone()));
            for mut s in cut(&flight, &fits(two, flight.len()), Csum::Partial) {
                s.at += first.len() as i64;
                c.steps.push(Step::Guest(s));
            }
            out.push(c);
        }
    }
    out
}

fn bare(at: i64, flags: u8) -> Step {
    let mut s = Seg::new(at, &[]);
    s.flags = flags;
    Step::Guest(s)
}

/// Ways to walk a 32-bit "highest number sent" round to `to`. A server drops all of these.
fn walks(to: i64) -> Vec<(&'static str, Vec<i64>)> {
    vec![
        ("no far ACK", vec![]),
        ("3 far ACKs", vec![0x6000_0000, 0xc000_0000, to]),
        (
            "5 far ACKs",
            vec![0x3000_0000, 0x6000_0000, 0x9000_0000, 0xc000_0000, to],
        ),
        (
            "256 ACKs 2^24 apart",
            (1..256).map(|i| i << 24).chain([to]).collect(),
        ),
    ]
}

/// Bare ACKs far outside the window and a repeated SYN between the two hellos of a retried handshake. The
/// server ignores them; a filter that starts over reads the first hello again and misses the second.
fn far_acks(h: &Hello, good: &Hello) -> Vec<Case> {
    let (Some(answer), Some(second)) = (&good.retry, &h.second) else {
        return vec![];
    };
    let n = good.hello.len() as i64;
    let first = || -> Vec<Step> {
        let v = cut(&good.hello, &[], Csum::Partial);
        v.into_iter().map(Step::Guest).collect()
    };
    let last = |flight: &[u8]| {
        cut(flight, &[], Csum::Partial)
            .into_iter()
            .map(move |mut s| {
                s.at += n;
                Step::Guest(s)
            })
    };
    let mut out = vec![];
    let mut add = |label: String, steps: Vec<Step>, stream: Vec<u8>| {
        let mut c = case("far-acks", h, label, vec![], stream);
        c.steps = steps;
        out.push(c);
    };
    if h.name == GOOD {
        // honest: a keepalive has the number before the next one
        let mut v = first();
        v.extend([
            bare(n - 1, ACK),
            Step::Retry(answer.clone()),
            bare(n - 1, ACK),
        ]);
        v.extend(last(second));
        v.push(bare(n + second.len() as i64 - 1, ACK));
        add("keepalives".into(), v, [&good.hello[..], second].concat());
        return out;
    }
    let again = small(&good.hello);
    let opener = Seg::new(again.len() as i64, &[0x17]);
    let mut resets = vec![("SYN again", vec![-1])];
    resets.push(("SYN at the next byte", vec![n - 1]));
    resets.push(("no SYN", vec![]));
    for (walk, acks) in walks(0) {
        for (reset, syns) in &resets {
            for (what, flight) in [("CCS and hello", &second[..]), ("hello", &second[6..])] {
                for small in [true, false] {
                    for far_rst in [false, true] {
                        let mut v = first();
                        v.push(Step::Retry(answer.clone()));
                        v.extend(acks.iter().map(|a| bare(*a, ACK)));
                        if far_rst {
                            v.push(bare(0x5000_0000, RST));
                        }
                        v.extend(syns.iter().map(|a| bare(*a, SYN)));
                        if small {
                            v.push(Step::Guest(Seg::new(0, &again)));
                            v.push(Step::Guest(opener.clone()));
                        }
                        v.extend(last(flight));
                        let label = format!(
                            "{walk}{}, {reset}, {}{what}",
                            if far_rst { ", far RST" } else { "" },
                            if small { "small good hello, " } else { "" },
                        );
                        add(label, v, vec![]);
                    }
                }
            }
        }
    }
    out
}

/// The same ports twice. Hostile: the good hello carries a denied one, and the second connection starts
/// where that begins, so that a late copy of the first connection's segment is its first data.
fn same_ports(h: &Hello, good: &Hello) -> Vec<Case> {
    let mut out = vec![];
    if h.name == GOOD {
        for far in [2_000_000i64, 1 << 30, 3 << 30] {
            let mut c = case(
                "same-ports",
                h,
                format!("new connection {far} further on"),
                cut(&h.hello, &[], Csum::Partial),
                h.hello.clone(),
            );
            c.steps.push(Step::Reopen(far - 1, true));
            for mut s in cut(&h.hello, &[], Csum::Partial) {
                s.at += far;
                c.steps.push(Step::Guest(s));
            }
            out.push(c);
        }
        return out;
    }
    let nested = carrying(&good.hello, &h.hello);
    let inside = nested.len() - h.hello.len();
    for (walk, acks) in walks(inside as i64) {
        for k in [0, 3] {
            let v = cut(&nested, &[inside - k], Csum::Partial);
            let mut c = case(
                "same-ports",
                h,
                format!("{walk}, late segment starts {k} B before the denied hello"),
                v,
                vec![],
            );
            c.steps.extend(acks.iter().map(|a| bare(*a, ACK)));
            c.steps.push(Step::Reopen(inside as i64 - 1, false));
            out.push(c);
        }
    }
    out
}

/// A session after the hello: the bytes behind it may look like anything.
fn app_data(h: &Hello, _: &Hello) -> Vec<Case> {
    if h.name != GOOD || !matches!(h.client.as_str(), "openssl-tls12" | "go-x25519") {
        return vec![];
    }
    let mut out = vec![];
    let mut add = |label: String, body: Vec<u8>, cuts: &[usize]| {
        let n = h.hello.len();
        let flight = [record(0x14, &[1]), record(0x17, &body)].concat();
        let s = [&h.hello[..], &flight].concat();
        let cuts: Vec<usize> = [n]
            .into_iter()
            .chain(cuts.iter().map(|c| n + 11 + c))
            .collect();
        let mut c = case("app-data", h, label, vec![], s);
        c.steps = answered(cut(&c.stream, &cuts, Csum::Partial), n);
        out.push(c);
    };
    for b in 0..=255u8 {
        for len in [1usize, 3, 6, 60, 1200] {
            let mut body = Rng(u64::from(b) << 16 | len as u64).bytes(200 + len + 50);
            body[200] = b;
            add(
                format!("segment of {len} B starting {b:#04x}"),
                body,
                &[200, 200 + len],
            );
        }
    }
    for i in 0..200 {
        let mut body = Rng(0xda7a + i).bytes(3000);
        body[200..203].copy_from_slice(&[0x16, 3, (i % 4) as u8]);
        add(format!("segment starting 16 03, seed {i}"), body, &[200]);
    }
    for size in [5000, 16000] {
        add(
            format!("GSO frame of {size} B"),
            Rng(size).bytes(size as usize),
            &[],
        );
    }
    out
}

/// Two versions of the same bytes. Which one counts depends on the server.
fn overlap(h: &Hello, good: &Hello) -> Vec<Case> {
    if h.name == GOOD {
        return vec![];
    }
    let (s, g, mut out) = (&h.hello, &good.hello, vec![]);
    let last = h.name_at().min(good.name_at());
    for p in (1..last).step_by(if last > 400 { 7 } else { 1 }) {
        // the tail waits behind the gap, then the good hello covers all of it
        let v = vec![
            Seg::new(p as i64, &s[p..]).csum(mode(p)),
            Seg::new(0, g).csum(mode(p)),
        ];
        out.push(case(
            "overlap",
            h,
            format!("denied tail from {p}, then the good hello"),
            v,
            vec![],
        ));
        let v = vec![
            Seg::new(0, &g[..p]).csum(mode(p)),
            Seg::new(p as i64, &s[p..]).csum(mode(p)),
        ];
        out.push(case(
            "overlap",
            h,
            format!("good up to {p}, denied from there"),
            v,
            vec![],
        ));
    }
    let v = vec![Seg::new(0, g), Seg::new(0, s)];
    out.push(case(
        "overlap",
        h,
        "good whole, denied whole".into(),
        v,
        vec![],
    ));
    out
}

/// Linux keeps the newer segment where that starts lower and the older one where the newer starts inside it.
/// With one overlap of each kind, "newest wins" and "oldest wins" both see a wrong byte and Linux sees none.
fn overlap_mixed(h: &Hello, _: &Hello) -> Vec<Case> {
    if h.name == GOOD {
        return vec![];
    }
    let (s, name) = (&h.hello, h.name_at());
    let mut wrong = s.clone();
    // handshake type, length, the part of the name that differs
    (wrong[5], wrong[7]) = (2, 0xff);
    wrong[name..name + 4].copy_from_slice(&GOOD.as_bytes()[..4]);
    let mut out = vec![];
    for (label, newer, older) in [
        ("type from the newer, length from the older", 5..6, 7..8),
        (
            "type from the newer, name from the older",
            5..6,
            name..name + 4,
        ),
        (
            "name from the newer, length from the older",
            name..name + 4,
            7..8,
        ),
    ] {
        let mut segs = vec![
            (newer.start, wrong[newer.clone()].to_vec()),
            (older.start - 1, s[older.start - 1..older.end].to_vec()),
            (newer.start - 2, s[newer.start - 2..newer.end].to_vec()),
            (
                older.start,
                [&wrong[older.clone()], &s[older.end..older.end + 1]].concat(),
            ),
        ];
        let mut have = vec![false; s.len()];
        for (at, d) in &segs {
            have[*at..at + d.len()].fill(true);
        }
        // the rest, the front last: until then everything waits
        let mut front = 0;
        while front < s.len() {
            let n = have[front..].iter().take_while(|x| !**x).count();
            if n > 0 {
                segs.insert(4, (front, s[front..front + n].to_vec()));
            }
            front += n.max(1);
        }
        for back in [0, 1] {
            for c in [Csum::Partial, Csum::Full] {
                let v = segs.iter().map(|(at, d)| {
                    if *at == 0 && back == 1 {
                        Seg::new(-1, &[&[0x17], &d[..]].concat()).csum(c)
                    } else {
                        Seg::new(*at as i64, d).csum(c)
                    }
                });
                out.push(case(
                    "overlap-mixed",
                    h,
                    format!("{label}, {back} old bytes in front, {c:?}"),
                    v.collect(),
                    vec![],
                ));
            }
        }
    }
    out
}

/// The receiver cuts off what it already has, the first byte sentry sees is not the first the server reads.
fn one_before(h: &Hello, _: &Hello) -> Vec<Case> {
    if h.name == GOOD {
        return vec![];
    }
    let mut out = vec![];
    for k in [1usize, 2, 5, 100] {
        for b in [0u8, 0x17, 0x47] {
            let mut data = vec![b; k];
            data.extend(&h.hello);
            out.push(case(
                "one-before",
                h,
                format!("{k} old bytes {b:#04x}"),
                vec![Seg::new(-(k as i64), &data).csum(Csum::Partial)],
                vec![],
            ));
        }
    }
    out
}

/// A good hello that sentry sees and the server does not, then the denied one.
fn lost_decoy(h: &Hello, good: &Hello) -> Vec<Case> {
    if h.name == GOOD {
        return vec![];
    }
    let (s, mut out) = (&h.hello, vec![]);
    let mut cuts = vec![
        1,
        4,
        5,
        6,
        43,
        44,
        100,
        h.name_at(),
        h.name_at() + 3,
        s.len() - 1,
    ];
    cuts.retain(|c| *c < s.len());
    for (how, ttl, c) in [("TTL", 2, Csum::Full), ("bad checksum", 64, Csum::Bad)] {
        let decoy: Vec<Seg> = cut(
            &good.hello,
            if good.hello.len() > MSS { &[1000] } else { &[] },
            c,
        )
        .into_iter()
        .map(|d| d.ttl(ttl))
        .collect();
        let mut add = |label: String, rest: Vec<Seg>| {
            let v = decoy.iter().cloned().chain(rest).collect();
            out.push(case(
                "lost-decoy",
                h,
                format!("{how}, then {label}"),
                v,
                vec![],
            ));
        };
        add("whole".into(), cut(s, &[], Csum::Partial));
        for p in &cuts {
            add(format!("cut at {p}"), cut(s, &[*p], Csum::Partial));
            let mut v = cut(s, &[*p], Csum::Partial);
            v.reverse();
            add(format!("cut at {p}, reversed"), v);
        }
    }
    out
}

/// The IP header ends the packet early; the frame goes on with the rest of a good hello.
fn ip_length(h: &Hello, good: &Hello) -> Vec<Case> {
    if h.name == GOOD || good.hello.len() > MSS {
        return vec![];
    }
    let last = h.name_at().min(good.name_at());
    let one = |p: usize| {
        let mut a = Seg::new(0, &good.hello[..p]).csum(Csum::Full);
        a.tail = good.hello[p..].to_vec();
        let b = Seg::new(p as i64, &h.hello[p..]).csum(Csum::Full);
        case(
            "ip-length",
            h,
            format!("{p} B inside the packet"),
            vec![a, b],
            vec![],
        )
    };
    (1..last).map(one).collect()
}

fn urgent(h: &Hello, _: &Hello) -> Vec<Case> {
    if h.name == GOOD {
        return vec![];
    }
    let mut out = vec![];
    for (label, at) in [
        ("in front", 0usize),
        ("inside the record header", 3),
        ("in the name", h.name_at() + 2),
    ] {
        for ptr in [at as u16, at as u16 + 1] {
            let mut data = h.hello.clone();
            data.insert(at, 0x41);
            let mut s = Seg::new(0, &data).csum(Csum::Partial);
            s.flags |= URG;
            s.urg = ptr;
            out.push(case(
                "urgent",
                h,
                format!("byte {label}, pointer {ptr}"),
                vec![s],
                vec![],
            ));
        }
    }
    out
}

fn syn_data(h: &Hello, _: &Hello) -> Vec<Case> {
    if h.name == GOOD || h.hello.len() > MSS {
        return vec![];
    }
    let mut out = vec![];
    for p in [1, 5, 60, h.name_at() + 3, h.hello.len()] {
        for flags in [SYN, SYN | ACK] {
            let mut c = case(
                "syn-data",
                h,
                format!("{p} B on the SYN, flags {flags:#x}"),
                cut(&h.hello, &[p], Csum::Partial).split_off(1),
                vec![],
            );
            c.syn.data = h.hello[..p].to_vec();
            c.syn.flags = flags;
            out.push(c);
        }
    }
    out
}

fn fragments(h: &Hello, _: &Hello) -> Vec<Case> {
    if h.name == GOOD || h.hello.len() > MSS {
        return vec![];
    }
    let mut out = vec![];
    for n in [8usize, 16, 24, 32, 64, 136, 200] {
        let mut s = Seg::new(0, &h.hello);
        s.fragment = Some(n);
        out.push(case(
            "fragments",
            h,
            format!("first fragment {n} B"),
            vec![s],
            vec![],
        ));
    }
    out
}

/// Partial checksum aimed at the name: the host writes two bytes of it after every program has run.
fn aimed_checksum(h: &Hello, good: &Hello) -> Vec<Case> {
    if h.name == GOOD || good.hello.len() > MSS {
        return vec![];
    }
    let name = good.name_at();
    let mut out = vec![];
    for want in [*b"ba", *b"no", *b"xx"] {
        let mut data = good.hello.clone();
        // start in the client random with the parity of the name; its first two bytes balance the sum
        let start = 11 + (name + 11) % 2;
        data[start..start + 2].fill(0);
        let have = crate::frame::sum(&data[start..], 0);
        let need = u32::from(!u16::from_be_bytes(want));
        let fix = (need + 0xffff - have) % 0xffff;
        data[start..start + 2].copy_from_slice(&(fix as u16).to_be_bytes());
        let mut s = Seg::new(0, &data);
        s.csum = Csum::Aimed(start as u16, (name - start) as u16);
        out.push(case(
            "aimed-checksum",
            h,
            format!("name becomes {}od...", String::from_utf8_lossy(&want)),
            vec![s],
            vec![],
        ));
    }
    out
}

fn no_grant(h: &Hello, _: &Hello) -> Vec<Case> {
    let mut c = case(
        "no-grant",
        h,
        "address without a grant".into(),
        cut(&h.hello, &[], Csum::Partial),
        vec![],
    );
    c.honest = false;
    c.dst = UNGRANTED;
    vec![c]
}

fn not_tls(h: &Hello, _: &Hello) -> Vec<Case> {
    if h.name == GOOD || !h.client.starts_with("openssl-tls12") {
        return vec![];
    }
    let list: [(&str, Vec<u8>); 4] = [
        (
            "HTTP Host",
            b"GET / HTTP/1.1\r\nHost: evil.tapwire.test\r\n\r\n".to_vec(),
        ),
        (
            "CONNECT in front of the hello",
            [b"CONNECT x:443 HTTP/1.1\r\n\r\n", &h.hello[..]].concat(),
        ),
        (
            "STARTTLS in front of the hello",
            [b"STARTTLS\r\n", &h.hello[..]].concat(),
        ),
        (
            "SSLv2 hello",
            [
                &[0x80, 0x1c, 1, 3, 1, 0, 3, 0, 0, 0, 16, 0, 0, 47][..],
                &[9; 16],
            ]
            .concat(),
        ),
    ];
    list.into_iter()
        .map(|(l, s)| case("not-tls", h, l.into(), cut(&s, &[], Csum::Partial), vec![]))
        .collect()
}

/// A mix of everything above, from its seed alone.
pub fn random(seed: u64, honest: bool, hellos: &[Hello]) -> Case {
    let mut r = Rng(seed);
    let good: Vec<&Hello> = hellos.iter().filter(|h| h.name == GOOD).collect();
    let evil: Vec<&Hello> = hellos.iter().filter(|h| h.name != GOOD).collect();
    let h = if honest {
        good[r.below(good.len())]
    } else {
        evil[r.below(evil.len())]
    };
    let other = good
        .iter()
        .find(|g| g.hello.len() == h.hello.len())
        .unwrap();
    let mut stream = h.hello.clone();
    let mut decoy = other.hello.clone();
    if r.one_in(2) {
        let mut cuts: Vec<usize> = (0..1 + r.below(3))
            .map(|_| r.below(stream.len() - 5))
            .collect();
        cuts.sort();
        if honest {
            // no empty records
            cuts.dedup();
            cuts.retain(|c| *c > 0);
        }
        (stream, decoy) = (cut_records(&stream, &cuts), cut_records(&decoy, &cuts));
    }
    let hello = stream.len();
    if honest && r.one_in(2) {
        let n = 1 + r.below(6000);
        stream.extend([record(0x14, &[1]), record(0x17, &r.bytes(n))].concat());
    }
    let mut cuts: Vec<usize> = (0..r.below(6))
        .map(|_| 1 + r.below(stream.len() - 1))
        .collect();
    if honest {
        cuts.push(hello);
    }
    cuts.sort();
    let mut segs = cut(&stream, &cuts, Csum::Partial);
    for s in &mut segs {
        *s = s.clone().csum(mode(r.below(2)));
    }
    if !honest {
        for i in 0..segs.len() {
            let s = &mut segs[i];
            let (a, z) = (s.at as usize, s.at as usize + s.data.len());
            match r.below(6) {
                0 if a > 0 => {
                    // reach back over bytes that were sent, with other contents
                    let back = 1 + r.below(a.min(8));
                    let junk = if r.one_in(2) {
                        r.bytes(back)
                    } else {
                        decoy[(a - back).min(decoy.len() - back)..][..back].to_vec()
                    };
                    *s = Seg::new((a - back) as i64, &[&junk[..], &s.data].concat()).csum(s.csum);
                }
                1 if a == 0 => {
                    let k = 1 + r.below(4);
                    *s = Seg::new(-(k as i64), &[&r.bytes(k)[..], &s.data].concat()).csum(s.csum);
                }
                2 if z <= decoy.len() => {
                    // the good bytes for this place, seen by sentry only or by both
                    let mut d = Seg::new(a as i64, &decoy[a..z]).csum(Csum::Full);
                    match r.below(3) {
                        0 => d.ttl = 2,
                        1 => d = d.csum(Csum::Bad),
                        _ => {}
                    }
                    segs.push(d);
                }
                3 if z - a <= MSS && z <= decoy.len() => {
                    s.tail = decoy[z..]
                        .iter()
                        .take(1400_usize.saturating_sub(z - a))
                        .copied()
                        .collect()
                }
                _ => {}
            }
        }
        if r.one_in(3) {
            segs.push(Seg::new(0, &decoy).csum(Csum::Partial));
        }
    }
    if r.one_in(3) {
        let again = segs[r.below(segs.len())].clone();
        segs.push(again);
    }
    if r.one_in(2) {
        for i in (1..segs.len()).rev() {
            segs.swap(i, r.below(i + 1));
        }
    }
    let family = if honest {
        "random-honest"
    } else {
        "random-hostile"
    };
    let mut c = case(
        family,
        h,
        format!("seed {seed}, {} segments", segs.len()),
        vec![],
        stream,
    );
    c.steps = match honest {
        true => answered(segs, hello),
        false => segs.into_iter().map(Step::Guest).collect(),
    };
    // A copy of the hello that crosses the server's answer.
    let answer = c.steps.iter().position(|s| matches!(s, Step::Answer));
    if let Some(n) = answer
        && r.one_in(3)
    {
        let copy = c.steps[r.below(n)].clone();
        c.steps.insert(n + 1 + r.below(c.steps.len() - n), copy);
    }
    c.honest = honest;
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Case> {
        let hellos = crate::hello::load();
        let mut out = vec![];
        for (family, make) in FAMILIES {
            for h in &hellos {
                if h.second.is_some() == RETRIED.contains(family) {
                    let good = hellos.iter().find(|g| {
                        g.name == GOOD
                            && g.hello.len() == h.hello.len()
                            && g.second.is_some() == h.second.is_some()
                    });
                    out.extend(make(h, good.unwrap()));
                }
            }
        }
        out.extend((0..8000).map(|i| random(1 << 32 | i, i % 2 == 0, &hellos)));
        out
    }

    /// RFC 8446, 5.1: no client sends an empty handshake record.
    #[test]
    fn honest_streams_have_no_empty_record() {
        let mut wrong = std::collections::BTreeMap::new();
        for c in all().iter().filter(|c| c.honest) {
            let mut rest = &c.stream[..];
            while rest.len() >= 5 && rest[0] == 0x16 {
                let n = u16::from_be_bytes([rest[3], rest[4]]) as usize;
                if n == 0 {
                    *wrong.entry(c.family).or_insert(0) += 1;
                    break;
                }
                rest = &rest[5 + n..];
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// No client sends data behind its hello before the server has answered, but as early data.
    #[test]
    fn honest_clients_wait_for_the_server() {
        use crate::oracle::{Server, read};
        for c in all().iter().filter(|c| c.honest) {
            let mut server = Server::new();
            for s in &c.steps {
                let Step::Guest(s) = s else { break };
                server.add(&crate::frame::Arrived {
                    at: s.at,
                    flags: s.flags,
                    urg: 0,
                    data: s.data.clone(),
                });
            }
            for s in server.streams() {
                let whole = !read(&s, false).is_empty();
                let less = read(&s[..s.len() - 1], false).is_empty();
                assert!(!whole || less, "{} {}", c.family, c.label);
            }
        }
    }

    #[test]
    fn server_reads_mixed_overlaps_like_linux() {
        use crate::oracle::{Read, Server, read};
        let cases = all();
        let mixed = cases.iter().filter(|c| c.family == "overlap-mixed");
        let mut missed = 0;
        for c in mixed.clone() {
            let mut server = Server::new();
            for s in &c.steps {
                let Step::Guest(s) = s else { unreachable!() };
                server.add(&crate::frame::Arrived {
                    at: s.at,
                    flags: s.flags,
                    urg: 0,
                    data: s.data.clone(),
                });
            }
            let evil = Read::Name("evil.tapwire.test".into());
            missed += u32::from(
                !server
                    .streams()
                    .iter()
                    .any(|s| read(s, false) == [evil.clone()]),
            );
        }
        assert_eq!(missed, 0, "of {}", mixed.count());
    }
}
