//! The gate against recorded clients, a parser written by others, and random senders.

use std::collections::HashMap;

use sentry_common::hello::*;
use sentry_common::siphash_2_4_lower;
use sentry_model::recorded::{Dice, Event, recorded};
use sentry_model::search::server_hello;
use sentry_model::tls::{self, ext, hello, hello_of, message, record, sni};
use sentry_model::{Buffers, KEY, front, guest};

const ALL: u32 = rule::ALL;

struct Flow {
    gate: Gate,
    peer: Peer,
    b: Buffers,
    grant: u64,
    base: u32,
    server: u32,
}

impl Flow {
    /// A flow whose handshake is done; its first payload byte has number `base`.
    fn new(grant: &str, base: u32) -> Self {
        let mut f = Self {
            gate: Gate::default(),
            peer: Peer::default(),
            b: Buffers::new(),
            grant: siphash_2_4_lower(KEY, grant.as_bytes()),
            base,
            server: 5001,
        };
        let syn = Segment {
            seq: base.wrapping_sub(1),
            flags: tcp::SYN,
            ..Segment::default()
        };
        assert!(f.send(&syn, &[]).is_ok());
        let reply = Segment {
            seq: 5000,
            ack: base,
            flags: tcp::SYN | tcp::ACK,
            ..Segment::default()
        };
        answer(&mut f.peer, &f.gate, &reply, 0);
        f
    }
    fn send(&mut self, s: &Segment, payload: &[u8]) -> Result<Vec<u8>, u8> {
        let grant = self.grant;
        guest::<ALL>(&mut self.gate, &self.peer, &mut self.b, s, payload, &|h| {
            h == grant
        })
    }
    fn data(&mut self, at: usize, payload: &[u8]) -> Result<Vec<u8>, u8> {
        let s = Segment {
            seq: self.base.wrapping_add(at as u32),
            ack: self.peer.top,
            len: payload.len() as u32,
            flags: tcp::ACK,
            ..Segment::default()
        };
        self.send(&s, payload)
    }
    fn answer(&mut self, len: usize, byte: u8, acked: usize) {
        self.says(len, &[byte], acked);
    }
    /// `len` bytes from the server, of which the host reads `head`.
    fn says(&mut self, len: usize, head: &[u8], acked: usize) {
        let s = Segment {
            seq: self.server,
            ack: self.base.wrapping_add(acked as u32),
            len: len as u32,
            flags: tcp::ACK,
            ..Segment::default()
        };
        answer(&mut self.peer, &self.gate, &s, front(head));
        self.server = self.server.wrapping_add(len as u32);
    }
}

fn first_hello(events: &[Event]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in events {
        let Event::Client(b) = e else { break };
        out.extend(b);
    }
    out
}

/// The name rustls reads; `Err` if it refuses the hello, `Ok(None)` if it wants more.
fn rustls_name(stream: &[u8]) -> Result<Option<String>, ()> {
    let mut a = rustls::server::Acceptor::default();
    let mut rest = stream;
    while !rest.is_empty() {
        a.read_tls(&mut rest).map_err(|_| ())?;
        match a.accept() {
            Ok(Some(h)) => {
                return Ok(h
                    .client_hello()
                    .server_name()
                    .map(str::to_owned)
                    .or(Some(String::new())));
            }
            Ok(None) => {}
            Err(_) => return Err(()),
        }
    }
    Ok(None)
}

/// Replays a recording with each of the client's writes cut into pieces of `size(..)`
/// bytes; `lossy` loses some on the way in and resends them joined to what follows.
/// `read`: the host gets to read the server's first message, not only one byte of it.
fn replay(
    name: &str,
    events: &[Event],
    size: &mut dyn FnMut() -> usize,
    lossy: Option<&mut Dice>,
    read: bool,
) -> Result<Flow, String> {
    let mut f = Flow::new(name, u32::MAX - 100);
    let mut sent = 0;
    let mut dice = lossy;
    for e in events {
        match e {
            Event::Server(n, b) => f.says(*n, if read { b } else { &b[..1] }, sent),
            Event::Client(bytes) => {
                let mut from = 0;
                while from < bytes.len() {
                    let to = (from + size().max(1)).min(bytes.len());
                    let mut start = from;
                    if let Some(d) = dice.as_deref_mut() {
                        match d.below(4) {
                            // Lost before the gate: the next one is out of order, then all is sent again.
                            0 if to < bytes.len() => {
                                let r = f.data(sent + to, &bytes[to..to + 1]);
                                if f.gate.phase < phase::OPEN && r.is_ok() {
                                    return Err("a gap passed".into());
                                }
                            }
                            // Lost after it: sent again from an earlier byte.
                            1 => start = d.below(from + 1),
                            _ => {}
                        }
                    }
                    let got = f.data(sent + start, &bytes[start..to]);
                    if got.as_deref() != Ok(&bytes[start..to]) {
                        return Err(format!(
                            "bytes {}..{} of the stream: {got:?}",
                            sent + start,
                            sent + to
                        ));
                    }
                    from = to;
                }
                sent += bytes.len();
            }
        }
    }
    f.answer(0, 0, sent);
    f.data(sent, &[]).map_err(|w| format!("last ACK: {w}"))?;
    Ok(f)
}

#[test]
fn recorded_clients_pass_in_any_cut() {
    let mut dice = Dice(1);
    let (mut two, mut free) = (0, 0);
    let all = recorded();
    for (case, name, events) in &all {
        for n in [1, 7, 100, 1000, 1460, 65536] {
            replay(name, events, &mut || n, None, false)
                .unwrap_or_else(|e| panic!("{case}, {n}, answer not read: {e}"));
            let f = replay(name, events, &mut || n, None, true)
                .unwrap_or_else(|e| panic!("{case}, {n}: {e}"));
            let answered = events
                .iter()
                .filter(|e| matches!(e, Event::Client(_)))
                .count()
                > 1;
            assert_eq!(
                f.gate.phase == phase::FREE,
                answered,
                "{case}, {n}: {:?}",
                f.gate
            );
            assert_eq!(
                f.peer.bits & peer::HELLO == 0,
                f.gate.hellos == 2 || !answered,
                "{case}: {:?}",
                f.peer
            );
            free += answered as u32;
            two += (f.gate.hellos == 2) as u32;
        }
        for i in 0..200 {
            let mut d = Dice(dice.roll() | 1);
            let mut e = Dice(dice.roll() | 1);
            replay(
                name,
                events,
                &mut || 1 + e.below(700),
                Some(&mut d),
                i % 2 == 0,
            )
            .unwrap_or_else(|e| panic!("{case}: {e}"));
        }
    }
    println!(
        "{} recorded clients, {free} replays to the end, {two} of them with a second hello",
        all.len()
    );
    assert!(two > 0);
}

#[test]
fn other_names_never_leave() {
    let mut cuts = 0;
    for (case, name, events) in recorded() {
        let h = first_hello(&events);
        for cut in 0..=h.len() {
            let mut f = Flow::new("other.example", 77);
            let mut left = Vec::new();
            for (at, part) in [(0, &h[..cut]), (cut, &h[cut..])] {
                if let Ok(b) = f.data(at, part) {
                    left.extend(b);
                }
            }
            assert_eq!(f.gate.phase, phase::DENIED, "{case}, cut {cut}");
            assert!(
                !left.windows(name.len()).any(|w| w == name.as_bytes()),
                "{case}, cut {cut}: the name left"
            );
            cuts += 1;
        }
    }
    println!("{cuts} two-way cuts");
}

#[test]
fn names_agree_with_rustls_and_the_lenient_reader() {
    for (case, name, events) in recorded() {
        let h = first_hello(&events);
        assert_eq!(rustls_name(&h), Ok(Some(name.clone())), "{case}");
        assert_eq!(tls::read(&h).hellos, [[name.clone()]], "{case}");
    }
}

/// Damaged hellos: if one passes under a grant, no reader finds another name in it.
#[test]
fn damaged_hellos() {
    let mut d = Dice(3);
    let (mut passed, mut agreed, mut dropped) = (0, 0, 0);
    let mut seeds: Vec<(String, Vec<u8>)> = recorded()
        .into_iter()
        .map(|(_, n, e)| (n, first_hello(&e)))
        .collect();
    seeds.push((
        "ok.io".into(),
        hello(&[
            sni("ok.io"),
            ext(0x7777, &hello(&[sni("no.io")])),
            ext(5, &[]),
        ]),
    ));
    for i in 0..300_000 {
        let (name, seed) = &seeds[i % seeds.len()];
        let mut h = seed.clone();
        for _ in 0..1 + d.below(3) {
            // Mostly the length fields and headers near the front, or around the name.
            let at = match d.below(3) {
                0 => d.below(h.len().min(180)),
                1 => {
                    let p = h
                        .windows(name.len())
                        .position(|w| w == name.as_bytes())
                        .unwrap_or(9);
                    (p.saturating_sub(12) + d.below(30)).min(h.len() - 1)
                }
                _ => d.below(h.len()),
            };
            match d.below(4) {
                0 => h[at] = d.roll() as u8,
                1 => h[at] = h[at].wrapping_add([1, 255, 5, 251][d.below(4)]),
                2 => h.insert(at, d.roll() as u8),
                _ => {
                    h.remove(at);
                }
            }
        }
        let mut f = Flow::new(name, 9);
        match f.data(0, &h) {
            Ok(_) => {
                passed += 1;
                for n in tls::read(&h).hellos.iter().flatten() {
                    assert!(
                        n.trim_end_matches('.').eq_ignore_ascii_case(name),
                        "{n} in {h:02x?}"
                    );
                }
                if let Ok(Some(n)) = rustls_name(&h) {
                    assert!(
                        n.trim_end_matches('.').eq_ignore_ascii_case(name),
                        "rustls: {n} in {h:02x?}"
                    );
                    agreed += 1;
                }
            }
            Err(_) => dropped += 1,
        }
    }
    println!("{passed} passed, rustls read the same name in {agreed}, {dropped} dropped");
    assert!(passed > 1000 && agreed > 1000 && dropped > 1000);
}

/// A guest that sends any bytes anywhere. Until the server has acknowledged them, every
/// copy of a gated byte that leaves is the same.
#[test]
fn copies_are_equal() {
    let mut d = Dice(11);
    let recorded = recorded();
    let (mut passed, mut again, mut opened) = (0u64, 0u64, 0u64);
    for round in 0..30_000 {
        let (_, name, events) = &recorded[round % recorded.len()];
        let mut stream = Vec::new();
        for e in events {
            if let Event::Client(b) = e {
                stream.extend(b);
            }
        }
        let hello = first_hello(events).len();
        let mut f = Flow::new(name, (d.roll() as u32) | 0xffff_f000);
        let mut first: HashMap<usize, u8> = HashMap::new();
        for _ in 0..40 {
            let have = f.gate.have as usize;
            let at = if d.below(3) == 0 {
                d.below(have + 40)
            } else {
                have.saturating_sub(d.below(3) * d.below(200))
            };
            let len = 1 + d.below(1500);
            let mut p: Vec<u8> = (at..at + len)
                .map(|i| stream.get(i).copied().unwrap_or(0x17))
                .collect();
            if d.below(2) == 0 {
                for _ in 0..1 + d.below(4) {
                    let i = d.below(p.len());
                    p[i] ^= 1 << d.below(8);
                }
            }
            let sent = f.data(at, &p);
            if let Ok(out) = &sent {
                passed += 1;
                // Only what is fixed now; bytes past the gated ones are free to differ.
                for (i, b) in out
                    .iter()
                    .enumerate()
                    .take_while(|(i, _)| at + i < f.gate.have as usize)
                {
                    if let Some(old) = first.insert(at + i, *b) {
                        assert_eq!(old, *b, "byte {} of round {round}", at + i);
                        again += 1;
                    }
                }
            }
            if f.gate.phase == phase::OPEN {
                opened += 1;
            }
            if f.gate.phase >= phase::FREE {
                break;
            }
            if f.gate.have as usize >= hello && d.below(4) == 0 && f.peer.bits & peer::TLS == 0 {
                f.answer(100, 0x16, 0);
            }
        }
    }
    println!(
        "{passed} segments left, {again} bytes left more than once, {opened} segments after opening"
    );
    assert!(again > 100_000 && opened > 1000);
}

fn one(h: &[u8], grant: &str) -> Result<(), u8> {
    Flow::new(grant, 1).data(0, h).map(|_| ())
}

#[test]
fn limits_of_a_hello() {
    let many = |n: usize| {
        let mut e: Vec<_> = (1..n).map(|i| ext(0x7000 + i as u16, &[1, 2])).collect();
        e.push(sni("ok.io"));
        hello(&e)
    };
    assert_eq!(one(&many(64), "ok.io"), Ok(()));
    assert_eq!(one(&many(65), "ok.io"), Err(why::BAD_HELLO));
    let long = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "D".repeat(63),
    ]
    .join(".");
    assert_eq!(long.len(), 255);
    assert_eq!(one(&hello(&[sni(&long)]), &long), Ok(()));
    assert_eq!(
        one(&hello(&[sni(&(long.clone() + "e"))]), &long),
        Err(why::BAD_HELLO)
    );
    assert_eq!(one(&hello(&[sni("OK.io.")]), "ok.io"), Ok(()));
    assert_eq!(
        one(&hello(&[sni("ok.io\0")]), "ok.io"),
        Err(why::NOT_GRANTED)
    );
    assert_eq!(
        one(&hello_of(ROOM as usize, &[sni("ok.io")]), "ok.io"),
        Ok(())
    );
    assert_eq!(
        one(&hello_of(ROOM as usize + 1, &[sni("ok.io")]), "ok.io"),
        Err(why::TOO_BIG)
    );
    assert_eq!(one(&hello(&[]), "ok.io"), Err(why::NO_NAME));
    assert_eq!(
        one(&hello(&[sni("ok.io"), sni("ok.io")]), "ok.io"),
        Err(why::TWO_NAMES)
    );
    assert_eq!(
        one(&hello(&[sni("ok.io"), ext(42, &[])]), "ok.io"),
        Err(why::EARLY_DATA)
    );
    assert_eq!(
        one(&hello(&[sni("ok.io"), ext(0xfe0d, &[0; 9])]), "ok.io"),
        Err(why::ENCRYPTED_NAME)
    );
    // The form of the drafts before it, encrypted_server_name.
    assert_eq!(
        one(&hello(&[sni("ok.io"), ext(0xffce, &[0; 9])]), "ok.io"),
        Err(why::ENCRYPTED_NAME)
    );
    assert_eq!(one(b"GET / HTTP/1.1\r\n", "ok.io"), Err(why::NOT_TLS));
    assert_eq!(one(b"SSH-2.0-x\r\n", "ok.io"), Err(why::NOT_TLS));
    // SSLv2 hello; leading ChangeCipherSpec, alert and empty records.
    assert_eq!(
        one(&[0x80, 0x2e, 1, 3, 1, 0, 0x15], "ok.io"),
        Err(why::NOT_TLS)
    );
    for lead in [record(0x14, &[1]), record(0x15, &[1, 0]), record(0x16, &[])] {
        assert!(one(&[lead, hello(&[sni("ok.io")])].concat(), "ok.io").is_err());
    }
}

/// Rules that an independent review took out without a test failing.
#[test]
fn small_rules_hold() {
    for flags in [tcp::ACK, tcp::RST, tcp::FIN] {
        let s = Segment {
            flags: tcp::SYN | flags,
            ..Segment::default()
        };
        let step = arrive::<ALL>(&mut Gate::default(), &Peer::default(), &s);
        assert_eq!((step.act, step.why), (DROP, why::MALFORMED));
    }
    let s = Segment {
        flags: tcp::SYN,
        multipath: true,
        ..Segment::default()
    };
    let step = arrive::<ALL>(&mut Gate::default(), &Peer::default(), &s);
    assert_eq!((step.act, step.why), (DROP, why::MULTIPATH));
    let good = hello(&[sni("ok.io")]);
    let mut f = Flow::new("ok.io", 1);
    let s = Segment {
        seq: 1,
        len: good.len() as u32,
        ..Segment::default()
    };
    assert_eq!(f.send(&s, &good), Err(why::MALFORMED));

    // Not a host name.
    let mut other = sni("ok.io");
    other[6] = 1;
    assert_eq!(one(&hello(&[other]), "ok.io"), Err(why::BAD_HELLO));
    // A session number of 33 bytes; `message` writes none.
    let long = |n: u8| {
        let mut m = message(&[sni("ok.io")]);
        assert_eq!(m[38], 0);
        m[38] = n;
        m.splice(39..39, vec![7; n as usize]);
        let size = (m.len() - 4) as u16;
        m[2..4].copy_from_slice(&size.to_be_bytes());
        record(0x16, &m)
    };
    assert_eq!(one(&long(32), "ok.io"), Ok(()));
    assert!(one(&long(33), "ok.io").is_err());

    // Encrypted ClientHello only where the operator allowed it.
    for (allowed, want) in [(false, why::ENCRYPTED_NAME), (true, why::OK)] {
        let seen = Seen {
            hash: 1,
            state: HELLO,
            encrypted: true,
            ..Seen::default()
        };
        let mut g = Gate::default();
        let got = settle::<ALL>(&mut g, &s, &Step::default(), &seen, true, allowed);
        assert_eq!(got, want);
    }
}

#[test]
fn records_cut_anywhere() {
    let m = message(&[ext(0x7777, &[9; 1300]), sni("ok.io")]);
    let cut = |at: &[usize]| {
        let mut out = Vec::new();
        let mut from = 0;
        for &to in at.iter().chain([&m.len()]) {
            out.extend(record(0x16, &m[from..to]));
            from = to;
        }
        out
    };
    let mut d = Dice(5);
    for at in 1..m.len() {
        assert_eq!(one(&cut(&[at]), "ok.io"), Ok(()), "cut at {at}");
        assert_eq!(
            one(&cut(&[at]), "no.io"),
            Err(why::NOT_GRANTED),
            "cut at {at}"
        );
    }
    for n in 2..=MOST_RECORDS as usize + 1 {
        for _ in 0..200 {
            let mut at: Vec<usize> = Vec::new();
            while at.len() < n - 1 {
                let x = 1 + d.below(m.len() - 1);
                if !at.contains(&x) {
                    at.push(x);
                }
            }
            at.sort();
            let want = if n <= MOST_RECORDS as usize {
                Ok(())
            } else {
                Err(why::BAD_HELLO)
            };
            let s = cut(&at);
            assert_eq!(one(&s, "ok.io"), want, "{n} records at {at:?}");
            // The same in two segments.
            if want.is_ok() {
                let mut f = Flow::new("ok.io", 1);
                let c = 1 + d.below(s.len() - 1);
                assert!(
                    f.data(0, &s[..c]).is_ok() && f.data(c, &s[c..]).is_ok(),
                    "{n} records, cut {c}"
                );
                assert_eq!(f.gate.phase, phase::AFTER);
            }
        }
    }
}

#[test]
fn servers_that_do_not_speak_tls() {
    let h = hello(&[sni("ok.io")]);
    let mut f = Flow::new("ok.io", 1);
    assert!(f.data(0, &h).is_ok());
    assert_eq!(f.data(h.len(), b"\x17"), Err(why::EARLY_DATA));
    f.answer(20, b'2', h.len());
    assert_eq!(f.data(h.len(), b"\x17"), Err(why::SERVER_NOT_TLS));
    assert_eq!(f.gate.phase, phase::DENIED);
}

/// 5 GB each way on a flow that is through: old numbers come round again.
#[test]
fn sequence_numbers_wrap() {
    let h = hello(&[sni("ok.io")]);
    let mut f = Flow::new("ok.io", 1);
    assert!(f.data(0, &h).is_ok());
    f.answer(100, 0x16, h.len());
    let mut at = h.len();
    let block = [0x17; 60_000];
    for _ in 0..90_000 {
        assert_eq!(f.data(at, &block).as_deref(), Ok(&block[..]), "at {at}");
        at += block.len();
        f.answer(60_000, b'2', at);
    }
    assert_eq!(f.gate.phase, phase::FREE);
    assert!(at as u64 > u32::MAX as u64);
}

#[test]
fn closing() {
    let h = hello(&[sni("ok.io")]);
    let done = |f: &mut Flow| {
        assert!(f.data(0, &h).is_ok());
        f.answer(100, 0x16, h.len());
        assert!(f.data(h.len(), &[0x17]).is_ok());
        f.answer(0, 0, h.len() + 1);
        assert!(f.data(h.len() + 1, &[1, 2]).is_ok());
        assert_eq!(f.gate.phase, phase::FREE);
    };
    let bare = |f: &Flow, flags| Segment {
        seq: f.gate.top,
        ack: f.peer.top,
        flags,
        ..Segment::default()
    };
    // Both sides close; the guest's last ACK still passes, data does not.
    let mut f = Flow::new("ok.io", 1);
    done(&mut f);
    let fin = bare(&f, tcp::ACK | tcp::FIN);
    assert!(f.send(&fin, &[]).is_ok());
    let s = Segment {
        seq: f.server,
        ack: f.gate.top,
        flags: tcp::ACK | tcp::FIN,
        ..Segment::default()
    };
    answer(&mut f.peer, &f.gate, &s, 0);
    let last = bare(&f, tcp::ACK);
    assert!(f.send(&last, &[]).is_ok());
    assert_eq!(f.data(0, &[]), Err(why::CLOSED));
    assert_eq!(f.data(5, &[1]), Err(why::CLOSED));
    // A new connection waits, wherever it starts.
    let top = f.gate.top;
    for (now, ok) in [(0, false), (60, false), (61, true)] {
        for ahead in [0, 1 << 16, 1 << 31, 3 << 30] {
            let next = Segment {
                seq: top.wrapping_add(ahead),
                flags: tcp::SYN,
                now,
                ..Segment::default()
            };
            let old = f.gate;
            assert_eq!(f.send(&next, &[]).is_ok(), ok, "{ahead:#x} ahead, {now} s");
            f.gate = old;
        }
    }
    // The guest resets, then opens the same ports again.
    let mut f = Flow::new("ok.io", 1);
    done(&mut f);
    let rst = bare(&f, tcp::RST);
    assert!(f.send(&rst, &[]).is_ok());
    assert_eq!(f.data(0, &h), Err(why::CLOSED));
    let syn = |now: u16| Segment {
        seq: 50_000_000,
        flags: tcp::SYN,
        now,
        ..Segment::default()
    };
    assert_eq!(f.send(&syn(60), &[]), Err(why::SYN_REUSE));
    assert!(f.send(&syn(61), &[]).is_ok());
    assert_eq!(f.data(0, &h), Err(why::UNCONFIRMED));
    // The server is gone.
    let mut f = Flow::new("ok.io", 1);
    done(&mut f);
    let s = Segment {
        seq: f.server,
        flags: tcp::RST,
        ..Segment::default()
    };
    answer(&mut f.peer, &f.gate, &s, 0);
    assert_eq!(f.data(0, &h), Err(why::CLOSED));
}

/// An encrypted TLS 1.2 Finished looks random. Once the ServerHello has been read none is
/// taken for a hello; if it could not be read, one in 256 is, and the flow ends.
#[test]
fn encrypted_finished() {
    let h = hello(&[sni("ok.io")]);
    let mut d = Dice(21);
    let n = 200_000;
    let mut wrong = [0; 2];
    for (read, wrong) in [true, false].into_iter().zip(&mut wrong) {
        let mut f = Flow::new("ok.io", 1);
        assert!(f.data(0, &h).is_ok());
        let answer = server_hello(false);
        f.says(100, if read { &answer } else { &answer[..1] }, h.len());
        let start = f.gate;
        for _ in 0..n {
            let body: Vec<u8> = (0..4).flat_map(|_| d.roll().to_le_bytes()).collect();
            f.gate = start;
            let r = f.data(h.len(), &[record(0x14, &[1]), record(0x16, &body)].concat());
            *wrong += r.is_err() as u32;
        }
    }
    println!(
        "of {n} random 32-byte Finished records {} were taken for a hello, {} when the ServerHello was not read",
        wrong[0], wrong[1]
    );
    assert!(wrong[0] == 0 && wrong[1] < n / 200);
}

#[test]
fn checksum_must_be_the_segments_own() {
    assert!(checksum_ok(CHECKSUM_PARTIAL, 98, 16, 98, 6));
    assert!(checksum_ok(CHECKSUM_PARTIAL, 98, 6, 98, 17));
    for (start, offset, proto) in [
        (99, 16, 6),
        (98, 6, 6),
        (98, 18, 6),
        (98, 16, 17),
        (118, 40, 6),
        (98, 16, 1),
    ] {
        assert!(
            !checksum_ok(CHECKSUM_PARTIAL, start, offset, 98, proto),
            "{start} {offset} {proto}"
        );
        assert!(checksum_ok(0, start, offset, 98, proto));
    }
}

/// Every option string of up to 5 bytes from the values that matter, against the loop
/// Linux uses in tcp_parse_options.
#[test]
fn multipath_is_found() {
    let bytes = [0u8, 1, 2, 3, 4, 5, 8, 30, 34, 255];
    let mut n = 0;
    for len in 0..=5usize {
        for mut i in 0..bytes.len().pow(len as u32) {
            let mut o = [30u8; 64];
            for b in o.iter_mut().take(len) {
                *b = bytes[i % bytes.len()];
                i /= bytes.len();
            }
            let (mut at, mut found) = (0, false);
            while at < len && o[at] != 0 {
                if o[at] == 1 {
                    at += 1;
                    continue;
                }
                let size = if at + 1 < len { o[at + 1] as usize } else { 0 };
                if size < 2 || at + size > len {
                    break;
                }
                found |= o[at] == 30;
                at += size;
            }
            // Unreadable options are refused too, so only one direction is exact.
            assert!(!found || multipath(&o, len as u32), "{:?}", &o[..len]);
            n += 1;
        }
    }
    // MSS, SACK permitted, timestamps, NOP, window scale: what Linux sends.
    let mut o = [0u8; 64];
    o[..20].copy_from_slice(&[
        2, 4, 5, 180, 4, 2, 8, 10, 1, 2, 3, 4, 0, 0, 0, 0, 1, 3, 3, 7,
    ]);
    assert!(!multipath(&o, 20));
    o[20..24].copy_from_slice(&[30, 4, 1, 0]);
    assert!(multipath(&o, 24));
    println!("{n} option strings");
}

/// A flow that is through; the server has all of its `n` bytes.
fn free() -> (Flow, usize) {
    let h = hello(&[sni("ok.io")]);
    let mut f = Flow::new("ok.io", 5000);
    assert!(f.data(0, &h).is_ok());
    f.says(48, &server_hello(false), h.len());
    assert!(f.data(h.len(), &[0x17]).is_ok());
    f.answer(0, 0, h.len() + 1);
    assert_eq!(f.gate.phase, phase::FREE);
    (f, h.len() + 1)
}

/// The server keeps its connection and does not answer: however long the guest takes to
/// lead first numbers round, the one the server knows does not start the gate again.
#[test]
fn a_live_connection_is_not_opened_again() {
    let (mut f, _) = free();
    let first = f.base;
    for i in 1..=4u32 {
        let s = Segment {
            seq: first.wrapping_sub(1).wrapping_add(i << 30),
            flags: tcp::SYN,
            now: 200 * i as u16,
            ..Segment::default()
        };
        let want = if i == 4 {
            Err(why::SYN_REUSE)
        } else {
            Ok(Vec::new())
        };
        assert_eq!(f.send(&s, &[]), want, "step {i}");
    }
}

/// Another number in a SYN-ACK after data: the server has started a new connection.
#[test]
fn a_second_server_number_ends_the_flow() {
    for (seq, want) in [(5000, Ok(vec![7])), (9999, Err(why::CLOSED))] {
        let (mut f, n) = free();
        let s = Segment {
            seq,
            ack: f.base,
            flags: tcp::SYN | tcp::ACK,
            ..Segment::default()
        };
        answer(&mut f.peer, &f.gate, &s, 0);
        assert_eq!(f.data(n, &[7]), want, "server number {seq}");
    }
}

/// Where data on an open flow may lie: not before its first byte until 2 GB have been
/// sent, and never a window away from what the server has.
#[test]
fn places_of_data_on_an_open_flow() {
    let (mut f, n) = free();
    let at = |f: &mut Flow, at: usize| f.data(at, &[7]).map(|_| ());
    let before = |n: usize| 0usize.wrapping_sub(n);
    assert_eq!(at(&mut f, 0), Ok(()));
    assert_eq!(at(&mut f, before(1)), Err(why::OUT_OF_ORDER));
    assert_eq!(at(&mut f, before(100_000)), Err(why::OUT_OF_ORDER));
    let end = n + WINDOW as usize;
    let far = Segment {
        seq: f.base.wrapping_add(end as u32),
        ack: f.peer.top,
        len: 1,
        flags: tcp::ACK,
        ..Segment::default()
    };
    assert!(!through(&mut f.gate, &f.peer, &far));
    assert_eq!(at(&mut f, end), Err(why::OUT_OF_ORDER));
    let old = f.gate;
    assert_eq!(at(&mut f, end - 1), Ok(()));
    f.gate = old;
    // The numbers go round once; then there is no "before" any more. In order: right at
    // 2 GB a segment that leaves a gap before it is dropped, and passes when sent again.
    let block = [0x17; 60_000];
    let mut sent = n;
    while sent < (1 << 32) + 10 {
        assert!(f.data(sent, &block).is_ok(), "at {sent}");
        sent += block.len();
        f.answer(0, 0, sent);
    }
    assert_eq!(at(&mut f, sent - 100_000), Ok(()));
    // But not more than a window back.
    let back = sent - WINDOW as usize;
    assert_eq!(at(&mut f, back - 1), Ok(()));
    assert_eq!(at(&mut f, back - 2), Err(why::OUT_OF_ORDER));
}
