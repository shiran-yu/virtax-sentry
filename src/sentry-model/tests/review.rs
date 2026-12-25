//! The findings of an outside review, one test each: written
//! before the rules changed, and failing on the rules of commit f6eba8a.
//!
//! The server here keeps the first copy of a byte, answers resets and SYNs as Linux
//! does, and logs what it reads. A test is about what reaches it, not about the
//! gate's inner state.

use sentry_common::hello::*;
use sentry_common::siphash_2_4_lower;
use sentry_model::recorded::Dice;
use sentry_model::tls::{self, ext, hello, hello_of, record, sni};
use sentry_model::{Buffers, KEY, front, guest};

const ALL: u32 = rule::ALL;
const ISN: u32 = 0xffff_ff00;
/// SHA-256 of "HelloRetryRequest", the random of such a ServerHello.
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn server_hello(random: [u8; 32]) -> Vec<u8> {
    let mut m = vec![2, 0, 0, 38, 3, 3];
    m.extend(random);
    m.extend([0, 0x13, 1, 0]);
    record(0x16, &m)
}

#[derive(Default)]
struct Server {
    up: bool,
    start: u32,
    /// Received in order.
    got: Vec<u8>,
    ahead: Vec<Option<u8>>,
    next: u32,
}

/// One 4-tuple: a guest that sends what it likes, the gate, and a server.
struct Rig {
    gate: Gate,
    peer: Peer,
    b: Buffers,
    server: Server,
    /// Seconds, as a SYN carries them.
    now: u16,
    /// What the server read on connections that are over.
    read: Vec<Vec<u8>>,
}

fn seg(seq: u32, ack: u32, flags: u8, len: usize) -> Segment {
    Segment {
        seq,
        ack,
        len: len as u32,
        flags,
        ..Segment::default()
    }
}

impl Rig {
    fn new() -> Self {
        Self {
            gate: Gate::default(),
            peer: Peer::default(),
            b: Buffers::new(),
            server: Server::default(),
            now: 0,
            read: Vec::new(),
        }
    }

    /// A segment through the gate; `arrives`: and through the network.
    fn send(&mut self, s: Segment, bytes: &[u8], arrives: bool) -> Result<Vec<u8>, u8> {
        self.send_by::<ALL>(s, bytes, arrives)
    }

    /// `send` with only the rules in `R`.
    fn send_by<const R: u32>(
        &mut self,
        s: Segment,
        bytes: &[u8],
        arrives: bool,
    ) -> Result<Vec<u8>, u8> {
        let good = siphash_2_4_lower(KEY, b"ok.io");
        let s = Segment { now: self.now, ..s };
        let left = guest::<R>(&mut self.gate, &self.peer, &mut self.b, &s, bytes, &|h| {
            h == good
        })?;
        if arrives {
            self.arrive(&s, &left);
        }
        Ok(left)
    }

    fn arrive(&mut self, s: &Segment, bytes: &[u8]) {
        let c = &mut self.server;
        if s.flags & tcp::RST != 0 {
            // RFC 5961: only the exact next number resets.
            if c.up && s.seq == c.start.wrapping_add(c.got.len() as u32) {
                self.read.push(std::mem::take(c).got);
            }
            return;
        }
        if s.flags & tcp::SYN != 0 {
            // On a live connection it earns a challenge ACK and nothing else.
            if !c.up {
                *c = Server {
                    up: true,
                    start: s.seq.wrapping_add(1),
                    next: 7001,
                    ..Server::default()
                };
                let r = seg(7000, c.start, tcp::SYN | tcp::ACK, 0);
                self.reply(r, &[]);
            }
            return;
        }
        if !c.up {
            return;
        }
        let at = s.seq.wrapping_sub(c.start) as i32 as i64;
        let have = c.got.len() as i64;
        for (i, b) in bytes.iter().enumerate() {
            let p = at + i as i64 - have;
            if (0..60_000).contains(&p) {
                let p = p as usize;
                if c.ahead.len() <= p {
                    c.ahead.resize(p + 1, None);
                }
                c.ahead[p].get_or_insert(*b);
            }
        }
        let n = c.ahead.iter().take_while(|b| b.is_some()).count();
        c.got.extend(c.ahead.drain(..n).flatten());
    }

    /// The host sees a segment of the server.
    fn reply(&mut self, s: Segment, bytes: &[u8]) {
        answer(&mut self.peer, &self.gate, &s, front(bytes));
    }

    fn speak(&mut self, bytes: &[u8]) {
        let c = &mut self.server;
        let ack = c.start.wrapping_add(c.got.len() as u32);
        let s = seg(c.next, ack, tcp::ACK, bytes.len());
        c.next = c.next.wrapping_add(bytes.len() as u32);
        self.reply(s, bytes);
    }

    fn syn(&mut self, seq: u32, arrives: bool) -> Result<Vec<u8>, u8> {
        let s = Segment {
            now: self.now,
            ..seg(seq, 0, tcp::SYN, 0)
        };
        self.send(s, &[], arrives)
    }

    fn data(&mut self, at: u32, bytes: &[u8]) -> Result<Vec<u8>, u8> {
        let s = seg(
            ISN.wrapping_add(1).wrapping_add(at),
            self.peer.top,
            tcp::ACK,
            bytes.len(),
        );
        self.send(s, bytes, true)
    }

    fn bare(&mut self, at: u32, flags: u8) -> Result<Vec<u8>, u8> {
        let s = seg(
            ISN.wrapping_add(1).wrapping_add(at),
            self.peer.top,
            flags,
            0,
        );
        self.send(s, &[], true)
    }

    fn safe(&self) {
        for got in self.read.iter().chain([&self.server.got]) {
            let r = tls::read(got);
            for n in r.hellos.iter().flatten().chain(&r.early) {
                assert_eq!(n, "ok.io", "the server read a hello for {n}");
            }
        }
    }
}

/// A connection whose server waits for a second hello.
fn retried(len: usize) -> Rig {
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    r.data(0, &hello_of(len, &[sni("ok.io")])).unwrap();
    r.speak(&server_hello(RETRY));
    r
}

/// What F1 does once the gate has started over: a short hello and a byte that opens the
/// flow, all of it below what the server has already acknowledged.
fn slip_through(r: &mut Rig) {
    let short = hello(&[sni("ok.io")]);
    let n = short.len() as u32;
    let _ = r.data(0, &short);
    let _ = r.data(n, &[0x17]);
    let _ = r.data(200, &hello(&[sni("no.io")]));
    r.safe();
}

#[test]
fn f1_bare_acks_do_not_lead_back_to_the_first_syn() {
    let mut r = retried(200);
    for at in [0x6000_0000, 0xc000_0000, 0] {
        let _ = r.bare(at, tcp::ACK);
    }
    let _ = r.syn(ISN, true);
    slip_through(&mut r);
}

#[test]
fn f1_nor_do_fins_or_data_far_ahead() {
    for payload in [&[][..], &[0x17][..]] {
        let mut r = retried(200);
        for at in [0x6000_0000u32, 0xc000_0000, 0] {
            let flags = tcp::ACK | if payload.is_empty() { tcp::FIN } else { 0 };
            let s = seg(
                ISN.wrapping_add(1).wrapping_add(at),
                r.peer.top,
                flags,
                payload.len(),
            );
            let _ = r.send(s, payload, true);
        }
        let _ = r.syn(ISN, true);
        slip_through(&mut r);
    }
}

/// The same reset by way of another number, whose SYN never gets through.
#[test]
fn f1_nor_does_a_second_syn_in_between() {
    for step in [
        1 << 22,
        1 << 30,
        0x7000_0000,
        0x9000_0000,
        0u32.wrapping_sub(1 << 22),
    ] {
        let mut r = retried(200);
        let mut at = ISN;
        for _ in 0..6 {
            at = at.wrapping_add(step);
            let _ = r.syn(at, false);
        }
        let _ = r.syn(ISN, true);
        slip_through(&mut r);
    }
}

/// A reset with a number that the server ignores does not end its connection.
#[test]
fn f1_nor_does_a_reset_that_the_server_ignores() {
    let mut r = retried(200);
    let _ = r.bare(5, tcp::RST);
    let _ = r.syn(ISN.wrapping_add(1 << 22), false);
    let _ = r.syn(ISN, true);
    slip_through(&mut r);
}

/// More than 4 GB on an open flow, then the old bytes' numbers again.
#[test]
fn f1_a_long_flow_does_not_come_round_to_its_start() {
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    let h = hello(&[sni("ok.io")]);
    r.data(0, &h).unwrap();
    r.speak(&server_hello([9; 32]));
    let block = [0x17; 60_000];
    let mut at = h.len() as u32;
    let mut sent = 0u64;
    while sent < (1 << 32) + 100_000 {
        r.data(at, &block).unwrap();
        r.server.got.truncate(200);
        at = at.wrapping_add(block.len() as u32);
        sent += block.len() as u64;
        let s = seg(
            r.server.next,
            ISN.wrapping_add(1).wrapping_add(at),
            tcp::ACK,
            0,
        );
        r.reply(s, &[]);
    }
    let top = ISN.wrapping_add(1).wrapping_add(at);
    let back = top.wrapping_sub(500_000_000);
    r.send(seg(top, r.peer.top, tcp::RST, 0), &[], true)
        .unwrap();
    assert_eq!(r.syn(back, false), Err(why::SYN_REUSE));
}

/// A second hello whose length says 256 KB: a reader that takes the name as soon as it
/// is there does not wait for the rest.
#[test]
fn f2_a_huge_second_hello_is_not_taken_for_an_encrypted_record() {
    let mut r = retried(200);
    let mut evil = hello(&[sni("no.io"), ext(0x7777, &[0x2e; 300])]);
    evil[6] = 4;
    let _ = r.data(200, &[record(0x14, &[1]), evil].concat());
    r.safe();
}

/// A TLS 1.2 client that resumes sends its encrypted Finished right after the
/// ServerHello. It may start with any bytes, those of a hello included.
#[test]
fn f2_an_encrypted_finished_passes_whatever_it_starts_with() {
    let h = hello(&[sni("ok.io")]);
    for lead in [[1, 0, 0, 0], [1, 0, 2, 9], [1, 3, 255, 255], [1, 4, 0, 0]] {
        let mut r = Rig::new();
        r.syn(ISN, true).unwrap();
        r.data(0, &h).unwrap();
        r.speak(&server_hello([9; 32]));
        let mut body = [0x5a; 40];
        body[..4].copy_from_slice(&lead);
        let finished = [record(0x14, &[1]), record(0x16, &body)].concat();
        assert_eq!(
            r.data(h.len() as u32, &finished),
            Ok(finished.clone()),
            "{lead:?}"
        );
        // The server has the hello, so other bytes in its place change nothing.
        let mut other = hello(&[sni("no.io")]);
        other.truncate(h.len());
        let _ = r.data(0, &other);
        assert!(r.server.got.starts_with(&h));
    }
}

/// The server sends data that is lost before the host, then a reset behind it.
#[test]
fn f4_a_reset_past_lost_data_is_seen() {
    let h = hello(&[sni("ok.io")]);
    for lost in [0u32, 101, 60_000, 6_000_000, (1 << 30) - 1] {
        let mut r = Rig::new();
        r.syn(ISN, true).unwrap();
        r.data(0, &h).unwrap();
        r.speak(&server_hello([9; 32]));
        let s = seg(r.peer.top.wrapping_add(lost), 0, tcp::RST, 0);
        r.reply(s, &[]);
        assert_eq!(
            r.data(h.len() as u32, &[0x17]),
            Err(why::CLOSED),
            "{lost} bytes lost"
        );
    }
}

/// The guest ignores a reset from before its window, and so must the gate.
#[test]
fn f4_an_old_reset_ends_nothing() {
    let h = hello(&[sni("ok.io")]);
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    r.data(0, &h).unwrap();
    r.speak(&server_hello([9; 32]));
    let s = seg(r.peer.top.wrapping_sub(40), 0, tcp::RST, 0);
    r.reply(s, &[]);
    assert!(r.data(h.len() as u32, &[0x17]).is_ok());
}

/// Two post-quantum hellos of one handshake do not have to fit together.
#[test]
fn f5_two_big_hellos_of_one_handshake_pass() {
    let ccs = record(0x14, &[1]);
    for (one, two) in [
        (2100, 2100),
        (3900, 3900),
        (ROOM as usize, ROOM as usize - 6),
    ] {
        let mut r = retried(one);
        let second = [ccs.clone(), hello_of(two, &[sni("ok.io")])].concat();
        for (i, part) in second.chunks(1448).enumerate() {
            let got = r.data((one + i * 1448) as u32, part);
            assert_eq!(got.as_deref(), Ok(part), "{one} and {two}, part {i}");
        }
        assert_eq!(r.server.got.len(), one + second.len());
        r.safe();
    }
}

#[test]
fn f5_a_full_first_hello_leaves_room_for_what_follows() {
    let mut r = Rig::new();
    let n = ROOM as usize;
    r.syn(ISN, true).unwrap();
    r.data(0, &hello_of(n, &[sni("ok.io")])).unwrap();
    r.speak(&server_hello([9; 32]));
    let rest = [record(0x14, &[1]), record(0x17, &[7; 60])].concat();
    assert_eq!(r.data(n as u32, &rest), Ok(rest.clone()));
}

/// Room is given back only for bytes the server has: until then a second copy of them
/// is still made equal.
#[test]
fn f5_unacknowledged_bytes_stay_fixed() {
    let h = hello_of(200, &[sni("ok.io")]);
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    r.data(0, &h).unwrap();
    // It answers, but its acknowledgement does not cover the hello.
    let s = seg(7001, ISN.wrapping_add(1 + 150), tcp::ACK, 90);
    r.reply(s, &server_hello(RETRY));
    r.data(200, &record(0x14, &[1])).unwrap();
    assert_eq!(r.data(0, &hello_of(200, &[sni("no.io")])), Ok(h));
}

/// A SYN-ACK of the connection before, late or sent twice.
#[test]
fn f6_an_old_syn_ack_does_not_replace_the_new_one() {
    let h = hello(&[sni("ok.io")]);
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    r.data(0, &h).unwrap();
    let end = ISN.wrapping_add(1 + h.len() as u32);
    r.send(seg(end, 7001, tcp::RST, 0), &[], true).unwrap();
    let next = ISN.wrapping_add(2_000_000);
    r.now = 61;
    r.syn(next, true).unwrap();
    r.reply(seg(900, ISN.wrapping_add(1), tcp::SYN | tcp::ACK, 0), &[]);
    let s = seg(next.wrapping_add(1), r.peer.top, tcp::ACK, h.len());
    assert_eq!(r.send(s, &h, true), Ok(h));
}

/// Whatever the guest sends, no new connection starts within `QUIET` seconds of its last segment that left.
#[test]
fn a_new_connection_waits_until_nothing_is_on_its_way() {
    let mut d = Dice(31);
    let bytes = hello_of(200, &[sni("ok.io")]);
    let (mut started, mut refused) = (0, 0);
    for _ in 0..2_000 {
        let mut r = Rig::new();
        let (mut last, mut old) = (None::<u16>, Vec::new());
        for _ in 0..60 {
            r.now += [0, 1, 20, 40, 60, 61][d.below(6)];
            let start = r.gate.start;
            let near = d.below(1 << 20) as u32;
            let far = d.below(1 << 32) as u32;
            let at = [start, start.wrapping_add(200), r.gate.top, near, far][d.below(5)];
            let flags = [
                tcp::SYN,
                tcp::SYN,
                tcp::ACK,
                tcp::ACK,
                tcp::RST,
                tcp::ACK | tcp::FIN,
            ][d.below(6)];
            let data = &bytes[..if flags == tcp::ACK { 200 } else { 0 }];
            let again = r.gate.phase == phase::SYN && at.wrapping_add(1) == start;
            let s = seg(at, r.peer.top, flags, data.len());
            let left = r.send(s, data, d.below(2) == 0).is_ok();
            if flags == tcp::SYN && !again {
                let quiet = last.is_none_or(|l| r.now - l >= 61);
                assert!(!left || quiet, "{} s after {last:?}", r.now);
                started += left as u32;
                refused += !left as u32;
                if left {
                    old.clear();
                }
            }
            if left {
                last = Some(r.now);
            }
            if r.server.up {
                r.speak(&server_hello(RETRY));
                old.push(at);
            }
        }
    }
    println!("{started} connections started, {refused} refused");
    assert!(started > 5_000 && refused > 5_000);
}

/// Copies of a SYN are sent segments like all others.
#[test]
fn a_syn_sent_again_is_young_again() {
    let mut r = Rig::new();
    r.syn(ISN, false).unwrap();
    r.now = 100;
    r.syn(ISN, false).unwrap();
    r.now = 150;
    assert_eq!(r.syn(ISN.wrapping_add(9), true), Err(why::SYN_REUSE));
    r.now = 160;
    assert_eq!(r.syn(ISN.wrapping_add(9), true), Err(why::SYN_REUSE));
    r.now = 161;
    assert!(r.syn(ISN.wrapping_add(9), true).is_ok());
}

/// Two processors read the clock before they take the lock, so it may seem to go back.
#[test]
fn a_clock_that_is_behind_ends_nothing() {
    let mut r = Rig::new();
    r.now = 10;
    r.syn(ISN, false).unwrap();
    for behind in (0..300).map(|i| 1 + i % 64) {
        r.now = 10u16.wrapping_sub(behind);
        assert_eq!(r.syn(ISN.wrapping_add(9), false), Err(why::SYN_REUSE));
        r.syn(ISN, false).unwrap();
        r.now = 10;
        r.syn(ISN, false).unwrap();
    }
    // Nor does the time between the two count more than once.
    assert_eq!(r.gate.since, 10);
}

/// The clock comes round every 18 hours, and a server can keep a flow alive on which the guest is silent for
/// longer than half of that.
#[test]
fn a_silence_of_hours_is_a_silence() {
    let h = hello(&[sni("ok.io")]);
    for began in [0u16, 32_700, 65_400, 65_535] {
        for hours in [1u32, 9, 10, 18] {
            let mut r = Rig::new();
            r.now = began;
            r.syn(ISN, true).unwrap();
            r.data(0, &h).unwrap();
            r.speak(&server_hello([9; 32]));
            r.now = began.wrapping_add((hours * 3600) as u16);
            let old = r.gate;
            assert!(r.syn(ISN.wrapping_add(9), false).is_ok(), "{hours} h");
            // A segment after the silence counts from then on.
            r.gate = old;
            r.bare(h.len() as u32, tcp::ACK).unwrap();
            assert_eq!(r.gate.since, r.now, "{hours} h");
            for (wait, ok) in [(0, false), (60, false), (61, true)] {
                let (before, now) = (r.gate, r.now);
                r.now = now.wrapping_add(wait);
                let passes = r.syn(ISN.wrapping_add(9), false).is_ok();
                assert_eq!(passes, ok, "{hours} h and {wait} s");
                (r.gate, r.now) = (before, now);
            }
        }
    }
}

/// The server still has an old connection on the ports: it answers the SYN with an ACK of its
/// own, and the guest resets that one (RFC 9293, 3.5.1). Its next SYN waits, as more answers of the old one
/// may be on their way.
#[test]
fn a_guest_gets_past_an_old_connection_of_the_server_in_a_minute() {
    let h = hello(&[sni("ok.io")]);
    let mut r = Rig::new();
    r.syn(ISN, false).unwrap();
    r.reply(seg(900, 12345, tcp::ACK, 0), &[]);
    r.send(seg(12345, 0, tcp::RST, 0), &[], true).unwrap();
    r.now = 60;
    assert_eq!(r.syn(ISN, true), Err(why::SYN_REUSE));
    r.now = 61;
    assert_eq!(r.syn(ISN, true), Ok(vec![]));
    assert_eq!(r.data(0, &h), Ok(h.clone()));
}

/// Data is lost behind the host, and a reset follows it: the guest asks with a bare ACK
/// (RFC 5961) and gets the reset once more, at the number it waits for.
#[test]
fn a_guest_may_ask_for_a_reset_again() {
    let h = hello(&[sni("ok.io")]);
    let n = h.len() as u32;
    for before in [0, 1] {
        let mut r = Rig::new();
        r.syn(ISN, true).unwrap();
        r.data(0, &h).unwrap();
        r.speak(&server_hello([9; 32]));
        // The flow is open, or not yet.
        r.data(n, &vec![0x17; before]).unwrap();
        let (seen, end) = (r.peer.top, n + before as u32);
        r.reply(
            seg(seen, ISN.wrapping_add(1 + end), tcp::ACK, 1400),
            &[0x17; 1400],
        );
        r.reply(seg(seen + 1400, 0, tcp::RST, 0), &[]);
        let ask = |at: u32, ack, flags, len| seg(ISN.wrapping_add(1 + at), ack, flags, len);
        assert_eq!(r.send(ask(end, seen, tcp::ACK, 0), &[], true), Ok(vec![]));
        for (s, what) in [
            (ask(end, seen, tcp::ACK, 1), "data"),
            (ask(end, seen, tcp::ACK | tcp::FIN, 0), "a FIN"),
            (ask(end - 1, seen, tcp::ACK, 0), "an ACK before the end"),
            (
                ask(end, seen + 1401, tcp::ACK, 0),
                "an ACK of what was not sent",
            ),
        ] {
            let bytes = vec![0x17; s.len as usize];
            assert!(r.send(s, &bytes, true).is_err(), "{what} passes");
        }
    }
    // As the first segment after the reset the same ACK finds the flow still open.
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    r.data(0, &h).unwrap();
    r.speak(&server_hello([9; 32]));
    r.data(n, &[0x17]).unwrap();
    let seen = r.peer.top;
    r.reply(seg(seen, 0, tcp::RST, 0), &[]);
    let old = r.gate;
    assert_eq!(old.phase, phase::FREE);
    for (ack, want) in [
        (seen, Ok(vec![])),
        (seen + 1, Err(why::CLOSED)),
        (seen.wrapping_add(0x5000_0000), Err(why::CLOSED)),
    ] {
        r.gate = old;
        let s = seg(ISN.wrapping_add(2 + n), ack, tcp::ACK, 0);
        assert_eq!(r.send(s, &[], true), want, "an ACK of {ack:#x}");
    }
    // Not after the guest's own reset.
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    r.data(0, &h).unwrap();
    r.bare(n, tcp::RST).unwrap();
    assert_eq!(r.bare(n, tcp::ACK), Err(why::CLOSED));
}

/// The same ports again: 61 s after the last segment, however the connection ended, how much it carried, and
/// wherever the next one starts; not a second earlier.
#[test]
fn a_port_is_free_again_after_a_minute() {
    let h = hello(&[sni("ok.io")]);
    let n = h.len() as u32;
    for (size, end) in [
        (0u64, tcp::RST),
        (0, tcp::ACK | tcp::FIN),
        (0, tcp::ACK),
        (5_000_000_000, tcp::RST),
        // Still open, and more than half way round.
        (2_200_000_000, tcp::ACK),
    ] {
        let mut r = Rig::new();
        r.syn(ISN, true).unwrap();
        r.data(0, &h).unwrap();
        r.speak(&server_hello([9; 32]));
        let mut at = ISN.wrapping_add(1 + n);
        for _ in 0..size / 50_000 {
            let s = seg(at, r.peer.top, tcp::ACK, 50_000);
            assert_eq!(r.send(s, &[0x17; 50_000], false).map(|_| ()), Ok(()));
            at = at.wrapping_add(50_000);
            r.reply(seg(r.peer.top, at, tcp::ACK, 0), &[]);
        }
        r.now = 1000;
        r.send(seg(at, r.peer.top, end, 0), &[], false).unwrap();
        let old = r.gate;
        for wait in 0..400 {
            for ahead in [1, 70_000, 1 << 30, 1 << 31, 3 << 30] {
                (r.gate, r.server, r.now) = (old, Server::default(), 1000 + wait);
                let ok = r.syn(at.wrapping_add(ahead), true).is_ok();
                assert_eq!(ok, wait >= 61, "{size} bytes, {wait} s, {ahead} ahead");
            }
        }
    }
}

/// One guest that sends 20 segments of an honest handshake and of its double for a denied server, in
/// any order; half of those that pass have a wrong checksum: the gate has seen them, the server drops
/// them. The name of a denied server that one has read.
fn half_of_it_with_a_wrong_checksum<const R: u32>(d: &mut Dice) -> Option<String> {
    let cuts = [0, 40, 200, 206, 246, 406, 409];
    let whole = |name| {
        let h = hello_of(200, &[sni(name)]);
        [&h[..], &record(0x14, &[1]), &h, &[0x17; 3]].concat()
    };
    let (honest, double) = (whole("ok.io"), whole("no.io"));
    let mut r = Rig::new();
    let (mut start, mut next) = (ISN.wrapping_add(1), 0);
    let _ = r.syn(ISN, true);
    for _ in 0..20 {
        let arrives = d.below(2) == 0;
        match d.below(12) {
            0 => {
                r.now += 200;
                let isn = ISN.wrapping_add([0, 1 << 22, 1 << 31][d.below(3)]);
                let s = Segment {
                    now: r.now,
                    ..seg(isn, 0, tcp::SYN, 0)
                };
                if r.send_by::<R>(s, &[], arrives).is_ok() {
                    (start, next) = (isn.wrapping_add(1), 0);
                }
            }
            1 => {
                let flags = [tcp::ACK, tcp::RST, tcp::ACK | tcp::FIN][d.below(3)];
                let at = start.wrapping_add(cuts[next] as u32);
                let _ = r.send_by::<R>(seg(at, r.peer.top, flags, 0), &[], arrives);
            }
            2..5 if !r.server.got.is_empty() => {
                let said = [vec![], server_hello(RETRY), server_hello([9; 32])];
                let which = [0, 1, 1, 2][d.below(4)];
                r.speak(&said[which]);
                if which == 2 {
                    // It reads no second hello.
                    let got = std::mem::take(&mut r.server.got);
                    r.server.got = vec![0x17; got.len()];
                    r.read.push(got);
                }
            }
            _ => {
                let from = if d.below(3) == 0 {
                    d.below(6)
                } else {
                    next.min(5)
                };
                let to = from + 1 + d.below(6 - from);
                let bytes = [&honest, &honest, &double][d.below(3)];
                let bytes = &bytes[cuts[from]..cuts[to]];
                let at = start.wrapping_add(cuts[from] as u32);
                let s = seg(at, r.peer.top, tcp::ACK, bytes.len());
                if r.send_by::<R>(s, bytes, arrives).is_ok() {
                    next = next.max(to);
                }
            }
        }
    }
    let name = |got: &Vec<u8>| {
        let r = tls::read(got);
        let mut names = r.hellos.into_iter().flatten().chain(r.early);
        names.find(|n| n != "ok.io")
    };
    r.read.iter().chain([&r.server.got]).find_map(name)
}

/// The ways of three reviews to have an answer of an older connection taken for one of the new. All need a new
/// connection less than 61 s after a segment of the guest, a reset at the last, that the server can answer.
#[test]
fn an_answer_of_an_older_connection_never_meets_a_new_one() {
    let h = hello_of(200, &[sni("ok.io")]);
    // Connections far apart, one after the other, with answers 30 s on their way.
    let mut r = Rig::new();
    r.syn(u32::MAX, true).unwrap();
    r.send(seg(0, 7001, tcp::ACK, 200), &h, true).unwrap();
    r.send(seg(200, 7001, tcp::RST, 0), &[], true).unwrap();
    for (now, seq) in [(1, 0x7fff_ffff), (31, 0xc0ff_ffff), (60, 0x400f_ffff)] {
        r.now = now;
        assert_eq!(r.syn(seq, true), Err(why::SYN_REUSE), "{now} s");
    }
    // The guest is silent for minutes. Then it resets the connection, which the server answers a moment before,
    // and wants the next one at once: just before the old numbers, far away, or right after the hello.
    for quiet in [60, 61, 275, 3000] {
        for flags in [tcp::RST, tcp::ACK] {
            let mut r = Rig::new();
            r.syn(ISN, true).unwrap();
            r.data(0, &h).unwrap();
            r.speak(&server_hello(RETRY));
            r.now = quiet;
            r.bare(200, flags).unwrap();
            for wait in [0, 1, 30, 60] {
                r.now = quiet + wait;
                for ahead in [10, 0x8000_0300, 0x4010_0000, 201 + 65_537] {
                    let seq = ISN.wrapping_add(ahead);
                    assert_eq!(r.syn(seq, true), Err(why::SYN_REUSE), "{wait} s");
                }
            }
        }
    }
    // The server still has the old connection when the next SYN comes, and the guest's reset ends it.
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    r.data(0, &h).unwrap();
    r.now = 275;
    let start = ISN.wrapping_add(10);
    r.syn(start, true).unwrap();
    r.bare(200, tcp::RST).unwrap();
    assert!(!r.server.up);
    assert_eq!(r.syn(start, true), Err(why::SYN_REUSE));
}

/// The second bar: until the flow is open an answer counts only within 16 MB of the last one, in both numbers.
#[test]
fn an_answer_far_from_the_last_one_does_not_count() {
    let soon = 1 << 24;
    for ahead in [
        soon - 1,
        soon,
        soon + 1,
        1 << 29,
        0u32.wrapping_sub(soon + 1),
        0u32.wrapping_sub(soon + 2),
    ] {
        for (seq, ack) in [(0, ahead), (ahead, 0)] {
            let mut r = retried(200);
            let before = r.peer;
            let (top, acked) = (before.top, before.acked);
            let s = seg(
                top.wrapping_add(seq),
                acked.wrapping_add(ack),
                tcp::ACK | tcp::FIN,
                0,
            );
            // The FIN has a number too.
            let off = if seq != 0 { seq.wrapping_add(1) } else { ack };
            let far = off.wrapping_add(soon) > 2 * soon;
            r.reply(s, &[]);
            assert_eq!(r.peer == before, far, "{seq:#x}, {ack:#x}");
        }
    }
    // On an open flow a window.
    for (ahead, far) in [(WINDOW, false), (WINDOW + 1, true), (1 << 31, true)] {
        for (seq, ack) in [(0, ahead), (ahead, 0)] {
            let h = hello(&[sni("ok.io")]);
            let mut r = Rig::new();
            r.syn(ISN, true).unwrap();
            r.data(0, &h).unwrap();
            r.speak(&server_hello([9; 32]));
            r.data(h.len() as u32, &[0x17]).unwrap();
            assert_eq!(r.gate.phase, phase::FREE);
            let before = r.peer;
            let (top, acked) = (before.top.wrapping_add(seq), before.acked.wrapping_add(ack));
            r.reply(seg(top, acked, tcp::ACK, 0), &[]);
            assert_eq!(r.peer == before, far, "{seq:#x}, {ack:#x}");
        }
    }
}

/// The same bar for the guest, or the server's answer to a FIN far ahead would not count and the end be missed.
#[test]
fn the_guest_sends_no_further_ahead_than_an_answer_counts() {
    let h = hello(&[sni("ok.io")]);
    for (phase, most) in [
        (phase::AFTER, 1u32 << 24),
        (phase::OPEN, 1 << 24),
        (phase::FREE, 1 << 30),
    ] {
        for fin in [0, 1] {
            for (ahead, passes) in [(most, true), (most + 1, false), (most * 2, false)] {
                let mut r = Rig::new();
                r.syn(ISN, true).unwrap();
                r.data(0, &h).unwrap();
                // OPEN: the server has yet to acknowledge the last gated byte.
                let unread = (phase == phase::OPEN) as u32;
                let ack = r.server.start.wrapping_add(h.len() as u32 - unread);
                let said = server_hello([9; 32]);
                r.reply(seg(r.server.next, ack, tcp::ACK, said.len()), &said);
                if phase != phase::AFTER {
                    // The first segment after the answer finds the flow open.
                    r.data(0, &h[..1]).unwrap();
                }
                assert_eq!(r.gate.phase, phase);
                // A FIN takes a number too.
                let end = r.peer.acked.wrapping_add(ahead);
                let flags = tcp::ACK | if fin == 1 { tcp::FIN } else { 0 };
                let s = seg(end.wrapping_sub(fin), r.peer.top, flags, 0);
                assert_eq!(
                    r.send(s, &[], false).is_ok(),
                    passes,
                    "{phase} {fin} {ahead:#x}"
                );
                if passes {
                    r.reply(seg(r.peer.top, end, tcp::ACK, 0), &[]);
                    assert_eq!(r.peer.acked, end, "{phase} {fin}");
                }
            }
        }
    }
}

/// The segment that finds the flow open may not lie before its start either.
#[test]
fn the_segment_that_opens_a_flow_lies_in_it() {
    let mut r = Rig::new();
    r.syn(ISN, true).unwrap();
    r.data(0, &hello(&[sni("ok.io")])).unwrap();
    r.speak(&server_hello([9; 32]));
    assert_eq!(r.gate.phase, phase::AFTER);
    let before = 0u32.wrapping_sub(1);
    assert_eq!(r.data(before, &[0x17]), Err(why::OUT_OF_ORDER));
    assert_eq!(r.gate.phase, phase::FREE);
}

/// The gate sees a frame with a wrong checksum, and the server does not take it. The gate goes by what
/// the server acknowledged and keeps what it let through, so that opens nothing.
#[test]
fn f4_frames_that_the_server_drops_open_nothing() {
    let tries = |check: fn(&mut Dice) -> Option<String>| {
        let mut d = Dice(23);
        (0..300_000).filter(|_| check(&mut d).is_some()).count()
    };
    assert_eq!(tries(half_of_it_with_a_wrong_checksum::<ALL>), 0);
    // Gates that take what they have seen for what the server has.
    let first = tries(half_of_it_with_a_wrong_checksum::<{ ALL & !rule::REWRITE }>);
    let open = tries(half_of_it_with_a_wrong_checksum::<{ ALL & !rule::ACKED }>);
    println!("of 300000: without REWRITE {first}, without ACKED {open}");
    assert!(first > 100 && open > 10);
}
