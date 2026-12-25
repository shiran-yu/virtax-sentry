//! Hello Gate: the rules that decide which bytes of a guest-opened TCP flow may
//! leave before its TLS ClientHello has been read and its server name granted.
//!
//! Pure functions, run unchanged by the BPF programs, the daemon's tests and the
//! model checker (`sentry-model`). The caller owns the packet and the maps:
//!
//! ```text
//! guest -> server   classify, arrive; for READ: store, load, read, look the name up, settle
//! server -> guest   says (only for the byte at `Peer::first`), answer
//! ```
//!
//! **What holds.** Until the server has acknowledged them, all copies of a gated
//! byte that leave the host are equal, so it does not matter which copy a
//! receiver keeps. No server name leaves in full unless it is granted.
//!
//! **What the caller must do.**
//! - One lock for each flow guards `Gate`, `Peer` and the buffer, for reading as well: held
//!   from before `through` or `arrive` to after `settle`, and around `answer`. A segment that does not get
//!   it is dropped, in either direction.
//! - A flow entry stays for `QUIET` seconds after the guest's last segment: `Gate` remembers when that was.
//!   While the server may keep the connection it stays too, as `Peer` knows which SYN it confirmed.
//! - The buffer belongs to one life of the flow. A SYN that passes makes it void,
//!   and a missing buffer drops the segment.
//! - `READ`: store first, then load, and pass the frame only if `settle` returns `OK`.
//! - Every rule in `rule::ALL` is on. The parameter exists for the model checker,
//!   which shows a counterexample for each rule left out.
//!
//! **What it takes from the server.** A server that has answered with a ServerHello
//! which is no HelloRetryRequest reads no second hello on that connection.
//!
//! **For the verifier.** No slices, no panics, loops with constant bounds. Every
//! buffer index goes through `byte`, which masks it where the compiler can no longer
//! drop the mask. `forget` keeps the number of states it follows small. `read` belongs
//! behind a tail call.

use crate::{SipHash24, SipHashKey, ascii_lower, v2};

/// Size of the scratch buffer. A power of two, so that a mask bounds every index.
pub const SPACE: usize = 8192;
/// The longest hello, records included. A second one gets the room of the first.
pub const ROOM: u32 = v2::HELLO_ROOM as u32;
pub const MOST_RECORDS: u32 = 16;
pub const MOST_EXTENSIONS: u32 = 64;
/// ChangeCipherSpec and alert records read over after a hello.
pub const MOST_SKIPPED: u8 = 4;
/// For so many seconds after the guest's last segment, a reset included, no new connection starts on the same
/// addresses and ports. So nothing of an older connection is on its way when a new one starts, if a segment and
/// the answer to it take no more than 60 s together. Linux counts on the same with its TIME_WAIT. One more, as
/// the clock counts whole seconds. The last SYN that Linux sends again, after 67 s, passes.
pub const QUIET: u16 = 61;
/// No receiver offers a larger window (RFC 7323).
pub const WINDOW: u32 = 1 << 30;
/// Until the server has acknowledged every gated byte: how far its answer may be from the last one, and how far
/// ahead of that the guest may send. A second bar for an answer that comes in spite of `QUIET`: later than any
/// should, or of a server that gave its connection up by itself.
const SOON: u32 = 1 << 24;
/// Bytes of the server's first segment that `says` wants.
pub const HEAD: usize = 43;

/// The held bytes, `v2::HelloBuf::bytes`.
pub type Raw = [u8; v2::HELLO_BYTES];

/// The joined handshake bytes; `v2::HelloTmp::bytes` is aligned like this.
#[repr(C, align(8))]
pub struct Scratch(pub [u8; SPACE]);

pub mod tcp {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
}

/// `Gate::phase`. Zero is no flow.
pub mod phase {
    pub const NONE: u8 = 0;
    /// A SYN left; no data until the server confirms its sequence number.
    pub const SYN: u8 = 1;
    /// Reading the first hello.
    pub const HELLO: u8 = 2;
    /// A granted hello left; a second one may follow.
    pub const AFTER: u8 = 3;
    /// Classified; the gated bytes are still kept equal.
    pub const OPEN: u8 = 4;
    /// The server has acknowledged every gated byte.
    pub const FREE: u8 = 5;
    pub const DENIED: u8 = 6;
    /// The connection is over: only a new SYN leads on.
    pub const CLOSED: u8 = 7;
}

/// Why a segment is dropped. `OK` is a pass.
pub mod why {
    pub const OK: u8 = 0;
    pub const MALFORMED: u8 = 1;
    pub const CHECKSUM: u8 = 2;
    pub const SYN_DATA: u8 = 3;
    pub const MULTIPATH: u8 = 4;
    /// A new SYN too close to the old connection's sequence numbers.
    pub const SYN_REUSE: u8 = 5;
    pub const NO_FLOW: u8 = 6;
    pub const URGENT: u8 = 7;
    pub const UNCONFIRMED: u8 = 8;
    pub const BAD_ACK: u8 = 9;
    pub const OUT_OF_ORDER: u8 = 10;
    pub const CLOSED: u8 = 11;
    pub const DENIED: u8 = 12;
    pub const TOO_BIG: u8 = 13;
    pub const NOT_TLS: u8 = 14;
    pub const SERVER_NOT_TLS: u8 = 15;
    pub const BAD_HELLO: u8 = 16;
    pub const NO_NAME: u8 = 17;
    pub const TWO_NAMES: u8 = 18;
    pub const NOT_GRANTED: u8 = 19;
    pub const OTHER_NAME: u8 = 20;
    pub const EARLY_DATA: u8 = 21;
    pub const ENCRYPTED_NAME: u8 = 22;
    pub const THIRD_HELLO: u8 = 23;
}

/// One bit per rule. The kernel always runs `ALL`.
pub mod rule {
    /// Data waits until a SYN-ACK confirms the SYN's sequence number.
    pub const CONFIRM: u32 = 1 << 0;
    /// Only a HelloRetryRequest, or an answer that cannot be read, lets a hello follow.
    pub const RETRY: u32 = 1 << 1;
    /// A new connection waits until the guest has been silent for `QUIET` seconds.
    pub const QUIET: u32 = 1 << 2;
    pub const SYN_DATA: u32 = 1 << 3;
    /// A gated segment that starts past the bytes read so far is dropped.
    pub const IN_ORDER: u32 = 1 << 4;
    /// So is one that starts before the first byte.
    pub const BEFORE: u32 = 1 << 5;
    /// Bytes already read are written back over a segment that overlaps them.
    pub const REWRITE: u32 = 1 << 6;
    pub const URGENT: u32 = 1 << 7;
    /// The guest may acknowledge only what the server has sent (SYN cookies).
    pub const ACK_RANGE: u32 = 1 << 8;
    /// A reset or a finished close ends the flow (SYN cookies again).
    pub const CLOSE: u32 = 1 << 9;
    /// A name is judged as soon as it is complete, not when its hello is.
    pub const EARLY_NAME: u32 = 1 << 10;
    /// ChangeCipherSpec and alert records are read over; they open nothing.
    pub const SKIP: u32 = 1 << 11;
    /// The record after the first hello is read at all.
    pub const SECOND: u32 = 1 << 12;
    pub const SAME_NAME: u32 = 1 << 13;
    pub const EARLY_DATA: u32 = 1 << 14;
    /// A hello and its last record end together.
    pub const RECORD_END: u32 = 1 << 15;
    pub const ONE_NAME: u32 = 1 << 16;
    pub const NEED_NAME: u32 = 1 << 17;
    pub const ENCRYPTED: u32 = 1 << 18;
    /// Nothing follows a hello before the server has answered in TLS.
    pub const ANSWERED: u32 = 1 << 19;
    /// The bytes that opened the flow are kept equal as well.
    pub const HOLD: u32 = 1 << 20;
    /// Gated bytes are kept equal until the server acknowledges them.
    pub const ACKED: u32 = 1 << 21;
    pub const GRANT: u32 = 1 << 22;
    /// `classify`: the IP length counts, and a GSO frame may not exceed it.
    pub const LENGTH: u32 = 1 << 23;
    pub const TRAILER: u32 = 1 << 24;
    pub const FRAGMENT: u32 = 1 << 25;
    pub const OPTIONS: u32 = 1 << 26;
    /// A FIN ends the stream after everything sent, once.
    pub const ONE_END: u32 = 1 << 27;
    /// A segment further than any window from what the server has is dropped.
    pub const WINDOW: u32 = 1 << 28;
    pub const ALL: u32 = u32::MAX;
}

#[inline(always)]
const fn on(rules: u32, rule: u32) -> bool {
    rules & rule != 0
}

/// Header fields of an Ethernet, IPv4, TCP frame as loaded, in host byte order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    /// `skb->len`, Ethernet header included.
    pub len: u32,
    pub gso_size: u32,
    pub version_ihl: u8,
    pub total: u16,
    pub fragment: u16,
    /// The TCP byte that holds the data offset.
    pub offset: u8,
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Segment {
    pub seq: u32,
    pub ack: u32,
    /// Payload bytes the receiver will see.
    pub len: u32,
    /// Where the payload starts in the frame.
    pub at: u32,
    pub flags: u8,
    /// Set by the caller from `multipath`, for a SYN.
    pub multipath: bool,
    /// Seconds on a monotonic clock, set by the caller for every segment of the guest.
    pub now: u16,
}

/// The segment a frame carries, by the length that receivers go by.
///
/// The host cuts a GSO frame by its real length and ignores the IP length, so
/// there the two must agree. Only Ethernet padding may follow the IP packet.
/// IP options are refused: a source route sends the packet somewhere else.
#[inline(always)]
pub fn classify<const R: u32>(f: &Frame) -> Result<Segment, u8> {
    if on(R, rule::OPTIONS) && f.version_ihl != 0x45 {
        return Err(why::MALFORMED);
    }
    if on(R, rule::FRAGMENT) && f.fragment & 0x3fff != 0 {
        return Err(why::MALFORMED);
    }
    let ip = 14;
    let have = f.len.wrapping_sub(ip);
    if f.len < ip + 40 {
        return Err(why::MALFORMED);
    }
    let mut total = f.total as u32;
    // A GSO frame over 64 KB has no room for its length.
    if total == 0 && f.gso_size != 0 {
        total = have;
    }
    if !on(R, rule::LENGTH) {
        total = have;
    }
    if total > have {
        return Err(why::MALFORMED);
    }
    if on(R, rule::TRAILER) && total != have && (f.gso_size != 0 || f.len > 60) {
        return Err(why::MALFORMED);
    }
    let head = 20 + (f.offset >> 4) as u32 * 4;
    if head < 40 || total < head {
        return Err(why::MALFORMED);
    }
    Ok(Segment {
        seq: f.seq,
        ack: f.ack,
        len: total - head,
        at: ip + head,
        flags: f.flags,
        multipath: false,
        now: 0,
    })
}

/// `ip_summed` value of a checksum the host still has to fill in.
pub const CHECKSUM_PARTIAL: u8 = 3;

/// The host writes a partial checksum after every tcx program has run, at a place
/// the guest chose. It must be the checksum field of the L4 header.
/// `start` and `l4` count from `skb->head`; `start`, `offset` and `ip_summed` are
/// read from the sk_buff at BTF offsets.
#[inline(always)]
pub fn checksum_ok(ip_summed: u8, start: u16, offset: u16, l4: u32, proto: u8) -> bool {
    let field = match proto {
        6 => 16,
        17 => 6,
        _ => return ip_summed != CHECKSUM_PARTIAL,
    };
    ip_summed != CHECKSUM_PARTIAL || (start as u32 == l4 && offset == field)
}

/// True if a SYN's options ask for Multipath TCP, or cannot be read.
///
/// An MPTCP server puts the stream together by numbers in later options, not by
/// TCP sequence. Refused in the SYN it is never used, and Linux falls back.
#[inline(always)]
pub fn multipath(options: &[u8; 64], len: u32) -> bool {
    let len = if len > 40 { 40 } else { len };
    // Bytes left of the option being passed over, and whether a size byte is due.
    let (mut skip, mut size) = (0u32, false);
    for i in 0..40u32 {
        if i >= len {
            break;
        }
        let b = options[i as usize] as u32;
        if skip != 0 {
            skip -= 1;
        } else if size {
            if b < 2 || i - 1 + b > len {
                return true;
            }
            skip = b - 2;
            size = false;
        } else if b == 0 {
            return false;
        } else if b == 30 {
            return true;
        } else {
            size = b != 1;
        }
    }
    size
}

/// What the guest has sent on a flow. Written by `sentry_ingress` only.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Gate {
    /// The first hello's name, hashed.
    pub hash: u64,
    /// Sequence number of the first payload byte.
    pub start: u32,
    /// One past the highest sequence number sent.
    pub top: u32,
    pub _p: [u8; 4],
    /// `Segment::now` of the last segment that passed.
    pub since: u16,
    /// Offset of the first held byte from `start`.
    pub base: u16,
    /// Bytes from `base` that are fixed: every copy that leaves is equal.
    pub have: u16,
    /// Where the record to read next starts. In `FREE`: 1 once 2 GB have been sent.
    pub scan: u16,
    pub phase: u8,
    pub hellos: u8,
    pub skipped: u8,
    pub fin: u8,
}

/// What the server has sent. Written by `sentry_egress` only.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Peer {
    /// The guest's first payload byte, as the SYN-ACK acknowledges it.
    pub confirms: u32,
    pub first: u32,
    pub top: u32,
    pub acked: u32,
    pub bits: u8,
    pub _p: [u8; 3],
}

pub mod peer {
    pub const VALID: u8 = 1;
    /// Its first byte starts a TLS handshake or alert record.
    pub const TLS: u8 = 2;
    pub const OTHER: u8 = 4;
    pub const FIN: u8 = 8;
    pub const RST: u8 = 16;
    /// Its first segment is a ServerHello that asks for no second hello.
    pub const HELLO: u8 = 32;
}

pub const PASS: u8 = 0;
pub const DROP: u8 = 1;
/// Load the new bytes, `read` them, then `settle`.
pub const READ: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// `PASS`, `DROP` or `READ`.
    pub act: u8,
    pub why: u8,
    /// The segment holds more new bytes than `load` takes in.
    pub more: bool,
    pub _p: u8,
    /// Copy this many bytes of the buffer, from `from` on, over the payload's start.
    pub store: u32,
    pub from: u32,
    /// Then append `load` bytes, from payload offset `load_at`, at `Gate::have`.
    pub load_at: u32,
    pub load: u32,
}

#[inline(always)]
fn pass() -> Step {
    Step::default()
}

#[inline(always)]
fn drop(why: u8) -> Step {
    Step {
        act: DROP,
        why,
        ..Step::default()
    }
}

/// `a` is at or after `b` in sequence space.
#[inline(always)]
fn reached(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) < 1 << 31
}

/// Seconds since the last segment that passed.
#[inline(always)]
fn silent(g: &Gate, now: u16) -> u16 {
    let seconds = now.wrapping_sub(g.since);
    // Another processor read its clock later and was here first; a host that stands still makes that seconds.
    // No more than a minute, as the server alone can keep a flow for hours.
    if seconds > u16::MAX - 64 { 0 } else { seconds }
}

/// Notes a segment that leaves.
#[inline(always)]
fn sent(g: &mut Gate, s: &Segment) {
    g.since = g.since.wrapping_add(silent(g, s.now));
    if s.flags & tcp::RST != 0 {
        return;
    }
    let fin = (s.flags & tcp::FIN) as u32;
    let end = s.seq.wrapping_add(s.len).wrapping_add(fin);
    if s.len + fin != 0 && reached(end, g.top) {
        g.top = end;
        if g.phase == phase::FREE && end.wrapping_sub(g.start) >= 1 << 31 {
            g.scan = 1;
        }
    }
    if fin != 0 {
        g.fin = 1;
    }
}

/// True if a server has confirmed the SYN that `g` starts from.
#[inline(always)]
fn confirmed(g: &Gate, p: &Peer) -> bool {
    p.bits & peer::VALID != 0 && p.confirms == g.start
}

/// The same for both sides, or an answer to what the guest sent far ahead would not count.
#[inline(always)]
fn reach(g: &Gate) -> u32 {
    if g.phase < phase::FREE { SOON } else { WINDOW }
}

/// True if the segment ends within reach of what the server has acknowledged, and does
/// not lie before the connection's start: an old SYN may have opened another one there.
#[inline(always)]
fn near(g: &Gate, p: &Peer, s: &Segment) -> bool {
    // With the number that a FIN takes, as the server's acknowledgement has it.
    let end = s
        .seq
        .wrapping_add(s.len)
        .wrapping_add((s.flags & tcp::FIN) as u32);
    end.wrapping_sub(p.acked).wrapping_add(reach(g)) <= 2 * reach(g)
        && (g.phase != phase::FREE || g.scan != 0 || s.seq.wrapping_sub(g.start) < 1 << 31)
}

/// Plain data on an open flow, which is nearly all there is: true if it passes, and then nothing else
/// is to be done. On false go on with `arrive`, which would decide the same.
#[inline(always)]
pub fn through(g: &mut Gate, p: &Peer, s: &Segment) -> bool {
    if g.phase != phase::FREE
        || g.fin != 0
        || s.flags & (tcp::SYN | tcp::FIN | tcp::RST | tcp::URG | tcp::ACK) != tcp::ACK
        || p.bits & (peer::FIN | peer::RST) != 0
        || !confirmed(g, p)
        || !near(g, p, s)
    {
        return false;
    }
    sent(g, s);
    true
}

/// A segment from the guest on a flow the guest opened.
#[inline(always)]
pub fn arrive<const R: u32>(g: &mut Gate, p: &Peer, s: &Segment) -> Step {
    let step = judge::<R>(g, p, s);
    if step.act == PASS {
        sent(g, s);
    }
    step
}

#[inline(always)]
fn judge<const R: u32>(g: &mut Gate, p: &Peer, s: &Segment) -> Step {
    if s.flags & tcp::SYN != 0 {
        if s.flags & (tcp::ACK | tcp::RST | tcp::FIN) != 0 {
            return drop(why::MALFORMED);
        }
        // TCP Fast Open; the client falls back to a plain SYN.
        if on(R, rule::SYN_DATA) && s.len != 0 {
            return drop(why::SYN_DATA);
        }
        if s.multipath {
            return drop(why::MULTIPATH);
        }
        let start = s.seq.wrapping_add(1);
        // The same SYN again, before anything followed it.
        if g.phase == phase::SYN && start == g.start {
            return pass();
        }
        // The server may still have the connection it confirmed, however old that is.
        let known = p.bits & peer::VALID != 0 && p.confirms == start;
        if on(R, rule::QUIET) && (known || g.phase != phase::NONE && silent(g, s.now) < QUIET) {
            return drop(why::SYN_REUSE);
        }
        *g = Gate {
            start,
            top: start,
            since: s.now,
            phase: phase::SYN,
            ..Gate::default()
        };
        return pass();
    }
    if g.phase == phase::NONE {
        return drop(why::NO_FLOW);
    }
    if s.flags & tcp::RST != 0 {
        if s.len != 0 {
            return drop(why::MALFORMED);
        }
        // After a lone SYN too: the server may have had an old connection on these ports, which this ends,
        // and its answers may still be on their way.
        if on(R, rule::CLOSE) {
            g.phase = phase::CLOSED;
        }
        return pass();
    }
    if s.flags & tcp::ACK == 0 {
        return drop(why::MALFORMED);
    }
    // TLS never uses it, and it takes a byte out of the receiver's stream.
    if on(R, rule::URGENT) && s.flags & tcp::URG != 0 {
        return drop(why::URGENT);
    }

    if on(R, rule::CONFIRM) && !confirmed(g, p) {
        return drop(why::UNCONFIRMED);
    }
    if on(R, rule::WINDOW) && !near(g, p, s) {
        return drop(why::OUT_OF_ORDER);
    }
    // A server that uses SYN cookies takes any matching pair of numbers for the start
    // of a connection, a bare ACK's included.
    if on(R, rule::ACK_RANGE) && g.phase != phase::FREE && !reached(p.top, s.ack) {
        return drop(why::BAD_ACK);
    }
    // The first FIN fixes the end of the stream, or its acknowledgement would not tell
    // that the connection is over.
    let fin = (s.flags & tcp::FIN) as u32;
    let end = s.seq.wrapping_add(s.len).wrapping_add(fin);
    let past = end != g.top && reached(end, g.top);
    if on(R, rule::ONE_END) && (fin != 0 && !reached(end, g.top) || g.fin != 0 && past) {
        return drop(why::OUT_OF_ORDER);
    }
    if g.phase < phase::DENIED {
        if g.phase == phase::SYN {
            g.phase = phase::HELLO;
        }
        let done = g.fin != 0 && p.bits & peer::FIN != 0 && reached(p.acked, g.top);
        if on(R, rule::CLOSE) && (done || p.bits & peer::RST != 0) {
            g.phase = phase::CLOSED;
        } else if on(R, rule::ANSWERED) && p.bits & peer::OTHER != 0 {
            g.phase = phase::DENIED;
            return drop(why::SERVER_NOT_TLS);
        }
    }
    if g.phase >= phase::DENIED {
        // Only resets (above) and an ACK without data: the last one of a finished close, or
        // the one that asks a server for its reset again, when data before it was lost.
        let over = g.fin != 0 || p.bits & peer::RST != 0;
        let bare = s.len + fin == 0 && s.seq == g.top && reached(p.top, s.ack);
        if g.phase == phase::CLOSED && over && bare {
            return pass();
        }
        return drop(if g.phase == phase::CLOSED {
            why::CLOSED
        } else {
            why::DENIED
        });
    }

    let mut have = g.have as u32;
    let fixed = g.start.wrapping_add(g.base as u32).wrapping_add(have);
    let acked = reached(p.acked, fixed);
    if g.phase == phase::AFTER {
        let answer = if on(R, rule::RETRY) {
            peer::HELLO
        } else {
            peer::TLS
        };
        if p.bits & answer != 0 {
            g.phase = phase::OPEN;
        } else if (acked || !on(R, rule::ACKED))
            && have == g.scan as u32
            && s.len != 0
            && s.seq == fixed
        {
            // The server has the first hello and the guest has moved on: use its room again.
            g.base += g.have;
            g.have = 0;
            g.scan = 0;
            have = 0;
        }
    }
    if g.phase == phase::OPEN && acked {
        g.phase = phase::FREE;
        g.scan = 0;
    }
    // Asked again: this segment may be the one that finds the flow open.
    if g.phase == phase::FREE && on(R, rule::WINDOW) && !near(g, p, s) {
        return drop(why::OUT_OF_ORDER);
    }
    if g.phase == phase::FREE || (g.phase == phase::OPEN && !on(R, rule::ACKED)) {
        return pass();
    }
    let rel = s.seq.wrapping_sub(g.start.wrapping_add(g.base as u32));
    // A bare ACK there may open a connection too, for bytes of an older one.
    if rel >= 1 << 31 && on(R, rule::BEFORE) {
        return drop(why::OUT_OF_ORDER);
    }
    if s.len == 0 {
        return pass();
    }
    if rel >= 1 << 31 {
        return pass();
    }
    let mut step = pass();
    if rel < have {
        step.store = if s.len < have - rel {
            s.len
        } else {
            have - rel
        };
        step.from = rel;
    }
    let old = step.store;
    if !on(R, rule::REWRITE) {
        step.store = 0;
    }
    if g.phase == phase::OPEN || old == s.len {
        return step;
    }
    if rel > have {
        if on(R, rule::IN_ORDER) {
            return drop(why::OUT_OF_ORDER);
        }
        return pass();
    }
    if on(R, rule::ANSWERED) && g.phase == phase::AFTER && p.bits & peer::TLS == 0 {
        return drop(why::EARLY_DATA);
    }
    let new = s.len - old;
    let room = ROOM.wrapping_sub(have);
    if have >= ROOM {
        g.phase = phase::DENIED;
        return drop(why::TOO_BIG);
    }
    step.act = READ;
    step.load_at = old;
    step.load = if new < room { new } else { room };
    step.more = new > room;
    step
}

/// The random of a ServerHello that is a HelloRetryRequest (RFC 8446, 4.1.3).
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// What the first `len` bytes of a server's stream say, as `peer` bits. `head` holds
/// all `HEAD` of them, or just the first one when there are fewer.
#[inline(always)]
pub fn says(head: &[u8; HEAD], len: u32) -> u8 {
    if len == 0 {
        return 0;
    }
    if head[0] != 0x16 && head[0] != 0x15 {
        return peer::OTHER;
    }
    // One record that holds the message up to its random; else wait and see.
    let record = (head[3] as u32) << 8 | head[4] as u32;
    if len < HEAD as u32 || head[0] != 0x16 || record < 38 || head[5] != 2 {
        return peer::TLS;
    }
    let mut other = 0;
    for i in 0..32 {
        other |= head[11 + i] ^ RETRY[i];
    }
    if other == 0 {
        peer::TLS
    } else {
        peer::TLS | peer::HELLO
    }
}

/// A segment from the server. `said` is what `says` makes of its first bytes; it counts
/// only where `s.seq` is `p.first`, so elsewhere the caller may pass 0.
#[inline(always)]
pub fn answer(p: &mut Peer, g: &Gate, s: &Segment, said: u8) {
    // Whatever belongs to another connection than the guest's last SYN says nothing.
    if s.flags & tcp::SYN != 0 {
        if s.flags & tcp::ACK == 0 || s.ack != g.start {
            return;
        }
        let first = s.seq.wrapping_add(1);
        if confirmed(g, p) && (p.top != p.first || p.bits != peer::VALID) {
            // A new number after data: that connection is gone, and an old copy of the
            // SYN has opened another.
            if first != p.first {
                p.bits |= peer::RST;
            }
        } else {
            // A server that uses SYN cookies picks a new number for every SYN-ACK.
            *p = Peer {
                confirms: s.ack,
                first,
                top: first,
                acked: s.ack,
                bits: peer::VALID,
                _p: [0; 3],
            };
        }
        return;
    }
    if !confirmed(g, p) {
        return;
    }
    if s.flags & tcp::RST != 0 {
        // The guest ignores one from before its window. Data may have been lost before this.
        if s.seq.wrapping_sub(p.top) < WINDOW {
            p.bits |= peer::RST;
        }
        return;
    }
    let fin = (s.flags & tcp::FIN) as u32;
    let end = s.seq.wrapping_add(s.len).wrapping_add(fin);
    // An older connection's, long on its way. What the guest has sent is no measure: it can send far ahead.
    let near = reach(g);
    if end.wrapping_sub(p.top).wrapping_add(near) > 2 * near
        || s.flags & tcp::ACK != 0 && s.ack.wrapping_sub(p.acked).wrapping_add(near) > 2 * near
    {
        return;
    }
    // Only once: after 4 GB the same number comes round again.
    if s.len != 0 && s.seq == p.first && p.bits & (peer::TLS | peer::OTHER) == 0 {
        p.bits |= said & (peer::TLS | peer::OTHER | peer::HELLO);
    }
    if fin != 0 {
        p.bits |= peer::FIN;
    }
    if reached(end, p.top) {
        p.top = end;
    }
    if s.flags & tcp::ACK != 0 && reached(s.ack, p.acked) {
        p.acked = s.ack;
    }
}

/// `Seen::state`
pub const MORE: u8 = 0;
/// A whole hello ends at `end`.
pub const HELLO: u8 = 1;
/// No hello can follow; the bytes up to `end` decided that.
pub const OPEN: u8 = 2;
pub const BAD: u8 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The name, hashed as `siphash_2_4_lower` does; 0 while it is not complete.
    pub hash: u64,
    pub end: u32,
    /// Where the hello's first record starts.
    pub scan: u32,
    pub state: u8,
    pub why: u8,
    pub skipped: u8,
    /// The hello carries Encrypted ClientHello, real or GREASE.
    pub encrypted: bool,
    pub _p: u32,
}

#[inline(always)]
fn bad(why: u8) -> Seen {
    Seen {
        state: BAD,
        why,
        ..Seen::default()
    }
}

/// `black_box` keeps the mask on the very register the load uses, which is what
/// the verifier has to see.
#[inline(always)]
fn byte<const N: usize>(b: &[u8; N], at: u64) -> u64 {
    let mask = if N < SPACE { 0xfff } else { SPACE as u64 - 1 };
    b[(core::hint::black_box(at) & mask) as usize] as u64
}

#[inline(always)]
fn two<const N: usize>(b: &[u8; N], at: u64) -> u64 {
    byte(b, at) << 8 | byte(b, at + 1)
}

/// Sends a value through the scratch map, so that the verifier forgets how it came
/// about. Otherwise it follows every way through one loop into the next.
#[inline(always)]
fn forget(hs: &mut Scratch, v: u64) -> u64 {
    let at = (&raw mut hs.0[SPACE - 8]).cast::<u64>();
    unsafe {
        at.write_volatile(v);
        at.read_volatile()
    }
}

struct Walk {
    at: u64,
    name_at: u64,
    name_len: u64,
    why: u8,
    encrypted: bool,
    over: bool,
}

/// One extension of a hello of `whole` bytes, of which `out` are here.
#[inline(always)]
fn extension<const R: u32>(hs: &[u8; SPACE], out: u64, whole: u64, w: &mut Walk) {
    let at = w.at;
    if at + 4 > out {
        w.over = true;
        // At the hello's end nothing may be left over.
        if at != whole && at + 4 > whole {
            w.why = why::BAD_HELLO;
        }
        return;
    }
    let kind = two(hs, at);
    let len = two(hs, at + 2);
    let next = at + 4 + len;
    if next > whole {
        w.why = why::BAD_HELLO;
        w.over = true;
        return;
    }
    if kind == 42 && on(R, rule::EARLY_DATA) {
        w.why = why::EARLY_DATA;
        w.over = true;
        return;
    }
    // encrypted_client_hello, and encrypted_server_name of the drafts before it.
    if kind == 0xfe0d || kind == 0xffce {
        w.encrypted = true;
    }
    if next > out {
        w.over = true;
        return;
    }
    if kind == 0 && (w.name_len == 0 || on(R, rule::ONE_NAME)) {
        if w.name_len != 0 {
            w.why = why::TWO_NAMES;
            w.over = true;
            return;
        }
        // A list of exactly one host name.
        let name = two(hs, at + 7);
        if len < 6
            || two(hs, at + 4) + 2 != len
            || byte(hs, at + 6) != 0
            || name + 5 != len
            || name > 255
        {
            w.why = why::BAD_HELLO;
            w.over = true;
            return;
        }
        w.name_at = at + 9;
        w.name_len = name;
    }
    w.at = next;
}

#[inline(always)]
fn hash(hs: &[u8; SPACE], at: u64, len: u64, key: SipHashKey) -> u64 {
    let mut len = core::hint::black_box(len) & 0xff;
    if len != 0 && byte(hs, at + len - 1) == b'.' as u64 {
        len -= 1;
    }
    let mut state = SipHash24::new(key.k0, key.k1);
    let blocks = len >> 3;
    for i in 0..32u64 {
        if i >= blocks {
            break;
        }
        let mut m = 0u64;
        for j in 0..8u64 {
            m |= (ascii_lower(byte(hs, at + i * 8 + j) as u8) as u64) << (j * 8);
        }
        state.compress_block(m);
    }
    let mut last = len << 56;
    for j in 0..7u64 {
        if j >= len & 7 {
            break;
        }
        last |= (ascii_lower(byte(hs, at + blocks * 8 + j) as u8) as u64) << (j * 8);
    }
    let h = state.finish(last);
    if h == 0 { 1 } else { h }
}

/// Reads the gated bytes `raw[..have]` from `Gate::scan` on: the records after a
/// hello first, then a hello split over any records.
///
/// `hs` is scratch for the joined handshake bytes. `copy(to, to_at, from, from_at,
/// len)` moves up to `ROOM` bytes between the buffers; in BPF it is a helper call.
#[inline(always)]
pub fn read<const R: u32>(
    g: &Gate,
    raw: &Raw,
    have: u32,
    hs: &mut Scratch,
    key: SipHashKey,
    copy: impl Fn(&mut Scratch, u64, &Raw, u64, u64) -> bool,
) -> Seen {
    let have = have as u64;
    if have > ROOM as u64 {
        return bad(why::TOO_BIG);
    }
    let mut at = g.scan as u64;
    let mut seen = Seen {
        skipped: g.skipped,
        scan: g.scan as u32,
        end: have as u32,
        ..Seen::default()
    };

    if g.hellos != 0 {
        let open = |end: u64| Seen {
            state: OPEN,
            end: end as u32,
            ..Seen::default()
        };
        let mut hello = false;
        for _ in 0..=MOST_SKIPPED {
            if at >= have {
                return seen;
            }
            let kind = byte(raw, at);
            // A server that waits for a second hello has to give up on this one (RFC 8446, 5), unless it
            // refused early data, and hellos that offer early data do not get here. For one that reads on
            // all the same see LIMITS.md.
            if kind == 0x17 {
                return open(at + 1);
            }
            if kind != 0x14 && kind != 0x15 && kind != 0x16 {
                return bad(why::NOT_TLS);
            }
            if at + 6 > have {
                return seen;
            }
            let len = two(raw, at + 3);
            if kind == 0x16 {
                if len == 0 {
                    return bad(why::NOT_TLS);
                }
                if byte(raw, at + 5) != 1 {
                    return open(at + 6);
                }
                hello = true;
                break;
            }
            if !on(R, rule::SKIP) {
                return open(at + 1);
            }
            let size = if kind == 0x14 { 1 } else { 2 };
            if len != size || seen.skipped >= MOST_SKIPPED {
                return bad(why::NOT_TLS);
            }
            if at + 5 + size > have {
                return seen;
            }
            at += 5 + size;
            seen.skipped += 1;
            seen.scan = at as u32;
        }
        if !hello {
            return seen;
        }
        if g.hellos >= 2 {
            return bad(why::THIRD_HELLO);
        }
        at = forget(hs, at);
        seen.skipped = forget(hs, seen.skipped as u64) as u8;
        seen.scan = forget(hs, seen.scan as u64) as u32;
    }

    // Join the records' contents. `whole` is the hello's length once it is known.
    let (mut out, mut whole) = (0u64, 0u64);
    let (mut done, mut short) = (false, false);
    for i in 0..MOST_RECORDS {
        if at >= have {
            short = true;
            break;
        }
        let other = if i == 0 && g.hellos == 0 {
            why::NOT_TLS
        } else {
            why::BAD_HELLO
        };
        if byte(raw, at) != 0x16
            || (at + 1 < have && byte(raw, at + 1) != 3)
            || (at + 2 < have && byte(raw, at + 2) > 4)
        {
            return bad(other);
        }
        if at + 5 > have {
            short = true;
            break;
        }
        let len = two(raw, at + 3);
        if len == 0 {
            return bad(why::BAD_HELLO);
        }
        if at + 5 + len > ROOM as u64 {
            return bad(why::TOO_BIG);
        }
        let here = have - at - 5;
        let part = if len < here { len } else { here };
        if part != 0 && !copy(hs, out, raw, at + 5, part) {
            return bad(why::BAD_HELLO);
        }
        out += part;
        if out != 0 && byte(&hs.0, 0) != 1 {
            return bad(other);
        }
        if out >= 4 {
            whole = 4 + (byte(&hs.0, 1) << 16 | two(&hs.0, 2));
            if whole > ROOM as u64 {
                return bad(why::TOO_BIG);
            }
            if on(R, rule::RECORD_END) && out - part + len > whole {
                return bad(why::BAD_HELLO);
            }
        }
        if part < len {
            short = true;
            break;
        }
        at = forget(hs, at + 5 + len) & (SPACE as u64 - 1);
        out = forget(hs, out) & (SPACE as u64 - 1);
        whole = forget(hs, whole);
        if whole != 0 && out >= whole {
            done = true;
            break;
        }
    }
    if !done && !short {
        return bad(why::BAD_HELLO);
    }
    if !on(R, rule::RECORD_END) && done {
        out = whole;
    }

    at = forget(hs, at);
    out = forget(hs, out);
    whole = forget(hs, whole);
    let done = forget(hs, done as u64) != 0;
    if out > ROOM as u64 || whole > ROOM as u64 {
        return bad(why::BAD_HELLO);
    }

    // What is missing from a whole hello is an error; else it is still to come.
    let missing = if done { bad(why::BAD_HELLO) } else { seen };
    if out < 39 {
        return missing;
    }
    let session = byte(&hs.0, 38);
    if session > 32 {
        return bad(why::BAD_HELLO);
    }
    let mut p = 39 + session;
    if p + 2 > out {
        return missing;
    }
    p += 2 + two(&hs.0, p);
    if p + 1 > out {
        return missing;
    }
    p += 1 + byte(&hs.0, p);
    if p + 2 > out {
        // A hello without extensions ends here.
        return if done && p == whole {
            bad(why::NO_NAME)
        } else {
            missing
        };
    }
    if p + 2 + two(&hs.0, p) != whole {
        return bad(why::BAD_HELLO);
    }
    let mut w = Walk {
        at: p + 2,
        name_at: 0,
        name_len: 0,
        why: why::OK,
        encrypted: false,
        over: false,
    };
    for _ in 0..=MOST_EXTENSIONS {
        extension::<R>(&hs.0, out, whole, &mut w);
        if w.over {
            break;
        }
        w.at = forget(hs, w.at) & (SPACE as u64 - 1);
    }
    if w.why != why::OK {
        return bad(w.why);
    }
    if !w.over {
        return bad(why::BAD_HELLO);
    }
    w.name_at = forget(hs, w.name_at);
    w.name_len = forget(hs, w.name_len);
    w.encrypted = forget(hs, w.encrypted as u64) != 0;
    at = forget(hs, at);
    if w.name_len != 0 && (done || on(R, rule::EARLY_NAME)) {
        seen.hash = hash(&hs.0, w.name_at, w.name_len, key);
    }
    seen.encrypted = w.encrypted;
    if done {
        if w.name_len == 0 && on(R, rule::NEED_NAME) {
            return bad(why::NO_NAME);
        }
        seen.state = HELLO;
        seen.end = at as u32;
    }
    seen
}

/// Decides on a segment that was read. `granted`: `Seen::hash` is a live grant for
/// this machine and address (looked up only when it is not 0). `encrypted_ok`: the
/// policy lets hellos with Encrypted ClientHello pass, whose real name is hidden.
/// Returns `why::OK` if the segment may leave.
#[inline(always)]
pub fn settle<const R: u32>(
    g: &mut Gate,
    s: &Segment,
    step: &Step,
    seen: &Seen,
    granted: bool,
    encrypted_ok: bool,
) -> u8 {
    let have = g.have as u32 + step.load;
    let mut why = why::OK;
    if seen.state == BAD {
        why = seen.why;
    } else if seen.encrypted && !encrypted_ok && on(R, rule::ENCRYPTED) {
        why = why::ENCRYPTED_NAME;
    } else if seen.hash != 0 && g.hellos == 0 && !granted && on(R, rule::GRANT) {
        why = why::NOT_GRANTED;
    } else if seen.hash != 0 && g.hellos != 0 && seen.hash != g.hash && on(R, rule::SAME_NAME) {
        why = why::OTHER_NAME;
    } else if seen.state == MORE && step.more {
        why = why::TOO_BIG;
    }
    if why != why::OK {
        g.phase = phase::DENIED;
        return why;
    }
    if seen.state == HELLO {
        // Nothing can follow a hello that the server has not answered.
        if on(R, rule::ANSWERED) && (seen.end != have || step.more) {
            return why::EARLY_DATA;
        }
        if g.hellos == 0 {
            g.hash = seen.hash;
        }
        g.hellos += 1;
        g.skipped = seen.skipped;
        g.scan = seen.end as u16;
        g.have = seen.end as u16;
        g.phase = if on(R, rule::SECOND) {
            phase::AFTER
        } else {
            phase::OPEN
        };
    } else if seen.state == OPEN {
        g.phase = phase::OPEN;
        g.have = if on(R, rule::HOLD) {
            seen.end as u16
        } else {
            g.scan
        };
    } else {
        g.have = have as u16;
        g.scan = seen.scan as u16;
        g.skipped = seen.skipped;
    }
    sent(g, s);
    why::OK
}
