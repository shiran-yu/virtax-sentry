//! The Hello Gate on frames and maps: `sentry_common::hello` decides, this file loads,
//! stores and looks up.
//!
//! For a TCP flow that a grant let in (`flow_kind::NAME`):
//!
//! ```text
//! sentry_ingress  checksum_ok, from_guest: Pass | Drop(reason) | Read
//!                 on Read: tail call to jump::HELLO; if it comes back, give_up and drop
//!                 no flow yet: begin, whose state goes into the new entry
//! sentry_hello    finish
//! sentry_egress   from_server
//! ```
//!
//! Every one of them holds the flow's lock; from `Read` to `finish` or `give_up` it stays locked.

use core::hint::black_box;
use core::intrinsics::{AtomicOrdering, atomic_and, atomic_cxchg};

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::{__sk_buff, BPF_NOEXIST};
use aya_ebpf::helpers::generated::bpf_probe_read_kernel as copy_kernel;
use aya_ebpf::helpers::{bpf_ktime_get_ns, bpf_skb_load_bytes, bpf_skb_store_bytes};
use aya_ebpf::programs::TcContext;
use sentry_common::drop_reason as reason;
use sentry_common::hello::{
    self, CHECKSUM_PARTIAL, DROP, Frame, Gate, HEAD, Peer, READ, ROOM, Raw, Scratch, Seen, Segment,
    Step, answer, arrive, classify, multipath, phase, read, rule, says, settle, tcp, through, why,
};
use sentry_common::v2::{
    FlowKey, FlowVal, GrantKey, HELLO_NS, HELLO_ROOM, HelloBuf, HelloKey, HelloTmp, NodeCfg, most,
};

use crate::maps::{
    SENTRY_FLOWS, SENTRY_GRANTS, SENTRY_HASH_KEY, SENTRY_HELLO, SENTRY_HELLO_TMP, SENTRY_HELLO_ZERO,
};

const ALL: u32 = rule::ALL;
const TCP: usize = 34;
/// Tries for the lock, some 80 ns each, 10 us in all. A CPU that reads a long hello can hold it
/// longer: then the segment is dropped, and TCP sends it again.
const SPIN: u32 = 128;
/// Slots a flow may take, from its hash on.
const PROBES: u32 = 8;
/// A grant that ran out between the SYN and the hello still counts for this flow.
const GRACE_NS: u64 = 30_000_000_000;

const _: () = assert!(ROOM as usize == HELLO_ROOM);
const _: () = assert!(size_of::<Gate>() <= 32 && size_of::<Peer>() <= 24);
const _: () = assert!(size_of::<Work>() + size_of::<Seen>() <= 128);

/// `HelloTmp::gate`: what `finish` needs to know of the segment.
#[repr(C)]
#[derive(Clone, Copy)]
struct Work {
    now_ns: u64,
    key: FlowKey,
    seg: Segment,
    step: Step,
}

pub enum Verdict {
    Pass,
    /// A `drop_reason`.
    Drop(u8),
    /// The hello has to be read; the flow stays locked.
    Read,
}

/// What `finish` found.
pub struct Said {
    /// `drop_reason::NONE` lets the segment pass.
    pub reason: u8,
    /// It ends the flow's first hello, and the name in it is granted.
    pub hello: bool,
    /// The name's hash; 0 if there is none yet.
    pub hash: u64,
}

#[inline(always)]
fn reason_of(why: u8) -> u8 {
    match why {
        why::OK => reason::NONE,
        why::MALFORMED => reason::MALFORMED_L3L4,
        why::CHECKSUM => reason::CHECKSUM_OFFLOAD,
        why::SYN_DATA => reason::HELLO_SYN_DATA,
        why::MULTIPATH => reason::HELLO_MULTIPATH,
        why::SYN_REUSE => reason::HELLO_SYN_REUSE,
        why::NO_FLOW => reason::NO_FLOW,
        why::URGENT => reason::HELLO_URG,
        why::UNCONFIRMED => reason::HELLO_UNCONFIRMED,
        why::BAD_ACK => reason::HELLO_BAD_ACK,
        why::OUT_OF_ORDER => reason::HELLO_OUT_OF_ORDER,
        why::CLOSED => reason::HELLO_CLOSED,
        why::TOO_BIG => reason::HELLO_TOO_BIG,
        why::NOT_TLS => reason::PLAINTEXT_NOT_ALLOWED,
        why::SERVER_NOT_TLS => reason::HELLO_SERVER_NOT_TLS,
        why::BAD_HELLO => reason::SNI_MALFORMED,
        why::NO_NAME => reason::NO_SNI,
        why::TWO_NAMES => reason::HELLO_TWO_NAMES,
        why::NOT_GRANTED => reason::SNI_NOT_ALLOWED,
        why::OTHER_NAME => reason::HELLO_RETRY_NAME,
        why::EARLY_DATA => reason::HELLO_EARLY_DATA,
        why::ENCRYPTED_NAME => reason::HELLO_ENCRYPTED_NAME,
        why::THIRD_HELLO => reason::HELLO_THIRD,
        _ => reason::HELLO_DENIED,
    }
}

/// tc hands the program the sk_buff itself, so a field is read at its BTF offset.
#[inline(always)]
fn field<T: Default>(ctx: &TcContext, at: u16) -> (T, bool) {
    let mut v = T::default();
    let from = ctx.as_ptr().cast::<u8>().wrapping_add(at as usize);
    let to = (&raw mut v).cast();
    let r = unsafe { copy_kernel(to, size_of::<T>() as u32, from.cast()) };
    (v, r == 0)
}

/// False if the host would write a checksum elsewhere than into the L4 header at `l4`,
/// or if nobody can tell. For every IPv4 frame a guest sends, whatever its flow.
#[inline(always)]
pub fn checksum_ok(ctx: &TcContext, node: &NodeCfg, l4: u32, proto: u8) -> bool {
    let at = &node.skb;
    if at.csum_start_at == 0 {
        return false;
    }
    let (bits, ok) = field::<u8>(ctx, at.ip_summed_at);
    if !ok {
        return false;
    }
    let summed = bits >> (at.ip_summed_shift & 7) & 3;
    if summed != CHECKSUM_PARTIAL {
        return true;
    }
    let (head, a) = field::<u64>(ctx, at.head_at);
    let (data, b) = field::<u64>(ctx, at.data_at);
    let (start, c) = field::<u16>(ctx, at.csum_start_at);
    let (offset, d) = field::<u16>(ctx, at.csum_offset_at);
    let l4 = (data.wrapping_sub(head) as u32).wrapping_add(l4);
    a && b && c && d && hello::checksum_ok(summed, start, offset, l4, proto)
}

#[inline(always)]
fn segment<const R: u32>(ctx: &TcContext) -> Result<Segment, u8> {
    let skb = ctx.as_ptr().cast::<__sk_buff>();
    let (len, gso_size) = unsafe { ((*skb).len, (*skb).gso_size) };
    // One after the other: the verifier refuses to see a failed load's bytes moved.
    let Ok(ip) = ctx.load::<[u8; 8]>(14) else {
        return Err(why::MALFORMED);
    };
    let Ok(h) = ctx.load::<[u8; 14]>(TCP) else {
        return Err(why::MALFORMED);
    };
    classify::<R>(&Frame {
        len,
        gso_size,
        version_ihl: ip[0],
        total: u16::from_be_bytes([ip[2], ip[3]]),
        fragment: u16::from_be_bytes([ip[6], ip[7]]),
        offset: h[12],
        flags: h[13],
        seq: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
        ack: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
    })
}

/// Whether a SYN's options ask for Multipath TCP.
#[inline(always)]
fn asks_multipath(ctx: &TcContext, at: u32) -> bool {
    let mut options = [0u8; 64];
    let n = black_box(at.wrapping_sub(54) as u64) & 0x3f;
    if n == 0 {
        return false;
    }
    let to = options.as_mut_ptr().cast();
    let r = unsafe { bpf_skb_load_bytes(ctx.as_ptr().cast(), 54, to, n as u32) };
    r != 0 || multipath(&options, n as u32)
}

/// `FlowVal::lock`: bit 0 is the lock; the rest, which only its holder changes, is one
/// more than the flow's slot in `SENTRY_HELLO`, or 0.
#[inline(always)]
fn lock(flow: *mut FlowVal) -> bool {
    // SAFETY: a live map value, aligned.
    let at = unsafe { &raw mut (*flow).lock };
    for _ in 0..SPIN {
        // Read first: a try would take the line from the CPU that holds the lock.
        let was = unsafe { at.read_volatile() };
        if was & 1 == 0
            && unsafe {
                atomic_cxchg::<u32, { AtomicOrdering::AcqRel }, { AtomicOrdering::Acquire }>(
                    at,
                    was,
                    was | 1,
                )
            }
            .1
        {
            return true;
        }
        // A pause. More tries instead would cost the verifier 100,000 instructions.
        for _ in 0..4 {
            let _ = unsafe { bpf_ktime_get_ns() };
        }
    }
    false
}

#[inline(always)]
fn unlock(flow: *mut FlowVal) {
    unsafe { atomic_and::<u32, u32, { AtomicOrdering::AcqRel }>(&raw mut (*flow).lock, !1) };
}

#[inline(always)]
fn gate(flow: *mut FlowVal) -> *mut Gate {
    unsafe { (&raw mut (*flow).gate).cast() }
}

#[inline(always)]
fn peer(flow: *mut FlowVal) -> Peer {
    unsafe { (&raw const (*flow).peer).cast::<Peer>().read() }
}

/// Whether a flow in this state has bytes that must stay as they are.
#[inline(always)]
fn holds(g: &Gate) -> bool {
    g.phase >= phase::HELLO && g.phase <= phase::OPEN
}

/// Where the flow's buffer was. For the holder of its lock, as are the next three.
#[inline(always)]
fn slot(key: &FlowKey, flow: *mut FlowVal) -> HelloKey {
    HelloKey {
        vid: key.vid,
        slot: (unsafe { (*flow).lock } >> 1).wrapping_sub(1),
    }
}

/// The buffer this flow holds, for `HELLO_NS`. After that sentryd removes it, and another flow may
/// have the slot.
#[inline(always)]
fn buffer(key: &FlowKey, flow: *mut FlowVal, now_ns: u64) -> Option<*mut HelloBuf> {
    let b = SENTRY_HELLO.get_ptr_mut(&slot(key, flow))?;
    if unsafe { (*b).flow != *key || now_ns.saturating_sub((*b).since_ns) > HELLO_NS } {
        return None;
    }
    Some(b)
}

#[inline(always)]
fn claim(key: &FlowKey, flow: *mut FlowVal, now_ns: u64) -> Option<*mut HelloBuf> {
    // A value of 8 KB does not fit on the stack.
    let zero = SENTRY_HELLO_ZERO.get(0)?;
    let mix = key.peer_ip ^ (key.vm_port as u32) << 16 ^ key.peer_port as u32;
    let first = mix.wrapping_mul(0x9e37_79b1) >> 26;
    for i in 0..PROBES {
        let at = HelloKey {
            vid: key.vid,
            slot: (first + i) & (most::HELLO_SLOTS - 1),
        };
        if SENTRY_HELLO.insert(&at, zero, BPF_NOEXIST as u64).is_ok() {
            let b = SENTRY_HELLO.get_ptr_mut(&at)?;
            unsafe {
                ((*b).flow, (*flow).lock) = (*key, (at.slot + 1) << 1 | 1);
                (&raw mut (*b).since_ns).write_volatile(now_ns);
            }
            return Some(b);
        }
    }
    None
}

#[inline(always)]
fn release(key: &FlowKey, flow: *mut FlowVal, now_ns: u64) {
    if buffer(key, flow, now_ns).is_some() {
        let _ = SENTRY_HELLO.remove(&slot(key, flow));
    }
    unsafe { (*flow).lock = 1 };
}

#[inline(always)]
fn guests_segment(ctx: &TcContext, now_ns: u64) -> Result<Segment, u8> {
    let mut seg = segment::<ALL>(ctx)?;
    seg.now = (now_ns / 1_000_000_000) as u16;
    if seg.flags & tcp::SYN != 0 {
        seg.multipath = asks_multipath(ctx, seg.at);
    }
    Ok(seg)
}

/// A SYN of a guest that has no flow yet: `FlowVal::gate` for one, or a `drop_reason`.
#[inline(always)]
pub fn begin(ctx: &TcContext, now_ns: u64) -> Result<[u64; 4], u8> {
    let seg = guests_segment(ctx, now_ns).map_err(reason_of)?;
    let mut new = [0u64; 4];
    let g = unsafe { &mut *(&raw mut new).cast::<Gate>() };
    let step = arrive::<ALL>(g, &Peer::default(), &seg);
    if step.act == DROP {
        return Err(reason_of(step.why));
    }
    Ok(new)
}

/// A guest's segment on `flow`, which is `SENTRY_FLOWS`' entry for `key`. `now_ns` is
/// `bpf_ktime_get_ns`.
#[inline(always)]
pub fn from_guest(ctx: &TcContext, key: &FlowKey, flow: *mut FlowVal, now_ns: u64) -> Verdict {
    let seg = match guests_segment(ctx, now_ns) {
        Ok(s) => s,
        Err(why) => return Verdict::Drop(reason_of(why)),
    };
    let Some(tmp) = SENTRY_HELLO_TMP.get_ptr_mut(0) else {
        return Verdict::Drop(reason::HELLO_BUSY);
    };
    let work = unsafe { &mut *(&raw mut (*tmp).gate).cast::<Work>() };
    (work.now_ns, work.key) = (now_ns, *key);
    // Through memory, so that the verifier forgets the ways that led here.
    let seg = unsafe {
        (&raw mut work.seg).write_volatile(seg);
        (&raw const work.seg).read_volatile()
    };
    if !lock(flow) {
        return Verdict::Drop(reason::HELLO_BUSY);
    }
    let v = if through(unsafe { &mut *gate(flow) }, &peer(flow), &seg) {
        Verdict::Pass
    } else {
        judge(ctx, work, flow, &seg)
    };
    if !matches!(v, Verdict::Read) {
        unlock(flow);
    }
    v
}

#[inline(always)]
fn judge(ctx: &TcContext, work: &mut Work, flow: *mut FlowVal, seg: &Segment) -> Verdict {
    let (key, now) = (&work.key, work.now_ns);
    let g = unsafe { &mut *gate(flow) };
    let held = holds(g);
    let step = arrive::<ALL>(g, &peer(flow), seg);
    if held && !holds(g) {
        release(key, flow, now);
    }
    if step.act == DROP {
        return Verdict::Drop(reason_of(step.why));
    }
    if step.store == 0 && step.act != READ {
        return Verdict::Pass;
    }
    let b = match buffer(key, flow, now) {
        Some(b) => b,
        // Only a flow with nothing in it may start a new one.
        None if g.have == 0 && step.store == 0 => match claim(key, flow, now) {
            Some(b) => b,
            None => return Verdict::Drop(reason::HELLO_BUSY),
        },
        None => return Verdict::Drop(reason::HELLO_BUSY),
    };
    let bytes = unsafe { (&raw mut (*b).bytes).cast::<u8>() };
    let skb = ctx.as_ptr();
    if step.store != 0 {
        let from = black_box(step.from as u64) & 0xfff;
        let n = black_box(step.store as u64) & 0xfff;
        if n == 0 || n > ROOM as u64 {
            return Verdict::Drop(reason::HELLO_BUSY);
        }
        let from = unsafe { bytes.add(from as usize) };
        if unsafe { bpf_skb_store_bytes(skb.cast(), seg.at, from.cast(), n as u32, 0) } != 0 {
            return Verdict::Drop(reason::MALFORMED_L3L4);
        }
    }
    if step.act != READ {
        return Verdict::Pass;
    }
    let to = black_box(g.have as u64) & 0xfff;
    let n = black_box(step.load as u64) & 0xfff;
    if n == 0 || n > ROOM as u64 {
        return Verdict::Drop(reason::HELLO_BUSY);
    }
    let to = unsafe { bytes.add(to as usize) };
    let at = seg.at + step.load_at;
    if unsafe { bpf_skb_load_bytes(skb.cast(), at, to.cast(), n as u32) } != 0 {
        return Verdict::Drop(reason::MALFORMED_L3L4);
    }
    work.step = step;
    Verdict::Read
}

/// After a tail call that came back. The caller drops the frame.
#[inline(always)]
pub fn give_up(flow: *mut FlowVal) {
    unlock(flow);
}

#[inline(always)]
fn copy(to: &mut Scratch, to_at: u64, from: &Raw, from_at: u64, len: u64) -> bool {
    let (t, f) = (black_box(to_at) & 0xfff, black_box(from_at) & 0xfff);
    let n = black_box(len) & 0xfff;
    if n > ROOM as u64 {
        return false;
    }
    unsafe {
        let to = to.0.as_mut_ptr().add(t as usize).cast();
        copy_kernel(to, n as u32, from.as_ptr().add(f as usize).cast()) == 0
    }
}

/// Behind the tail call: reads the hello as far as it is there, and decides.
#[inline(always)]
pub fn finish(_ctx: &TcContext, allow_ech: bool) -> Said {
    let refused = |reason| Said {
        reason,
        hello: false,
        hash: 0,
    };
    let Some(tmp) = SENTRY_HELLO_TMP.get_ptr_mut(0) else {
        return refused(reason::HELLO_BUSY);
    };
    let work = unsafe { (&raw const (*tmp).gate).cast::<Work>().read() };
    // The same entry, locked by `from_guest`: sentryd removes none that this program has seen alive.
    let Some(flow) = SENTRY_FLOWS.get_ptr_mut(&work.key) else {
        return refused(reason::NO_FLOW);
    };
    let g = unsafe { &mut *gate(flow) };
    let said = match buffer(&work.key, flow, work.now_ns) {
        Some(b) => decide(&work, g, b, tmp, allow_ech),
        None => refused(reason::HELLO_BUSY),
    };
    if !holds(g) {
        release(&work.key, flow, work.now_ns);
    }
    unlock(flow);
    said
}

#[inline(always)]
fn decide(work: &Work, g: &mut Gate, b: *mut HelloBuf, tmp: *mut HelloTmp, ech: bool) -> Said {
    let (raw, scratch) = unsafe { (&(*b).bytes, &mut *(&raw mut (*tmp).bytes).cast::<Scratch>()) };
    let key = SENTRY_HASH_KEY.get(0).copied().unwrap_or_default();
    let have = g.have as u32 + work.step.load;
    let seen = read::<ALL>(g, raw, have, scratch, key, copy);
    // Through memory, so that the verifier forgets the ways that led here.
    let seen = unsafe {
        let there = (&raw mut (*tmp).gate).cast::<Work>().add(1).cast::<Seen>();
        there.write_volatile(seen);
        there.read_volatile()
    };
    let first = g.hellos == 0;
    let ok = first && seen.hash != 0 && granted(&work.key, seen.hash);
    let why = settle::<ALL>(g, &work.seg, &work.step, &seen, ok, ech);
    Said {
        reason: reason_of(why),
        hello: first && g.hellos == 1,
        hash: seen.hash,
    }
}

#[inline(always)]
fn granted(key: &FlowKey, hash: u64) -> bool {
    let at = GrantKey {
        vid: key.vid,
        dst_ip: key.peer_ip,
    };
    let Some(grant) = (unsafe { SENTRY_GRANTS.get(&at) }) else {
        return false;
    };
    let now = unsafe { bpf_ktime_get_ns() };
    let mut ok = false;
    for slot in &grant.slot {
        ok |= slot.hash == hash && now < slot.expires_ns.saturating_add(GRACE_NS);
    }
    ok
}

/// A segment of the server on a flow the guest opened. `false`: it could not be noted, so the guest
/// must not get it, or the two would go on from different states.
#[inline(always)]
pub fn from_server(ctx: &TcContext, flow: *mut FlowVal) -> bool {
    // The guest takes a frame with bytes after the packet, so it is noted as well.
    let Ok(seg) = segment::<{ ALL & !rule::TRAILER }>(ctx) else {
        return false;
    };
    if !lock(flow) {
        return false;
    }
    let (g, p) = unsafe { (&*gate(flow), &mut *(&raw mut (*flow).peer).cast::<Peer>()) };
    let mut said = 0;
    if seg.len != 0 && seg.seq == p.first {
        let mut head = [0u8; HEAD];
        let n = if seg.len < HEAD as u32 {
            1
        } else {
            HEAD as u32
        };
        let to = head.as_mut_ptr().cast();
        if unsafe { bpf_skb_load_bytes(ctx.as_ptr().cast(), seg.at, to, n) } == 0 {
            said = says(&head, seg.len);
        }
    }
    answer(p, g, &seg, said);
    unlock(flow);
    true
}
