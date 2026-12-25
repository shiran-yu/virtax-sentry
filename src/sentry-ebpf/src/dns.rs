//! DNS: what a guest asks its gateway goes to sentry-gw instead, and the answer comes back as the
//! gateway's. Nothing is remembered in between.

use core::intrinsics::{AtomicOrdering, atomic_cxchg, atomic_xadd};

use aya_ebpf::bindings::{BPF_F_MARK_MANGLED_0, BPF_F_PSEUDO_HDR, BPF_NOEXIST};
use aya_ebpf::programs::TcContext;
use sentry_common::drop_reason::{DIRECT_DNS_BYPASS, DNS_RATE, MALFORMED_L3L4};
use sentry_common::flow::expired;
use sentry_common::meter::{DNS_BURST, DNS_PER_SEC};
use sentry_common::tap_flags;
use sentry_common::v2::{EventKey, EventVal, FlowKey};

use crate::event::counters;
use crate::maps::{SENTRY_EVENT_RL, SENTRY_FLOWS};
use crate::parse::{ETH_HLEN, IPPROTO_TCP, IPPROTO_UDP, L4, Path, node};

const SOURCE: usize = ETH_HLEN + 12;
const DESTINATION: usize = ETH_HLEN + 16;

/// Puts `to` in place of the address at `at` and mends the IP and L4 checksums.
#[inline(always)]
fn readdress(ctx: &TcContext, path: &Path, at: usize, from: u32, to: u32) -> bool {
    let bytes = to.to_be_bytes();
    let (from, to) = (from.to_be() as u64, to.to_be() as u64);
    let (field, flags) = if path.key.proto == IPPROTO_TCP {
        (L4 + 16, BPF_F_PSEUDO_HDR)
    } else {
        // A UDP checksum of 0 is none, and stays so.
        (L4 + 6, BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0)
    };
    ctx.l4_csum_replace(field, from, to, 4 | flags as u64)
        .is_ok()
        && ctx.l3_csum_replace(ETH_HLEN + 10, from, to, 4).is_ok()
        && ctx.store(at, &bytes, 0).is_ok()
}

#[inline(always)]
fn carries_dns(path: &Path) -> bool {
    (path.key.proto == IPPROTO_UDP || path.key.proto == IPPROTO_TCP) && path.key.peer_port == 53
}

/// Nanoseconds that one datagram or segment pays for.
const GAP: u64 = 1_000_000_000 / DNS_PER_SEC;

/// Whether a frame goes to sentry-gw's port 53 and is more than the machine may send there. A limit on
/// UDP alone would leave the TCP way open.
#[inline(always)]
pub fn too_many(path: &Path) -> bool {
    let (node, to) = (node(), path.key.peer_ip);
    let redirected = to == node.gateway_ip && path.meta.flags & tap_flags::DNS_REDIRECT != 0;
    // One value: as four branches the verifier follows each on its own, and one comparison less
    // here took `sentry_ingress` from 690,000 instructions over its limit of 1,000,000.
    let asks =
        carries_dns(path) & (node.sentry_gw_ip != 0) & (redirected | (to == node.sentry_gw_ip));
    if !core::hint::black_box(asks) {
        return false;
    }
    // LRU: a place that is lost gives a new burst, and that of a flood is in use all the time.
    let key = EventKey {
        vid: path.meta.vid,
        port: 53,
        reason: DNS_RATE,
        ..EventKey::default()
    };
    if SENTRY_EVENT_RL.get_ptr(&key).is_none() {
        let _ = SENTRY_EVENT_RL.insert(&key, &EventVal::default(), BPF_NOEXIST as u64);
    }
    // No place: DNS goes on.
    let Some(val) = SENTRY_EVENT_RL.get_ptr_mut(&key) else {
        return false;
    };
    // By segments: one UDP GSO frame holds a thousand questions.
    let cost = path.segs as u64 * GAP;
    let most = path.now + DNS_BURST * GAP;
    unsafe {
        let last = &raw mut (*val).last_ns;
        let paid = last.read_volatile();
        if paid + cost > most {
            return true;
        }
        // Lost against another CPU: that one did it.
        if paid < path.now {
            atomic_cxchg::<u64, { AtomicOrdering::AcqRel }, { AtomicOrdering::Acquire }>(
                last, paid, path.now,
            );
        }
        // Taken before it is compared, so that all CPUs together never pass more.
        let over = atomic_xadd::<u64, u64, { AtomicOrdering::AcqRel }>(last, cost) + cost > most;
        if over {
            atomic_xadd::<u64, u64, { AtomicOrdering::AcqRel }>(last, cost.wrapping_neg());
        }
        over
    }
}

/// `Ok(true)`: a question for the gateway, now on its way to sentry-gw.
#[inline(always)]
pub fn from_guest(ctx: &TcContext, path: &mut Path) -> Result<bool, u8> {
    let node = node();
    if !carries_dns(path)
        || path.key.peer_ip != node.gateway_ip
        || path.meta.flags & tap_flags::DNS_REDIRECT == 0
    {
        return Ok(false);
    }
    // The gateway's own resolver would answer any name.
    if node.sentry_gw_ip == 0 {
        return Err(DIRECT_DNS_BYPASS);
    }
    if !readdress(ctx, path, DESTINATION, node.gateway_ip, node.sentry_gw_ip) {
        return Err(MALFORMED_L3L4);
    }
    path.dns = 1;
    Ok(true)
}

/// A frame that `from_guest` sent to sentry-gw has left.
#[inline(always)]
pub fn went(path: &Path) {
    if path.dns == 0 {
        return;
    }
    // Of a question the guest asked sentry-gw itself, from the same port: the answer is the gateway's now.
    let direct = FlowKey {
        peer_ip: node().sentry_gw_ip,
        ..path.key
    };
    if let Some(flow) = SENTRY_FLOWS.get_ptr_mut(&direct)
        && !expired(&direct, unsafe { &*flow }, path.now)
    {
        unsafe { (*flow).by_gateway = 1 };
    }
    if let Some(c) = counters(path.meta.vid) {
        c.dns_redirects += 1;
    }
}

/// An answer of sentry-gw to a question that was redirected.
#[inline(always)]
pub fn to_guest(ctx: &TcContext, path: &Path) {
    let node = node();
    if carries_dns(path)
        && node.sentry_gw_ip != 0
        && path.key.peer_ip == node.sentry_gw_ip
        && path.meta.flags & tap_flags::DNS_REDIRECT != 0
    {
        readdress(ctx, path, SOURCE, node.sentry_gw_ip, node.gateway_ip);
    }
}
