//! Exit gate: stamps what sentry let through and drops unstamped frames behind the TAP.
//!
//! The stamp is `NodeCfg::mark_value` in `skb->mark`. A guest cannot set it, and it lives through
//! upstream's redirects. `sentry_gate_in` sits where a machine's frame enters the host
//! (`virtax-net0`) or the ingress node's namespace (`vx-ing0`). `sentry_gate_out` and
//! `sentry_gate_nic` sit where it leaves without the host: the tunnel, and the cards when answers
//! leave from the worker. [`to_a_tap`] is the same check in `sentry_egress`, for frames from machine
//! to machine. `sentry_gate_tun` stamps what other workers send, which was judged there.

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::{__sk_buff, BPF_F_NO_PREALLOC};
use aya_ebpf::macros::{classifier, map};
use aya_ebpf::maps::{Array, HashMap};
use aya_ebpf::programs::TcContext;
use sentry_common::v2::{NodeCfg, node_mode};
use sentry_common::{TCX_DROP, TCX_NEXT, VirtaxTap, drop_reason};

use crate::maps::{SENTRY_COUNTERS, SENTRY_NODE, VIRTAX_SERVICES};
use crate::parse::{ETH_HLEN, ETH_P_IPV4};

/// Upstream's map, opened at its own pin: every TAP it carries, also those sentry does not serve.
#[map(name = "VIRTAX_TAPS")]
static VIRTAX_TAPS: HashMap<u32, VirtaxTap> = HashMap::pinned(sentry_common::v2::most::TAPS, 0);

/// The node's devices that are no machine's TAP, kept by sentryd. A device in neither map may be a new
/// TAP: upstream may have made its map anew, and then the one above says nothing of it.
#[map(name = "SENTRY_DEVICES")]
static SENTRY_DEVICES: HashMap<u32, u8> = HashMap::pinned(16_384, BPF_F_NO_PREALLOC);

/// Upstream's VIRTAX_ANSWERED_FROM as sentryd found it last, an address and a mask each. The answers a
/// worker sends out by itself come from there and no longer from the machine's own address.
#[map(name = "SENTRY_ANSWERED")]
static SENTRY_ANSWERED: Array<[[u32; 2]; 16]> = Array::pinned(1, 0);

#[inline(always)]
fn skb(ctx: &TcContext) -> *const __sk_buff {
    ctx.as_ptr().cast::<__sk_buff>().cast_const()
}

/// The last step of `sentry_ingress` and `sentry_hello`: stamps the frame if `verdict` lets it go on.
#[inline(always)]
pub fn stamp(ctx: &TcContext, verdict: i32) -> i32 {
    if verdict == TCX_NEXT
        && let Some(node) = SENTRY_NODE.get(0)
    {
        let mark = unsafe { (*skb(ctx)).mark };
        ctx.set_mark((mark & !node.mark_mask) | node.mark_value);
    }
    verdict
}

/// The first step of `sentry_egress`: `Err` holds the verdict of a frame that came straight from
/// another machine's TAP and was not judged there.
#[inline(always)]
pub fn to_a_tap(ctx: &TcContext) -> Result<(), i32> {
    match judge(
        ctx,
        |node| from_a_tap(ctx, || from_a_machine(ctx, node)),
        false,
    ) {
        TCX_NEXT => Ok(()),
        verdict => Err(verdict),
    }
}

#[classifier]
pub fn sentry_gate_in(ctx: TcContext) -> i32 {
    judge(&ctx, |node| from_a_machine(&ctx, node), false)
}

#[classifier]
pub fn sentry_gate_out(ctx: TcContext) -> i32 {
    let machines = |node: &_| from_a_tap(&ctx, || from_a_machine(&ctx, node));
    judge(&ctx, machines, false)
}

/// The stamp stays: a VLAN device or a bond hands the frame to the next card, which asks again.
#[classifier]
pub fn sentry_gate_nic(ctx: TcContext) -> i32 {
    let answers = |node: &_| from_a_machine(&ctx, node) || from_a_public_port(&ctx);
    judge(&ctx, |node| from_a_tap(&ctx, || answers(node)), true)
}

/// First on the tunnel's ingress. A machine's frame without a stamp on `virtax-net0` is then from a TAP
/// of this node, whatever upstream's maps say of the address at that moment.
#[classifier]
pub fn sentry_gate_tun(ctx: TcContext) -> i32 {
    match SENTRY_NODE.get(0) {
        Some(node) if from_a_machine(&ctx, node) => stamp(&ctx, TCX_NEXT),
        _ => TCX_NEXT,
    }
}

/// A stamped frame goes on, without the stamp unless `keep`, so that no rule of the host sees it. An
/// unstamped one goes on only if it is no machine's.
#[inline(always)]
fn judge(ctx: &TcContext, machines: impl FnOnce(&NodeCfg) -> bool, keep: bool) -> i32 {
    let Some(node) = SENTRY_NODE.get(0) else {
        return TCX_DROP;
    };
    let mark = unsafe { (*skb(ctx)).mark };
    if node.stamped(mark) {
        if !keep {
            ctx.set_mark(mark & !node.mark_mask);
        }
        return TCX_NEXT;
    }
    if node.gate_off != 0 || !machines(node) {
        return TCX_NEXT;
    }
    let observing = node.mode == node_mode::OBSERVE;
    if let Some(c) = SENTRY_COUNTERS.get_ptr_mut(&0) {
        let c = unsafe { &mut *c };
        let sums = if observing {
            &mut c.observed
        } else {
            &mut c.drops
        };
        sums[drop_reason::UNSTAMPED as usize] += 1;
    }
    if observing { TCX_NEXT } else { TCX_DROP }
}

/// For devices a frame leaves by: the kernel keeps the index of the device it came in by. `like_one`
/// decides for a device that neither map holds.
#[inline(always)]
fn from_a_tap(ctx: &TcContext, like_one: impl FnOnce() -> bool) -> bool {
    let came_by = unsafe { (*skb(ctx)).ingress_ifindex };
    if came_by == 0 {
        return false;
    }
    unsafe { VIRTAX_TAPS.get(&came_by) }.is_some()
        || (unsafe { SENTRY_DEVICES.get(&came_by) }.is_none() && like_one())
}

/// By the source address: upstream lets a TAP send only from its machine's own.
#[inline(always)]
fn from_a_machine(ctx: &TcContext, node: &NodeCfg) -> bool {
    if ctx.load::<[u8; 2]>(12) != Ok(ETH_P_IPV4) {
        return false;
    }
    let Ok(source) = ctx.load::<[u8; 4]>(ETH_HLEN + 12) else {
        return true;
    };
    let address = u32::from_be_bytes(source);
    (address ^ node.gateway_ip) & node.mask == 0
        && address != node.gateway_ip
        && unsafe { VIRTAX_SERVICES.get(&source) }.is_none()
}

/// Whether the source lies where this worker's answers of published ports come from.
#[inline(always)]
fn from_a_public_port(ctx: &TcContext) -> bool {
    let (Ok(ETH_P_IPV4), Ok(source)) = (ctx.load(12), ctx.load::<u32>(ETH_HLEN + 12)) else {
        return false;
    };
    let Some(blocks) = SENTRY_ANSWERED.get(0) else {
        return true;
    };
    let within = |[address, mask]: &[u32; 2]| *address != 0 && (source ^ address) & mask == 0;
    blocks.iter().any(within)
}
