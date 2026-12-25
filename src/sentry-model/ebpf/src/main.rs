#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]
//! The datapath's Hello Gate (`sentry-ebpf/src/hello_gate.rs`, over its real maps) between
//! the least that has to surround it. Not shipped: it shows that the verifier takes the
//! gate, that it decides as it does in user space, and how the datapath has to call it.

#[allow(dead_code)]
#[path = "../../../sentry-ebpf/src/hello_gate.rs"]
mod hello_gate;
#[allow(dead_code)]
#[path = "../../../sentry-ebpf/src/maps.rs"]
mod maps;

use core::intrinsics::{AtomicOrdering, atomic_and, atomic_cxchg, atomic_xadd};

use aya_ebpf::bindings::{BPF_F_MMAPABLE, BPF_NOEXIST};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{classifier, map};
use aya_ebpf::maps::Array;
use aya_ebpf::programs::TcContext;
use sentry_common::drop_reason as reason;
use sentry_common::hello::{Peer, peer};
use sentry_common::v2::{FlowKey, FlowVal, NodeCfg, flow_kind, jump, opener};
use sentry_common::{TCX_DROP, TCX_NEXT};

use hello_gate::Verdict;
use maps::{SENTRY_FLOWS, SENTRY_JUMP, SENTRY_NODE};

/// The machine every frame here belongs to.
const VID: u32 = 1;

/// The last verdict, a `drop_reason`.
#[map]
static SAID: Array<u32> = Array::pinned(1, 0);
/// How often each verdict fell.
#[map]
static COUNT: Array<u64> = Array::pinned(64, 0);

/// 1 once `hold` has the lock. User space watches it through a mapping.
#[map]
static HELD: Array<u32> = Array::pinned(1, BPF_F_MMAPABLE);

#[inline(always)]
fn say(reason: u8) -> i32 {
    if let Some(p) = SAID.get_ptr_mut(0) {
        unsafe { *p = reason as u32 };
    }
    if let Some(n) = COUNT.get_ptr_mut(reason as u32) {
        unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::AcqRel }>(n, 1) };
    }
    if reason == reason::NONE {
        TCX_NEXT
    } else {
        TCX_DROP
    }
}

/// `near`: where the machine's own address and port are.
#[inline(always)]
fn key(ctx: &TcContext, from_guest: bool) -> Option<FlowKey> {
    let h = ctx.load::<[u8; 38]>(0).ok()?;
    if [h[12], h[13]] != [8, 0] {
        return None;
    }
    let (from, to) = ([h[26], h[27], h[28], h[29]], [h[30], h[31], h[32], h[33]]);
    let (sport, dport) = ([h[34], h[35]], [h[36], h[37]]);
    let (peer, vm_port, peer_port) = if from_guest {
        (to, sport, dport)
    } else {
        (from, dport, sport)
    };
    Some(FlowKey {
        vid: VID,
        peer_ip: u32::from_be_bytes(peer),
        vm_port: u16::from_be_bytes(vm_port),
        peer_port: u16::from_be_bytes(peer_port),
        proto: h[23],
        _p: [0; 3],
    })
}

#[classifier]
pub fn from_guest(ctx: TcContext) -> i32 {
    let node = SENTRY_NODE.get(0).copied().unwrap_or(NodeCfg::default());
    let Some(key) = key(&ctx, true) else {
        return TCX_NEXT;
    };
    if !hello_gate::checksum_ok(&ctx, &node, 34, key.proto) {
        return say(reason::CHECKSUM_OFFLOAD);
    }
    if key.proto != 6 {
        return say(reason::NONE);
    }
    // A trace brings its own clock: seconds, in the IP header's identification.
    let now = ctx.load::<[u8; 2]>(18).map_or(0, u16::from_be_bytes) as u64 * 1_000_000_000;
    let Some(flow) = SENTRY_FLOWS.get_ptr_mut(&key) else {
        // The datapath looks for a grant before it makes one.
        let gate = match hello_gate::begin(&ctx, now) {
            Ok(gate) => gate,
            Err(reason) => return say(reason),
        };
        let new = FlowVal {
            gate,
            opener: opener::GUEST,
            kind: flow_kind::NAME,
            ..FlowVal::default()
        };
        return say(match SENTRY_FLOWS.insert(&key, &new, BPF_NOEXIST as u64) {
            Ok(()) => reason::NONE,
            Err(_) => reason::HELLO_BUSY,
        });
    };
    match hello_gate::from_guest(&ctx, &key, flow, now) {
        Verdict::Pass => say(reason::NONE),
        Verdict::Drop(reason) => say(reason),
        Verdict::Read => {
            unsafe { SENTRY_JUMP.tail_call(&ctx, jump::HELLO) };
            hello_gate::give_up(flow);
            say(reason::HELLO_BUSY)
        }
    }
}

/// The name sentryd looks for (`jump::HELLO_PROGRAM`).
#[classifier]
pub fn sentry_hello(ctx: TcContext) -> i32 {
    say(hello_gate::finish(&ctx, false).reason)
}

#[classifier]
pub fn from_server(ctx: TcContext) -> i32 {
    if let Some(key) = key(&ctx, false)
        && let Some(flow) = SENTRY_FLOWS.get_ptr_mut(&key)
        && !hello_gate::from_server(&ctx, flow)
    {
        return say(reason::HELLO_BUSY);
    }
    say(reason::NONE)
}

/// For run/race.py, a processor that is slow: takes the lock of the frame's flow, and notes a reset of the
/// server only `HOLD_NS` later. Whoever comes after `HELD` is set has to see the reset.
#[classifier]
pub fn hold(ctx: TcContext) -> i32 {
    const HOLD_NS: u64 = 6_000;
    let (Some(key), Some(held)) = (key(&ctx, false), HELD.get_ptr_mut(0)) else {
        return TCX_DROP;
    };
    let Some(flow) = SENTRY_FLOWS.get_ptr_mut(&key) else {
        return TCX_DROP;
    };
    let lock = unsafe { &raw mut (*flow).lock };
    if !unsafe {
        atomic_cxchg::<u32, { AtomicOrdering::AcqRel }, { AtomicOrdering::Acquire }>(lock, 0, 1)
    }
    .1
    {
        return TCX_DROP;
    }
    unsafe { held.write_volatile(1) };
    let until = unsafe { bpf_ktime_get_ns() } + HOLD_NS;
    for _ in 0..1000 {
        if unsafe { bpf_ktime_get_ns() } >= until {
            break;
        }
    }
    let p = unsafe { &mut *(&raw mut (*flow).peer).cast::<Peer>() };
    p.bits |= peer::RST;
    unsafe { atomic_and::<u32, u32, { AtomicOrdering::AcqRel }>(lock, !1) };
    TCX_NEXT
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
