#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

mod dns;
mod event;
mod flow;
mod gate;
mod hello_gate;
mod maps;
mod meter;
mod parse;

use aya_ebpf::macros::classifier;
use aya_ebpf::programs::TcContext;
use sentry_common::drop_reason::{CHECKSUM_OFFLOAD, DNS_RATE, HELLO_BUSY, NONE};
use sentry_common::flow::Need;
use sentry_common::v2::{FlowVal, flow_kind, jump, opener};
use sentry_common::{TCX_DROP, TCX_NEXT, TCX_PASS, tap_flags};

use crate::hello_gate::Verdict;
use crate::maps::SENTRY_JUMP;
use crate::parse::Path;

/// First on a TAP's ingress, ahead of virtax's `at_the_machine`. `TCX_NEXT` hands the frame on to it, so
/// virtax's routing, anti-spoof and egress rules run as ever.
// Inlined into its entry: the kernel takes no tail call in a function that is called.
#[classifier]
#[inline(always)]
pub fn sentry_ingress(ctx: TcContext) -> i32 {
    let Some(path) = parse::path() else {
        return TCX_DROP;
    };
    match judge(&ctx, path) {
        Ok(Next::Leave) => {}
        Ok(Next::Read(flow)) => {
            // Does not come back; `sentry_hello` does the rest.
            let _ = unsafe { SENTRY_JUMP.tail_call(&ctx, jump::HELLO) };
            hello_gate::give_up(flow);
            if refused(path, HELLO_BUSY, 0) {
                return TCX_DROP;
            }
        }
        Err(reason) => {
            if refused(path, reason, 0) {
                return TCX_DROP;
            }
        }
    }
    leave(&ctx, path)
}

/// Behind the tail call, for a segment whose bytes had to be read. `sentry_ingress` left the rest in
/// this CPU's scratch.
#[classifier]
pub fn sentry_hello(ctx: TcContext) -> i32 {
    let Some(path) = parse::path() else {
        return TCX_DROP;
    };
    let said = hello_gate::finish(&ctx, path.meta.flags & tap_flags::ALLOW_ECH != 0);
    if said.reason != NONE && refused(path, said.reason, said.hash) {
        return TCX_DROP;
    }
    if said.hello
        && let Some(c) = event::counters(path.meta.vid)
    {
        c.hellos_passed += 1;
    }
    leave(&ctx, path)
}

/// `event::refused` for a frame that broke a rule: if it goes on all the same, its flow learns nothing.
#[inline(always)]
fn refused(path: &mut Path, reason: u8, name: u64) -> bool {
    path.need = Need::NoFlow;
    event::refused(path, reason, name)
}

enum Next {
    Leave,
    /// The Hello Gate has to read the segment; the flow stays locked until then.
    Read(*mut FlowVal),
}

/// The rules for a frame the guest sent; `Err` holds the `drop_reason`. The flow's entry is written later,
/// in `leave`: a frame that is dropped must not open, renew or end it.
#[inline(always)]
fn judge(ctx: &TcContext, path: &mut Path) -> Result<Next, u8> {
    parse::begin(ctx, path)?;
    parse::from_guest(ctx, path)?;
    if path.local != 0 {
        return Ok(Next::Leave);
    }
    if !hello_gate::checksum_ok(ctx, &parse::node(), parse::L4 as u32, path.key.proto) {
        return Err(CHECKSUM_OFFLOAD);
    }
    // Observing, it is counted here and goes the way of any other question.
    if dns::too_many(path) && (path.strict != 0 || event::refused(path, DNS_RATE, 0)) {
        return Err(DNS_RATE);
    }
    if dns::from_guest(ctx, path)? {
        return Ok(Next::Leave);
    }
    let known = flow::from_guest(path)?;
    if path.gated == 0 {
        return Ok(Next::Leave);
    }
    let Some(flow) = known else {
        path.gate = hello_gate::begin(ctx, path.now)?;
        return Ok(Next::Leave);
    };
    match hello_gate::from_guest(ctx, &path.key, flow, path.now) {
        Verdict::Pass => Ok(Next::Leave),
        Verdict::Drop(reason) => Err(reason),
        Verdict::Read => Ok(Next::Read(flow)),
    }
}

/// Rate and budget, then the flow, the counters and the stamp: nothing leaves without them.
#[inline(always)]
fn leave(ctx: &TcContext, path: &Path) -> i32 {
    if let Err(reason) = meter::leave(path)
        && event::refused(path, reason, 0)
    {
        return TCX_DROP;
    }
    if let Err(reason) = flow::went(path)
        && event::refused(path, reason, 0)
    {
        return TCX_DROP;
    }
    meter::went(path);
    dns::went(path);
    gate::stamp(ctx, TCX_NEXT)
}

/// On a TAP's egress, where virtax attaches nothing: meters what reaches the guest, and notes the flows
/// that the guest may answer.
#[classifier]
pub fn sentry_egress(ctx: TcContext) -> i32 {
    if let Err(verdict) = gate::to_a_tap(&ctx) {
        return verdict;
    }
    let Some(path) = parse::path() else {
        return TCX_DROP;
    };
    match receive(&ctx, path) {
        Err(reason) if event::refused(path, reason, 0) => TCX_DROP,
        _ => TCX_PASS,
    }
}

#[inline(always)]
fn receive(ctx: &TcContext, path: &mut Path) -> Result<(), u8> {
    parse::begin(ctx, path)?;
    let whole = parse::to_guest(ctx, path);
    let strict = path.strict != 0;
    // First, as a frame that does not arrive must not open a flow.
    let paid = if path.local == 0 {
        meter::charge(path, false)
    } else {
        Ok(())
    };
    if strict {
        paid?;
    }
    let flow = if whole {
        flow::to_guest(path)
    } else {
        Ok(None)
    };
    if strict {
        flow?;
    }
    let mut noted = Ok(());
    if let Ok(Some(flow)) = flow {
        if path.key.proto == parse::IPPROTO_TCP
            && unsafe { (*flow).opener == opener::GUEST && (*flow).kind == flow_kind::NAME }
            && !hello_gate::from_server(ctx, flow)
        {
            noted = Err(HELLO_BUSY);
        }
        if strict {
            noted?;
        }
        flow::came(path, flow);
    }
    meter::arrived(path);
    if !matches!(flow, Ok(Some(_))) {
        dns::to_guest(ctx, path);
    }
    paid.and(flow.map(|_| ())).and(noted)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
