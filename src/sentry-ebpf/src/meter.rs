//! Traffic counters, the byte budget of a fork tree, and the rate limiter.

use core::intrinsics::{AtomicOrdering, atomic_cxchg, atomic_xadd, atomic_xchg};

use sentry_common::drop_reason::{BUDGET, NONE, RATE_LIMIT, RX_BYTE_QUOTA, TX_BYTE_QUOTA};
use sentry_common::quota_action::EGRESS_NONE;
use sentry_common::v2::{Rate, Traffic};
use sentry_common::{event_kind, meter};

use crate::event::{counters, event, send};
use crate::maps::{SENTRY_BREACH, SENTRY_BUDGET, SENTRY_RATE_V2, SENTRY_SPENT};
use crate::parse::Path;

/// Charges the root's budget; `Err` when this frame would go past it, or what was received ends sending.
/// Whatever passes was added first, so all CPUs and all forks together never pass more than the limit.
#[inline(always)]
pub fn charge(path: &Path, tx: bool) -> Result<(), u8> {
    let root = path.meta.root;
    // sentryd writes one for every root, also without a limit, before the entry of the TAP. Only a TAP
    // that is unknown or unresolved has none; while observing, its frames were refused for that already.
    let Some(budget) = unsafe { SENTRY_BUDGET.get(&root) }.copied() else {
        return if path.strict == 0 {
            Ok(())
        } else {
            Err(BUDGET)
        };
    };
    let limit = if tx { budget.limit_tx } else { budget.limit_rx };
    let Some(spent) = SENTRY_SPENT.get_ptr_mut(&root) else {
        // A limit without its count is a limit that cannot be kept.
        return if limit == 0 { Ok(()) } else { Err(BUDGET) };
    };
    let reason = if tx { TX_BYTE_QUOTA } else { RX_BYTE_QUOTA };
    let strict = path.strict != 0;
    unsafe {
        let sum = if tx {
            &raw mut (*spent).tx
        } else {
            &raw mut (*spent).rx
        };
        let tripped = &raw mut (*spent).tripped;
        let used = sum.read_volatile();
        let received = (&raw const (*spent).rx).read_volatile();
        let (reason, total) = if strict && limit != 0 && used > limit {
            // Nothing is added any more, so that the count stays what was used.
            (reason, used)
        } else if strict
            && tx
            && budget.action >= EGRESS_NONE
            && budget.limit_rx != 0
            && received > budget.limit_rx
        {
            // Virtax's `out: nothing` would still let answers of published ports go.
            (RX_BYTE_QUOTA, received)
        } else {
            let wire = path.wire as u64;
            // AcqRel: with Relaxed the compiler returns a wrong old value.
            let total = atomic_xadd::<u64, u64, { AtomicOrdering::AcqRel }>(sum, wire) + wire;
            if limit == 0 || total <= limit {
                return Ok(());
            }
            (reason, total)
        };
        // Also when the limit was set below what is used already.
        if tripped.read_volatile() != 1
            && atomic_xchg::<u32, { AtomicOrdering::AcqRel }>(tripped, 1) != 1
        {
            let mut breach = event(path, event_kind::QUOTA_BREACH, reason);
            breach.action = budget.action;
            breach.bytes = total;
            breach.reset = (*spent).reset;
            if !send(&SENTRY_BREACH, breach) {
                atomic_xchg::<u32, { AtomicOrdering::AcqRel }>(tripped, 2);
            }
        }
        Err(reason)
    }
}

/// A token bucket that may go below 0 by one frame on each CPU, so that a frame larger than the burst
/// gets out. What is missing is paid back before the next one.
#[inline(always)]
fn pace(path: &Path) -> Result<(), u8> {
    let Some(rate) = SENTRY_RATE_V2.get_ptr_mut(&path.meta.vid) else {
        return Ok(());
    };
    unsafe {
        let Rate {
            bytes_per_sec,
            burst,
            ..
        } = *rate;
        if bytes_per_sec == 0 {
            return Ok(());
        }
        let last = (&raw const (*rate).last_ns).read_volatile();
        let (added, upto) = meter::refill(bytes_per_sec, last, path.now);
        let tokens = &raw mut (*rate).tokens;
        // One CPU fills up for the time since `last`.
        if added != 0
            && atomic_cxchg::<u64, { AtomicOrdering::AcqRel }, { AtomicOrdering::Acquire }>(
                &raw mut (*rate).last_ns,
                last,
                upto,
            )
            .1
        {
            let room = (burst as i64).wrapping_sub(tokens.read_volatile() as i64);
            let add = if (added as i64) < room {
                added as i64
            } else {
                room
            };
            if add > 0 {
                atomic_xadd::<u64, u64, { AtomicOrdering::AcqRel }>(tokens, add as u64);
            }
        }
        // Taken and given back, they would be missing for a moment, and another CPU would fill them up.
        if tokens.read_volatile() as i64 <= 0 {
            return Err(RATE_LIMIT);
        }
        let cost = path.wire as u64;
        atomic_xadd::<u64, u64, { AtomicOrdering::AcqRel }>(tokens, cost.wrapping_neg());
    }
    Ok(())
}

#[inline(always)]
fn add(traffic: &mut Traffic, path: &Path) {
    traffic.skb_bytes += path.len as u64;
    traffic.wire_bytes += path.wire as u64;
    traffic.segs += path.segs as u64;
}

/// Rate and budget for a frame from the guest that the rules let through. Observing, a frame goes on
/// after a refusal, so the rest is done for it too.
#[inline(always)]
pub fn leave(path: &Path) -> Result<(), u8> {
    // Not a `Result`: the verifier refuses to see the reason of an `Ok` copied.
    let mut why = NONE;
    if path.local == 0 {
        if let Err(reason) = pace(path) {
            why = reason;
        }
        if (path.strict == 0 || why == NONE)
            && let Err(reason) = charge(path, true)
        {
            why = reason;
        }
    }
    if why == NONE { Ok(()) } else { Err(why) }
}

/// Counts a frame of the guest that goes on.
#[inline(always)]
pub fn went(path: &Path) {
    if let Some(c) = counters(path.meta.vid) {
        add(&mut c.tx, path);
    }
}

/// Counts a frame that goes to the guest.
#[inline(always)]
pub fn arrived(path: &Path) {
    if let Some(c) = counters(path.meta.vid) {
        add(&mut c.rx, path);
    }
}
