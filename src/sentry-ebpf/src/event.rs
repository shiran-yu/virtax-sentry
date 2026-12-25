//! Drops: counted always, reported to sentryd at a bounded rate.

use core::intrinsics::{AtomicOrdering, atomic_cxchg, atomic_xadd, atomic_xchg};

use aya_ebpf::bindings::BPF_NOEXIST;
use aya_ebpf::maps::RingBuf;
use sentry_common::v2::{Counters, EventKey, EventVal, REASONS};
use sentry_common::{SentryEvent, drop_reason, event_kind};

use crate::maps::{SENTRY_COUNTERS, SENTRY_EVENT_RL, SENTRY_EVENTS};
use crate::parse::Path;

const SECOND: u64 = 1_000_000_000;
/// Events of one machine: 64 at once, 64 a second after that.
const MACHINE_GAP: u64 = SECOND / 64;

/// This CPU's counters of the machine.
#[inline(always)]
pub fn counters(vid: u32) -> Option<&'static mut Counters> {
    SENTRY_COUNTERS
        .get_ptr_mut(&vid)
        .map(|counters| unsafe { &mut *counters })
}

#[inline(always)]
pub fn event(path: &Path, kind: u8, reason: u8) -> SentryEvent {
    SentryEvent {
        ts_ns: path.now,
        vm_ip: path.meta.vm_ip,
        dst_ip: path.key.peer_ip,
        src_port: path.key.vm_port,
        dst_port: path.key.peer_port,
        proto: path.key.proto,
        kind,
        reason,
        action: 0,
        bytes: path.len as u64,
        sni_hash: 0,
        expected_hash: 0,
        vid: path.meta.vid,
        suppressed: 0,
        reset: 0,
        _pad: 0,
    }
}

#[inline(always)]
pub fn send(ring: &RingBuf, event: SentryEvent) -> bool {
    let Some(mut entry) = ring.reserve::<SentryEvent>(0) else {
        if let Some(c) = counters(event.vid) {
            c.events_lost += 1;
        }
        return false;
    };
    entry.write(event);
    entry.submit(0);
    true
}

/// Whether one more event of `key` may go now: `burst` of them at once, then one every `gap`.
/// `last_ns` holds the time up to which the events sent so far have paid.
#[inline(always)]
fn may_send(key: &EventKey, now: u64, gap: u64, burst: u64) -> Option<u32> {
    let Some(val) = SENTRY_EVENT_RL.get_ptr_mut(key) else {
        let first = EventVal {
            last_ns: now + gap,
            ..EventVal::default()
        };
        // Lost against another CPU: that one sends.
        return match SENTRY_EVENT_RL.insert(key, &first, BPF_NOEXIST as u64) {
            Ok(()) => Some(0),
            Err(_) => None,
        };
    };
    unsafe {
        let paid = (&raw const (*val).last_ns).read_volatile();
        let from = if paid > now { paid } else { now };
        if from + gap <= now + gap * burst
            && atomic_cxchg::<u64, { AtomicOrdering::AcqRel }, { AtomicOrdering::Acquire }>(
                &raw mut (*val).last_ns,
                paid,
                from + gap,
            )
            .1
        {
            return Some(atomic_xchg::<u32, { AtomicOrdering::AcqRel }>(
                &raw mut (*val).suppressed,
                0,
            ));
        }
        atomic_xadd::<u32, u32, { AtomicOrdering::AcqRel }>(&raw mut (*val).suppressed, 1);
    }
    None
}

#[inline(always)]
fn report(mut event: SentryEvent) {
    let key = EventKey {
        vid: event.vid,
        dst_ip: event.dst_ip,
        port: event.dst_port,
        reason: event.reason,
        _p: 0,
    };
    if let Some(val) = SENTRY_EVENT_RL.get_ptr_mut(&key) {
        unsafe {
            if (&raw const (*val).last_ns).read_volatile() > event.ts_ns {
                atomic_xadd::<u32, u32, { AtomicOrdering::AcqRel }>(&raw mut (*val).suppressed, 1);
                return;
            }
        }
    }
    // Before a new key goes in: a flood with ever new ones would push out those of other machines.
    let machine = EventKey {
        vid: event.vid,
        ..EventKey::default()
    };
    let Some(others) = may_send(&machine, event.ts_ns, MACHINE_GAP, 64) else {
        return;
    };
    let Some(suppressed) = may_send(&key, event.ts_ns, SECOND, 1) else {
        return;
    };
    event.suppressed = suppressed + others;
    send(&SENTRY_EVENTS, event);
}

#[inline(always)]
fn count_refusal(path: &Path, reason: u8) {
    if let Some(c) = counters(path.meta.vid) {
        let sums = if path.strict != 0 {
            &mut c.drops
        } else {
            &mut c.observed
        };
        sums[core::hint::black_box(reason as usize) & (REASONS - 1)] += 1;
    }
}

/// The verdict on a frame refused for `reason`: whether it is dropped. `name`: hash of the name its
/// hello had, or 0.
#[inline(always)]
pub fn refused(path: &Path, reason: u8, name: u64) -> bool {
    use drop_reason::*;
    count_refusal(path, reason);
    let kind = match reason {
        DIRECT_DNS_BYPASS => event_kind::DNS_BYPASS,
        SNI_NOT_ALLOWED | SNI_DOMAIN_FRONTING | SNI_MALFORMED | NO_SNI | HELLO_RETRY_NAME
        | HELLO_TWO_NAMES | HELLO_ENCRYPTED_NAME | HELLO_THIRD | HELLO_EARLY_DATA => {
            event_kind::SNI_MISMATCH
        }
        _ => event_kind::DROP,
    };
    report(SentryEvent {
        sni_hash: name,
        ..event(path, kind, reason)
    });
    path.strict != 0
}
