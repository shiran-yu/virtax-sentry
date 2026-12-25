//! Kernel events: drain, audit rows, history.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use aya::maps::RingBuf;
use sentry_common::ctrl::AuditEventRow;
use sentry_common::{SentryEvent, drop_reason, event_kind, maps, quota_action, v2};
use tracing::{info, warn};

use crate::maps_io::{SentryBpf, monotonic_ns};
use crate::{DaemonState, attrib, enforce};

/// Rows kept for all machines, and for one.
pub const MAX_EVENT_HISTORY: usize = 4096;
const MOST_ROWS: usize = 256;
/// Rows a machine may cause per second, and at once after a silence.
const ROWS_PER_SEC: u32 = 20;
const ROWS_AT_ONCE: u32 = 100;
/// Log lines for all machines together. A row that gets none is kept all the same.
const LINES_PER_SEC: u32 = 200;
const LINES_AT_ONCE: u32 = 1000;
/// Whoever `Shares` keeps a count for; as many as there can be TAPs.
const MOST_KEPT: usize = 16_384;
/// Events taken from a ring before other users of the maps get their turn.
const MOST_AT_ONCE: usize = 1024;

static LEFT_OUT: AtomicU64 = AtomicU64::new(0);
static DRAINED_NS: AtomicU64 = AtomicU64::new(0);

/// Events the kernel delivered that got no row, because their machine caused too many.
pub fn left_out() -> u64 {
    LEFT_OUT.load(Ordering::Relaxed)
}

/// How long ago the rings were last read; `None` before the first time.
pub fn last_drain() -> Option<Duration> {
    match DRAINED_NS.load(Ordering::Relaxed) {
        0 => None,
        at => Some(Duration::from_nanos(monotonic_ns().saturating_sub(at))),
    }
}

fn kind_name(k: u8) -> &'static str {
    match k {
        event_kind::DROP => "drop",
        event_kind::QUOTA_BREACH => "quota_breach",
        event_kind::SNI_MISMATCH => "sni_mismatch",
        event_kind::DNS_BYPASS => "dns_bypass",
        event_kind::SNI_ALLOWED => "sni_allowed",
        _ => "unknown",
    }
}

fn reason_name(r: u8) -> &'static str {
    drop_reason::NAMES
        .get(usize::from(r))
        .copied()
        .unwrap_or("none")
}

fn action_name(a: u8) -> &'static str {
    match a {
        quota_action::DROP_ONLY => "drop",
        quota_action::EGRESS_NONE => "egress_none",
        quota_action::PAUSE_VM => "pause",
        _ => "none",
    }
}

impl SentryBpf {
    /// Breaches first. What is left in a ring stays for the next call.
    fn drain_events(&mut self) -> Vec<SentryEvent> {
        let rings = [v2::maps::BREACH, maps::EVENTS].map(|name| self.drain(name));
        taken(rings, &DRAINED_NS)
    }

    fn drain(&mut self, name: &str) -> Result<Vec<SentryEvent>> {
        let map = self.ebpf.map_mut(name);
        let map = map.with_context(|| format!("{name} missing"))?;
        let mut ring = RingBuf::try_from(map).with_context(|| format!("open {name}"))?;
        let mut out = Vec::new();
        while out.len() < MOST_AT_ONCE
            && let Some(item) = ring.next()
        {
            if item.len() == size_of::<SentryEvent>() {
                // SAFETY: SentryEvent is #[repr(C)] plain data with exact length verified.
                out.push(unsafe { item.as_ptr().cast::<SentryEvent>().read_unaligned() });
            } else {
                warn!(len = item.len(), "unexpected RingBuf event size");
            }
        }
        Ok(out)
    }
}

/// What the rings gave. The time is only noted if each of them could be read: /healthz goes by it.
fn taken(rings: [Result<Vec<SentryEvent>>; 2], last: &AtomicU64) -> Vec<SentryEvent> {
    let (mut out, mut all) = (Vec::new(), true);
    for ring in rings {
        match ring {
            Ok(events) => out.extend(events),
            Err(e) => {
                all = false;
                // Asked 40 times a second.
                static TOLD: Once = Once::new();
                TOLD.call_once(|| warn!(error = %format!("{e:#}"), "events are not read"));
            }
        }
    }
    if all {
        last.store(monotonic_ns(), Ordering::Relaxed);
    }
    out
}

struct Bucket {
    tokens: u32,
    since: Instant,
    held: u32,
}

/// How often each machine may cause something. One that floods uses up its own share only.
pub struct Shares<K> {
    per_sec: u32,
    /// After a silence.
    at_once: u32,
    all: HashMap<K, Bucket>,
    tidied: Option<Instant>,
}

impl<K: Eq + Hash> Shares<K> {
    pub fn new(per_sec: u32, at_once: u32) -> Self {
        Self {
            per_sec,
            at_once,
            all: HashMap::new(),
            tidied: None,
        }
    }

    /// `None`: not now. Else how many were refused since the last one that was not.
    pub fn take(&mut self, who: K, now: Instant) -> Option<u32> {
        if self.all.len() >= MOST_KEPT && !self.all.contains_key(&who) {
            let full = Duration::from_secs(u64::from(self.at_once.div_ceil(self.per_sec)));
            // Not for every event of a flood: it goes through all of them.
            if self
                .tidied
                .is_none_or(|at| now.saturating_duration_since(at) >= full)
            {
                self.tidied = Some(now);
                self.all
                    .retain(|_, b| now.saturating_duration_since(b.since) < full);
            }
            if self.all.len() >= MOST_KEPT {
                return None;
            }
        }
        let bucket = self.all.entry(who).or_insert(Bucket {
            tokens: self.at_once,
            since: now,
            held: 0,
        });
        let every = Duration::from_secs(1) / self.per_sec;
        let earned = now.saturating_duration_since(bucket.since).as_nanos() / every.as_nanos();
        if earned >= u128::from(self.at_once) {
            (bucket.tokens, bucket.since) = (self.at_once, now);
        } else {
            let earned = earned as u32;
            bucket.tokens = (bucket.tokens + earned).min(self.at_once);
            bucket.since += every * earned;
        }
        if bucket.tokens == 0 {
            bucket.held = bucket.held.saturating_add(1);
            return None;
        }
        bucket.tokens -= 1;
        Some(std::mem::take(&mut bucket.held))
    }
}

/// Whether an event gets a row, and how many of its machine got none since the last one. A breach is
/// told in any case and takes nobody's place: the kernel reports it once.
fn share(shares: &mut Shares<(u32, u32)>, ev: &SentryEvent, now: Instant) -> Option<u32> {
    if ev.kind == event_kind::QUOTA_BREACH {
        return Some(0);
    }
    // The kernel's number is enough: an address could be made up.
    let address = if ev.vid == 0 { ev.vm_ip } else { 0 };
    shares.take((ev.vid, address), now)
}

/// How many rows of the history each machine has.
#[derive(Default)]
struct Counts(HashMap<String, usize>);

fn whose(row: &AuditEventRow) -> &str {
    row.machine_id.as_deref().unwrap_or(&row.vm_ip)
}

impl Counts {
    /// A machine at its limit loses its own oldest row; a full history that of whoever has the most.
    fn keep(&mut self, history: &mut VecDeque<AuditEventRow>, row: AuditEventRow) {
        let key = whose(&row).to_string();
        let its = self.0.get(&key).copied().unwrap_or(0);
        let from = if its >= MOST_ROWS {
            Some(key.clone())
        } else if history.len() >= MAX_EVENT_HISTORY {
            self.0.iter().max_by_key(|c| c.1).map(|c| c.0.clone())
        } else {
            None
        };
        if let Some(from) = from
            && let Some(at) = history.iter().position(|row| whose(row) == from)
        {
            history.remove(at);
            if let Some(count) = self.0.get_mut(&from) {
                *count -= 1;
            }
            self.0.retain(|_, count| *count > 0);
        }
        *self.0.entry(key).or_default() += 1;
        history.push_back(row);
    }
}

/// Finds the row of an event again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowId {
    ts_ns: u64,
    vm_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
}

impl RowId {
    pub fn of(ev: &SentryEvent) -> Self {
        Self {
            ts_ns: ev.ts_ns,
            vm_ip: ev.vm_ip.into(),
            src_port: ev.src_port,
            dst_port: ev.dst_port,
        }
    }

    /// Changes the row if it is still kept.
    pub fn amend(
        self,
        history: &mut VecDeque<AuditEventRow>,
        change: impl FnOnce(&mut AuditEventRow),
    ) {
        let vm_ip = self.vm_ip.to_string();
        let row = history.iter_mut().rev().find(|row| {
            (row.ts_ns, row.src_port, row.dst_port) == (self.ts_ns, self.src_port, self.dst_port)
                && row.vm_ip == vm_ip
        });
        if let Some(row) = row {
            change(row);
        }
    }
}

/// Reads the rings every 25 ms. Nothing in it waits for virtax or for a guest.
pub fn spawn_consumer(state: &Arc<DaemonState>) {
    enforce::spawn(state);
    let ev_state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut shares = Shares::new(ROWS_PER_SEC, ROWS_AT_ONCE);
        let mut lines = Shares::new(LINES_PER_SEC, LINES_AT_ONCE);
        let mut counts = Counts::default();
        loop {
            tick.tick().await;
            let raw_events = ev_state.bpf.lock().await.drain_events();
            for ev in raw_events {
                let vm_ip = Ipv4Addr::from(ev.vm_ip);
                let breach = ev.kind == event_kind::QUOTA_BREACH;
                if breach {
                    enforce::breach(ev.vid, vm_ip);
                }
                let Some(held) = share(&mut shares, &ev, Instant::now()) else {
                    LEFT_OUT.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let owner = ev_state.machines.read().await.of(ev.vid, vm_ip).cloned();
                let row = row(&ev, held, owner.as_ref().map(|o| (&*o.machine, &*o.net)));
                let line = if breach {
                    Some(0)
                } else {
                    lines.take((), Instant::now())
                };
                if let Some(unlogged) = line {
                    info!(
                        vm = %row.vm_ip,
                        dst = %row.dst_ip,
                        port = row.dst_port,
                        kind = %row.kind,
                        reason = %row.reason,
                        suppressed = row.suppressed,
                        unlogged,
                        "sentry audit event"
                    );
                }
                counts.keep(&mut *ev_state.events.lock().await, row);
                if ev.kind != event_kind::SNI_ALLOWED {
                    let machine = owner.as_ref().map(|o| &*o.machine);
                    attrib::ask(&ev_state, &ev, machine).await;
                }
            }
        }
    });
}

fn row(ev: &SentryEvent, held: u32, owner: Option<(&str, &str)>) -> AuditEventRow {
    AuditEventRow {
        ts_ns: ev.ts_ns,
        vm_ip: Ipv4Addr::from(ev.vm_ip).to_string(),
        machine_id: owner.map(|o| o.0.to_string()),
        dst_ip: Ipv4Addr::from(ev.dst_ip).to_string(),
        src_port: ev.src_port,
        dst_port: ev.dst_port,
        proto: ev.proto,
        kind: kind_name(ev.kind).to_string(),
        reason: reason_name(ev.reason).to_string(),
        action: action_name(ev.action).to_string(),
        bytes: ev.bytes,
        sni_hash: format!("{:#018x}", ev.sni_hash),
        expected_hash: format!("{:#018x}", ev.expected_hash),
        enforcement_trust: "host_ebpf".to_string(),
        // Found by address alone, the net's name may be one that an old request assumed.
        net: owner.filter(|_| ev.vid != 0).map(|o| o.1.to_string()),
        vid: ev.vid,
        suppressed: ev.suppressed.saturating_add(held),
        ..AuditEventRow::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(d: u8, n: u64) -> SentryEvent {
        SentryEvent {
            ts_ns: n,
            vm_ip: Ipv4Addr::new(10, 64, 0, d).into(),
            src_port: 40_000,
            dst_port: 443,
            ..SentryEvent::default()
        }
    }

    #[test]
    fn one_machine_cannot_push_out_the_rows_of_another() {
        let (mut history, mut counts) = (VecDeque::new(), Counts::default());
        counts.keep(&mut history, row(&event(2, 1), 0, Some(("quiet", "eth0"))));
        for n in 0..3 * MAX_EVENT_HISTORY as u64 {
            counts.keep(&mut history, row(&event(3, n), 0, Some(("loud", "eth0"))));
        }
        assert_eq!(history.len(), MOST_ROWS + 1);
        assert_eq!(whose(&history[0]), "quiet");
        assert_eq!(history[MOST_ROWS].ts_ns, 3 * MAX_EVENT_HISTORY as u64 - 1);
        // Many loud ones fill the whole history, and still lose rows of their own only.
        for n in 0..2 * MAX_EVENT_HISTORY as u64 {
            let name = format!("loud{}", n % 40);
            counts.keep(&mut history, row(&event(4, n), 0, Some((&name, "eth0"))));
        }
        assert_eq!(history.len(), MAX_EVENT_HISTORY);
        assert_eq!(whose(&history[0]), "quiet");
        assert_eq!(counts.0.values().sum::<usize>(), history.len());
    }

    #[test]
    fn a_flood_costs_its_own_machine_rows_and_the_next_row_says_how_many() {
        let mut shares = Shares::new(ROWS_PER_SEC, ROWS_AT_ONCE);
        let start = Instant::now();
        let rows = (0..1000)
            .filter(|_| shares.take((0, 3), start).is_some())
            .count();
        assert_eq!(rows, ROWS_AT_ONCE as usize);
        assert_eq!(shares.take((0, 2), start), Some(0));
        let later = start + Duration::from_secs(1);
        assert_eq!(shares.take((0, 3), later), Some(1000 - ROWS_AT_ONCE));
        let rows = 1
            + (0..1000)
                .filter(|_| shares.take((0, 3), later).is_some())
                .count();
        assert_eq!(rows, ROWS_PER_SEC as usize);
        // Steady asking between two tokens must not keep the next one from coming.
        let steady = (1..=1000)
            .filter(|ms| {
                let at = later + Duration::from_millis(*ms);
                shares.take((0, 3), at).is_some()
            })
            .count();
        assert_eq!(steady, ROWS_PER_SEC as usize);
    }

    /// F9: it was counted among those left out, and it was not.
    #[test]
    fn a_breach_is_told_whatever_else_its_machine_does() {
        let mut shares = Shares::new(ROWS_PER_SEC, ROWS_AT_ONCE);
        let now = Instant::now();
        let breach = SentryEvent {
            kind: event_kind::QUOTA_BREACH,
            ..event(3, 1)
        };
        for n in 0..u64::from(ROWS_AT_ONCE) + 5 {
            share(&mut shares, &event(3, n), now);
        }
        for _ in 0..3 {
            assert_eq!(share(&mut shares, &breach, now), Some(0));
        }
        assert_eq!(share(&mut shares, &event(3, 9), now), None);
        let later = now + Duration::from_secs(1);
        assert_eq!(share(&mut shares, &event(3, 9), later), Some(6));
    }

    #[test]
    fn made_up_addresses_cost_no_more_than_a_bounded_count() {
        let mut shares = Shares::new(ROWS_PER_SEC, ROWS_AT_ONCE);
        let now = Instant::now();
        let from = |vid, vm_ip| SentryEvent {
            vid,
            vm_ip,
            ..SentryEvent::default()
        };
        for ip in 0..3 * MOST_KEPT as u32 {
            share(&mut shares, &from(7, ip), now);
        }
        assert_eq!(shares.all.len(), 1);
        for ip in 0..3 * MOST_KEPT as u32 {
            share(&mut shares, &from(0, ip), now);
        }
        assert_eq!(shares.all.len(), MOST_KEPT);
        // Whoever is counted already keeps his share, and room comes back.
        let later = now + Duration::from_secs(60);
        assert!(share(&mut shares, &from(7, 1), later).is_some());
        assert!(share(&mut shares, &from(8, 1), later).is_some());
        assert_eq!(shares.all.len(), 2);
    }

    /// F8
    #[test]
    fn a_ring_that_cannot_be_read_shows_and_does_not_keep_the_other_from_being_read() {
        let gone = || Err(anyhow::anyhow!("SENTRY_BREACH missing"));
        let one = || Ok(vec![event(2, 1)]);
        let last = AtomicU64::new(0);
        assert_eq!(taken([gone(), one()], &last).len(), 1);
        assert_eq!(taken([one(), gone()], &last).len(), 1);
        assert_eq!(last.load(Ordering::Relaxed), 0);
        assert_eq!(taken([one(), one()], &last).len(), 2);
        assert_ne!(last.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_answer_finds_its_row_and_no_other() {
        let mut history: VecDeque<_> = [event(2, 1), event(3, 1), event(2, 2)]
            .iter()
            .map(|ev| row(ev, 0, None))
            .collect();
        RowId::of(&event(3, 1)).amend(&mut history, |row| row.bytes = 7);
        RowId::of(&event(3, 9)).amend(&mut history, |row| row.bytes = 8);
        let bytes: Vec<_> = history.iter().map(|row| row.bytes).collect();
        assert_eq!(bytes, [0, 7, 0]);
    }

    #[test]
    fn a_row_names_its_net_only_when_the_kernel_named_the_machine() {
        let owner = Some(("a", "wan0"));
        assert_eq!(row(&event(2, 1), 0, owner).net, None);
        let named = SentryEvent {
            vid: 7,
            suppressed: 2,
            ..event(2, 1)
        };
        let row = row(&named, 3, owner);
        assert_eq!((row.net.as_deref(), row.suppressed), (Some("wan0"), 5));
    }
}
