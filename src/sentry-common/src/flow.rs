//! The flow state machine as pure functions, shared by kernel, daemon and checker.
//!
//! ```text
//! guest -> peer   need_of_guest: Pass | Open or Again (ask the policy, then open or renew) | NoFlow | Busy
//! peer -> guest   need_of_peer:  Pass | Open | NoFlow
//! then            FlowVal::touch
//! ```
//!
//! **What holds.** A guest's packet passes only on a flow that the policy allowed under the present
//! epoch, or on a peer's call, if the guest did not start anew.
//!
//! **Two tables.** `SENTRY_FLOWS` holds what the guest opened, `SENTRY_CALLS` what a peer did. So nothing
//! a peer sends says who opened a flow, or why. Where both have the key, the flow counts.
//!
//! **Removal.** The kernel gives the memory of a removed entry to the next one at once, also while a
//! program still writes through an old pointer. In a call that can do no harm. A flow whose time is up is
//! dead for every program, and sentryd removes it once all that saw it alive have ended (`sweep_flows`).

use core::mem::offset_of;

use crate::v2::{FlowKey, FlowVal, done, flow_kind, most, opener};

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
const ECHO: u8 = 8;
const ECHO_REPLY: u8 = 0;
const SECOND: u64 = 1_000_000_000;

/// Seconds without a packet after which a flow may go.
pub mod keep {
    /// One side has ended it, or has not answered yet. More than the 120 s in which the host's
    /// conntrack lets a peer's SYN through on a connection that the guest began: with no entry left,
    /// that SYN would make the flow the peer's.
    pub const SHORT: u64 = 130;
    /// RFC 5382 asks a NAT for no less.
    pub const TCP: u64 = 2 * 3600 + 4 * 60;
    /// As RFC 4787 recommends.
    pub const OTHER: u64 = 5 * 60;
}

/// Whether the time of a flow or call is up. `now_ns` is `CLOCK_MONOTONIC`. One look can be wrong: it may
/// see `last_ns` from before a packet and `done` from after it.
#[inline(always)]
pub fn expired(key: &FlowKey, val: &FlowVal, now_ns: u64) -> bool {
    let ended = val.guest_done != 0 || val.peer_done != 0;
    let keep = if ended || val.guest_seen == 0 || val.peer_seen == 0 {
        keep::SHORT
    } else if key.proto == TCP {
        keep::TCP
    } else {
        keep::OTHER
    };
    // The kernel may have stamped it after `now_ns` was read.
    now_ns.saturating_sub(val.last_ns) > keep * SECOND
}

/// Whether the guest may have sent something on this flow or call a moment ago that no Hello Gate noted. A
/// connection whose name is to be checked waits then, as answers may still be on their way.
#[inline(always)]
pub fn unnoted(val: &FlowVal, now_ns: u64) -> bool {
    val.kind != flow_kind::NAME
        && (val.opener == opener::GUEST || val.guest_seen != 0)
        && now_ns.saturating_sub(val.last_ns) <= keep::SHORT * SECOND
}

/// Flows a machine may have while all machines together have `used`, see `most::FLOWS_SHARE`.
#[inline(always)]
pub fn share(used: u64) -> u64 {
    (most::FLOWS as u64).saturating_sub(used) / most::FLOWS_SHARE
}

/// Whether a flow may make room for another of a peer, though its time is not up: one the peer opened
/// that is over or only half open. A datagram opens its flow again.
#[inline(always)]
pub fn spare(key: &FlowKey, val: &FlowVal, now_ns: u64) -> bool {
    let reset = val.guest_done == done::RST || val.peer_done == done::RST;
    let over = reset || val.guest_done != 0 && val.peer_done != 0;
    let half_open = val.guest_seen == 0 || val.peer_seen == 0;
    val.opener == opener::PEER
        && (key.proto != TCP || over || half_open || expired(key, val, now_ns))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Need {
    Pass,
    /// The policy's word, then `FlowVal::open`. From the peer: `FlowVal::open` alone.
    Open,
    /// The policy changed: its word, then `FlowVal::epoch`.
    Again,
    /// In the middle of a connection nobody opened: refused from the guest, no flow's from the peer.
    NoFlow,
    /// Nothing new from the guest before sentryd has removed the dead flow there.
    Busy,
}

/// A packet that begins something, also where a flow is.
#[inline(always)]
fn starts(proto: u8, tcp_flags: u8, icmp_type: u8) -> bool {
    match proto {
        TCP => tcp_flags & (SYN | ACK) == SYN,
        ICMP => icmp_type == ECHO,
        _ => false,
    }
}

/// `call` is only looked at where there is no `flow`.
#[inline(always)]
pub fn need_of_guest(
    key: &FlowKey,
    flow: Option<&FlowVal>,
    call: Option<&FlowVal>,
    tcp_flags: u8,
    icmp_type: u8,
    epoch: u32,
    now_ns: u64,
) -> Need {
    let starts = starts(key.proto, tcp_flags, icmp_type);
    let middle = key.proto == TCP && !starts;
    if let Some(flow) = flow {
        return if expired(key, flow, now_ns) {
            if middle { Need::NoFlow } else { Need::Busy }
        } else if starts {
            Need::Open
        } else if flow.epoch == epoch {
            Need::Pass
        } else {
            Need::Again
        };
    }
    // Of ICMP only the reply answers.
    let answers = !starts && (key.proto != ICMP || icmp_type == ECHO_REPLY);
    match call {
        Some(call) if answers && !expired(key, call, now_ns) => Need::Pass,
        _ if middle => Need::NoFlow,
        _ => Need::Open,
    }
}

/// Whatever comes from the peer passes; the question is whether it lets the guest answer. `call` is only
/// looked at where there is no `flow`.
#[inline(always)]
pub fn need_of_peer(
    key: &FlowKey,
    flow: Option<&FlowVal>,
    call: Option<&FlowVal>,
    tcp_flags: u8,
    icmp_type: u8,
    now_ns: u64,
) -> Need {
    if let Some(flow) = flow {
        // Not even a SYN opens anything here.
        return if expired(key, flow, now_ns) {
            Need::NoFlow
        } else {
            Need::Pass
        };
    }
    let starts = starts(key.proto, tcp_flags, icmp_type);
    match call {
        Some(call) if !starts && !expired(key, call, now_ns) => Need::Pass,
        // Not the rest of a connection, an ICMP error or another protocol: no policy sees the answers.
        _ if starts || key.proto == UDP => Need::Open,
        _ => Need::NoFlow,
    }
}

impl FlowVal {
    /// Begins the flow, or a new one in its place. `gate` and `peer` stay: the Hello Gate has to know
    /// the sequence numbers of the connection before.
    #[inline(always)]
    pub fn open(&mut self, opener: u8, kind: u8, epoch: u32, now_ns: u64) {
        self.last_ns = now_ns;
        self.allow(opener, kind, epoch);
        (self.guest_done, self.peer_done) = (0, 0);
        (self.guest_seen, self.peer_seen) = (0, 0);
    }

    /// Who opened the flow, by what rule and under which epoch, in one store: two would let two CPUs leave
    /// the rule of one beside the epoch of the other.
    #[inline(always)]
    pub fn allow(&mut self, opener: u8, kind: u8, epoch: u32) {
        let [a, b, c, d] = epoch.to_ne_bytes();
        let word = u64::from_ne_bytes([a, b, c, d, opener, kind, 0, 0]);
        let at = (&raw mut *self).cast::<u64>();
        // SAFETY: `epoch` to `_p` are these 8 bytes, and they are aligned.
        unsafe { at.add(offset_of!(Self, epoch) / 8).write_volatile(word) };
    }

    /// A packet passes. Writes only what changes, as both sides' CPUs share the line.
    #[inline(always)]
    pub fn touch(&mut self, from_guest: bool, tcp_flags: u8, now_ns: u64) {
        if now_ns.saturating_sub(self.last_ns) > SECOND / 8 {
            self.last_ns = now_ns;
        }
        // The port asks sentry-gw itself again.
        if from_guest && self.by_gateway != 0 {
            self.by_gateway = 0;
        }
        let (seen, ended) = if from_guest {
            (&mut self.guest_seen, &mut self.guest_done)
        } else {
            (&mut self.peer_seen, &mut self.peer_done)
        };
        // A flood of SYNs with false sources gets answers, but never past the SYN.
        if *seen == 0 && tcp_flags & (SYN | ACK) != SYN {
            *seen = 1;
        }
        // With a SYN it ends nothing: conntrack drops it.
        let end = if tcp_flags & SYN != 0 {
            0
        } else if tcp_flags & RST != 0 {
            done::RST
        } else {
            tcp_flags & FIN
        };
        if end > *ended {
            *ended = end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn a_flow_goes_after_its_own_time_and_never_before_its_last_packet() {
        let gone = |proto, done: (u8, u8), seen: (u8, u8), idle: u64| {
            let key = FlowKey {
                proto,
                ..FlowKey::default()
            };
            let val = FlowVal {
                last_ns: 1_000 * SECOND,
                guest_done: done.0,
                peer_done: done.1,
                guest_seen: seen.0,
                peer_seen: seen.1,
                ..FlowVal::default()
            };
            assert!(!expired(&key, &val, 0));
            expired(&key, &val, (1_000 + idle) * SECOND)
        };
        for (proto, done, seen, keep) in [
            (6, (0, 0), (1, 1), keep::TCP),
            (6, (1, 0), (1, 1), keep::SHORT),
            (6, (0, 2), (1, 1), keep::SHORT),
            (6, (1, 1), (1, 1), keep::SHORT),
            (6, (0, 0), (0, 1), keep::SHORT),
            (17, (0, 0), (1, 0), keep::SHORT),
            (17, (0, 0), (1, 1), keep::OTHER),
        ] {
            assert!(!gone(proto, done, seen, keep), "{proto} {done:?} {seen:?}");
            assert!(
                gone(proto, done, seen, keep + 1),
                "{proto} {done:?} {seen:?}"
            );
        }
    }

    #[test]
    fn a_checked_connection_waits_for_one_that_nobody_noted() {
        let of = |opener, kind, guest_seen| FlowVal {
            last_ns: 1_000 * SECOND,
            opener,
            kind,
            guest_seen,
            ..FlowVal::default()
        };
        for (val, waits) in [
            (of(opener::GUEST, flow_kind::PORT, 0), true),
            (of(opener::GUEST, flow_kind::NONE, 1), true),
            (of(opener::PEER, flow_kind::NONE, 1), true),
            // The guest has not answered, so a stranger's SYN with a false source shuts nothing.
            (of(opener::PEER, flow_kind::NONE, 0), false),
            // `hello::QUIET` is for these.
            (of(opener::GUEST, flow_kind::NAME, 1), false),
        ] {
            for (idle, soon) in [(0, true), (129, true), (130, true), (131, false)] {
                assert_eq!(unnoted(&val, (1_000 + idle) * SECOND), waits && soon);
            }
            // Another processor stamped it later.
            assert_eq!(unnoted(&val, 999 * SECOND), waits);
        }
    }

    #[test]
    fn however_many_machines_take_all_they_can_the_next_finds_room() {
        for (machines, each) in [(1, 7_900), (64, 2_700), (1_000, 250), (16_000, 16)] {
            let (mut used, mut have) = (0, vec![0u64; machines]);
            loop {
                let before = used;
                for mine in &mut have {
                    if *mine < share(used) {
                        (*mine, used) = (*mine + 1, used + 1);
                    }
                }
                if used == before {
                    break;
                }
            }
            let least = *have.iter().min().unwrap();
            assert!(least >= each && share(used) >= each, "{machines}: {least}");
        }
    }

    #[test]
    fn what_makes_room_is_the_peers_and_nobody_misses_it() {
        let flow = |by, proto, packets: &[(bool, u8)]| {
            let key = FlowKey {
                proto,
                ..FlowKey::default()
            };
            let mut val = FlowVal::default();
            val.open(by, 0, 1, SECOND);
            for &(guest, flags) in packets {
                val.touch(guest, flags, SECOND);
            }
            spare(&key, &val, SECOND)
        };
        let (g, p) = (true, false);
        let shaken = [(p, SYN), (g, SYN | ACK), (p, ACK)];
        let after = |more: &[(bool, u8)]| [&shaken[..], &[(g, ACK)], more].concat();
        for (packets, want) in [
            (vec![(p, SYN)], true),
            (vec![(p, SYN), (g, SYN | ACK)], true),
            (vec![(p, SYN), (g, RST | ACK)], true),
            (shaken.to_vec(), false),
            (after(&[]), false),
            (after(&[(p, FIN | ACK)]), false),
            (after(&[(p, FIN | ACK), (g, FIN | ACK)]), true),
            (after(&[(p, RST)]), true),
            (after(&[(p, SYN | FIN), (g, SYN | FIN)]), false),
        ] {
            assert_eq!(flow(opener::PEER, 6, &packets), want, "{packets:?}");
            assert!(!flow(opener::GUEST, 6, &packets), "{packets:?}");
        }
        assert!(flow(opener::PEER, 17, &[(p, 0), (g, 0)]));
        assert!(!flow(opener::GUEST, 17, &[(g, 0)]));
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum Move {
        /// TCP flags, ICMP type, whether the policy allows it now.
        Guest(u8, u8, bool),
        Peer(u8, u8),
        Policy,
        Wait(u64),
        /// sentryd removes what is over.
        Sweep,
    }

    /// What the flow really is, told without looking at its entry.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    struct Truth {
        /// The policy allowed it under the present epoch.
        allowed: bool,
        /// The peer opened it, and the guest has started nothing since.
        asked: bool,
    }

    type Val<'a> = Option<&'a FlowVal>;

    /// Every order of moves, until no new state comes up. `guest` and `peer` are the functions under test.
    fn search(
        proto: u8,
        guest: impl Fn(&FlowKey, Val, Val, u8, u8, u32, u64) -> Need,
        peer: impl Fn(&FlowKey, Val, Val, u8, u8, u64) -> Need,
    ) -> Result<usize, String> {
        let key = FlowKey {
            proto,
            ..FlowKey::default()
        };
        let mut moves = vec![Move::Policy, Move::Wait(61), Move::Sweep];
        for (flags, icmp) in [SYN, SYN | ACK, ACK, FIN | ACK, RST, SYN | FIN, SYN | RST]
            .map(|f| (f, 0))
            .into_iter()
            .chain([(0, ECHO), (0, 0), (0, 3)])
        {
            if (proto == TCP) == (flags != 0) {
                moves.push(Move::Peer(flags, icmp));
                moves.extend([true, false].map(|yes| Move::Guest(flags, icmp, yes)));
            }
        }
        // Times are kept relative, so that states come round again.
        type State = (Option<FlowVal>, Option<FlowVal>, Truth);
        let mut seen: HashSet<State> = HashSet::new();
        let mut next: Vec<State> = vec![(None, None, Truth::default())];
        while let Some((flow, call, truth)) = next.pop() {
            for &m in &moves {
                let (mut flow, mut call, mut truth) = (flow, call, truth);
                let (mut now, mut epoch) = (100_000 * SECOND, 2u32);
                let over = |val: &FlowVal| expired(&key, val, now);
                truth.allowed &= flow.is_some_and(|val| !over(&val));
                truth.asked &= call.is_some_and(|val| !over(&val));
                match m {
                    Move::Policy => {
                        epoch = 3;
                        truth.allowed = false;
                    }
                    Move::Wait(s) => now += s * SECOND,
                    Move::Sweep => {
                        flow = flow.filter(|val| !over(val));
                        call = call.filter(|val| !over(val));
                    }
                    Move::Guest(flags, icmp, yes) => {
                        let (f, c) = (flow.as_ref(), call.as_ref());
                        let need = guest(&key, f, c, flags, icmp, epoch, now);
                        let starts = starts(proto, flags, icmp);
                        if proto == TCP && need == Need::Open && !starts {
                            return Err(format!("{m:?} opens {flow:?}"));
                        }
                        let passes = match need {
                            Need::Pass => true,
                            Need::NoFlow | Need::Busy => false,
                            _ => yes,
                        };
                        if !passes {
                            continue;
                        }
                        if flow.is_some_and(|val| over(&val)) {
                            return Err(format!("{m:?} passes on the dead {flow:?}"));
                        }
                        if need == Need::Open {
                            let val = flow.get_or_insert_default();
                            val.open(opener::GUEST, 1, epoch, now);
                            (call, truth.asked) = (None, false);
                        }
                        if matches!(need, Need::Open | Need::Again) {
                            truth.allowed = true;
                            flow.as_mut().unwrap().epoch = epoch;
                        }
                        let answers = !starts && (proto != ICMP || icmp == ECHO_REPLY);
                        if !(truth.allowed || truth.asked && answers) {
                            return Err(format!("{m:?} passes on {flow:?}, {call:?}"));
                        }
                        let val = flow.as_mut().or(call.as_mut()).unwrap();
                        val.touch(true, flags, now);
                    }
                    Move::Peer(flags, icmp) => {
                        let need = peer(&key, flow.as_ref(), call.as_ref(), flags, icmp, now);
                        if need == Need::Open {
                            if proto != UDP && !starts(proto, flags, icmp) {
                                return Err(format!("{m:?} opens {call:?}"));
                            }
                            // Nor while conntrack still has the guest's connection.
                            if flow.is_some() {
                                return Err(format!("{m:?} takes over {flow:?}"));
                            }
                            let val = call.get_or_insert_default();
                            val.open(opener::PEER, 0, epoch, now);
                            truth.asked = true;
                        }
                        if need != Need::NoFlow
                            && let Some(val) = flow.as_mut().or(call.as_mut())
                        {
                            val.touch(false, flags, now);
                        }
                    }
                }
                // Longer ago than any limit is all the same.
                let same = |mut val: FlowVal| {
                    let idle = (now - val.last_ns).min(8_000 * SECOND);
                    val.last_ns = 100_000 * SECOND - idle;
                    val.epoch = 2 - (val.epoch != epoch) as u32;
                    val
                };
                let state = (flow.map(same), call.map(same), truth);
                if seen.insert(state) {
                    next.push(state);
                }
            }
        }
        Ok(seen.len())
    }

    #[test]
    fn no_order_of_packets_lets_out_what_nobody_allowed_or_asked_for() {
        for proto in [6, 17, 1] {
            let states = search(proto, need_of_guest, need_of_peer).unwrap();
            assert!(states > 20, "{proto}: only {states} states");
        }
        // Of any other protocol the guest's own alone, if the policy lets it.
        search(47, need_of_guest, need_of_peer).unwrap();
        // One rule less, and the search finds the way out.
        type Peer = fn(&FlowKey, Val, Val, u8, u8, u64) -> Need;
        type Guest = fn(&FlowKey, Val, Val, u8, u8, u32, u64) -> Need;
        let peers: [(u8, &str, Peer); 6] = [
            // Any SYN opens.
            (6, "takes over", |key, _, call, flags, icmp, now| {
                need_of_peer(key, None, call, flags, icmp, now)
            }),
            // One after the end does.
            (6, "takes over", |key, flow, call, flags, icmp, now| {
                let flow = flow.filter(|val| val.guest_done == 0 || val.peer_done == 0);
                need_of_peer(key, flow, call, flags, icmp, now)
            }),
            // One on a flow that is over, but still there.
            (6, "takes over", |key, flow, call, flags, icmp, now| {
                let flow = flow.filter(|val| !expired(key, val, now));
                need_of_peer(key, flow, call, flags, icmp, now)
            }),
            // The rest of a connection, an ICMP error, another protocol.
            (6, "opens", peer_opens_all),
            (1, "opens", peer_opens_all),
            (47, "opens", peer_opens_all),
        ];
        for (at, (proto, why, peer)) in peers.into_iter().enumerate() {
            let said = search(proto, need_of_guest, peer).unwrap_err();
            assert!(said.contains(why), "peer's {at}: {said}");
        }
        let guests: [(u8, &str, Guest); 7] = [
            // Without a SYN.
            (
                6,
                "opens",
                |key, flow, call, flags, icmp, epoch, now| match need_of_guest(
                    key, flow, call, flags, icmp, epoch, now,
                ) {
                    Need::NoFlow => Need::Open,
                    need => need,
                },
            ),
            // A SYN or an echo request on a peer's call.
            (6, "passes on", guest_starts_on_a_call),
            (1, "passes on", guest_starts_on_a_call),
            // Any ICMP on a peer's ping.
            (
                1,
                "passes on",
                |key, flow, call, flags, icmp, epoch, now| {
                    let icmp = if icmp == ECHO { ECHO } else { ECHO_REPLY };
                    need_of_guest(key, flow, call, flags, icmp, epoch, now)
                },
            ),
            // A flow of another epoch.
            (6, "passes on", guest_keeps_the_old_epoch),
            (17, "passes on", guest_keeps_the_old_epoch),
            // One that is over, but still there.
            (
                17,
                "the dead",
                |key, flow, call, flags, icmp, epoch, now| {
                    let flow = flow.filter(|val| !expired(key, val, now));
                    need_of_guest(key, flow, call, flags, icmp, epoch, now)
                },
            ),
        ];
        for (at, (proto, why, guest)) in guests.into_iter().enumerate() {
            let said = search(proto, guest, need_of_peer).unwrap_err();
            assert!(said.contains(why), "guest's {at}: {said}");
        }
    }

    fn peer_opens_all(k: &FlowKey, f: Val, c: Val, flags: u8, icmp: u8, now: u64) -> Need {
        match need_of_peer(k, f, c, flags, icmp, now) {
            Need::NoFlow if f.is_none() => Need::Open,
            need => need,
        }
    }

    fn guest_starts_on_a_call(
        k: &FlowKey,
        f: Val,
        c: Val,
        flags: u8,
        icmp: u8,
        epoch: u32,
        now: u64,
    ) -> Need {
        match c {
            Some(call) if f.is_none() && !expired(k, call, now) => Need::Pass,
            _ => need_of_guest(k, f, c, flags, icmp, epoch, now),
        }
    }

    fn guest_keeps_the_old_epoch(
        k: &FlowKey,
        f: Val,
        c: Val,
        flags: u8,
        icmp: u8,
        epoch: u32,
        now: u64,
    ) -> Need {
        match need_of_guest(k, f, c, flags, icmp, epoch, now) {
            Need::Again => Need::Pass,
            need => need,
        }
    }

    /// F2 of the review: whatever a peer sends, and whenever, the flow stays the guest's.
    #[test]
    fn a_peer_never_opens_anything_where_the_guest_has_a_flow() {
        let mut flow = FlowVal::default();
        flow.open(opener::GUEST, flow_kind::NAME, 1, SECOND);
        for (proto, flags, icmp) in [(6, SYN, 0), (6, SYN | ACK, 0), (17, 0, 0), (1, 0, ECHO)] {
            let key = FlowKey {
                proto,
                ..FlowKey::default()
            };
            for (secs, want) in [(1, Need::Pass), (131, Need::Pass), (132, Need::NoFlow)] {
                let call = FlowVal::default();
                for call in [None, Some(&call)] {
                    let need = need_of_peer(&key, Some(&flow), call, flags, icmp, secs * SECOND);
                    assert_eq!(need, want, "{proto} after {secs} s");
                }
            }
        }
    }

    /// F4 of the review.
    #[test]
    fn only_tcp_udp_and_a_ping_let_the_guest_answer() {
        let peer = |proto, flags, icmp| {
            let key = FlowKey {
                proto,
                ..FlowKey::default()
            };
            need_of_peer(&key, None, None, flags, icmp, SECOND)
        };
        assert_eq!(peer(6, SYN, 0), Need::Open);
        assert_eq!(peer(17, 0, 0), Need::Open);
        assert_eq!(peer(1, 0, ECHO), Need::Open);
        for proto in (0..=255).filter(|proto| ![1, 6, 17].contains(proto)) {
            assert_eq!(peer(proto, 0, 0), Need::NoFlow, "protocol {proto}");
        }
        let ping = FlowKey {
            proto: 1,
            ..FlowKey::default()
        };
        let mut call = FlowVal::default();
        call.open(opener::PEER, 0, 1, SECOND);
        for icmp in 0..=255 {
            let need = need_of_guest(&ping, None, Some(&call), 0, icmp, 1, SECOND);
            // `Open` asks the policy, which refuses ICMP.
            let want = if icmp == 0 { Need::Pass } else { Need::Open };
            assert_eq!(need, want, "type {icmp}");
        }
    }

    #[test]
    fn who_and_why_and_when_are_one_word() {
        let mut val = FlowVal {
            by_gateway: 1,
            lock: 7,
            peer: [9; 3],
            guest_done: 1,
            ..FlowVal::default()
        };
        val.allow(opener::GUEST, flow_kind::PORT, 0x0102_0304);
        let want = FlowVal {
            epoch: 0x0102_0304,
            opener: opener::GUEST,
            kind: flow_kind::PORT,
            lock: 7,
            peer: [9; 3],
            guest_done: 1,
            ..FlowVal::default()
        };
        assert_eq!(val, want);
        assert_eq!(offset_of!(FlowVal, epoch) % 8, 0);
    }

    #[test]
    fn a_question_to_sentry_gw_itself_takes_the_answer_back() {
        let mut val = FlowVal {
            by_gateway: 1,
            ..FlowVal::default()
        };
        val.touch(false, 0, SECOND);
        assert_eq!(val.by_gateway, 1, "an answer says nothing");
        val.touch(true, 0, SECOND);
        assert_eq!(val.by_gateway, 0);
    }

    /// Removal, step by step: two processors run frames, sentryd sweeps, time passes. Each takes one step at a
    /// time, in every order, also while the others stand still for minutes. What is decided and written comes
    /// from the functions above; the memory behaves as the kernel's.
    mod removal {
        use super::*;
        use std::collections::HashSet;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Rule {
            /// As the datapath and `sweep_flows` do it.
            Now,
            /// The same without one part: `programs_end`,
            NoWait,
            /// the second look,
            NoSecondLook,
            /// all of it but `last_ns`,
            LastNsOnly,
            /// its second copy,
            OneCopy,
            /// the flow being there before the guest's program removes the call,
            CallGoesFirst,
            /// the look for a flow once the peer's call is there.
            PeerLooksOnce,
            /// the flow counting where both are there.
            CallCounts,
            /// sentryd marks the entry first, by an update: that links a copy and frees the old memory.
            Marks,
            /// One table for both sides. What is over counts as not there and is taken over, and sentryd removes
            /// it at first sight.
            Before,
            /// The same, but sentryd removes as it does now.
            BeforeWithWait,
        }

        impl Rule {
            fn two_tables(self) -> bool {
                !matches!(self, Rule::Before | Rule::BeforeWithWait)
            }
        }

        /// More than `keep::SHORT` and the second that sentryd adds.
        const TICK: u64 = 132 * SECOND;
        const NOW: u64 = 100_000 * SECOND;
        /// Ticks; longer ago is all the same.
        const LONG_AGO: u8 = 2;

        /// An element of `SENTRY_FLOWS`. There is one for each key, so a new flow takes the memory of one that
        /// is gone.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        struct Entry {
            key: u8,
            /// Ticks since `last_ns`.
            ago: u8,
            by: u8,
            kind: u8,
            done: (u8, u8),
            seen: (u8, u8),
        }

        impl Entry {
            fn val(&self) -> FlowVal {
                FlowVal {
                    last_ns: NOW - self.ago as u64 * TICK,
                    epoch: 1,
                    opener: self.by,
                    kind: self.kind,
                    guest_done: self.done.0,
                    peer_done: self.done.1,
                    guest_seen: self.seen.0,
                    peer_seen: self.seen.1,
                    ..FlowVal::default()
                }
            }

            fn of(key: u8, val: &FlowVal) -> Self {
                Entry {
                    key,
                    ago: ((NOW - val.last_ns) / TICK) as u8,
                    by: val.opener,
                    kind: val.kind,
                    done: (val.guest_done, val.peer_done),
                    seen: (val.guest_seen, val.peer_seen),
                }
            }

            /// By the clock of sentryd, which takes a second off.
            fn over(&self) -> bool {
                expired(&key(self.key), &self.val(), NOW - SECOND)
            }
        }

        fn key(key: u8) -> FlowKey {
            FlowKey {
                vm_port: key.into(),
                proto: TCP,
                ..FlowKey::default()
            }
        }

        /// What a processor works on: whose frame, for which key, with which TCP flags.
        type Frame = (bool, u8, u8);

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        struct Program {
            frame: Frame,
            /// Ticks since it read the clock.
            ago: u8,
            step: u8,
            /// The element it points to.
            at: Option<u8>,
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        struct Sweep {
            key: u8,
            step: u8,
            /// `last_ns` as it was read, in ticks ago.
            ago: u8,
            /// It is still the same: two times long ago look alike in ticks, but not to sentryd.
            same: bool,
            /// `done` and `seen` as they were read.
            rest: [(u8, u8); 2],
            /// The programs whose end it waits for.
            waits: [bool; 2],
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        struct World {
            memory: [Option<Entry>; 2],
            /// `SENTRY_CALLS`. One may go at any time, so its age does not matter.
            calls: [bool; 2],
            cpu: [Option<Program>; 2],
            sweep: Option<Sweep>,
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Move {
            Begin(usize, Frame),
            Step(usize),
            /// A call makes room for another, or its time is up.
            CallGoes(u8),
            Look(u8),
            Sweep,
            Kill,
            Tick,
        }

        impl World {
            fn find(&self, key: u8) -> Option<usize> {
                let is = |entry: &Option<Entry>| entry.is_some_and(|entry| entry.key == key);
                self.memory.iter().position(is)
            }

            /// Through a pointer, whatever has the memory now.
            fn write(&mut self, p: &Program, f: impl FnOnce(&mut FlowVal)) -> Result<(), String> {
                match p.at.and_then(|at| self.memory[at as usize].as_mut()) {
                    Some(entry) if entry.key != p.frame.1 => {
                        Err(format!("writes for {:?} into {entry:?}", p.frame))
                    }
                    Some(entry) => {
                        let (was, mut val) = (entry.val(), entry.val());
                        f(&mut val);
                        *entry = Entry::of(entry.key, &val);
                        if let Some(sweep) = &mut self.sweep
                            && sweep.key == entry.key
                        {
                            sweep.same &= val.last_ns == was.last_ns;
                        }
                        Ok(())
                    }
                    // A call, or free memory, of which the next insert writes all.
                    None => Ok(()),
                }
            }

            /// The program looks up its key and decides.
            fn begin(&mut self, rule: Rule, cpu: usize, frame: Frame) -> Result<(), String> {
                let (from_guest, name, flags) = frame;
                let (at, key) = (self.find(name), key(name));
                let val = at.map(|at| self.memory[at].unwrap().val());
                let mut asked = FlowVal::default();
                asked.open(opener::PEER, 0, 1, NOW);
                let live = val.filter(|val| !expired(&key, val, NOW));
                let call = self.calls[name as usize].then_some(asked);
                let (flow, call) = if rule == Rule::CallCounts {
                    (val.filter(|_| call.is_none()), call)
                } else if rule.two_tables() {
                    (val, call)
                } else {
                    let of = |by| live.filter(|val| val.opener == by);
                    (of(opener::GUEST), of(opener::PEER))
                };
                let (flow, call) = (flow.as_ref(), call.as_ref());
                let need = if from_guest {
                    need_of_guest(&key, flow, call, flags, 0, 1, NOW)
                } else {
                    need_of_peer(&key, flow, call, flags, 0, NOW)
                };
                if matches!(need, Need::NoFlow | Need::Busy) {
                    return Ok(());
                }
                if rule.two_tables() && from_guest && val.is_some() && live.is_none() {
                    return Err(format!("{frame:?} passes on the dead {val:?}"));
                }
                self.cpu[cpu] = Some(Program {
                    frame,
                    ago: 0,
                    step: if need == Need::Open { 0 } else { 2 },
                    at: at.map(|at| at as u8),
                });
                Ok(())
            }

            /// `flow::open`; under the rule before for both sides.
            fn open(&mut self, p: &mut Program) -> Result<(), String> {
                let (from_guest, name, _) = p.frame;
                let (by, kind) = if from_guest {
                    (opener::GUEST, name + 1)
                } else {
                    (opener::PEER, 0)
                };
                let now = NOW - p.ago as u64 * TICK;
                if p.at.is_none() {
                    let there = self.find(name);
                    let at = there.or(self.memory.iter().position(Option::is_none));
                    let at = at.expect("an element for each key");
                    p.at = Some(at as u8);
                    if there.is_none() {
                        let mut new = FlowVal::default();
                        new.open(by, kind, 1, now);
                        self.memory[at] = Some(Entry::of(name, &new));
                        return Ok(());
                    }
                    // The other processor was faster.
                    if !from_guest && self.memory[at].unwrap().by == opener::GUEST {
                        return Ok(());
                    }
                }
                if let Some(entry) = self.memory[p.at.unwrap() as usize]
                    && !from_guest
                    && entry.by == opener::GUEST
                    && !expired(&key(entry.key), &entry.val(), NOW)
                {
                    return Err(format!("{:?} takes over the live {entry:?}", p.frame));
                }
                self.write(p, |val| val.open(by, kind, 1, now))?;
                // No two programs read the same nanosecond.
                if let Some(sweep) = &mut self.sweep
                    && sweep.key == name
                {
                    sweep.same = false;
                }
                Ok(())
            }

            fn step(&mut self, rule: Rule, cpu: usize) -> Result<(), String> {
                let mut p = self.cpu[cpu].unwrap();
                let (from_guest, name, flags) = p.frame;
                let two = rule.two_tables();
                let step = match p.step {
                    step @ 0..2 if from_guest && rule == Rule::CallGoesFirst => 1 - step,
                    step => step,
                };
                match step {
                    0 if from_guest || !two => self.open(&mut p)?,
                    0 => self.calls[name as usize] = true,
                    1 if !two => {}
                    1 if from_guest => self.calls[name as usize] = false,
                    1 => {
                        if rule != Rule::PeerLooksOnce
                            && let Some(at) = self.find(name)
                        {
                            (self.calls[name as usize], p.at) = (false, Some(at as u8));
                        }
                    }
                    // `touch` in two parts, so that a look can fall between them.
                    2 => {
                        if two && from_guest {
                            p.at = p.at.or(self.find(name).map(|at| at as u8));
                        }
                        let now = NOW - p.ago as u64 * TICK;
                        self.write(&p, |val| {
                            let mut whole = *val;
                            whole.touch(from_guest, flags, now);
                            val.last_ns = whole.last_ns;
                        })?;
                    }
                    _ => self.write(&p, |val| val.touch(from_guest, flags, val.last_ns))?,
                }
                p.step += 1;
                self.cpu[cpu] = (p.step < 4).then_some(p);
                if self.cpu[cpu].is_none()
                    && let Some(sweep) = &mut self.sweep
                {
                    sweep.waits[cpu] = false;
                }
                Ok(())
            }

            fn free(&mut self, rule: Rule, at: usize) -> Result<(), String> {
                let holds = |p: &Option<Program>| p.is_some_and(|p| p.at == Some(at as u8));
                if rule.two_tables() && self.cpu.iter().any(holds) {
                    return Err(format!("frees memory that is still written to: {self:?}"));
                }
                self.memory[at] = None;
                Ok(())
            }

            fn look(&mut self, key: u8) {
                self.sweep = self.find(key).map(|at| Sweep {
                    key,
                    step: 0,
                    ago: self.memory[at].unwrap().ago,
                    same: true,
                    rest: [(0, 0); 2],
                    waits: [false; 2],
                });
            }

            /// `false`: it still waits.
            fn sweep(&mut self, rule: Rule) -> Result<bool, String> {
                let mut s = self.sweep.unwrap();
                let at = self.find(s.key);
                // The kernel copies `last_ns` first, and the rest may be newer: each copy is two steps.
                let entry = at.map(|at| self.memory[at].unwrap());
                let rest = entry.map(|entry| [entry.done, entry.seen]);
                let over = entry.is_some_and(|entry| {
                    let read = Entry {
                        ago: s.ago,
                        ..entry
                    };
                    read.over()
                });
                let unchanged = over && (rest == Some(s.rest) || rule == Rule::LastNsOnly);
                const REMOVE: u8 = 6;
                self.sweep = match s.step {
                    0 if over => {
                        s.rest = rest.unwrap();
                        if rule == Rule::Marks
                            && let (Some(at), Some(free)) =
                                (at, self.memory.iter().position(Option::is_none))
                        {
                            let entry = self.memory[at];
                            self.free(rule, at)?;
                            self.memory[free] = entry;
                        }
                        s.waits = self.cpu.map(|p| p.is_some());
                        s.step = match rule {
                            Rule::Before => REMOVE,
                            Rule::NoWait => 2,
                            _ => 1,
                        };
                        Some(s)
                    }
                    1 if s.waits != [false; 2] => return Ok(false),
                    1 => {
                        let no_look = matches!(rule, Rule::NoSecondLook | Rule::Marks);
                        s.step = if no_look { REMOVE } else { 2 };
                        Some(s)
                    }
                    2 | 4 if s.same => {
                        s.step += 1;
                        Some(s)
                    }
                    3 | 5 if unchanged => {
                        s.step = if rule == Rule::OneCopy {
                            REMOVE
                        } else {
                            s.step + 1
                        };
                        Some(s)
                    }
                    REMOVE => {
                        if let Some(at) = at {
                            let entry = self.memory[at].unwrap();
                            if rule.two_tables() && !expired(&key(s.key), &entry.val(), NOW) {
                                return Err(format!("removes the live {entry:?}"));
                            }
                            self.free(rule, at)?;
                        }
                        None
                    }
                    _ => None,
                };
                Ok(true)
            }

            /// Whether the move can be made now.
            fn make(&mut self, rule: Rule, m: Move) -> Result<bool, String> {
                match m {
                    Move::Begin(cpu, frame) if self.cpu[cpu].is_none() => {
                        self.begin(rule, cpu, frame)?
                    }
                    Move::Step(cpu) if self.cpu[cpu].is_some() => self.step(rule, cpu)?,
                    Move::CallGoes(key) => self.calls[key as usize] = false,
                    Move::Look(key) if self.sweep.is_none() => self.look(key),
                    Move::Sweep if self.sweep.is_some() => return self.sweep(rule),
                    Move::Kill => self.sweep = None,
                    Move::Tick => {
                        let entries = self.memory.iter_mut().flatten().map(|entry| &mut entry.ago);
                        let programs = self.cpu.iter_mut().flatten().map(|p| &mut p.ago);
                        let sweep = self.sweep.iter_mut().map(|sweep| &mut sweep.ago);
                        for ago in entries.chain(programs).chain(sweep) {
                            *ago = LONG_AGO.min(*ago + 1);
                        }
                    }
                    _ => return Ok(false),
                }
                Ok(true)
            }

            fn check(&self, rule: Rule) -> Result<(), String> {
                if !rule.two_tables() {
                    return Ok(());
                }
                for entry in self.memory.iter().flatten() {
                    if (entry.by, entry.kind) != (opener::GUEST, entry.key + 1) {
                        return Err(format!("nobody allowed {entry:?}"));
                    }
                }
                if self.cpu != [None; 2] {
                    return Ok(());
                }
                for key in 0..2 {
                    let Some(at) = self.find(key) else {
                        continue;
                    };
                    if self.calls[key as usize] {
                        return Err(format!("{key} is a flow and a call"));
                    }
                    // sentryd, started anew and left alone, removes what is over and nothing else.
                    let (mut then, over) = (*self, self.memory[at].unwrap().over());
                    then.look(key);
                    while then.sweep.is_some() {
                        then.sweep(rule)?;
                    }
                    if then.find(key).is_none() != over {
                        return Err(format!("a sweep makes {then:?}"));
                    }
                }
                Ok(())
            }
        }

        /// Every order of moves until no new state comes up; `frames` are those of each processor. `Err` holds
        /// the shortest way to a fault.
        fn search(rule: Rule, frames: [&[Frame]; 2]) -> Result<usize, String> {
            let mut moves = vec![Move::Tick, Move::Sweep, Move::Kill];
            moves.extend([0, 1].map(Move::Step));
            moves.extend([0, 1].map(Move::Look));
            moves.extend([0, 1].map(Move::CallGoes));
            for (cpu, frames) in frames.into_iter().enumerate() {
                moves.extend(frames.iter().map(|&frame| Move::Begin(cpu, frame)));
            }
            let empty = World {
                memory: [None; 2],
                calls: [false; 2],
                cpu: [None; 2],
                sweep: None,
            };
            let mut seen = HashSet::from([empty]);
            let mut all = vec![(empty, 0, Move::Tick)];
            let mut at = 0;
            while at < all.len() {
                for &m in &moves {
                    let mut world = all[at].0;
                    let made = world.make(rule, m);
                    let good = made.and_then(|made| world.check(rule).map(|()| made));
                    match good {
                        Ok(true) if seen.insert(world) => all.push((world, at, m)),
                        Ok(_) => {}
                        Err(why) => {
                            let (mut way, mut at) = (vec![m], at);
                            while at != 0 {
                                way.push(all[at].2);
                                at = all[at].1;
                            }
                            way.reverse();
                            return Err(format!("{why}\nafter {way:?}"));
                        }
                    }
                }
                at += 1;
            }
            Ok(all.len())
        }

        const GUEST: [Frame; 4] = [
            (true, 0, SYN),
            (true, 0, ACK),
            (true, 0, FIN | ACK),
            (true, 1, SYN),
        ];
        const PEER: [Frame; 2] = [(false, 0, SYN), (false, 0, ACK)];

        #[test]
        fn nobody_writes_to_a_flow_that_is_gone() {
            let states = search(Rule::Now, [&GUEST, &PEER]).unwrap();
            println!("{states} states");
            assert!(states > 10_000, "only {states} states");
        }

        #[test]
        fn each_part_of_the_removal_is_needed() {
            // Without a SYN, so that the late write is the first fault of the rule before.
            let answers = &PEER[1..];
            for (rule, peer, why) in [
                (Rule::NoWait, &PEER[..], "still written to"),
                (Rule::NoSecondLook, &PEER, "removes the live"),
                (Rule::LastNsOnly, &PEER, "still written to"),
                (Rule::OneCopy, &PEER, "removes the live"),
                (Rule::CallGoesFirst, &PEER, "is a flow and a call"),
                (Rule::PeerLooksOnce, &PEER, "is a flow and a call"),
                (Rule::CallCounts, &PEER, "passes on the dead"),
                (Rule::Marks, &PEER, "still written to"),
                (Rule::Before, answers, "writes for"),
                (Rule::BeforeWithWait, &PEER, "takes over"),
            ] {
                let said = search(rule, [&GUEST, peer]).unwrap_err();
                println!("{rule:?}: {said}\n");
                assert!(said.contains(why), "{rule:?}: {said}");
            }
        }

        /// Both processors with frames of both sides.
        #[test]
        #[ignore = "up to 3 GB; run it with --release"]
        fn nobody_writes_to_a_flow_that_is_gone_whoever_runs_where() {
            let all = [&GUEST[..], &PEER].concat();
            println!("{} states", search(Rule::Now, [&all, &all]).unwrap());
        }
    }
}
