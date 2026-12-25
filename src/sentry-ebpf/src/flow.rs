//! Which flows there are, and what a guest may open. `sentry_common::flow` decides, this file looks up.

use core::intrinsics::{AtomicOrdering, atomic_xadd, atomic_xchg};

use aya_ebpf::bindings::BPF_NOEXIST;
use aya_ebpf::helpers::bpf_get_prandom_u32;
use aya_ebpf::maps::HashMap;
use sentry_common::drop_reason::{
    DIRECT_DNS_BYPASS, FLOW_CAP, FQDN_EXPIRED, FQDN_NOT_GRANTED, HELLO_BUSY, HELLO_SYN_REUSE,
    NO_FLOW, PLAINTEXT_NOT_ALLOWED, PROTO_NOT_ALLOWED, SERVICE_PORT, UDP_NOT_ALLOWED,
};
use sentry_common::flow::{self, Need, need_of_guest, need_of_peer, spare, unnoted};
use sentry_common::tap_flags::{DROP_EXT_DNS, ENFORCE_FQDN, ENFORCE_SNI};
use sentry_common::v2::{FlowKey, FlowVal, GrantKey, PortKey, flow_kind, most, opener};

use crate::maps::{
    SENTRY_ASKED, SENTRY_CALLS, SENTRY_FLOWS, SENTRY_FLOWS_GONE, SENTRY_FLOWS_MADE, SENTRY_GRANTS,
    SENTRY_PLACE_LOCKS, SENTRY_PORTS, VIRTAX_NETS, VIRTAX_SERVICES,
};
use crate::parse::{IPPROTO_TCP, IPPROTO_UDP, Path, node};

/// What the kernel says when there is nothing to remove.
const ENOENT: i32 = 2;

#[inline(always)]
fn same_network(path: &Path) -> bool {
    let net = |ip: u32| unsafe { VIRTAX_NETS.get(&ip.to_be_bytes()) }.map(|net| net.network);
    match (net(path.key.peer_ip), net(path.meta.vm_ip)) {
        (Some(peer), Some(own)) => peer == own,
        _ => false,
    }
}

/// Asks the policy about the packet's destination; `Ok` holds the `flow_kind`. `again`: the flow was
/// allowed before, under the name with this hash, or 0. Its grant may have run out, but not be gone.
#[inline(always)]
fn allowed(path: &Path, again: Option<u64>) -> Result<u8, u8> {
    let (dst, port, flags, node) = (
        path.key.peer_ip,
        path.key.peer_port,
        path.meta.flags,
        node(),
    );
    let (tcp, udp) = (path.key.proto == IPPROTO_TCP, path.key.proto == IPPROTO_UDP);
    let policy = flags & (ENFORCE_FQDN | ENFORCE_SNI) != 0;
    if policy && !tcp && !udp {
        return Err(PROTO_NOT_ALLOWED);
    }
    let dns = (tcp || udp) && port == 53;
    if dst == node.gateway_ip || dst == node.sentry_gw_ip {
        return if dns || !policy {
            Ok(flow_kind::SERVICE)
        } else {
            Err(SERVICE_PORT)
        };
    }
    if (dns || tcp && port == 853) && flags & DROP_EXT_DNS != 0 {
        return Err(DIRECT_DNS_BYPASS);
    }
    if !policy {
        return Ok(flow_kind::NONE);
    }
    if path.meta.east_west == 1 {
        if same_network(path) {
            return Ok(flow_kind::NETWORK);
        }
        if unsafe { VIRTAX_SERVICES.get(&dst.to_be_bytes()) }.is_some() {
            return Ok(flow_kind::SERVICE);
        }
    }
    if flags & ENFORCE_FQDN != 0 {
        granted(path, again)?;
    }
    let listed = PortKey {
        vid: path.meta.vid,
        port,
        proto: path.key.proto,
        _p: 0,
    };
    if unsafe { SENTRY_PORTS.get(&listed) }.is_some() {
        Ok(flow_kind::PORT)
    } else if tcp && flags & ENFORCE_SNI != 0 {
        Ok(flow_kind::NAME)
    } else if tcp {
        Ok(flow_kind::NONE)
    } else if flags & ENFORCE_FQDN != 0 {
        Err(UDP_NOT_ALLOWED)
    } else {
        Ok(flow_kind::NONE)
    }
}

#[inline(always)]
fn granted(path: &Path, again: Option<u64>) -> Result<(), u8> {
    let key = GrantKey {
        vid: path.meta.vid,
        dst_ip: path.key.peer_ip,
    };
    let Some(grant) = (unsafe { SENTRY_GRANTS.get(&key) }) else {
        return Err(FQDN_NOT_GRANTED);
    };
    let (mut ok, mut any) = (false, false);
    for slot in &grant.slot {
        let named = slot.hash != 0;
        any |= named;
        ok |= named
            && match again {
                Some(hash) => hash == 0 || hash == slot.hash,
                None => slot.expires_ns > path.now,
            };
    }
    if ok {
        Ok(())
    } else if any && again.is_none() {
        Err(FQDN_EXPIRED)
    } else {
        Err(FQDN_NOT_GRANTED)
    }
}

#[inline(always)]
fn sum(map: &HashMap<u32, u64>, vid: u32) -> u64 {
    match map.get_ptr(&vid) {
        Some(sum) => unsafe { sum.read_volatile() },
        None => 0,
    }
}

/// Flows that are there: the machine's, or with 0 those of all.
#[inline(always)]
fn there(vid: u32) -> u64 {
    sum(&SENTRY_FLOWS_MADE, vid).saturating_sub(sum(&SENTRY_FLOWS_GONE, vid))
}

/// How many a machine may have now.
#[inline(always)]
fn share() -> u64 {
    // Until sentryd counts for all machines together, their sum would only grow.
    let used = if SENTRY_FLOWS_GONE.get_ptr(&0).is_some() {
        there(0)
    } else {
        0
    };
    flow::share(used)
}

#[inline(always)]
fn made(vid: u32) -> Option<*mut u64> {
    if let Some(sum) = SENTRY_FLOWS_MADE.get_ptr_mut(&vid) {
        return Some(sum);
    }
    let _ = SENTRY_FLOWS_MADE.insert(&vid, &0, BPF_NOEXIST as u64);
    SENTRY_FLOWS_MADE.get_ptr_mut(&vid)
}

#[inline(always)]
fn count(sum: *mut u64, by: i64) {
    unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::AcqRel }>(sum, by as u64) };
}

/// Removes a peer's call and takes it off both sums. `false`: it may still be there.
#[inline(always)]
fn forget(key: &FlowKey) -> bool {
    match SENTRY_CALLS.remove(key) {
        Ok(()) => {
            for vid in [key.vid, 0] {
                if let Some(sum) = SENTRY_FLOWS_MADE.get_ptr_mut(&vid) {
                    count(sum, -1);
                }
            }
            true
        }
        Err(e) => e == -ENOENT,
    }
}

/// Places looked at for a peer's call, at random.
const TRIES: u32 = 16;

/// The call that has the place.
#[inline(always)]
fn call_at(at: &[u32; 2]) -> Option<(FlowKey, &'static FlowVal)> {
    // Copied, as the entry can go to another place meanwhile, also to one of another machine.
    let key = unsafe { SENTRY_ASKED.get(at) }.copied()?;
    if key.vid != at[0] {
        return None;
    }
    // It may have been removed and be back at another place.
    unsafe { SENTRY_CALLS.get(&key) }
        .filter(|call| call.lock == at[1])
        .map(|call| (key, call))
}

/// Finds a place for a peer's call: a free one, else that of a call that is `spare`. So a flood at a
/// published port replaces its own calls, and only connections that live can fill the places.
#[inline(always)]
fn place(path: &Path, share: u64) -> Option<[u32; 2]> {
    let vid = path.meta.vid;
    let places = if share < most::FLOWS_BY_PEERS {
        share
    } else {
        most::FLOWS_BY_PEERS
    } as u32;
    if places == 0 {
        return None;
    }
    let room = there(vid) < share + places as u64;
    let mut replace = None;
    for _ in 0..TRIES {
        let at = [vid, unsafe { bpf_get_prandom_u32() } % places];
        match call_at(&at) {
            None if room => return Some(at),
            Some((key, call)) if replace.is_none() && spare(&key, call, path.now) => {
                replace = Some(at);
            }
            _ => {}
        }
    }
    replace
}

/// Puts a new call into the place, for the holder of its lock. So every call has a place, and there are
/// never more calls than places.
#[inline(always)]
fn take(path: &Path, at: &[u32; 2]) -> bool {
    let (Some(mine), Some(all)) = (made(path.meta.vid), made(0)) else {
        return false;
    };
    // Looked at again: another CPU may have had the place since.
    if let Some((key, call)) = call_at(at)
        && !(spare(&key, call, path.now) && forget(&key))
    {
        return false;
    }
    if SENTRY_ASKED.insert(at, &path.key, 0).is_err() {
        return false;
    }
    let new = FlowVal {
        lock: at[1],
        ..FlowVal::default()
    };
    let first = SENTRY_CALLS.insert(&path.key, &new, BPF_NOEXIST as u64);
    if first.is_ok() {
        count(mine, 1);
        count(all, 1);
    }
    true
}

/// Begins the guest's flow, or a new one in its place, and ends a peer's call there.
#[inline(always)]
fn open(path: &Path) -> Result<*mut FlowVal, u8> {
    // First: a flow that is not counted would be free of the cap.
    let (Some(mine), Some(all)) = (made(path.meta.vid), made(0)) else {
        return Err(FLOW_CAP);
    };
    let mut new = FlowVal {
        gate: path.gate,
        ..FlowVal::default()
    };
    new.open(opener::GUEST, path.kind, path.meta.epoch, path.now);
    let first = SENTRY_FLOWS.insert(&path.key, &new, BPF_NOEXIST as u64);
    let Some(flow) = SENTRY_FLOWS.get_ptr_mut(&path.key) else {
        return Err(FLOW_CAP);
    };
    if first.is_ok() {
        count(mine, 1);
        count(all, 1);
    } else if path.gate != [0; 4] {
        // Another CPU was faster, and its entry knows nothing of this SYN.
        return Err(HELLO_BUSY);
    } else {
        unsafe { (*flow).open(opener::GUEST, path.kind, path.meta.epoch, path.now) };
    }
    // Only now: a peer's CPU looks for the flow once its call is there, so one of the two sees the other.
    if forget(&path.key) {
        Ok(flow)
    } else {
        Err(HELLO_BUSY)
    }
}

/// Notes that a peer asks, so that the guest may answer. `known` is its call from before.
#[inline(always)]
fn call(path: &Path, known: Option<*mut FlowVal>) -> Result<*mut FlowVal, u8> {
    let call = match known {
        Some(call) => call,
        None => {
            let Some(at) = place(path, share()) else {
                return Err(FLOW_CAP);
            };
            // Places of two machines can share a word: at worst one of them loses a frame.
            let word = (path.meta.vid.wrapping_mul(0x9e37_79b1) >> 16) ^ at[1];
            let Some(lock) = SENTRY_PLACE_LOCKS.get_ptr_mut(word) else {
                return Err(FLOW_CAP);
            };
            // One try, as who holds it has another call for this place: the peer sends again.
            if unsafe { atomic_xchg::<u32, { AtomicOrdering::AcqRel }>(lock, 1) } != 0 {
                return Err(HELLO_BUSY);
            }
            let taken = take(path, &at);
            unsafe { atomic_xchg::<u32, { AtomicOrdering::AcqRel }>(lock, 0) };
            if !taken {
                return Err(FLOW_CAP);
            }
            let Some(call) = SENTRY_CALLS.get_ptr_mut(&path.key) else {
                return Err(FLOW_CAP);
            };
            call
        }
    };
    unsafe { (*call).open(opener::PEER, flow_kind::NONE, path.meta.epoch, path.now) };
    // See `open`: what the guest opened meanwhile counts.
    match SENTRY_FLOWS.get_ptr_mut(&path.key) {
        Some(flow) if forget(&path.key) => Ok(flow),
        Some(_) => Err(HELLO_BUSY),
        None => Ok(call),
    }
}

/// Whether the packet may go. Only notes in `path` what `went` has to write; `Ok` holds the guest's flow if
/// it is there already.
#[inline(always)]
pub fn from_guest(path: &mut Path) -> Result<Option<*mut FlowVal>, u8> {
    // Without a policy no entry, so that such machines take no room from the others.
    if path.meta.flags & (ENFORCE_FQDN | ENFORCE_SNI) == 0 {
        return allowed(path, None).map(|_| None);
    }
    let flow = SENTRY_FLOWS.get_ptr_mut(&path.key);
    let call = match flow {
        Some(_) => None,
        None => unsafe { SENTRY_CALLS.get(&path.key) },
    };
    let need = need_of_guest(
        &path.key,
        flow.map(|flow| unsafe { &*flow }),
        call,
        path.tcp_flags,
        path.icmp_type,
        path.meta.epoch,
        path.now,
    );
    let kind = match (need, flow) {
        (Need::Pass, Some(flow)) => unsafe { (*flow).kind },
        (Need::Pass, None) => flow_kind::NONE,
        (Need::Again, Some(flow)) => {
            // `hello::Gate::hash`, the name the first hello had.
            let (was, hash) = unsafe { ((*flow).kind, (*flow).gate[0]) };
            let kind = allowed(path, Some(hash))?;
            // Nobody has read a hello on it.
            if kind == flow_kind::NAME && was != flow_kind::NAME {
                return Err(PLAINTEXT_NOT_ALLOWED);
            }
            kind
        }
        (Need::Open, _) => {
            let kind = allowed(path, None)?;
            if flow.is_none() && there(path.meta.vid) >= share() {
                return Err(FLOW_CAP);
            }
            kind
        }
        (Need::Busy, _) => return Err(HELLO_BUSY),
        _ => return Err(NO_FLOW),
    };
    let gated = kind == flow_kind::NAME && path.meta.flags & ENFORCE_SNI != 0;
    if gated && need == Need::Open {
        let before = flow.map(|flow| unsafe { &*flow }).or(call);
        if before.is_some_and(|val| unnoted(val, path.now)) {
            return Err(HELLO_SYN_REUSE);
        }
    }
    (path.need, path.kind, path.gated) = (need, kind, gated as u8);
    Ok(flow)
}

/// The packet leaves: begins its flow, renews it, or notes that it lives.
#[inline(always)]
pub fn went(path: &Path) -> Result<(), u8> {
    let flow = match path.need {
        Need::Open => Some(open(path)?),
        Need::Pass | Need::Again => match SENTRY_FLOWS.get_ptr_mut(&path.key) {
            Some(flow) => Some(flow),
            None => SENTRY_CALLS.get_ptr_mut(&path.key),
        },
        _ => None,
    };
    let Some(flow) = flow else {
        return Ok(());
    };
    let val = unsafe { &mut *flow };
    if path.need == Need::Again {
        val.allow(opener::GUEST, path.kind, path.meta.epoch);
    }
    val.touch(true, path.tcp_flags, path.now);
    Ok(())
}

/// `Ok` holds the packet's flow or call, if it has one. `came` is still to be called.
#[inline(always)]
pub fn to_guest(path: &Path) -> Result<Option<*mut FlowVal>, u8> {
    if path.meta.flags & (ENFORCE_FQDN | ENFORCE_SNI) == 0 {
        return Ok(None);
    }
    let flow = SENTRY_FLOWS.get_ptr_mut(&path.key);
    let known = match flow {
        Some(_) => None,
        None => SENTRY_CALLS.get_ptr_mut(&path.key),
    };
    let need = need_of_peer(
        &path.key,
        flow.map(|flow| unsafe { &*flow }),
        known.map(|call| unsafe { &*call }),
        path.tcp_flags,
        path.icmp_type,
        path.now,
    );
    if need == Need::NoFlow {
        return Ok(None);
    }
    if let Some(flow) = flow {
        // Of a port that has asked the gateway since: the answer is the gateway's, as with no flow.
        return Ok(if unsafe { (*flow).by_gateway } == 0 {
            Some(flow)
        } else {
            None
        });
    }
    if need == Need::Open {
        let node = node();
        let from = path.key.peer_ip;
        // An answer to a redirected question, which left no entry.
        if path.key.peer_port == 53 && (from == node.sentry_gw_ip || from == node.gateway_ip) {
            return Ok(None);
        }
        // Else a neighbour gets out what the guest may not send it.
        if path.meta.east_west != 1 && same_network(path) {
            return Err(NO_FLOW);
        }
        // Without an entry the guest's answer would be refused, so the peer had better try again.
        return call(path, known).map(Some);
    }
    Ok(known)
}

/// A packet of the peer reaches the guest.
#[inline(always)]
pub fn came(path: &Path, flow: *mut FlowVal) {
    unsafe { (*flow).touch(false, path.tcp_flags, path.now) };
}
