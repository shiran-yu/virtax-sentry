//! Every map of the datapath.

use aya_ebpf::bindings::BPF_F_NO_PREALLOC;
use aya_ebpf::macros::map;
use aya_ebpf::maps::{
    Array, HashMap, LruHashMap, PerCpuArray, PerCpuHashMap, ProgramArray, RingBuf,
};
use sentry_common::v2::{self, most};
use sentry_common::{SipHashKey, VirtaxNet};

const RINGBUF_BYTES: u32 = 256 * 1024;
const BREACH_BYTES: u32 = 64 * 1024;

#[map(name = "SENTRY_HASH_KEY")]
pub static SENTRY_HASH_KEY: Array<SipHashKey> = Array::pinned(1, 0);

#[map(name = "SENTRY_EVENTS")]
pub static SENTRY_EVENTS: RingBuf = RingBuf::pinned(RINGBUF_BYTES, 0);

#[map(name = "SENTRY_TAPS_V2")]
pub static SENTRY_TAPS_V2: HashMap<u32, v2::TapMeta> = HashMap::pinned(most::TAPS, 0);

#[map(name = "SENTRY_NODE")]
pub static SENTRY_NODE: Array<v2::NodeCfg> = Array::pinned(1, 0);

/// No LRU: one machine must not push out the grants of another. sentryd caps each machine.
#[map(name = "SENTRY_GRANTS")]
pub static SENTRY_GRANTS: HashMap<v2::GrantKey, v2::GrantVal> = HashMap::pinned(most::GRANTS, 0);

#[map(name = "SENTRY_PORTS")]
pub static SENTRY_PORTS: HashMap<v2::PortKey, u8> = HashMap::pinned(most::PORTS, 0);

/// Never remove from it here: another CPU may still write to the entry, whose memory goes to the next flow
/// at once.
#[map(name = "SENTRY_FLOWS")]
pub static SENTRY_FLOWS: HashMap<v2::FlowKey, v2::FlowVal> = HashMap::pinned(most::FLOWS, 0);

#[map(name = "SENTRY_CALLS")]
pub static SENTRY_CALLS: HashMap<v2::FlowKey, v2::FlowVal> = HashMap::pinned(most::FLOWS, 0);

#[map(name = "SENTRY_FLOWS_MADE")]
pub static SENTRY_FLOWS_MADE: HashMap<u32, u64> = HashMap::pinned(most::TAPS, 0);

#[map(name = "SENTRY_FLOWS_GONE")]
pub static SENTRY_FLOWS_GONE: HashMap<u32, u64> = HashMap::pinned(most::TAPS, 0);

/// (vid, place) -> the flow a peer opened there. LRU, so that places of machines that are gone go too; a
/// flow that loses its place this way only stays until its time is up.
#[map(name = "SENTRY_ASKED")]
pub static SENTRY_ASKED: LruHashMap<[u32; 2], v2::FlowKey> = LruHashMap::pinned(most::FLOWS, 0);

/// 1 while a CPU gives a place to a call. Not in `SENTRY_ASKED`: there an update moves the entry.
#[map(name = "SENTRY_PLACE_LOCKS")]
pub static SENTRY_PLACE_LOCKS: Array<u32> = Array::pinned(most::PLACE_LOCKS, 0);

#[map(name = "SENTRY_HELLO")]
pub static SENTRY_HELLO: HashMap<v2::HelloKey, v2::HelloBuf> =
    HashMap::pinned(most::HELLO, BPF_F_NO_PREALLOC);

#[map(name = "SENTRY_HELLO_ZERO")]
pub static SENTRY_HELLO_ZERO: Array<v2::HelloBuf> = Array::pinned(1, 0);

#[map(name = "SENTRY_HELLO_TMP")]
pub static SENTRY_HELLO_TMP: PerCpuArray<v2::HelloTmp> = PerCpuArray::pinned(1, 0);

#[map(name = "SENTRY_JUMP")]
pub static SENTRY_JUMP: ProgramArray = ProgramArray::pinned(v2::jump::SLOTS, 0);

#[map(name = "SENTRY_BUDGET")]
pub static SENTRY_BUDGET: HashMap<u32, v2::Budget> = HashMap::pinned(most::TAPS, 0);

#[map(name = "SENTRY_SPENT")]
pub static SENTRY_SPENT: HashMap<u32, v2::Spent> = HashMap::pinned(most::TAPS, 0);

#[map(name = "SENTRY_RATE_V2")]
pub static SENTRY_RATE_V2: HashMap<u32, v2::Rate> = HashMap::pinned(most::TAPS, 0);

/// Preallocated it would take 10 MB per CPU.
#[map(name = "SENTRY_COUNTERS")]
pub static SENTRY_COUNTERS: PerCpuHashMap<u32, v2::Counters> =
    PerCpuHashMap::pinned(most::TAPS, BPF_F_NO_PREALLOC);

#[map(name = "SENTRY_BREACH")]
pub static SENTRY_BREACH: RingBuf = RingBuf::pinned(BREACH_BYTES, 0);

#[map(name = "SENTRY_EVENT_RL")]
pub static SENTRY_EVENT_RL: LruHashMap<v2::EventKey, v2::EventVal> =
    LruHashMap::pinned(most::EVENT_RL, 0);

/// Upstream's maps: sentryd opens them at their own pins. Never write to them.
#[map(name = "VIRTAX_NETS")]
pub static VIRTAX_NETS: HashMap<[u8; 4], VirtaxNet> = HashMap::pinned(most::VIRTAX_NETS, 0);

#[map(name = "VIRTAX_SERVICES")]
pub static VIRTAX_SERVICES: HashMap<[u8; 4], u8> = HashMap::pinned(most::VIRTAX_SERVICES, 0);
