//! What is known of one frame: whose TAP, which flow, how long.

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::__sk_buff;
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::helpers::generated::bpf_check_mtu;
use aya_ebpf::programs::TcContext;
use sentry_common::drop_reason::{
    IPV4_FRAGMENT_EVASION, MALFORMED_L3L4, NON_IPV4_BLOCKED, SPOOFED, UNKNOWN_TAP, UNRESOLVED,
};
use sentry_common::flow::Need;
use sentry_common::meter;
use sentry_common::v2::{self, FlowKey, NodeCfg, node_mode, tap_state};

use crate::maps::{SENTRY_HELLO_TMP, SENTRY_NODE, SENTRY_TAPS_V2};

pub const ETH_HLEN: usize = 14;
/// A frame with IP options is refused, so the L4 header has one place.
pub const L4: usize = ETH_HLEN + 20;
const ARP: [u8; 2] = [0x08, 0x06];
pub const ETH_P_IPV4: [u8; 2] = [0x08, 0x00];
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// `HelloTmp::path`: what the programs know of the frame at hand, also behind the tail call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Path {
    pub now: u64,
    pub meta: v2::TapMeta,
    pub key: FlowKey,
    /// `skb->len`
    pub len: u32,
    /// After segmentation, with every segment's headers.
    pub wire: u32,
    pub segs: u32,
    /// Bytes of Ethernet, IP and L4 headers.
    pub head: u32,
    pub tcp_flags: u8,
    pub icmp_type: u8,
    /// 1: a refusal drops the frame. 0: it is only counted and reported.
    pub strict: u8,
    /// 1: ARP or DHCP, which virtax answers on the TAP itself. It costs no budget.
    pub local: u8,
    /// What `flow::went` writes once nothing refused the frame; `NoFlow`: nothing.
    pub need: Need,
    /// `flow_kind::*` that the policy gave the flow.
    pub kind: u8,
    /// 1: the Hello Gate judges the flow's segments.
    pub gated: u8,
    /// 1: a question that now goes to sentry-gw.
    pub dns: u8,
    /// `FlowVal::gate` for a flow that begins with this frame.
    pub gate: [u64; 4],
}

const _: () = assert!(size_of::<Path>() <= size_of::<[u64; 16]>());

#[inline(always)]
pub fn skb(ctx: &TcContext) -> &__sk_buff {
    unsafe { &*ctx.as_ptr().cast::<__sk_buff>() }
}

/// The node's settings; all zero until sentryd wrote them, which enforces.
#[inline(always)]
pub fn node() -> NodeCfg {
    SENTRY_NODE.get(0).copied().unwrap_or_default()
}

/// This CPU's scratch as the last program left it.
#[inline(always)]
pub fn path() -> Option<&'static mut Path> {
    let tmp = SENTRY_HELLO_TMP.get_ptr_mut(0)?;
    Some(unsafe { &mut *(&raw mut (*tmp).path).cast::<Path>() })
}

/// Starts a frame. The machine comes from the ifindex, never from the packet.
#[inline(always)]
pub fn begin(ctx: &TcContext, path: &mut Path) -> Result<(), u8> {
    let skb = skb(ctx);
    let (ifindex, len) = (skb.ifindex, skb.len);
    let meta = unsafe { SENTRY_TAPS_V2.get(&ifindex) };
    let known = meta.is_some();
    let meta = meta.copied().unwrap_or_default();
    *path = Path {
        now: unsafe { bpf_ktime_get_ns() },
        meta,
        key: FlowKey {
            vid: meta.vid,
            ..FlowKey::default()
        },
        len,
        wire: len,
        segs: 1,
        head: 0,
        tcp_flags: 0,
        icmp_type: 0,
        strict: (node().mode != node_mode::OBSERVE && meta.state != tap_state::OBSERVE) as u8,
        local: 0,
        need: Need::NoFlow,
        kind: 0,
        gated: 0,
        dns: 0,
        gate: [0; 4],
    };
    if !known {
        return Err(UNKNOWN_TAP);
    }
    if meta.state == tap_state::UNRESOLVED {
        return Err(UNRESOLVED);
    }
    Ok(())
}

/// Reads the L4 header. `false`: too short, or of a length that receivers read differently.
#[inline(always)]
fn l4(ctx: &TcContext, path: &mut Path, total: u16, from_guest: bool) -> bool {
    let gso = skb(ctx).gso_size;
    let (near, far, head) = match path.key.proto {
        IPPROTO_TCP => {
            let Ok(h) = ctx.load::<[u8; 14]>(L4) else {
                return false;
            };
            path.tcp_flags = h[13];
            let size = (h[12] >> 4) as u32 * 4;
            if size < 20 {
                return false;
            }
            ([h[0], h[1]], [h[2], h[3]], size)
        }
        IPPROTO_UDP => {
            let Ok(h) = ctx.load::<[u8; 8]>(L4) else {
                return false;
            };
            ([h[0], h[1]], [h[2], h[3]], 8)
        }
        IPPROTO_ICMP => {
            let Ok(h) = ctx.load::<[u8; 8]>(L4) else {
                return false;
            };
            path.icmp_type = h[0];
            // An echo's identifier stands for the port on both sides of its flow.
            let id = if h[0] == 8 || h[0] == 0 {
                [h[4], h[5]]
            } else {
                [0; 2]
            };
            (id, id, 8)
        }
        _ => ([0; 2], [0; 2], 0),
    };
    let (near, far) = (u16::from_be_bytes(near), u16::from_be_bytes(far));
    (path.key.vm_port, path.key.peer_port) = if from_guest { (near, far) } else { (far, near) };
    path.head = L4 as u32 + head;
    (path.segs, path.wire) = meter::on_the_wire(path.len, path.head, gso);
    let have = path.len.wrapping_sub(ETH_HLEN as u32);
    // A GSO frame over 64 KB has no room for its length.
    let total = if total == 0 && gso != 0 {
        have
    } else {
        total as u32
    };
    total >= 20 + head && total <= have
}

/// A frame the guest sent.
#[inline(always)]
pub fn from_guest(ctx: &TcContext, path: &mut Path) -> Result<(), u8> {
    let Ok(h) = ctx.load::<[u8; L4]>(0) else {
        return Err(MALFORMED_L3L4);
    };
    if [h[12], h[13]] == ARP {
        path.local = 1;
        return Ok(());
    }
    if [h[12], h[13]] != ETH_P_IPV4 {
        return Err(NON_IPV4_BLOCKED);
    }
    let plain = h[14] == 0x45;
    let fragment = u16::from_be_bytes([h[20], h[21]]) & 0x3fff != 0;
    path.key.proto = h[23];
    path.key.peer_ip = u32::from_be_bytes([h[30], h[31], h[32], h[33]]);
    let whole = plain && !fragment && l4(ctx, path, u16::from_be_bytes([h[16], h[17]]), true);
    // Asked before the machine has an address, or by a fork with its parent's.
    if whole && path.key.proto == IPPROTO_UDP && path.key.vm_port == 68 && path.key.peer_port == 67
    {
        path.local = 1;
        return Ok(());
    }
    if u32::from_be_bytes([h[26], h[27], h[28], h[29]]) != path.meta.vm_ip {
        return Err(SPOOFED);
    }
    if fragment {
        return Err(IPV4_FRAGMENT_EVASION);
    }
    if !whole || longer_than_the_mtu(ctx, path) {
        return Err(MALFORMED_L3L4);
    }
    Ok(())
}

/// The host would cut such a frame into fragments, with headers that nobody paid for.
#[inline(always)]
fn longer_than_the_mtu(ctx: &TcContext, path: &Path) -> bool {
    let mut mtu = 0;
    unsafe { bpf_check_mtu(ctx.as_ptr(), 0, &mut mtu, 0, 0) };
    let longest = if path.segs > 1 {
        path.head + skb(ctx).gso_size
    } else {
        path.len
    };
    longest > mtu + ETH_HLEN as u32
}

/// A frame on its way to the guest. `false`: it belongs to no flow.
#[inline(always)]
pub fn to_guest(ctx: &TcContext, path: &mut Path) -> bool {
    let Ok(h) = ctx.load::<[u8; L4]>(0) else {
        return false;
    };
    if [h[12], h[13]] == ARP {
        path.local = 1;
        return false;
    }
    if [h[12], h[13]] != ETH_P_IPV4 {
        return false;
    }
    path.key.proto = h[23];
    path.key.peer_ip = u32::from_be_bytes([h[26], h[27], h[28], h[29]]);
    let fragment = u16::from_be_bytes([h[20], h[21]]) & 0x3fff != 0;
    let whole =
        h[14] == 0x45 && !fragment && l4(ctx, path, u16::from_be_bytes([h[16], h[17]]), false);
    // Virtax answers as the gateway. From anyone else it would be a way in that costs nothing.
    if whole
        && path.key.proto == IPPROTO_UDP
        && path.key.vm_port == 68
        && path.key.peer_port == 67
        && path.key.peer_ip == node().gateway_ip
    {
        path.local = 1;
        return false;
    }
    whole
}
