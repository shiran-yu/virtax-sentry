//! What the kernel programs and the daemon both read: map names, constants and layouts.

pub const SENTRY_PIN_DIR: &str = "/sys/fs/bpf/virtax-sentry";
/// Where the v2 maps and links live. Beside the old directory, not in it, so that sentryd can remove
/// that one whole once its own links are attached here.
pub const SENTRY_PIN_DIR_V2: &str = "/sys/fs/bpf/virtax-sentry-v2";
pub const VIRTAX_PIN_DIR: &str = "/sys/fs/bpf/virtax-net";
pub const DEFAULT_CTRL_SOCK: &str = "/run/virtax-sentry/ctrl.sock";

/// Linux tcx return codes (`uapi/linux/bpf.h`).
/// Returning `TCX_NEXT` (-1) hands allowed packets onward to Virtax's `at_the_machine` (`Order::Last`).
pub const TCX_NEXT: i32 = -1;
pub const TCX_PASS: i32 = 0;
pub const TCX_DROP: i32 = 2;

/// Map names shared between `sentry-ebpf` and `sentryd`.
pub mod maps {
    pub const TAPS: &str = "SENTRY_TAPS";
    pub const METRICS: &str = "SENTRY_METRICS";
    pub const QUOTAS: &str = "SENTRY_QUOTAS";
    pub const RATE: &str = "SENTRY_RATE";
    pub const DNS_CONFIG: &str = "SENTRY_DNS_CONFIG";
    pub const DNS_NAT: &str = "SENTRY_DNS_NAT";
    pub const FQDN_ALLOW: &str = "SENTRY_FQDN_ALLOW";
    pub const ALLOWED_FQDNS: &str = "SENTRY_ALLOWED_FQDNS";
    pub const HASH_KEY: &str = "SENTRY_HASH_KEY";
    pub const EVENTS: &str = "SENTRY_EVENTS";
}

/// Enforcement feature flags in `TapMeta::flags`.
pub mod tap_flags {
    /// Enforce FQDN IP-grant allowlist (`SENTRY_GRANTS`) on non-gateway/non-service egress.
    pub const ENFORCE_FQDN: u32 = 1 << 0;
    /// Enforce in-kernel TLS ClientHello SNI hash matching across all TCP ports.
    pub const ENFORCE_SNI: u32 = 1 << 1;
    /// Transparently DNAT UDP and TCP queries to `gateway:53` -> `sentry_gw:53` (and SNAT replies).
    pub const DNS_REDIRECT: u32 = 1 << 2;
    /// Drop port 53 (UDP and TCP) and TCP 853 (DoT) to any address but the gateway and `sentry_gw`.
    pub const DROP_EXT_DNS: u32 = 1 << 3;
    /// Fail closed if a TLS ClientHello on any TCP port is truncated/fragmented/malformed or lacks SNI.
    pub const SNI_FAIL_CLOSED: u32 = 1 << 4;
    /// v2: let hellos with Encrypted ClientHello pass, GREASE or real, whose true name nobody here can
    /// read. `allow_ech = true` in policies.toml; off by default.
    pub const ALLOW_ECH: u32 = 1 << 5;
}

/// Automatic action requested by `VmQuota::action` when a byte quota is exceeded.
pub mod quota_action {
    pub const NONE: u8 = 0;
    /// Drop excess packets in eBPF only.
    pub const DROP_ONLY: u8 = 1;
    /// Drop in eBPF and tell `sentryd` to set `Machine.Egress(NOTHING)` via Control API.
    pub const EGRESS_NONE: u8 = 2;
    /// Drop in eBPF and tell `sentryd` to call `Machine.Pause` via Control API.
    pub const PAUSE_VM: u8 = 3;
}

/// Event kinds emitted through `SENTRY_EVENTS` RingBuf.
pub mod event_kind {
    pub const DROP: u8 = 1;
    pub const QUOTA_BREACH: u8 = 2;
    pub const SNI_MISMATCH: u8 = 3;
    pub const DNS_BYPASS: u8 = 4;
    pub const SNI_ALLOWED: u8 = 5;
}

/// Drop / audit reason codes in `SentryEvent::reason`.
pub mod drop_reason {
    pub const NONE: u8 = 0;
    pub const TX_BYTE_QUOTA: u8 = 1;
    pub const RX_BYTE_QUOTA: u8 = 2;
    pub const RATE_LIMIT: u8 = 3;
    pub const DIRECT_DNS_BYPASS: u8 = 4;
    pub const FQDN_NOT_GRANTED: u8 = 5;
    pub const FQDN_EXPIRED: u8 = 6;
    pub const SNI_NOT_ALLOWED: u8 = 7;
    pub const SNI_DOMAIN_FRONTING: u8 = 8;
    pub const SNI_MALFORMED: u8 = 9;
    pub const IPV4_FRAGMENT_EVASION: u8 = 10;
    pub const NON_IPV4_BLOCKED: u8 = 11;
    /// The TAP is not in the TAP map. Counted under vid 0.
    pub const UNKNOWN_TAP: u8 = 12;
    /// Behind the TAP without the mark of `sentry_ingress`.
    pub const UNSTAMPED: u8 = 13;
    /// TCP without SYN on a flow nobody opened.
    pub const NO_FLOW: u8 = 14;
    /// A port of sentry-gw or the gateway that guests have no business with.
    pub const SERVICE_PORT: u8 = 15;
    pub const PLAINTEXT_NOT_ALLOWED: u8 = 16;
    pub const UDP_NOT_ALLOWED: u8 = 17;
    pub const HELLO_TOO_BIG: u8 = 18;
    pub const HELLO_OUT_OF_ORDER: u8 = 19;
    pub const HELLO_SYN_DATA: u8 = 20;
    pub const HELLO_URG: u8 = 21;
    pub const HELLO_EARLY_DATA: u8 = 22;
    /// The hello after a HelloRetryRequest names another server.
    pub const HELLO_RETRY_NAME: u8 = 23;
    pub const NO_SNI: u8 = 24;
    pub const BUDGET: u8 = 25;
    pub const MALFORMED_L3L4: u8 = 26;
    pub const FLOW_CAP: u8 = 27;
    /// The machine behind the TAP is not known yet.
    pub const UNRESOLVED: u8 = 28;
    /// A partial checksum that does not point at the L4 checksum field.
    pub const CHECKSUM_OFFLOAD: u8 = 29;
    pub const HELLO_MULTIPATH: u8 = 30;
    /// A SYN that could mix with bytes of the connection before it.
    pub const HELLO_SYN_REUSE: u8 = 31;
    /// Payload before the server confirmed the sequence number.
    pub const HELLO_UNCONFIRMED: u8 = 32;
    pub const HELLO_BAD_ACK: u8 = 33;
    pub const HELLO_CLOSED: u8 = 34;
    /// The flow was refused before and stays refused.
    pub const HELLO_DENIED: u8 = 35;
    pub const HELLO_SERVER_NOT_TLS: u8 = 36;
    pub const HELLO_TWO_NAMES: u8 = 37;
    pub const HELLO_ENCRYPTED_NAME: u8 = 38;
    pub const HELLO_THIRD: u8 = 39;
    /// Another CPU holds the flow, its time is up but sentryd has not removed it yet, or no buffer slot is
    /// free. TCP sends it again.
    pub const HELLO_BUSY: u8 = 40;
    /// The source is not the TAP's own address; a fork's first frames carry its parent's.
    pub const SPOOFED: u8 = 41;
    /// Opened by the guest, and neither TCP nor UDP: pings, tunnels.
    pub const PROTO_NOT_ALLOWED: u8 = 42;
    /// More to sentry-gw's port 53 than `meter::DNS_PER_SEC`.
    pub const DNS_RATE: u8 = 43;

    /// What logs, metrics and the CLI call each reason; the index is the code.
    pub const NAMES: [&str; 44] = [
        "none",
        "tx_byte_quota",
        "rx_byte_quota",
        "rate_limit",
        "direct_dns_bypass",
        "fqdn_not_granted",
        "fqdn_expired",
        "sni_not_allowed",
        "sni_domain_fronting",
        "sni_malformed",
        "ipv4_fragment_evasion",
        "non_ipv4_blocked",
        "unknown_tap",
        "unstamped",
        "no_flow",
        "service_port",
        "plaintext_not_allowed",
        "udp_not_allowed",
        "hello_too_big",
        "hello_out_of_order",
        "hello_syn_data",
        "hello_urg",
        "hello_early_data",
        "hello_retry_name",
        "no_sni",
        "budget",
        "malformed_l3l4",
        "flow_cap",
        "unresolved",
        "checksum_offload",
        "hello_multipath",
        "hello_syn_reuse",
        "hello_unconfirmed",
        "hello_bad_ack",
        "hello_closed",
        "hello_denied",
        "hello_server_not_tls",
        "hello_two_names",
        "hello_encrypted_name",
        "hello_third",
        "hello_busy",
        "spoofed",
        "proto_not_allowed",
        "dns_rate",
    ];
}

/// Per-TAP metadata indexed by Linux `ifindex` in `SENTRY_TAPS`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TapMeta {
    /// Guest IPv4 address in big-endian byte order stored as `u32::from_be_bytes(octets)`.
    pub vm_ip: u32,
    /// Policy profile ID (0 = monitor-only unless flags set; >0 selects `SENTRY_ALLOWED_FQDNS`).
    pub policy_id: u32,
    /// Bitmask of `tap_flags::*`.
    pub flags: u32,
    pub _pad: u32,
}

/// Per-VM traffic & enforcement counters stored in `PerCpuHashMap<u32, VmCounters>` keyed by `vm_ip`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmCounters {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub drops_policy: u64,
    pub drops_quota: u64,
    pub drops_dns: u64,
    pub drops_sni: u64,
    pub dns_redirects: u64,
    pub sni_checked: u64,
    pub sni_allowed: u64,
    pub _pad: u64,
}

/// Per-VM byte & rate quota configuration stored in `HashMap<u32, VmQuota>` keyed by `vm_ip`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmQuota {
    /// 0 means unlimited.
    pub max_tx_bytes: u64,
    /// 0 means unlimited.
    pub max_rx_bytes: u64,
    /// Token bucket refill rate in bytes/sec (0 = unlimited).
    pub rate_bytes_per_sec: u64,
    /// Token bucket burst capacity in bytes.
    pub burst_bytes: u64,
    /// `quota_action::*`
    pub action: u8,
    /// Set non-zero once a hard quota breach event has been emitted (avoids RingBuf storm).
    pub tripped: u8,
    pub _pad: [u8; 6],
}

/// Per-VM shared counter + token bucket state in `HashMap<u32, QuotaState>`
/// (lockless shared-map read-modify-write; telemetry counters live in lock-free `PerCpuHashMap`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuotaState {
    pub tx_bytes_total: u64,
    pub rx_bytes_total: u64,
    pub tokens: u64,
    pub last_ns: u64,
}

/// Singleton DNS redirect configuration stored in `Array<DnsConfig>` at index 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsConfig {
    /// Virtax gateway IPv4 (`u32::from_be_bytes`), e.g. `10.64.0.1`.
    pub gateway_ip: u32,
    /// Host Service `sentry-gw` IPv4 (`u32::from_be_bytes`), e.g. `10.64.255.253`.
    pub sentry_gw_ip: u32,
    /// Non-zero enables transparent DNS DNAT/SNAT.
    pub enabled: u8,
    pub _pad: [u8; 7],
}

/// Key for tracking transparent DNS DNAT flows so `sentry_egress` SNATs replies back cleanly.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DnsNatKey {
    pub vm_ip: u32,
    pub src_port: u16,
    pub proto: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsNatVal {
    pub orig_dst_ip: u32,
    pub orig_dst_port: u16,
    pub _pad: u16,
}

/// Key for the first version's DNS-derived IP allowlist (`SENTRY_FQDN_ALLOW`); now `v2::GrantKey`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FqdnGrantKey {
    pub vm_ip: u32,
    pub dst_ip: u32,
}

/// Maximum distinct FQDNs allowed to share a single resolved IPv4 address per VM
/// (handles multi-tenant CDNs like Cloudflare/Fastly without false positives while
/// still blocking unapproved SNIs on the same IP).
pub const MAX_GRANT_HASHES: usize = 4;

/// Value stored synchronously by `sentry-gw` -> `sentryd` BEFORE DNS A-record reply returns.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FqdnGrant {
    /// Up to 4 keyed SipHash-2-4 hashes of canonical FQDNs that resolved to `dst_ip` (0 = empty slot).
    pub fqdn_hashes: [u64; MAX_GRANT_HASHES],
    /// Monotonic kernel timestamp (`CLOCK_MONOTONIC` ns matching `bpf_ktime_get_ns()`) when grant expires.
    pub expires_ns: u64,
}

/// Policy-level allowed FQDN set (`SENTRY_ALLOWED_FQDNS`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AllowedFqdnKey {
    pub policy_id: u32,
    pub _pad: u32,
    pub fqdn_hash: u64,
}

/// Fixed 64-byte structured audit event emitted via `SENTRY_EVENTS` RingBuf.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SentryEvent {
    pub ts_ns: u64,
    pub vm_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub kind: u8,
    pub reason: u8,
    pub action: u8,
    pub bytes: u64,
    pub sni_hash: u64,
    pub expected_hash: u64,
    /// The machine's net; 0 if it is not known.
    pub vid: u32,
    /// Events like this one left out since the last that was sent.
    pub suppressed: u32,
    /// `Spent::reset` at a breach.
    pub reset: u32,
    pub _pad: u32,
}

/// Mirrors Virtax's `virtax_network_maps::Tap` layout (4 bytes) for read-only inspection.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtaxTap {
    pub address: [u8; 4],
}

/// Mirrors `virtax_network_maps::Net` (24 bytes), the value of `VIRTAX_NETS`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtaxNet {
    /// Two nets reach each other only within one network.
    pub network: u64,
    pub at: u64,
    pub place: u32,
    pub kind: u8,
    pub moved: u8,
    pub _pad: [u8; 2],
}

/// Mirrors Virtax's `virtax_network_maps::Config` layout (44 bytes) for read-only inspection.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtaxConfig {
    pub gateway: [u8; 4],
    pub mask: [u8; 4],
    pub this: [u8; 4],
    pub underlay: [u8; 4],
    pub tunnel: u32,
    pub device: u32,
    pub mtu: u16,
    pub servers: u8,
    pub flags: u8,
    pub name_servers: [[u8; 4]; 4],
}

/// Per-boot 128-bit secret key stored in pinned `Array<SipHashKey>` (`SENTRY_HASH_KEY[0]`)
/// by `sentryd` from `/dev/urandom`, shared between userspace policy hashing and in-kernel SNI hashing.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SipHashKey {
    pub k0: u64,
    pub k1: u64,
}

/// What the datapath uses, with `SentryEvent`, `SipHashKey` and the mirrors of upstream from above. The
/// other structs above are of the first version: sentryd reads its `SENTRY_TAPS` to see who was armed.
///
/// Addresses are `u32::from_be_bytes(octets)`, ports host byte order. Every byte of padding is a
/// field, because the kernel compares and copies keys and values as bytes: keep them 0.
pub mod v2 {
    /// Maps that exist only in v2. `SENTRY_HASH_KEY` and `SENTRY_EVENTS` keep name and layout.
    pub mod maps {
        /// ifindex -> [`TapMeta`](super::TapMeta).
        pub const TAPS: &str = "SENTRY_TAPS_V2";
        /// 0 -> [`NodeCfg`](super::NodeCfg).
        pub const NODE: &str = "SENTRY_NODE";
        pub const GRANTS: &str = "SENTRY_GRANTS";
        /// [`PortKey`](super::PortKey) -> 1.
        pub const PORTS: &str = "SENTRY_PORTS";
        /// What guests opened. Programs only add; sentryd alone removes, see `sweep_flows`.
        pub const FLOWS: &str = "SENTRY_FLOWS";
        /// What peers opened, so that the guest may answer. The kernel removes too.
        pub const CALLS: &str = "SENTRY_CALLS";
        /// vid -> flows made in both tables, less those the kernel removed itself. Only the kernel counts
        /// here. vid 0 is the sum of all machines, here and in `FLOWS_GONE`.
        pub const FLOWS_MADE: &str = "SENTRY_FLOWS_MADE";
        /// vid -> flows ever removed. Only sentryd's sweep writes. Made less removed is what the cap
        /// limits, so without the sweep a machine stands at its cap for good.
        pub const FLOWS_GONE: &str = "SENTRY_FLOWS_GONE";
        /// The kernel's own: the places for flows that peers opened, see `most::FLOWS_BY_PEERS`.
        pub const ASKED: &str = "SENTRY_ASKED";
        /// The kernel's own: locks of those places.
        pub const PLACE_LOCKS: &str = "SENTRY_PLACE_LOCKS";
        pub const HELLO: &str = "SENTRY_HELLO";
        /// 0 -> an all-zero `HelloBuf`, never written: what a slot is claimed with.
        pub const HELLO_ZERO: &str = "SENTRY_HELLO_ZERO";
        /// Per CPU: [`HelloTmp`](super::HelloTmp).
        pub const HELLO_TMP: &str = "SENTRY_HELLO_TMP";
        /// Tail calls. Pinned: without a pin the kernel empties it when sentryd exits.
        pub const JUMP: &str = "SENTRY_JUMP";
        /// Root vid -> [`Budget`](super::Budget). Only sentryd writes.
        pub const BUDGET: &str = "SENTRY_BUDGET";
        /// Root vid -> [`Spent`](super::Spent). The kernel adds; sentryd only makes or replaces it.
        pub const SPENT: &str = "SENTRY_SPENT";
        /// vid -> [`Rate`](super::Rate).
        pub const RATE: &str = "SENTRY_RATE_V2";
        /// vid -> [`Counters`](super::Counters), per CPU. vid 0 counts frames of no known machine.
        pub const COUNTERS: &str = "SENTRY_COUNTERS";
        /// Ring of `SentryEvent`, for breaches alone, so that no flood of drops can push one out.
        pub const BREACH: &str = "SENTRY_BREACH";
        pub const EVENT_RL: &str = "SENTRY_EVENT_RL";
        /// Upstream's own maps, read only.
        pub const VIRTAX_NETS: &str = "VIRTAX_NETS";
        pub const VIRTAX_SERVICES: &str = "VIRTAX_SERVICES";
    }

    /// Map sizes. LIMITS.md states them.
    pub mod most {
        /// As upstream.
        pub const TAPS: u32 = 16_384;
        pub const GRANTS: u32 = 65_536;
        pub const PORTS: u32 = 65_536;
        pub const FLOWS: u32 = 262_144;
        /// A machine opens no more flows once it has this part of the room that is left in the table.
        /// So the last ones leave room for the next, however many machines take all they can.
        pub const FLOWS_SHARE: u64 = 32;
        /// That part of an empty table.
        pub const FLOWS_PER_VM: u64 = FLOWS as u64 / FLOWS_SHARE;
        /// Places for flows that peers open. With all taken a new one replaces one that is `flow::spare`.
        pub const FLOWS_BY_PEERS: u64 = 3_072;
        /// Places of all machines share them. More than `FLOWS_BY_PEERS`, so those of one machine do not.
        pub const PLACE_LOCKS: u32 = 65_536;
        pub const HELLO_SLOTS: u32 = 64;
        /// `HELLO_SLOTS` for 256 machines at once. Each slot taken costs 8 KiB: 512 KiB for one machine,
        /// 128 MiB when all are.
        pub const HELLO: u32 = 256 * HELLO_SLOTS;
        pub const EVENT_RL: u32 = 16_384;
        /// As upstream, for the case that its map is not there.
        pub const VIRTAX_NETS: u32 = 262_144;
        pub const VIRTAX_SERVICES: u32 = 256;
    }

    /// `TapMeta::state`
    pub mod tap_state {
        /// The machine is not known yet: drop.
        pub const UNRESOLVED: u8 = 0;
        pub const OBSERVE: u8 = 1;
        pub const ENFORCE: u8 = 2;
    }

    /// `NodeCfg::mode`
    pub mod node_mode {
        pub const ENFORCE: u32 = 0;
        /// Count and report, drop nothing: the operator's explicit opt-out.
        pub const OBSERVE: u32 = 1;
    }

    /// `FlowVal::opener`
    pub mod opener {
        pub const GUEST: u8 = 1;
        pub const PEER: u8 = 2;
    }

    /// `FlowVal::guest_done` and `peer_done`
    pub mod done {
        pub const FIN: u8 = 1;
        /// Ends it for both sides.
        pub const RST: u8 = 2;
    }

    /// `FlowVal::kind`: what let a guest-opened flow in, and so what a new epoch has to look up again.
    pub mod flow_kind {
        pub const NONE: u8 = 0;
        /// A grant, and a hello that names it. Only with `ENFORCE_SNI`.
        pub const NAME: u8 = 1;
        /// An entry in `SENTRY_PORTS`.
        pub const PORT: u8 = 2;
        pub const NETWORK: u8 = 3;
        pub const SERVICE: u8 = 4;
    }

    /// Indices of `SENTRY_JUMP`
    ///
    /// A tail call does not come back. So `sentry_hello`, in the datapath's `main.rs`, does all that is
    /// left once a segment had to be read: the gate's decision (`hello.rs`), budget and rate, the exit
    /// mark (`gate.rs`), and the verdict. If the jump itself fails, `sentry_ingress` goes on, and has to drop.
    pub mod jump {
        pub const HELLO: u32 = 0;
        /// The program sentryd puts at `HELLO`.
        pub const HELLO_PROGRAM: &str = "sentry_hello";
        pub const SLOTS: u32 = 4;
    }

    /// Written by sentryd only.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TapMeta {
        /// Stands for one (machine id, net). Never used twice, never 0.
        pub vid: u32,
        pub vm_ip: u32,
        /// `tap_flags::*`
        pub flags: u32,
        /// Goes up with every change of policy.
        pub epoch: u32,
        /// vid whose budget this machine spends; its own if it is no fork.
        pub root: u32,
        /// `tap_state::*`
        pub state: u8,
        /// 1: machines of the same network and services are allowed.
        pub east_west: u8,
        pub _p: [u8; 10],
    }

    /// Written by sentryd only, before it attaches a program. The array's entry exists from the start
    /// and is all zero until then: nothing is stamped, the gate is on, and the node enforces.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct NodeCfg {
        pub gateway_ip: u32,
        /// 0: no sentry-gw, so no DNS answer.
        pub sentry_gw_ip: u32,
        pub mask: u32,
        /// See [`stamped`](NodeCfg::stamped).
        pub mark_value: u32,
        pub mark_mask: u32,
        /// `node_mode::*`
        pub mode: u32,
        /// 1: the exit gate lets everything pass (`sentryctl gate off`); the TAP programs go on.
        pub gate_off: u32,
        pub skb: SkbAt,
    }

    impl NodeCfg {
        /// `mark` is that of `sentry_ingress`. "Not 0" would also take the marks of others, and
        /// without a mark set up here nothing is stamped.
        #[inline(always)]
        pub const fn stamped(&self, mark: u32) -> bool {
            self.mark_mask != 0 && self.mark_value != 0 && mark & self.mark_mask == self.mark_value
        }
    }

    /// Byte offsets in the running kernel's `struct sk_buff`, from `/sys/kernel/btf/vmlinux`.
    /// `csum_start_at` 0 means unknown: drop while enforcing.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SkbAt {
        pub head_at: u16,
        pub data_at: u16,
        pub csum_start_at: u16,
        pub csum_offset_at: u16,
        /// `ip_summed` is `(byte >> ip_summed_shift) & 3`.
        pub ip_summed_at: u16,
        pub ip_summed_shift: u8,
        pub _p: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct GrantKey {
        pub vid: u32,
        pub dst_ip: u32,
    }

    /// Written by sentryd only.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct GrantVal {
        pub slot: [Grant; super::MAX_GRANT_HASHES],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Grant {
        /// `siphash_2_4_lower` of the name; 0 is an empty slot.
        pub hash: u64,
        /// `CLOCK_MONOTONIC`, as `bpf_ktime_get_ns()`.
        pub expires_ns: u64,
    }

    /// A port a machine may use without a TLS hello (TCP), or at all (UDP).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct PortKey {
        pub vid: u32,
        pub port: u16,
        pub proto: u8,
        pub _p: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct FlowKey {
        pub vid: u32,
        pub peer_ip: u32,
        pub vm_port: u16,
        pub peer_port: u16,
        pub proto: u8,
        pub _p: [u8; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct FlowVal {
        pub last_ns: u64,
        /// Room for the gate's state (`hello.rs`). Only `sentry_ingress` writes it. This and `peer` are read
        /// and written under `lock`.
        pub gate: [u64; 4],
        /// Room for what the server sent (`hello.rs`). Only `sentry_egress` writes it.
        pub peer: [u64; 3],
        /// `TapMeta::epoch` when the flow was last allowed. From here to `_p` one store, see `allow`.
        pub epoch: u32,
        /// `opener::*`, the same for every entry of a table.
        pub opener: u8,
        /// `flow_kind::*`
        pub kind: u8,
        /// 1: a flow to sentry-gw whose port has asked the gateway since, so the answer is the gateway's.
        pub by_gateway: u8,
        pub _p: u8,
        /// Bit 0 is the lock: taken by an atomic OR of 1 that found it 0, given back by an AND of !1. The rest
        /// is its holder's: one more than the flow's slot in SENTRY_HELLO, or 0. In a call: its place in SENTRY_ASKED.
        pub lock: u32,
        /// `done::*`, what the guest ended it with. Only `sentry_ingress` writes it.
        pub guest_done: u8,
        /// The same of the peer. Only `sentry_egress` writes it.
        pub peer_done: u8,
        /// 1 once the guest sent something on it, other than a bare SYN.
        pub guest_seen: u8,
        /// 1 once the peer did.
        pub peer_seen: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct HelloKey {
        pub vid: u32,
        /// Hash of the flow, below `most::HELLO_SLOTS`.
        pub slot: u32,
    }

    /// The longest hello that is held.
    pub const HELLO_ROOM: usize = 3968;
    /// An offset masked with 0xfff plus a length of at most `HELLO_ROOM` stays inside.
    pub const HELLO_BYTES: usize = 4096 + HELLO_ROOM;

    /// This long after it was taken a slot is its flow's no more: the hello should have ended.
    pub const HELLO_NS: u64 = 30_000_000_000;
    /// From here on sentryd removes it. No program that still found it in time is at work on it by then.
    pub const HELLO_GONE_NS: u64 = 40_000_000_000;

    /// Too big for the BPF stack: insert it from `SENTRY_HELLO_ZERO`. The kernel allocates each one by
    /// itself, in powers of two: 33 bytes more and every slot takes 16 KiB.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct HelloBuf {
        pub flow: FlowKey,
        /// When the flow took it, as `bpf_ktime_get_ns()`. Written last: 0 is a slot that is just being taken.
        pub since_ns: u64,
        pub _p: [u32; 2],
        /// `HELLO_ROOM` bytes are used; the rest is for the verifier.
        pub bytes: [u8; HELLO_BYTES],
    }

    /// Per-CPU scratch of the hello programs, and what `sentry_ingress` leaves for the program behind
    /// the tail call (see [`jump`]).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct HelloTmp {
        /// Room for the gate (`hello.rs`).
        pub gate: [u64; 16],
        /// Room for the datapath (`main.rs`).
        pub path: [u64; 16],
        pub bytes: [u8; 8192],
    }

    /// Limits; 0 is none. Written by sentryd only.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Budget {
        pub limit_tx: u64,
        pub limit_rx: u64,
        /// `quota_action::*`
        pub action: u8,
        pub _p: [u8; 7],
    }

    /// Bytes on the wire. The one frame that went past the limit is in it, though it was dropped.
    /// Add with a fetching atomic and compare the result. sentryd never writes over a live one except
    /// to reset it or to take `tripped` back, since bytes counted meanwhile would be lost.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Spent {
        pub tx: u64,
        pub rx: u64,
        /// 0 within the limits, 1 past one and reported, 2 past one with no room left in the ring: the
        /// next frame reports it. Swapped by the one CPU that reports, and 32 bits, as BPF has no
        /// smaller atomics.
        pub tripped: u32,
        /// Goes up with every reset, so that a breach from before it can be told.
        pub reset: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Rate {
        /// 0 is no limit.
        pub bytes_per_sec: u64,
        pub burst: u64,
        /// An `i64`: a frame may take it below 0, and the next ones wait.
        pub tokens: u64,
        pub last_ns: u64,
    }

    /// Frames that went on; those dropped are in `Counters::drops`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Traffic {
        /// `skb->len`
        pub skb_bytes: u64,
        /// After segmentation, with every segment's headers.
        pub wire_bytes: u64,
        pub segs: u64,
    }

    /// `Counters::drops` has one slot per reason code; mask the index with `REASONS - 1`.
    pub const REASONS: usize = 64;

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Counters {
        pub tx: Traffic,
        pub rx: Traffic,
        pub drops: [u64; REASONS],
        pub events_lost: u64,
        pub dns_redirects: u64,
        /// Flows whose hello named a granted server.
        pub hellos_passed: u64,
        /// As `drops`, for frames that went on because the machine or the node only observes.
        pub observed: [u64; REASONS],
    }

    /// One event per key and second. All fields but `vid` 0 stand for all events of a machine. With
    /// `DNS_RATE`, port 53 and `dst_ip` 0 it is no event's: up to when the machine's questions have paid.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct EventKey {
        pub vid: u32,
        pub dst_ip: u32,
        pub port: u16,
        pub reason: u8,
        pub _p: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct EventVal {
        /// Up to when the events sent so far have paid.
        pub last_ns: u64,
        pub suppressed: u32,
        pub _p: u32,
    }

    #[cfg(feature = "user")]
    mod pod {
        use super::*;
        macro_rules! pod {
            ($($t:ty),*) => { $(unsafe impl aya::Pod for $t {})* };
        }
        pod!(
            TapMeta, NodeCfg, GrantKey, GrantVal, PortKey, FlowKey, FlowVal, HelloKey, HelloBuf,
            HelloTmp, Budget, Spent, Rate, Counters, EventKey, EventVal
        );
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use core::mem::{align_of, offset_of, size_of};

        /// Name, offset and size of every field, in order: no gap, no overlap, nothing after the last.
        macro_rules! layout {
            ($t:ident, $size:literal, $align:literal, $($f:ident $at:literal $len:literal),+) => {{
                assert_eq!((size_of::<$t>(), align_of::<$t>()), ($size, $align), stringify!($t));
                let mut end = 0;
                // Naming every field makes a new one a compile error here.
                let check = |v: &$t| { let $t { $($f),+ } = v; [$(size_of_val($f)),+] };
                let _ = check;
                $(
                    assert_eq!(offset_of!($t, $f), $at, concat!(stringify!($t), ".", stringify!($f)));
                    assert_eq!($at, end, concat!("gap before ", stringify!($t), ".", stringify!($f)));
                    end += $len;
                )+
                assert_eq!(end, $size, concat!("gap at the end of ", stringify!($t)));
                // SAFETY: all-zero bytes are a value of every type here.
                let zero = Box::new(unsafe { core::mem::zeroed::<$t>() });
                assert_eq!(check(&zero), [$($len),+], stringify!($t));
            }};
        }

        #[test]
        fn layouts_have_no_hidden_padding() {
            layout!(TapMeta, 32, 4, vid 0 4, vm_ip 4 4, flags 8 4, epoch 12 4, root 16 4, state 20 1, east_west 21 1, _p 22 10);
            layout!(NodeCfg, 40, 4, gateway_ip 0 4, sentry_gw_ip 4 4, mask 8 4, mark_value 12 4, mark_mask 16 4, mode 20 4, gate_off 24 4, skb 28 12);
            layout!(SkbAt, 12, 2, head_at 0 2, data_at 2 2, csum_start_at 4 2, csum_offset_at 6 2, ip_summed_at 8 2, ip_summed_shift 10 1, _p 11 1);
            layout!(GrantKey, 8, 4, vid 0 4, dst_ip 4 4);
            layout!(Grant, 16, 8, hash 0 8, expires_ns 8 8);
            layout!(GrantVal, 64, 8, slot 0 64);
            layout!(PortKey, 8, 4, vid 0 4, port 4 2, proto 6 1, _p 7 1);
            layout!(FlowKey, 16, 4, vid 0 4, peer_ip 4 4, vm_port 8 2, peer_port 10 2, proto 12 1, _p 13 3);
            layout!(FlowVal, 80, 8, last_ns 0 8, gate 8 32, peer 40 24, epoch 64 4, opener 68 1, kind 69 1, by_gateway 70 1, _p 71 1, lock 72 4, guest_done 76 1, peer_done 77 1, guest_seen 78 1, peer_seen 79 1);
            layout!(HelloKey, 8, 4, vid 0 4, slot 4 4);
            layout!(HelloBuf, 8096, 8, flow 0 16, since_ns 16 8, _p 24 8, bytes 32 8064);
            layout!(HelloTmp, 8448, 8, gate 0 128, path 128 128, bytes 256 8192);
            layout!(Budget, 24, 8, limit_tx 0 8, limit_rx 8 8, action 16 1, _p 17 7);
            layout!(Spent, 24, 8, tx 0 8, rx 8 8, tripped 16 4, reset 20 4);
            layout!(Rate, 32, 8, bytes_per_sec 0 8, burst 8 8, tokens 16 8, last_ns 24 8);
            layout!(Traffic, 24, 8, skb_bytes 0 8, wire_bytes 8 8, segs 16 8);
            layout!(Counters, 1096, 8, tx 0 24, rx 24 24, drops 48 512, events_lost 560 8, dns_redirects 568 8, hellos_passed 576 8, observed 584 512);
            layout!(EventKey, 12, 4, vid 0 4, dst_ip 4 4, port 8 2, reason 10 1, _p 11 1);
            layout!(EventVal, 16, 8, last_ns 0 8, suppressed 8 4, _p 12 4);
        }

        #[test]
        fn the_kernel_takes_these_sizes() {
            // A per-CPU value must fit PCPU_MIN_UNIT_SIZE.
            assert!(size_of::<HelloTmp>() <= 32 << 10 && size_of::<Counters>() <= 32 << 10);
            // Element header 48, key 8, the allocator's list node 8: above 8 KiB it takes 16 KiB.
            assert!(48 + 8 + size_of::<HelloBuf>() + 8 <= 8 << 10);
            assert!(REASONS.is_power_of_two() && super::super::drop_reason::NAMES.len() <= REASONS);
            assert!(
                most::HELLO_SLOTS.is_power_of_two()
                    && most::HELLO.is_multiple_of(most::HELLO_SLOTS)
            );
        }

        #[test]
        fn nothing_is_stamped_until_the_mark_is_set_up() {
            let cfg = |mark_value, mark_mask| NodeCfg {
                mark_value,
                mark_mask,
                ..NodeCfg::default()
            };
            for mark in [0, 1, 0x5000, u32::MAX] {
                assert!(!cfg(0, 0).stamped(mark));
                assert!(!cfg(0, 0xf000).stamped(mark));
                assert!(!cfg(0x5000, 0).stamped(mark));
            }
            let set = cfg(0x5000, 0xf000);
            assert!(set.stamped(0x5000) && set.stamped(0x5abc));
            assert!(!set.stamped(0) && !set.stamped(0x4000) && !set.stamped(0xf000));
        }
    }
}

#[inline(always)]
pub fn ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

/// Pure `no_std`, BPF-verifier-friendly SipHash-2-4 (Aumasson & Bernstein) cryptographic PRF.
/// Defeats unkeyed hash-collision crafting on TLS SNI hostnames without divisions or 128-bit math.
#[derive(Clone, Copy)]
pub struct SipHash24 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
}

impl SipHash24 {
    #[inline(always)]
    pub fn new(k0: u64, k1: u64) -> Self {
        Self {
            v0: 0x736f_6d65_7073_6575 ^ k0,
            v1: 0x646f_7261_6e64_6f6d ^ k1,
            v2: 0x6c79_6765_6e65_7261 ^ k0,
            v3: 0x7465_6462_7974_6573 ^ k1,
        }
    }

    #[inline(always)]
    fn sipround(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13);
        self.v1 ^= self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16);
        self.v3 ^= self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21);
        self.v3 ^= self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17);
        self.v1 ^= self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    #[inline(always)]
    pub fn compress_block(&mut self, m: u64) {
        self.v3 ^= m;
        self.sipround();
        self.sipround();
        self.v0 ^= m;
    }

    #[inline(always)]
    pub fn finish(mut self, last_block: u64) -> u64 {
        self.compress_block(last_block);
        self.v2 ^= 0xff;
        self.sipround();
        self.sipround();
        self.sipround();
        self.sipround();
        self.v0 ^ self.v1 ^ self.v2 ^ self.v3
    }
}

/// Raw RFC / Aumasson-Bernstein SipHash-2-4 over arbitrary bytes.
pub fn siphash_2_4_raw(key: SipHashKey, bytes: &[u8]) -> u64 {
    let mut state = SipHash24::new(key.k0, key.k1);
    let len = bytes.len();
    let full = len / 8;
    let mut blk = 0;
    while blk < full {
        let base = blk * 8;
        let m = u64::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
            bytes[base + 4],
            bytes[base + 5],
            bytes[base + 6],
            bytes[base + 7],
        ]);
        state.compress_block(m);
        blk += 1;
    }
    let rem_base = full * 8;
    let mut last = ((len as u64) & 0xff) << 56;
    let mut j = 0;
    while rem_base + j < len {
        last |= (bytes[rem_base + j] as u64) << (j * 8);
        j += 1;
    }
    state.finish(last)
}

/// Keyed SipHash-2-4 over ASCII-lowercased FQDN bytes (stripping a single trailing dot if present).
/// Maps `0 -> 1` so `0` remains reserved as the empty-slot sentinel in `FqdnGrant.fqdn_hashes`.
pub fn siphash_2_4_lower(key: SipHashKey, mut bytes: &[u8]) -> u64 {
    if let Some(&b'.') = bytes.last() {
        bytes = &bytes[..bytes.len() - 1];
    }
    let mut state = SipHash24::new(key.k0, key.k1);
    let len = bytes.len();
    let full = len / 8;
    let mut blk = 0;
    while blk < full {
        let base = blk * 8;
        let m = u64::from_le_bytes([
            ascii_lower(bytes[base]),
            ascii_lower(bytes[base + 1]),
            ascii_lower(bytes[base + 2]),
            ascii_lower(bytes[base + 3]),
            ascii_lower(bytes[base + 4]),
            ascii_lower(bytes[base + 5]),
            ascii_lower(bytes[base + 6]),
            ascii_lower(bytes[base + 7]),
        ]);
        state.compress_block(m);
        blk += 1;
    }
    let rem_base = full * 8;
    let mut last = ((len as u64) & 0xff) << 56;
    let mut j = 0;
    while rem_base + j < len {
        last |= (ascii_lower(bytes[rem_base + j]) as u64) << (j * 8);
        j += 1;
    }
    let h = state.finish(last);
    if h == 0 { 1 } else { h }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for TapMeta {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for VmCounters {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for VmQuota {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for QuotaState {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for DnsConfig {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for DnsNatKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for DnsNatVal {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FqdnGrantKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FqdnGrant {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for AllowedFqdnKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for SentryEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for VirtaxTap {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for VirtaxNet {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for VirtaxConfig {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for SipHashKey {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn abi_struct_sizes_match_expectations() {
        assert_eq!(size_of::<VirtaxTap>(), 4);
        assert_eq!(size_of::<VirtaxConfig>(), 44);
        assert_eq!(size_of::<TapMeta>(), 16);
        assert_eq!(size_of::<VmCounters>(), 96);
        assert_eq!(size_of::<VmQuota>(), 40);
        assert_eq!(size_of::<QuotaState>(), 32);
        assert_eq!(size_of::<DnsConfig>(), 16);
        assert_eq!(size_of::<DnsNatKey>(), 8);
        assert_eq!(size_of::<DnsNatVal>(), 8);
        assert_eq!(size_of::<FqdnGrantKey>(), 8);
        assert_eq!(size_of::<FqdnGrant>(), 40);
        assert_eq!(size_of::<AllowedFqdnKey>(), 16);
        assert_eq!(size_of::<SentryEvent>(), 64);
        assert_eq!(size_of::<SipHashKey>(), 16);
    }

    #[test]
    fn event_and_upstream_mirrors_keep_their_offsets() {
        use core::mem::offset_of;
        assert_eq!(size_of::<VirtaxNet>(), 24);
        assert_eq!(offset_of!(VirtaxNet, place), 16);
        assert_eq!(offset_of!(VirtaxNet, moved), 21);
        assert_eq!(offset_of!(SentryEvent, bytes), 24);
        assert_eq!(offset_of!(SentryEvent, vid), 48);
        assert_eq!(offset_of!(SentryEvent, reset), 56);
    }

    #[test]
    fn drop_reason_names_sit_at_their_codes() {
        use drop_reason::*;
        for (code, name) in [
            (NONE, "none"),
            (NON_IPV4_BLOCKED, "non_ipv4_blocked"),
            (UNKNOWN_TAP, "unknown_tap"),
            (HELLO_RETRY_NAME, "hello_retry_name"),
            (FLOW_CAP, "flow_cap"),
            (CHECKSUM_OFFLOAD, "checksum_offload"),
            (HELLO_BUSY, "hello_busy"),
            (SPOOFED, "spoofed"),
            (PROTO_NOT_ALLOWED, "proto_not_allowed"),
            (DNS_RATE, "dns_rate"),
        ] {
            assert_eq!(NAMES[code as usize], name);
        }
        assert_eq!(NAMES.len(), DNS_RATE as usize + 1);
    }

    #[test]
    fn siphash_2_4_matches_official_paper_vector_and_is_keyed() {
        // Official Aumasson & Bernstein SipHash-2-4 test vector (15 bytes: 0x00..0x0e).
        let key = SipHashKey {
            k0: 0x0706_0504_0302_0100,
            k1: 0x0f0e_0d0c_0b0a_0908,
        };
        let msg: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
        assert_eq!(siphash_2_4_raw(key, &msg), 0xa129_ca61_49be_45e5);

        // Case & trailing-dot invariance + key sensitivity
        assert_eq!(
            siphash_2_4_lower(key, b"Example.COM."),
            siphash_2_4_lower(key, b"example.com")
        );
        assert_ne!(
            siphash_2_4_lower(key, b"good.example.com"),
            siphash_2_4_lower(key, b"evil.example.com")
        );
        let key2 = SipHashKey {
            k0: key.k0 ^ 1,
            k1: key.k1,
        };
        assert_ne!(
            siphash_2_4_lower(key, b"example.com"),
            siphash_2_4_lower(key2, b"example.com")
        );
    }
}
