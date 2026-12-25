use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Newline-delimited JSON RPC requests sent over `/run/virtax-sentry/ctrl.sock`
/// by `sentry-gw` (`MayResolve`, `GrantFqdn` and `GetStatus`, no others) and `sentryctl`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CtrlRequest {
    /// Synchronously insert DNS-derived IP allowlist entries into `SENTRY_GRANTS`
    /// BEFORE `sentry-gw` sends the DNS reply back to the guest VM (zero DNS-to-SYN race).
    GrantFqdn {
        vm_ip: String,
        machine_id: String,
        fqdn: String,
        ips: Vec<String>,
        ttl_secs: u64,
    },
    /// Set or update policy & enforcement flags for a VM (or policy profile).
    ApplyPolicy {
        policy_id: u32,
        allowed_fqdns: Vec<String>,
        vm_ips: Vec<String>,
        enforce_fqdn: bool,
        enforce_sni: bool,
        dns_redirect: bool,
        drop_ext_dns: bool,
        sni_fail_closed: bool,
    },
    /// Set per-VM byte/rate quota and automatic Control-API enforcement action.
    SetQuota {
        vm_ip: String,
        machine_id: Option<String>,
        max_tx_bytes: u64,
        max_rx_bytes: u64,
        rate_bytes_per_sec: u64,
        burst_bytes: u64,
        /// "none" | "drop" | "egress_none" | "pause"
        action: String,
    },
    /// Reset a VM's quota counters & attribution state (called on clone `after-start-from-point`).
    ResetVmEpoch {
        vm_ip: String,
        machine_id: String,
        restore_seq: u64,
    },
    /// Query live per-VM metrics, quotas, tcx chain health, and recent audit events.
    GetStatus,
    /// Query recent RingBuf audit events (drops, quota breaches, SNI mismatches, DNS bypasses).
    GetEvents { limit: usize },

    // ---- v2. `ApplyPolicy`, `SetQuota` and `ResetVmEpoch` are of v1: sentryd refuses them and names the new order.
    /// sentry-gw, before it asks a resolver: may this machine look this name up? -> `Decision`
    MayResolve {
        vm_ip: String,
        machine_id: String,
        name: String,
        qtype: u16,
    },
    /// Put a machine's net under a policy; replaces the one it had. Bytes already spent stay spent,
    /// see `ResetBudget`. Every fork made of an armed machine is under its policy and spends its budget;
    /// one that gets a byte limit here has a budget of its own from then on, and so have its forks. For
    /// any other fork this changes the rules alone, and a rate is refused. -> `Armed`
    Arm {
        machine: String,
        /// May be left out when the machine has one net; else an `Error` that names them.
        #[serde(default)]
        net: Option<String>,
        policy: ArmPolicy,
        /// Ports usable without a TLS hello, beside those of the policy.
        #[serde(default)]
        ports: Vec<PortRule>,
        /// Left out: that of the named policy, none with `allow`; a fork that spends another's budget
        /// keeps the limits of that one.
        #[serde(default)]
        budget: Option<BudgetSpec>,
    },
    /// Take the policy off: the machine is only watched, and so are its forks. Refused for a fork that
    /// spends the budget of another machine. -> `Ok`
    Disarm {
        machine: String,
        #[serde(default)]
        net: Option<String>,
    },
    /// Spent bytes back to 0, limits kept; the egress from before a breach is put back. This is for all
    /// who spend the same budget. -> `Ok`
    ResetBudget {
        machine: String,
        #[serde(default)]
        net: Option<String>,
    },
    /// Settings of the whole node; what is left out stays as it is. -> `Ok`
    SetNode {
        /// "enforce" | "observe"
        #[serde(default)]
        mode: Option<String>,
        /// The exit gate (`NodeCfg::gate_off`).
        #[serde(default)]
        gate: Option<bool>,
    },
    /// Checks of the running installation. -> `Doctor`
    Doctor,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArmPolicy {
    /// A policy of `/etc/virtax-sentry/policies.toml`.
    Named(String),
    /// These names and nothing else; `*.example.com` matches below example.com.
    Allow(Vec<String>),
}

/// Also an entry of `ports` in policies.toml, where a mistyped key must not pass.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortRule {
    pub port: u16,
    /// "tcp" | "udp"
    pub proto: String,
}

/// 0 is no limit. Also `budget` in policies.toml, where a mistyped key must not pass.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BudgetSpec {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    /// "none" | "drop" | "egress_none" | "pause"
    pub action: String,
    #[serde(default)]
    pub rate_bytes_per_sec: u64,
    /// 0 with a rate: one second's worth.
    #[serde(default)]
    pub burst_bytes: u64,
}

/// One address that `GrantFqdn` did not take.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefusedIp {
    pub ip: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetRow {
    pub limit_tx: u64,
    pub limit_rx: u64,
    pub spent_tx: u64,
    pub spent_rx: u64,
    pub action: String,
    pub tripped: bool,
}

/// `VmStatusRow::net` of a TAP that sentry leaves alone; uninstall.sh knows it by its first two words.
pub const ROUTED: &str = "routed network, not guarded";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VmStatusRow {
    pub ifindex: u32,
    pub vm_ip: String,
    pub machine_id: Option<String>,
    /// 1 if the kernel enforces a policy now, else 0; and the flags (read from `SENTRY_TAPS_V2`).
    pub policy_id: u32,
    pub flags: u32,
    /// Policy last applied to this VM; `None` if there is none.
    #[serde(default)]
    pub applied_policy_id: Option<u32>,
    #[serde(default)]
    pub applied_flags: Option<u32>,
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
    pub ingress_chain: Vec<String>,
    pub egress_chain: Vec<String>,

    // v2; a sentryd of v1 leaves them out.
    #[serde(default)]
    pub net: Option<String>,
    #[serde(default)]
    pub vid: u32,
    #[serde(default)]
    pub epoch: u32,
    /// vid whose budget this machine spends.
    #[serde(default)]
    pub root: u32,
    /// "unresolved" | "observe" | "enforce", read from the kernel; "unprotected" for a TAP without
    /// sentry's programs.
    #[serde(default)]
    pub state: String,
    /// Name of the policy, or "allow" for a list given with `Arm`.
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub tx_wire_bytes: u64,
    #[serde(default)]
    pub rx_wire_bytes: u64,
    /// `drop_reason::NAMES` -> packets, zeros left out.
    #[serde(default)]
    pub drops: BTreeMap<String, u64>,
    /// The same for packets that went on because the machine or the node only observes.
    #[serde(default)]
    pub would_drop: BTreeMap<String, u64>,
    #[serde(default)]
    pub events_lost: u64,
    #[serde(default)]
    pub budget: Option<BudgetRow>,
    /// The machine whose budget this one spends, if it is another.
    #[serde(default)]
    pub head: Option<String>,
    /// That machine is removed; its policy and budget hold on.
    #[serde(default)]
    pub head_gone: bool,
    /// How many machines spend this budget, this one included.
    #[serde(default)]
    pub sharers: usize,
    /// Why everything is dropped, for "unresolved".
    #[serde(default)]
    pub why: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEventRow {
    pub ts_ns: u64,
    pub vm_ip: String,
    pub machine_id: Option<String>,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub kind: String,
    pub reason: String,
    pub action: String,
    pub bytes: u64,
    pub sni_hash: String,
    pub expected_hash: String,
    pub enforcement_trust: String,
    /// The host's own reading of the guest's kernel. Shown only, never the ground of a decision.
    #[serde(default)]
    pub guest_kernel_memory: Option<MemoryAnswer>,
    #[serde(default)]
    pub net: Option<String>,
    #[serde(default)]
    pub vid: u32,
    /// Events like this one that were left out before it.
    #[serde(default)]
    pub suppressed: u32,
}

/// What sentry-peek found for a connection.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryAnswer {
    /// "held" | "unheld" (a socket, but no process has it) | "absent" (no such socket) | "unknown"
    pub state: String,
    /// The reason for "unknown".
    #[serde(default)]
    pub why: Option<String>,
    /// Everyone who holds the socket.
    #[serde(default)]
    pub processes: Vec<MemoryProcess>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryProcess {
    /// In the guest's first pid namespace.
    pub pid: u32,
    pub comm: String,
    #[serde(default)]
    pub exe: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CtrlResponse {
    Ok {
        message: String,
    },
    Status {
        gateway_ip: String,
        sentry_gw_ip: Option<String>,
        vms: Vec<VmStatusRow>,
        /// As in `SetNode`, read from the kernel; empty from a sentryd of v1.
        #[serde(default)]
        mode: String,
        #[serde(default)]
        gate: Option<bool>,
    },
    Events {
        events: Vec<AuditEventRow>,
    },
    Error {
        error: String,
    },
    /// Answer to `MayResolve`. The TTL a guest sees must not exceed `max_ttl` seconds.
    Decision {
        allow: bool,
        policy: String,
        reason: String,
        max_ttl: u32,
        /// Set when machines on the asker's own network carry the name: answer with these addresses
        /// (none for a type other than A: no data) and `max_ttl`. Never ask a resolver, it would leak
        /// the name, and send no `GrantFqdn`, which refuses machine addresses.
        #[serde(default)]
        local: Option<Vec<String>>,
    },
    /// Answer to `GrantFqdn`. Give the guest only `accepted`, with `ttl_secs`. Names with
    /// `Decision::local` do not come this way.
    Granted {
        ttl_secs: u32,
        accepted: Vec<String>,
        refused: Vec<RefusedIp>,
    },
    /// What holds in the kernel and in virtax after `Arm`, read back.
    Armed {
        machine: String,
        net: String,
        policy: String,
        epoch: u32,
        /// As `VmStatusRow::state`, read back from the kernel; "no_tap" while the machine has none: the
        /// policy is kept and holds from the first frame on.
        state: String,
        /// virtax's own egress setting: "everything" | "nothing" | "nothing (breach)", if sentryd
        /// shut it | "rules(N)" | "unknown"
        egress: String,
        /// As in `VmStatusRow`.
        #[serde(default)]
        head: Option<String>,
        #[serde(default)]
        sharers: usize,
        /// The net is not there now, unplugged or with its machine: this holds for the forks that spend its
        /// budget, and for the net if it comes back.
        #[serde(default)]
        gone: bool,
        /// This order took away the byte limit there was, for all who shared it.
        #[serde(default)]
        limit_gone: bool,
    },
    Doctor {
        checks: Vec<DoctorCheck>,
    },
}

/// A connection whose process `sentryd` looks up in the guest's memory. No request carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttribBridgeRequest {
    pub vm_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub proto: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same<T: Serialize + for<'a> Deserialize<'a> + PartialEq + std::fmt::Debug>(
        v: &T,
        wire: &str,
    ) {
        let line = serde_json::to_string(v).unwrap();
        assert_eq!(line, wire);
        assert!(!line.contains('\n'));
        assert_eq!(&serde_json::from_str::<T>(&line).unwrap(), v);
    }

    #[test]
    fn v2_requests_round_trip() {
        let (vm_ip, machine) = ("10.64.0.2".to_string(), "mch_1".to_string());
        same(
            &CtrlRequest::MayResolve {
                vm_ip: vm_ip.clone(),
                machine_id: machine.clone(),
                name: "example.com".into(),
                qtype: 1,
            },
            r#"{"op":"may_resolve","vm_ip":"10.64.0.2","machine_id":"mch_1","name":"example.com","qtype":1}"#,
        );
        same(
            &CtrlRequest::Arm {
                machine: machine.clone(),
                net: Some("eth0".into()),
                policy: ArmPolicy::Named("web".into()),
                ports: vec![PortRule {
                    port: 5432,
                    proto: "tcp".into(),
                }],
                budget: Some(BudgetSpec {
                    tx_bytes: 1,
                    rx_bytes: 0,
                    action: "egress_none".into(),
                    rate_bytes_per_sec: 5,
                    burst_bytes: 0,
                }),
            },
            r#"{"op":"arm","machine":"mch_1","net":"eth0","policy":{"named":"web"},"ports":[{"port":5432,"proto":"tcp"}],"budget":{"tx_bytes":1,"rx_bytes":0,"action":"egress_none","rate_bytes_per_sec":5,"burst_bytes":0}}"#,
        );
        same(
            &CtrlRequest::Disarm {
                machine: machine.clone(),
                net: Some("eth0".into()),
            },
            r#"{"op":"disarm","machine":"mch_1","net":"eth0"}"#,
        );
        same(
            &CtrlRequest::ResetBudget {
                machine: machine.clone(),
                net: None,
            },
            r#"{"op":"reset_budget","machine":"mch_1","net":null}"#,
        );
        same(
            &CtrlRequest::SetNode {
                mode: None,
                gate: Some(false),
            },
            r#"{"op":"set_node","mode":null,"gate":false}"#,
        );
        same(&CtrlRequest::Doctor, r#"{"op":"doctor"}"#);
    }

    #[test]
    fn arm_takes_one_policy_and_may_leave_out_the_rest() {
        let arm = |policy: &str| {
            serde_json::from_str::<CtrlRequest>(&format!(
                r#"{{"op":"arm","machine":"m","policy":{policy}}}"#
            ))
        };
        assert_eq!(
            arm(r#"{"allow":["*.example.com"]}"#).unwrap(),
            CtrlRequest::Arm {
                machine: "m".into(),
                net: None,
                policy: ArmPolicy::Allow(vec!["*.example.com".into()]),
                ports: vec![],
                budget: None,
            }
        );
        assert!(arm(r#"{"named":"web","allow":[]}"#).is_err());
        assert!(arm("null").is_err());
    }

    #[test]
    fn v2_responses_round_trip() {
        same(
            &CtrlResponse::Decision {
                allow: false,
                policy: "web".into(),
                reason: "not in the policy".into(),
                max_ttl: 0,
                local: None,
            },
            r#"{"status":"decision","allow":false,"policy":"web","reason":"not in the policy","max_ttl":0,"local":null}"#,
        );
        same(
            &CtrlResponse::Decision {
                allow: true,
                policy: "web".into(),
                reason: "on its own network".into(),
                max_ttl: 5,
                local: Some(vec!["10.64.0.3".into()]),
            },
            r#"{"status":"decision","allow":true,"policy":"web","reason":"on its own network","max_ttl":5,"local":["10.64.0.3"]}"#,
        );
        same(
            &CtrlResponse::Granted {
                ttl_secs: 60,
                accepted: vec!["93.184.216.34".into()],
                refused: vec![RefusedIp {
                    ip: "10.0.0.1".into(),
                    reason: "private".into(),
                }],
            },
            r#"{"status":"granted","ttl_secs":60,"accepted":["93.184.216.34"],"refused":[{"ip":"10.0.0.1","reason":"private"}]}"#,
        );
        same(
            &CtrlResponse::Armed {
                machine: "mch_1".into(),
                net: "eth0".into(),
                policy: "web".into(),
                epoch: 3,
                state: "enforce".into(),
                egress: "everything".into(),
                head: Some("mch_0".into()),
                sharers: 3,
                gone: false,
                limit_gone: true,
            },
            r#"{"status":"armed","machine":"mch_1","net":"eth0","policy":"web","epoch":3,"state":"enforce","egress":"everything","head":"mch_0","sharers":3,"gone":false,"limit_gone":true}"#,
        );
        same(
            &CtrlResponse::Doctor {
                checks: vec![DoctorCheck {
                    name: "links".into(),
                    ok: true,
                    detail: "2 of 2".into(),
                }],
            },
            r#"{"status":"doctor","checks":[{"name":"links","ok":true,"detail":"2 of 2"}]}"#,
        );
    }

    #[test]
    fn answers_without_the_new_fields_still_parse() {
        let status = r#"{"status":"status","gateway_ip":"10.64.0.1","sentry_gw_ip":null,"vms":[]}"#;
        assert!(matches!(
            serde_json::from_str(status).unwrap(),
            CtrlResponse::Status { mode, gate: None, .. } if mode.is_empty()
        ));
        let mut row = serde_json::to_value(AuditEventRow::default()).unwrap();
        let fields = row.as_object_mut().unwrap();
        for v2 in ["guest_kernel_memory", "net", "vid", "suppressed"] {
            assert!(fields.remove(v2).is_some(), "{v2}");
        }
        let row: AuditEventRow = serde_json::from_value(row).unwrap();
        assert_eq!(row, AuditEventRow::default());
    }

    #[test]
    fn a_reading_of_guest_memory_round_trips() {
        same(
            &MemoryAnswer {
                state: "held".into(),
                why: None,
                processes: vec![MemoryProcess {
                    pid: 7,
                    comm: "curl".into(),
                    exe: Some("/usr/bin/curl".into()),
                }],
            },
            r#"{"state":"held","why":null,"processes":[{"pid":7,"comm":"curl","exe":"/usr/bin/curl"}]}"#,
        );
    }

    #[test]
    fn rows_without_the_v2_fields_still_parse() {
        let mut row = serde_json::to_value(VmStatusRow::default()).unwrap();
        let fields = row.as_object_mut().unwrap();
        for v2 in [
            "net",
            "vid",
            "epoch",
            "root",
            "state",
            "policy",
            "tx_wire_bytes",
            "rx_wire_bytes",
            "drops",
            "would_drop",
            "events_lost",
            "budget",
        ] {
            assert!(fields.remove(v2).is_some(), "{v2}");
        }
        let row: VmStatusRow = serde_json::from_value(row).unwrap();
        assert_eq!(row, VmStatusRow::default());
    }
}
