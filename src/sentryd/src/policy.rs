//! The policies: what `/etc/virtax-sentry/policies.toml` says and what one of them means for a machine.
//!
//! ```toml
//! default = "web"                      # for machines without a label; left out, they are only watched
//! [policy.web]
//! allow = ["example.com", "*.example.org"]
//! ports = [{ port = 5432, proto = "tcp" }]   # usable without a TLS hello
//! cidrs = ["10.1.0.0/16"]              # ranges that are not public, but names may lead there
//! allow_ech = false
//! east_west = true                     # machines of the same network and services
//! budget = { tx_bytes = 20000000, rx_bytes = 0, action = "egress_none" }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail, ensure};
use sentry_common::ctrl::{ArmPolicy, BudgetSpec, PortRule};
use sentry_common::policy::{Cidr, covers, is_pattern};
use sentry_common::v2::{Budget, PortKey};
use sentry_common::{quota_action, tap_flags};
use serde::{Deserialize, Serialize};

/// More than this for one machine would let few machines fill SENTRY_PORTS.
const MOST_PORTS: usize = 256;

const ENFORCED: u32 = tap_flags::ENFORCE_FQDN
    | tap_flags::ENFORCE_SNI
    | tap_flags::DNS_REDIRECT
    | tap_flags::DROP_EXT_DNS
    | tap_flags::SNI_FAIL_CLOSED;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    default: Option<String>,
    #[serde(default)]
    policy: BTreeMap<String, Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    ports: Vec<PortRule>,
    #[serde(default)]
    cidrs: Vec<String>,
    #[serde(default)]
    allow_ech: bool,
    #[serde(default = "yes")]
    east_west: bool,
    budget: Option<BudgetSpec>,
}

fn yes() -> bool {
    true
}

/// What a policy means, spelled out. Kept on disk with the machine, so that a file that is gone or
/// broken at the next start takes nothing away.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    /// "allow" for a list given with `Arm`.
    pub name: String,
    pub allow: Vec<String>,
    /// Port and protocol number.
    pub ports: BTreeSet<(u16, u8)>,
    pub cidrs: Vec<(Ipv4Addr, u8)>,
    pub flags: u32,
    pub east_west: bool,
    pub limits: Limits,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub tx: u64,
    pub rx: u64,
    /// `quota_action::*`
    pub action: u8,
    pub rate: u64,
    pub burst: u64,
}

impl Limits {
    fn of(spec: &BudgetSpec) -> Result<Self> {
        Ok(Self {
            tx: spec.tx_bytes,
            rx: spec.rx_bytes,
            action: match spec.action.as_str() {
                "none" => quota_action::NONE,
                "drop" => quota_action::DROP_ONLY,
                "egress_none" => quota_action::EGRESS_NONE,
                "pause" => quota_action::PAUSE_VM,
                other => {
                    bail!("invalid quota action {other:?}; expected none|drop|egress_none|pause")
                }
            },
            rate: spec.rate_bytes_per_sec,
            burst: match spec.burst_bytes {
                0 => spec.rate_bytes_per_sec,
                burst => burst,
            },
        })
    }

    /// Whether there is a limit on bytes.
    pub fn bytes(&self) -> bool {
        (self.tx, self.rx) != (0, 0)
    }

    pub fn budget(&self) -> Budget {
        Budget {
            limit_tx: self.tx,
            limit_rx: self.rx,
            action: self.action,
            _p: [0; 7],
        }
    }

    /// As the kernel compares.
    pub fn passed(&self, tx: u64, rx: u64) -> bool {
        (self.tx != 0 && tx > self.tx) || (self.rx != 0 && rx > self.rx)
    }
}

pub fn action_name(action: u8) -> &'static str {
    match action {
        quota_action::DROP_ONLY => "drop",
        quota_action::EGRESS_NONE => "egress_none",
        quota_action::PAUSE_VM => "pause",
        _ => "none",
    }
}

fn ports(rules: &[PortRule]) -> Result<BTreeSet<(u16, u8)>> {
    let each = rules
        .iter()
        .map(|rule| match (rule.port, rule.proto.as_str()) {
            (0, _) => bail!("port 0"),
            (port, "tcp") => Ok((port, 6)),
            (port, "udp") => Ok((port, 17)),
            (_, other) => bail!("invalid protocol {other:?}; expected tcp|udp"),
        });
    each.collect()
}

impl Rules {
    fn of(name: &str, entry: &Entry) -> Result<Self> {
        if let Some(bad) = entry.allow.iter().find(|pattern| !is_pattern(pattern)) {
            bail!("invalid name {bad:?}; expected example.com, *.example.com or *");
        }
        let cidrs = entry.cidrs.iter().map(|text| {
            let cidr = Cidr::parse(text).with_context(|| format!("invalid range {text:?}"))?;
            Ok((cidr.net, cidr.bits))
        });
        let mut allow = entry.allow.clone();
        allow.sort();
        allow.dedup();
        Ok(Self {
            name: name.into(),
            allow,
            ports: ports(&entry.ports)?,
            cidrs: cidrs.collect::<Result<_>>()?,
            flags: match entry.allow_ech {
                true => ENFORCED | tap_flags::ALLOW_ECH,
                false => ENFORCED,
            },
            east_west: entry.east_west,
            limits: entry
                .budget
                .as_ref()
                .map_or(Ok(Limits::default()), Limits::of)?,
        })
    }

    pub fn allows(&self, name: &str) -> bool {
        self.allow.iter().any(|pattern| covers(pattern, name))
    }

    pub fn cidrs(&self) -> Vec<Cidr> {
        let each = self.cidrs.iter();
        each.map(|&(net, bits)| Cidr::new(net, bits)).collect()
    }

    pub fn port_keys(&self, vid: u32) -> BTreeSet<(u32, u16, u8)> {
        self.ports
            .iter()
            .map(|&(port, proto)| (vid, port, proto))
            .collect()
    }
}

pub fn port_key(&(vid, port, proto): &(u32, u16, u8)) -> PortKey {
    PortKey {
        vid,
        port,
        proto,
        _p: 0,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policies {
    default: Option<String>,
    named: BTreeMap<String, Rules>,
}

impl Policies {
    /// All or nothing: one bad entry refuses the whole file.
    pub fn parse(text: &str) -> Result<Self> {
        let text: Text = toml::from_str(text)?;
        let named = text.policy.iter().map(|(name, entry)| {
            let rules = Rules::of(name, entry).with_context(|| format!("policy {name}"))?;
            ensure!(
                rules.ports.len() <= MOST_PORTS,
                "policy {name}: too many ports"
            );
            Ok((name.clone(), rules))
        });
        let named: BTreeMap<_, _> = named.collect::<Result<_>>()?;
        if let Some(default) = &text.default {
            ensure!(
                named.contains_key(default),
                "default: there is no policy {default:?}"
            );
        }
        Ok(Self {
            default: text.default,
            named,
        })
    }

    pub fn default_policy(&self) -> Option<&Rules> {
        self.named.get(self.default.as_ref()?)
    }

    pub fn named(&self, name: &str) -> Option<&Rules> {
        self.named.get(name)
    }

    /// The rules of an `Arm`. Its ports come on top; its budget, if given, takes the policy's place.
    pub fn armed(
        &self,
        policy: &ArmPolicy,
        more: &[PortRule],
        budget: Option<&BudgetSpec>,
    ) -> Result<Rules> {
        let mut rules = match policy {
            ArmPolicy::Named(name) => {
                let known = || self.named.keys().cloned().collect::<Vec<_>>().join(", ");
                self.named(name)
                    .with_context(|| format!("there is no policy {name:?}; known: {}", known()))?
                    .clone()
            }
            ArmPolicy::Allow(allow) => {
                let entry = Entry {
                    allow: allow.clone(),
                    ports: vec![],
                    cidrs: vec![],
                    allow_ech: false,
                    east_west: true,
                    budget: None,
                };
                Rules::of("allow", &entry)?
            }
        };
        rules.ports.extend(ports(more)?);
        ensure!(rules.ports.len() <= MOST_PORTS, "too many ports");
        if let Some(budget) = budget {
            rules.limits = Limits::of(budget)?;
        }
        Ok(rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_above_is_a_valid_file() {
        let example: String = include_str!("policy.rs")
            .lines()
            .skip_while(|line| *line != "//! ```toml")
            .skip(1)
            .take_while(|line| *line != "//! ```")
            .map(|line| format!("{}\n", &line[4..]))
            .collect();
        let policies = Policies::parse(&example).unwrap();
        let web = policies.named("web").unwrap();
        assert_eq!(policies.default_policy(), Some(web));
        assert!(web.allows("a.example.org") && !web.allows("example.net") && web.east_west);
        assert_eq!(web.ports, [(5432, 6)].into());
        assert_eq!(web.flags, 0x1f);
        assert_eq!(web.limits.action, quota_action::EGRESS_NONE);
    }

    #[test]
    fn a_file_with_one_mistake_is_refused_whole() {
        for bad in [
            "default = \"web\"",
            "[policy.a]\nallow = [\"*bad.com\"]",
            "[policy.a]\nalow = []",
            "[policy.a]\nports = [{ port = 1, proto = \"sctp\" }]",
            "[policy.a]\nports = [{ port = 0, proto = \"tcp\" }]",
            "[policy.a]\ncidrs = [\"10.0.0.1/8\"]",
            "[policy.a]\nbudget = { tx_bytes = 1, rx_bytes = 0, action = \"stop\" }",
            "[policy.a]\nbudget = { tx_bytes = 1, rx_bytes = 0, action = \"drop\", rate_bps = 5 }",
            "[policy.a]\nbudget = { tx_bytes = 1, rx_bytes = 0, action = \"drop\", rate_bytes_per_sec = 5, burst = 9 }",
            "[policy.a]\nports = [{ port = 1, proto = \"tcp\", name = \"db\" }]",
        ] {
            assert!(Policies::parse(bad).is_err(), "{bad}");
        }
        let ports = |n| {
            let each: String = (1..=n)
                .map(|p| format!("{{ port = {p}, proto = \"tcp\" }},"))
                .collect();
            Policies::parse(&format!("[policy.a]\nports = [{each}]"))
        };
        assert!(ports(MOST_PORTS).is_ok() && ports(MOST_PORTS + 1).is_err());
        assert_eq!(Policies::parse("").unwrap(), Policies::default());
        let ech = Policies::parse("[policy.a]\nallow_ech = true").unwrap();
        assert_eq!(ech.named("a").unwrap().flags, 0x3f);
    }

    #[test]
    fn arm_adds_ports_and_replaces_the_budget() {
        let file = "[policy.web]\nports = [{ port = 1, proto = \"udp\" }]\nbudget = { tx_bytes = 9, rx_bytes = 0, action = \"drop\" }";
        let policies = Policies::parse(file).unwrap();
        let web = ArmPolicy::Named("web".into());
        let more = [PortRule {
            port: 2,
            proto: "tcp".into(),
        }];
        let budget = BudgetSpec {
            tx_bytes: 5,
            rx_bytes: 0,
            action: "pause".into(),
            rate_bytes_per_sec: 7,
            burst_bytes: 0,
        };
        let kept = policies.armed(&web, &more, None).unwrap();
        assert_eq!(kept.ports, [(1, 17), (2, 6)].into());
        assert_eq!(kept.limits.tx, 9);
        let own = policies.armed(&web, &[], Some(&budget)).unwrap();
        assert_eq!(
            (own.limits.tx, own.limits.rate, own.limits.burst),
            (5, 7, 7)
        );
        let error = policies.armed(&ArmPolicy::Named("x".into()), &[], None);
        assert!(error.unwrap_err().to_string().contains("known: web"));
    }
}
