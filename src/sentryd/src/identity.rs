//! Which machine sits behind a TAP, what holds for it, and what the kernel's maps have to say.
//!
//! [`Machines::step`] is pure: it takes in one input and says which map writes are missing. It does not
//! remember what it asked for but compares what should be with what is written, so a crash between any
//! two writes is repaired by the next step after the start. [`change`] saves, then writes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use sentry_common::ctrl::{ArmPolicy, BudgetSpec, CtrlResponse, PortRule};
use sentry_common::lineage::{
    Answer, Disk, Facts, Life, Order, Record, Region, Tree, Why, resolve,
};
use sentry_common::policy::{Cidr, Own, covers, refuse_address};
use sentry_common::v2::{Budget, Grant, GrantKey, GrantVal, PortKey, Spent, TapMeta, tap_state};
use sentry_common::{SipHashKey, siphash_2_4_lower};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::DaemonState;
use crate::maps_io::SentryBpf;
use crate::policy::{Limits, Policies, Rules, port_key};
use crate::sources::{self, Sources};
use crate::store::Store;

pub const POLICY_LABEL: &str = "sentry.policy";
/// So that a few machines cannot fill SENTRY_GRANTS.
const MOST_GRANTS: usize = 1024;
/// A record outlives the last word of its machine by this: a control node that has just started answers
/// from the state it had before.
const STAYS: u64 = 60 * S;
/// For a machine that no event told of. Its `Created` may be on its way, and an answer is final.
const EVENT_WAITS: u64 = S;
/// The longest a guest may keep an answer, in seconds.
pub const MOST_TTL: u64 = 300;
/// A grant outlives the answer by this, for a connection made at its very end.
const GRACE: u64 = 30;
/// As upstream for names on a network of its own.
const LOCAL_TTL: u32 = 5;
const S: u64 = 1_000_000_000;

/// One net of a machine as Machine/List gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MachineRow {
    pub machine: String,
    pub net: String,
    pub network: String,
    pub address: Option<Ipv4Addr>,
    /// Set for a net of a routed network, whose addresses are not the cluster's own.
    pub scope: Option<u32>,
    /// What machines on `network` call it.
    pub names: Vec<String>,
    /// Running or paused: virtax answers for its names only then.
    pub answers: bool,
    pub labels: HashMap<String, String>,
}

/// A machine as Machine/List gives it, with a net or without.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub machine: String,
    /// Running or paused.
    pub runs: bool,
    /// The Point it was made from. Empty again once it runs.
    pub from: Option<String>,
    /// Its boot disk.
    pub disk: Option<String>,
}

/// A Point as Point/List gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Captured {
    /// The machine that was captured; it may be gone.
    pub of: String,
    /// The Point's copy of its boot disk.
    pub disk: Option<String>,
}

/// All there is; replaces the list before it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct List {
    /// `monotonic_ns` once it was whole.
    pub at: u64,
    /// `None`: Point/List failed, so nobody can be called gone.
    pub points: Option<Vec<Captured>>,
    pub machines: Vec<Listed>,
    pub rows: Vec<MachineRow>,
}

#[cfg(test)]
impl List {
    /// These nets and their machines, and no Points.
    pub fn of(rows: Vec<MachineRow>) -> Self {
        let machine = |row: &MachineRow| Listed {
            machine: row.machine.clone(),
            runs: row.answers,
            from: None,
            disk: Some(format!("dsk_{}", row.machine)),
        };
        Self {
            at: 0,
            points: Some(vec![]),
            machines: rows.iter().map(machine).collect(),
            rows,
        }
    }
}

/// What `virtax_api` reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClusterInput {
    List(List),
    /// A `List` made after it follows.
    Created {
        machine: String,
    },
    Phase {
        machine: String,
        /// Running or paused from now on.
        runs: bool,
    },
    Removed {
        machine: String,
    },
    /// The events begin anew: some may be lost.
    Again,
}

/// The machine's net that an address or a vid stands for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub machine: String,
    pub net: String,
    pub vid: u32,
    /// vid whose budget it spends.
    pub root: u32,
}

/// What was seen of a machine since the events began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Alive {
    life: Life,
    /// Its `Created` came.
    told: bool,
    /// When a list had it first.
    listed: Option<u64>,
}

/// What somebody asked for. An order given to sentryd beats the label, and a label that is gone takes
/// nothing away: virtax drops all of them when one other label is set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Choice {
    #[default]
    None,
    /// The machine was armed before it got this net: shut until somebody says what holds for it.
    Unsaid,
    Label(String),
    Arm {
        policy: ArmPolicy,
        ports: Vec<PortRule>,
        budget: Option<BudgetSpec>,
    },
    Disarm,
}

/// What holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Standing {
    /// It is not known what holds: everything is dropped.
    Unresolved,
    Watch,
    Enforce(Rules),
}

/// One net of a machine: the record that outlives its TAPs, addresses and sentryd.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Net {
    pub owner: Owner,
    pub address: Option<Ipv4Addr>,
    /// The last list did not have it.
    pub gone: bool,
    pub choice: Choice,
    pub standing: Standing,
    pub epoch: u32,
    /// How often its budget was reset; `Spent::reset` follows it.
    pub resets: u32,
    /// Copy of SENTRY_SPENT, for the time after the node restarts.
    pub spent: (u64, u64),
}

/// What is on disk. A field that an older file does not have is empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    /// Whose budget each machine spends.
    pub record: Record,
    pub last_vid: u32,
    /// By vid.
    pub nets: BTreeMap<u32, Net>,
    /// Copy of `Machines::names`, made with that of SENTRY_SPENT.
    pub names: BTreeMap<u64, String>,
}

/// A TAP that exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tap {
    pub name: String,
    pub ip: Ipv4Addr,
}

/// What sentryd wrote into the maps, or found there at its start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kernel {
    pub taps: BTreeMap<u32, TapMeta>,
    /// By vid and destination.
    pub grants: BTreeMap<(u32, u32), GrantVal>,
    pub ports: BTreeSet<(u32, u16, u8)>,
    pub budget: BTreeMap<u32, Budget>,
    /// Bytes per second and burst.
    pub rate: BTreeMap<u32, (u64, u64)>,
    /// `Spent::reset`
    pub spent: BTreeMap<u32, u32>,
    pub counters: BTreeSet<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MapWrite {
    /// Only if there is none: a live one has counted since.
    NewSpent(u32, Spent),
    ResetSpent(u32, Spent),
    Rate(u32, (u64, u64)),
    NewCounters(u32),
    /// Takes `Spent::tripped` back if the new limits are not passed.
    Budget(u32, Budget),
    DropGrant(GrantKey),
    Grant(GrantKey, GrantVal),
    DropPort(PortKey),
    Port(PortKey),
    Tap(u32, TapMeta),
    DropTap(u32),
    /// Everything kept by vid but what it spent.
    Forget(u32),
    ForgetSpent(u32),
}

impl MapWrite {
    /// When a write fails, the later ones for the same vid must not happen. 0 is nobody's.
    pub fn vid(&self) -> u32 {
        match self {
            Self::NewSpent(vid, _)
            | Self::ResetSpent(vid, _)
            | Self::Rate(vid, _)
            | Self::NewCounters(vid)
            | Self::Budget(vid, _)
            | Self::Forget(vid)
            | Self::ForgetSpent(vid) => *vid,
            Self::DropGrant(key) | Self::Grant(key, _) => key.vid,
            Self::DropPort(key) | Self::Port(key) => key.vid,
            Self::Tap(_, meta) => meta.vid,
            Self::DropTap(_) => 0,
        }
    }
}

impl Kernel {
    pub fn did(&mut self, write: &MapWrite) {
        match write {
            MapWrite::NewSpent(vid, spent) | MapWrite::ResetSpent(vid, spent) => {
                self.spent.insert(*vid, spent.reset);
            }
            MapWrite::Rate(vid, rate) => _ = self.rate.insert(*vid, *rate),
            MapWrite::NewCounters(vid) => _ = self.counters.insert(*vid),
            MapWrite::Budget(vid, budget) => _ = self.budget.insert(*vid, *budget),
            MapWrite::DropGrant(key) => _ = self.grants.remove(&(key.vid, key.dst_ip)),
            MapWrite::Grant(key, val) => _ = self.grants.insert((key.vid, key.dst_ip), *val),
            MapWrite::DropPort(key) => _ = self.ports.remove(&(key.vid, key.port, key.proto)),
            MapWrite::Port(key) => _ = self.ports.insert((key.vid, key.port, key.proto)),
            MapWrite::Tap(ifindex, meta) => _ = self.taps.insert(*ifindex, *meta),
            MapWrite::DropTap(ifindex) => _ = self.taps.remove(ifindex),
            MapWrite::Forget(vid) => {
                self.rate.remove(vid);
                self.counters.remove(vid);
                self.budget.remove(vid);
            }
            MapWrite::ForgetSpent(vid) => _ = self.spent.remove(vid),
        }
    }

    /// Every vid some map knows.
    fn vids(&self) -> BTreeSet<u32> {
        let mut vids: BTreeSet<u32> = self.taps.values().map(|meta| meta.vid).collect();
        vids.extend(self.grants.keys().map(|key| key.0));
        vids.extend(self.ports.iter().map(|key| key.0));
        vids.extend(self.budget.keys());
        vids.extend(self.rate.keys());
        vids.extend(self.spent.keys());
        vids.extend(&self.counters);
        vids.remove(&0);
        vids
    }

    fn grants_of(&self, vid: u32) -> impl Iterator<Item = (GrantKey, &GrantVal)> {
        let all = self.grants.range((vid, 0)..=(vid, u32::MAX));
        all.map(|(&(vid, dst_ip), val)| (GrantKey { vid, dst_ip }, val))
    }
}

#[derive(Clone, Debug)]
pub enum Input {
    Cluster(ClusterInput),
    /// What VIRTAX_TAPS holds, and every `virtax-x*` device by its index.
    Taps {
        listed: Vec<(u32, Ipv4Addr)>,
        devices: BTreeMap<u32, String>,
    },
    Policies(Policies),
    Sources(Sources),
    /// Does nothing if [`Machines::ordered`] refuses it.
    Choose(u32, Choice),
    ResetBudget(u32),
    /// SENTRY_SPENT, to keep a copy.
    Spent(BTreeMap<u32, Spent>),
}

/// Other files ask through the methods, so that what is behind them can change.
#[derive(Clone, Debug, Default)]
pub struct Machines {
    pub kept: Kept,
    pub kernel: Kernel,
    pub live: BTreeMap<u32, Tap>,
    /// ifindex -> vid, for every TAP whose machine is known.
    pub bound: BTreeMap<u32, u32>,
    policies: Policies,
    /// The last list, for the names on a network.
    rows: Vec<MachineRow>,
    /// Machines and their boot disks, also of the last list.
    listed: BTreeMap<String, Option<String>>,
    points: Vec<Captured>,
    /// By machine. A list can come before the events that led to it.
    lives: BTreeMap<String, Alive>,
    /// Why a machine has no answer yet, as of the last look at the sources.
    why: BTreeMap<String, Why>,
    /// When a list last named a machine with a record, and when one last named it or a Point of it.
    last: BTreeMap<String, (u64, u64)>,
    /// Machines that no list has named for `STAYS`. Their records can stay longer.
    over: BTreeSet<String>,
    /// `at` of the first list since the start that had Points and named a machine.
    first: Option<u64>,
    /// Addresses that the version before this one had armed. It kept no names, so nobody knows with what.
    held: BTreeSet<Ipv4Addr>,
    /// The addresses of the cluster itself, as they were read last.
    pub own: Option<Ours>,
    key: SipHashKey,
    /// What the hashes in SENTRY_GRANTS stand for.
    names: BTreeMap<u64, String>,
}

/// Upstream's name for the TAP of a net (`worker/bin/src/vmm.rs`, `tap_name`): FNV-1a of
/// `machine/net`, cut to 15 characters. It binds a TAP to its machine even when an address has just
/// changed hands. If upstream changes it, no machine is known any more and all are dropped.
pub fn tap_name(machine: &str, net: &str) -> String {
    let hash = [machine, "/", net]
        .iter()
        .flat_map(|part| part.bytes())
        .fold(0x811c_9dc5_u32, |hash, byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
        });
    format!("virtax-x{:07x}", hash >> 4)
}

pub fn state_name(state: u8) -> &'static str {
    match state {
        tap_state::OBSERVE => "observe",
        tap_state::ENFORCE => "enforce",
        _ => "unresolved",
    }
}

/// [`Own`], kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ours {
    pub gateway: Ipv4Addr,
    pub machines: Cidr,
    pub services: Vec<Ipv4Addr>,
    pub node: Vec<Ipv4Addr>,
}

impl Ours {
    fn refuse(&self, ip: Ipv4Addr, listed: &[Cidr]) -> Option<&'static str> {
        let own = Own {
            gateway: self.gateway,
            machines: self.machines,
            services: &self.services,
            node: &self.node,
        };
        refuse_address(ip, &own, listed)
    }
}

/// What holds for questions about outside names, besides the policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct Outside {
    /// Why none of them may leave, if so.
    pub shut: Option<&'static str>,
    /// The kernel lets everything pass, so no name is refused for the policy.
    pub observing: bool,
}

/// The answer to `GrantFqdn`, with what is to be written for it.
pub struct Granted {
    pub ttl_secs: u32,
    pub accepted: Vec<Ipv4Addr>,
    pub refused: Vec<(Ipv4Addr, String)>,
    pub writes: Vec<MapWrite>,
}

impl Machines {
    /// `kernel` is what the pinned maps hold.
    pub fn new(mut kept: Kept, kernel: Kernel, policies: Policies, key: SipHashKey) -> Self {
        let pinned = kernel.vids();
        // Maps or nets without a record: somebody was armed, but nobody knows who. New vids, and no trust.
        if !pinned.is_empty() || !kept.nets.is_empty() {
            kept.record.install(&BTreeSet::new(), true);
        }
        kept.last_vid = kept.last_vid.max(pinned.last().copied().unwrap_or(0));
        for (vid, net) in &mut kept.nets {
            net.resets = net.resets.max(kernel.spent.get(vid).copied().unwrap_or(0));
        }
        let mut machines = Self {
            names: kept.names.clone(),
            kept,
            kernel,
            policies,
            key,
            ..Self::default()
        };
        machines.settle();
        machines
    }

    pub fn hold(&mut self, armed_before: impl IntoIterator<Item = Ipv4Addr>) {
        self.held.extend(armed_before);
    }

    /// Whose traffic it is. vid 0 is that of the old datapath, which knows an address only.
    pub fn of(&self, vid: u32, ip: Ipv4Addr) -> Option<&Owner> {
        let vid = match vid {
            0 => self.vid_at(ip)?,
            vid => vid,
        };
        Some(&self.kept.nets.get(&vid)?.owner)
    }

    fn vid_at(&self, ip: Ipv4Addr) -> Option<u32> {
        // A TAP that is about to go can still have the address of the next one.
        let mut there = self.live.iter().filter(|(_, tap)| tap.ip == ip);
        there.find_map(|(ifindex, _)| self.bound.get(ifindex).copied())
    }

    /// Everyone who spends the budget of `root`, itself included.
    pub fn members(&self, root: u32) -> Vec<Owner> {
        let nets = self.kept.nets.values();
        let members = nets.filter(|net| root != 0 && net.owner.root == root && !net.gone);
        members.map(|net| net.owner.clone()).collect()
    }

    /// How often the budget of `root` was reset. The kernel can be behind.
    pub fn resets(&self, root: u32) -> u32 {
        self.kept.nets.get(&root).map_or(0, |net| net.resets)
    }

    /// How many machines spend the budget of `root`.
    pub fn sharers(&self, root: u32) -> usize {
        let members = self.members(root).into_iter().map(|owner| owner.machine);
        members.collect::<BTreeSet<_>>().len()
    }

    /// The vid that a request means. Without `net` the machine must have one only. One that is gone has
    /// a name for as long as its forks spend its budget. A net that is unplugged is found if it is asked for,
    /// and counts as one of several while it is armed: it keeps the machine the head of what is made from it.
    pub fn named(&self, machine: &str, net: Option<&str>) -> Result<u32> {
        let nets = self.kept.nets.values();
        let mut there: Vec<&Net> = nets.filter(|n| n.owner.machine == machine).collect();
        if there.iter().any(|n| !n.gone) || self.kept.record.tree(machine).is_none() {
            let armed = |n: &Net| matches!(n.standing, Standing::Enforce(_));
            there.retain(|n| !n.gone || armed(n) || net == Some(&*n.owner.net));
        }
        let list = || {
            there
                .iter()
                .map(|n| match n.gone {
                    true => format!("{} (not there now)", n.owner.net),
                    false => n.owner.net.clone(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        ensure!(!there.is_empty(), "sentryd knows no machine {machine}");
        match net {
            Some(net) => there
                .iter()
                .find(|n| n.owner.net == net)
                .map(|n| n.owner.vid)
                .with_context(|| format!("{machine} has no net {net}; it has {}", list())),
            None if there.len() == 1 => Ok(there[0].owner.vid),
            None => bail!("{machine} has several nets, name one: {}", list()),
        }
    }

    /// The nets that keep a machine the head of what is made from it.
    pub fn still_armed(&self, machine: &str) -> Vec<&str> {
        let nets =
            self.kept.nets.values().filter(|n| {
                n.owner.machine == machine && matches!(n.standing, Standing::Enforce(_))
            });
        let head = self.kept.record.tree(machine) == Some(Tree::Under(machine));
        nets.filter(|_| head).map(|n| &*n.owner.net).collect()
    }

    pub fn policies(&self) -> &Policies {
        &self.policies
    }

    fn net_of(&self, machine: &str, net: &str) -> Option<&Net> {
        let mut nets = self.kept.nets.values();
        nets.find(|n| n.owner.machine == machine && n.owner.net == net)
    }

    fn unanswered(&self, machine: &str) -> Refusal {
        match self.why.get(machine).is_some_and(needs_order) {
            true => Refusal {
                why: format!("nothing tells whose budget {machine} spends: arm it {BYTES} first"),
                soon: false,
            },
            false => Refusal {
                why: format!("it is not known yet whose budget {machine} spends: try again"),
                soon: true,
            },
        }
    }

    /// Whether the order is taken, or its answer says what then holds, only in a moment: nobody has
    /// found out yet whose budget the machine spends.
    pub fn soon(&self, vid: u32, choice: &Choice) -> bool {
        let machine = self.kept.nets.get(&vid).map(|net| &net.owner.machine);
        match self.ordered(vid, choice) {
            Err(refusal) => refusal.soon,
            Ok(Some(_)) => false,
            Ok(None) => machine.is_some_and(|machine| {
                self.kept.record.tree(machine).is_none() && self.unanswered(machine).soon
            }),
        }
    }

    /// The vid whose budget the net spends.
    pub fn payer(&self, machine: &str, net: Option<&str>) -> Result<u32, Refusal> {
        let vid = self.named(machine, net).map_err(|e| Refusal {
            why: format!("{e:#}"),
            soon: false,
        })?;
        if self.kept.record.tree(machine).is_none() {
            return Err(self.unanswered(machine));
        }
        Ok(self.kept.nets.get(&vid).map_or(vid, |net| net.owner.root))
    }

    /// What an order for a net does to whose budget its machine spends. After a refusal nothing of the
    /// order may be kept.
    pub fn ordered(&self, vid: u32, choice: &Choice) -> Result<Option<Answer>, Refusal> {
        let refuse = |why| Refusal { why, soon: false };
        let net = self.kept.nets.get(&vid);
        let net = net.ok_or_else(|| refuse(format!("there is no net {vid}")))?;
        let (machine, name) = (&net.owner.machine, &net.owner.net);
        let order = order(choice);
        // The marks of its disk come with the next look at it.
        let disk = Disk::default();
        let answer = Answer::ordered(machine, order, &disk, &self.kept.record);
        let answer = answer.map_err(|head| match (head, order) {
            (Some(head), Order::Rate) => refuse(format!(
                "{machine} spends the budget of {head}: give the rate to {head}, or arm {machine} {BYTES}"
            )),
            (Some(head), _) => refuse(format!(
                "{machine} spends the budget of {head}: disarm {head}, or arm {machine} {BYTES} first"
            )),
            (None, _) => self.unanswered(machine),
        })?;
        let mut nets = self.kept.nets.values();
        match (self.kept.record.tree(machine), order) {
            (Some(Tree::Under(head)), Order::Policy)
                if answer.is_none() && head != machine && self.net_of(head, name).is_none() =>
            {
                Err(refuse(format!(
                    "{head}, whose budget {machine} spends, has no net {name}: arm {machine} {BYTES}"
                )))
            }
            (_, Order::Disarm) => match nets.find(|other| {
                let owner = &other.owner;
                // Also one that is unplugged now: it may come back, or be in a Point.
                let armed = matches!(other.standing, Standing::Enforce(_));
                owner.machine == *machine && owner.vid != vid && owner.root == vid && armed
            }) {
                Some(Net { owner, .. }) => Err(refuse(format!(
                    "{machine}/{} has no other limit than that of {machine}/{name}: disarm it first, or arm it {BYTES}",
                    owner.net
                ))),
                None => Ok(answer),
            },
            _ => Ok(answer),
        }
    }

    fn choose(&mut self, vid: u32, choice: Choice) {
        let Ok(answer) = self.ordered(vid, &choice) else {
            return;
        };
        let Some(Owner { machine, net, .. }) = self.kept.nets.get(&vid).map(|n| n.owner.clone())
        else {
            return;
        };
        // With rules on another net it stays the head of what is made from it, also once it or that net is
        // removed.
        let stays = order(&choice) == Order::Disarm
            && self.kept.nets.values().any(|other| {
                other.owner.machine == machine
                    && other.owner.vid != vid
                    && matches!(other.standing, Standing::Enforce(_))
            });
        let ends = order(&choice) == Order::Disarm && !stays;
        match order(&choice) {
            Order::Budget => {
                for (other, choice) in self.taken_along(vid, &machine, &choice) {
                    if let Some(net) = self.kept.nets.get_mut(&other) {
                        net.choice = choice;
                        net.owner.root = vid;
                    }
                }
            }
            // The rules of its whole tree end.
            Order::Disarm => {
                let record = &self.kept.record;
                for other in self.kept.nets.values_mut() {
                    let under = record.tree(&other.owner.machine) == Some(Tree::Under(&machine));
                    if !under || other.owner.net != net {
                        continue;
                    }
                    if matches!(other.choice, Choice::Arm { .. }) {
                        other.choice = Choice::None;
                    }
                    // Else a fork that is a head from now on goes on with what it had from this one.
                    if matches!(other.standing, Standing::Enforce(_)) {
                        other.standing = Standing::Watch;
                        other.epoch += 1;
                    }
                }
            }
            _ => {}
        }
        // Also the limit that its policy has in the file.
        let own_limit = order(&choice) == Order::Budget
            || match &choice {
                Choice::Arm {
                    policy,
                    ports,
                    budget,
                } => {
                    let rules = self.policies.armed(policy, ports, budget.as_ref());
                    rules.is_ok_and(|rules| rules.limits.bytes())
                }
                _ => false,
            };
        if let Some(its) = self.kept.nets.get_mut(&vid) {
            if own_limit {
                // What it sent on another budget, or on none, is not spent of this one.
                if its.owner.root != vid {
                    its.resets += 1;
                    its.spent = (0, 0);
                }
                its.owner.root = vid;
            }
            its.choice = choice;
        }
        let record = &mut self.kept.record;
        if let Some(answer) = answer.filter(|_| !stays) {
            record.save(answer);
        }
        // A fork that still has rules of its own, for another net, is a head itself from now on.
        let nets = self.kept.nets.values().filter(|_| ends);
        for Net { owner, choice, .. } in nets {
            if matches!(choice, Choice::Arm { .. })
                && record.tree(&owner.machine) == Some(Tree::Under(&machine))
                && let Ok(Some(answer)) =
                    Answer::ordered(&owner.machine, Order::Policy, &Disk::default(), record)
            {
                record.save(answer);
            }
        }
        // It may be the answer for this one, and for those that wait for one.
        self.why.remove(&machine);
        self.why.retain(|_, why| *why != Why::Awaited);
    }

    /// The other nets of a machine that gets a budget of its own at `vid`, and what holds for them from
    /// then on: the rules and the rate they had. They spend the new budget, or a limit on one would open
    /// the others.
    fn taken_along(&self, vid: u32, machine: &str, choice: &Choice) -> Vec<(u32, Choice)> {
        let head = match self.kept.record.tree(machine) {
            Some(Tree::Under(head)) if head != machine => Some(head),
            None => None,
            // Its nets were its own already.
            _ => return vec![],
        };
        let nets = self.kept.nets.values();
        let others = nets.filter(|n| n.owner.machine == machine && n.owner.vid != vid);
        let with = others.map(|net| {
            let of = head.and_then(|head| self.net_of(head, &net.owner.net));
            let had = net.limits();
            let without_bytes = |policy: &ArmPolicy, ports: &[PortRule]| Choice::Arm {
                policy: policy.clone(),
                ports: ports.to_vec(),
                budget: Some(BudgetSpec {
                    tx_bytes: 0,
                    rx_bytes: 0,
                    action: "none".into(),
                    rate_bytes_per_sec: had.rate,
                    burst_bytes: had.burst,
                }),
            };
            let its = match (&net.choice, of.map(|of| (&of.choice, &of.standing))) {
                // Not known yet under whom: it is shut, and its rate stands in its order or label alone.
                (own @ (Choice::Arm { .. } | Choice::Label(_)), _) if head.is_none() => own.clone(),
                (own @ Choice::Disarm, Some((_, Standing::Watch))) => own.clone(),
                (Choice::Arm { policy, ports, .. }, _)
                | (_, Some((Choice::Arm { policy, ports, .. }, _))) => without_bytes(policy, ports),
                (_, Some((_, Standing::Enforce(rules)))) => {
                    without_bytes(&ArmPolicy::Named(rules.name.clone()), &[])
                }
                (_, Some((of, Standing::Watch))) => of.clone(),
                _ => choice.clone(),
            };
            (net.owner.vid, its)
        });
        with.collect()
    }

    /// Takes in what happened; returns the writes that bring the maps in line, in the order in which
    /// they must happen.
    pub fn step(&mut self, input: Input) -> Vec<MapWrite> {
        match input {
            Input::Cluster(ClusterInput::Created { machine }) => {
                let alive = self.lives.entry(machine).or_default();
                alive.life = alive.life.made();
                alive.told = true;
            }
            Input::Cluster(ClusterInput::Phase { machine, runs }) => {
                let alive = self.lives.entry(machine.clone()).or_default();
                alive.life = alive.life.now(&machine, runs, None);
            }
            Input::Cluster(ClusterInput::Again) => self.lives.clear(),
            Input::Cluster(ClusterInput::Removed { machine }) => {
                self.lives.remove(&machine);
                self.listed.remove(&machine);
                let nets = self.kept.nets.values_mut();
                nets.filter(|net| net.owner.machine == machine)
                    .for_each(|net| net.gone = true);
                self.rows.retain(|row| row.machine != machine);
            }
            Input::Cluster(ClusterInput::List(list)) => self.list(list),
            Input::Taps { listed, devices } => self.taps(&listed, &devices),
            Input::Policies(policies) => self.policies = policies,
            Input::Sources(sources) => self.look(&sources),
            Input::Choose(vid, choice) => self.choose(vid, choice),
            Input::ResetBudget(vid) => {
                if let Some(net) = self.kept.nets.get_mut(&vid) {
                    net.resets += 1;
                    net.spent = (0, 0);
                }
            }
            Input::Spent(spent) => {
                for (vid, net) in &mut self.kept.nets {
                    if let Some(now) = spent.get(vid)
                        && now.reset == net.resets
                    {
                        net.spent = (now.tx, now.rx);
                    }
                }
                self.kept.names.clone_from(&self.names);
            }
        }
        self.settle();
        self.plan()
    }

    fn list(&mut self, list: List) {
        let List {
            at,
            points,
            machines,
            rows,
        } = list;
        // Nets of routed networks are left out: their TAPs are in another map and not guarded.
        let guarded = || rows.iter().filter(|row| row.scope.is_none());
        if let Some(points) = &points {
            let armed =
                guarded().filter(|row| row.address.is_some_and(|ip| self.held.contains(&ip)));
            let armed: BTreeSet<&String> = armed.map(|row| &row.machine).collect();
            let all = machines.iter().map(|its| &its.machine);
            let all = all.chain(points.iter().map(|point| &point.of));
            let free = all.filter(|id| !armed.contains(id)).cloned().collect();
            // Whoever was there before sentry cannot be the fork of an armed machine.
            self.kept.record.install(&free, !self.held.is_empty());
            // Whoever gets one of these addresses later was not armed.
            self.held.clear();
        }
        // No machine is known before that: an armed one would be called free by the first whole list.
        if !self.kept.record.installed() {
            return;
        }
        for its in &machines {
            let alive = self.lives.entry(its.machine.clone()).or_default();
            alive.life = alive.life.now(&its.machine, its.runs, its.from.as_deref());
            alive.listed.get_or_insert(at);
        }
        let listed = machines.into_iter().map(|its| (its.machine, its.disk));
        self.listed = listed.collect();
        // One that was made after the list was taken is not in it. One that was listed before is gone.
        self.lives.retain(|machine, alive| {
            self.listed.contains_key(machine) || alive.told && alive.listed.is_none()
        });
        for net in self.kept.nets.values_mut() {
            net.gone = true;
        }
        for row in guarded() {
            let armed = self.kept.record.tree(&row.machine) == Some(Tree::Under(&row.machine));
            let nets = &mut self.kept.nets;
            let vid = nets
                .values()
                .map(|net| &net.owner)
                .find(|owner| owner.machine == row.machine && owner.net == row.net)
                .map(|owner| owner.vid);
            let vid = vid.unwrap_or_else(|| {
                self.kept.last_vid += 1;
                let vid = self.kept.last_vid;
                let net = Net {
                    owner: Owner {
                        machine: row.machine.clone(),
                        net: row.net.clone(),
                        vid,
                        root: vid,
                    },
                    address: None,
                    gone: false,
                    choice: if armed { Choice::Unsaid } else { Choice::None },
                    standing: Standing::Unresolved,
                    epoch: 1,
                    resets: 0,
                    spent: (0, 0),
                };
                nets.insert(vid, net);
                vid
            });
            let Some(net) = nets.get_mut(&vid) else {
                continue;
            };
            net.gone = false;
            net.address = row.address;
            if let (Choice::None | Choice::Unsaid | Choice::Label(_), Some(name)) =
                (&net.choice, row.labels.get(POLICY_LABEL))
            {
                net.choice = Choice::Label(name.clone());
            }
        }
        self.rows = rows;
        if let Some(points) = points {
            self.points = points;
            self.forget(at);
        }
    }

    /// Every machine that virtax has, as far as sentryd was told.
    fn there(&self) -> BTreeSet<String> {
        let all = self.listed.keys().chain(self.lives.keys());
        all.cloned().collect()
    }

    /// Drops who is gone and whose budget nobody spends.
    fn forget(&mut self, at: u64) {
        let machines = self.there();
        let mut there = machines.clone();
        there.extend(self.points.iter().map(|point| point.of.clone()));
        let nets = self.kept.nets.values().map(|net| &net.owner.machine);
        let known = nets.chain(self.kept.record.machines());
        let known: BTreeSet<String> = known.cloned().collect();
        self.last.retain(|machine, _| known.contains(machine));
        self.over.clear();
        // Of these at most a Point is left.
        let mut removed = BTreeSet::new();
        for machine in known {
            let (itself, any) = self.last.entry(machine.clone()).or_insert((at, at));
            if machines.contains(&machine) {
                *itself = at;
            } else if at >= *itself + STAYS {
                removed.insert(machine.clone());
            }
            if there.contains(&machine) {
                *any = at;
            } else if at < *any + STAYS {
                there.insert(machine);
            } else {
                self.over.insert(machine);
            }
        }
        if !self.listed.is_empty() {
            self.first.get_or_insert(at);
        }
        let sure = !self.listed.is_empty() && self.first.is_some_and(|first| at >= first + STAYS);
        let record = &mut self.kept.record;
        // Removed before it had an answer: its own rules are all that is known of it, and its forks wait.
        for net in self.kept.nets.values() {
            let machine = &net.owner.machine;
            if removed.contains(machine)
                && record.tree(machine).is_none()
                && matches!(standing(net, &self.policies), Standing::Enforce(_))
                && let Ok(Some(answer)) =
                    Answer::ordered(machine, Order::Budget, &Disk::default(), record)
            {
                record.save(answer);
                self.why.retain(|_, why| *why != Why::Awaited);
            }
        }
        record.forget(&there, sure);
        self.kept.nets.retain(|_, net| {
            let machine = &net.owner.machine;
            there.contains(machine) || record.tree(machine).is_some()
        });
    }

    /// Machines without an answer for which one can be looked for at `at`, and whether that is worth it
    /// although the worker says the same as at the last look.
    pub fn waiting(&self, at: u64) -> Vec<(&str, bool)> {
        let all = self.listed.keys();
        let all = all.filter(|machine| {
            let alive = self.lives.get(*machine).copied().unwrap_or_default();
            let wait = if alive.told { 0 } else { EVENT_WAITS };
            let due = alive.listed.is_some_and(|first| at >= first + wait);
            due && self.kept.record.tree(machine).is_none()
        });
        let why = all.map(|machine| (machine, self.why.get(machine)));
        why.map(|(machine, why)| (machine.as_str(), matches!(why, None | Some(Why::NoDisk))))
            .collect()
    }

    /// Finds out whose budget the machines without an answer spend.
    fn look(&mut self, sources: &Sources) {
        let mut there = self.there();
        // Whoever has rules and was removed before it had an answer gets one in `forget`.
        let nets = self.kept.nets.values();
        let armed =
            nets.filter(|net| matches!(standing(net, &self.policies), Standing::Enforce(_)));
        there.extend(armed.map(|net| net.owner.machine.clone()));
        let layers = |disk: Option<&String>| -> Vec<&str> {
            let all = disk.and_then(|disk| sources.disks.as_ref()?.get(disk));
            all.into_iter().flatten().map(String::as_str).collect()
        };
        let tops = |machine: &str| -> Vec<&str> {
            let its = self.points.iter().filter(|point| point.of == machine);
            its.filter_map(|point| layers(point.disk.as_ref()).last().copied())
                .collect()
        };
        let disk_of = |machine: &str| self.listed.get(machine).and_then(Option::as_ref);
        if sources.disks.is_some() {
            let gone = self.points.iter().map(|point| &point.of);
            let all: BTreeSet<&String> = there.iter().chain(gone).collect();
            for machine in all {
                let (layers, points) = (&layers(disk_of(machine)), &tops(machine));
                self.kept.record.look(machine, &Disk { layers, points });
            }
        }
        let mut waiting: Vec<String> = {
            let waiting = self.waiting(sources.at).into_iter();
            waiting.map(|(machine, _)| machine.into()).collect()
        };
        let mut why = BTreeMap::new();
        // An answer can be what the next one waits for.
        loop {
            let before = waiting.len();
            waiting.retain(|machine| {
                let regions = sources.held.as_ref().and_then(|held| held.get(machine));
                let under = regions.into_iter().flatten();
                let under: Vec<Vec<&str>> = under
                    .map(|region| region.under.iter().map(String::as_str).collect())
                    .collect();
                let memory = regions.map(|regions| {
                    let regions = regions.iter().zip(&under);
                    let regions = regions.map(|(region, under)| Region {
                        under,
                        own: &region.own,
                        unsure: region.unsure,
                    });
                    regions.collect::<Vec<_>>()
                });
                let mut nets = self.kept.nets.values();
                let facts = Facts {
                    machine,
                    life: self.lives.get(machine).copied().unwrap_or_default().life,
                    policy: nets.any(|net| {
                        let its = net.owner.machine == *machine;
                        its && matches!(standing(net, &self.policies), Standing::Enforce(_))
                    }),
                    memory: memory.as_deref(),
                    disk: Disk {
                        layers: &layers(disk_of(machine)),
                        points: &tops(machine),
                    },
                    there: &there,
                };
                match resolve(&facts, &self.kept.record) {
                    Ok(answer) => {
                        let record = &mut self.kept.record;
                        record.save(answer);
                        // As in `settle`, but its forks are asked for next.
                        if facts.policy
                            && record.tree(machine) == Some(Tree::Free)
                            && let Ok(Some(answer)) =
                                Answer::ordered(machine, Order::Policy, &facts.disk, record)
                        {
                            record.save(answer);
                        }
                        false
                    }
                    Err(e) => {
                        why.insert(machine.clone(), e);
                        true
                    }
                }
            });
            if waiting.len() == before {
                break;
            }
        }
        why.retain(|machine, _| self.kept.record.tree(machine).is_none());
        self.why = why;
    }

    /// Machines without an answer and why; whether only an order helps.
    pub fn unknown(&self) -> Vec<(&str, &'static str, bool)> {
        if !self.kept.record.installed() {
            return vec![];
        }
        let points = self.points.iter().map(|point| &point.of);
        let all: BTreeSet<&String> = self.listed.keys().chain(points).collect();
        let all = all.into_iter();
        let all = all.filter(|machine| self.kept.record.tree(machine).is_none());
        all.map(|machine| match self.listed.contains_key(machine) {
            true => {
                let why = self.why.get(machine);
                (machine.as_str(), reason(why), why.is_some_and(needs_order))
            }
            false => (
                machine.as_str(),
                "removed, but a Point of it is left; until that is deleted sentryd forgets no machine",
                false,
            ),
        })
        .collect()
    }

    /// Why everything of the net is dropped, if it is.
    pub fn shut(&self, net: &Net) -> Option<String> {
        if net.standing != Standing::Unresolved {
            return None;
        }
        let (machine, name) = (&net.owner.machine, &net.owner.net);
        Some(match (self.kept.record.tree(machine), &net.choice) {
            (None, _) => format!(
                "it is not known whose budget {machine} spends: {}",
                reason(self.why.get(machine))
            ),
            (Some(Tree::Under(head)), _) if head != machine => match self.net_of(head, name) {
                None => format!(
                    "{head}, whose budget {machine} spends, has no net {name}: arm {machine} {BYTES}"
                ),
                Some(_) => format!("it follows {head}/{name}, which is shut"),
            },
            (_, Choice::Label(policy)) => format!("there is no policy {policy:?}"),
            _ => format!(
                "{machine} was armed before it got {name}: arm or disarm it with --net {name}"
            ),
        })
    }

    /// A TAP is gone when its device is. One that is missing in VIRTAX_TAPS alone keeps its entry: the
    /// worker makes that map anew when it restarts. An address found elsewhere counts only for a device
    /// of the same name: the index may be another's by now.
    fn taps(&mut self, listed: &[(u32, Ipv4Addr)], devices: &BTreeMap<u32, String>) {
        let mut live = BTreeMap::new();
        let named = |ifindex: &u32, name: &str| devices.get(ifindex).is_some_and(|is| is == name);
        let before = self.live.iter();
        let before = before.filter(|(ifindex, tap)| named(ifindex, &tap.name));
        let before = before.map(|(&ifindex, tap)| (ifindex, tap.ip));
        let written = self.kernel.taps.iter().filter(|(ifindex, meta)| {
            let owner = self.kept.nets.get(&meta.vid).map(|net| &net.owner);
            owner.is_some_and(|owner| named(ifindex, &tap_name(&owner.machine, &owner.net)))
        });
        let written = written.map(|(&ifindex, meta)| (ifindex, Ipv4Addr::from(meta.vm_ip)));
        // The later ones win.
        for (ifindex, ip) in written.chain(before).chain(listed.iter().copied()) {
            if let Some(name) = devices.get(&ifindex) {
                let name = name.clone();
                live.insert(ifindex, Tap { name, ip });
            }
        }
        self.live = live;
    }

    /// Brings `record`, `standing`, `epoch`, `root` and `bound` in line with the rest.
    fn settle(&mut self) {
        let (policies, listed) = (&self.policies, &self.listed);
        let Kept { record, nets, .. } = &mut self.kept;
        // Whoever is held to a policy is the head of all that is made from it from now on.
        let armed = nets.values().filter(|net| {
            let free = record.tree(&net.owner.machine) == Some(Tree::Free);
            // The default alone does not count for a net that is not there: forks have it by themselves.
            let own = matches!(net.choice, Choice::Arm { .. } | Choice::Label(_));
            let there = !net.gone || own && listed.contains_key(&net.owner.machine);
            free && there && matches!(standing(net, policies), Standing::Enforce(_))
        });
        let armed: BTreeSet<String> = armed.map(|net| net.owner.machine.clone()).collect();
        for machine in armed {
            let answer = Answer::ordered(&machine, Order::Policy, &Disk::default(), record);
            if let Ok(Some(answer)) = answer {
                record.save(answer);
            }
        }
        let mut now: BTreeMap<u32, (Standing, u32)> = BTreeMap::new();
        let mut heads: HashMap<(&str, &str), u32> = HashMap::new();
        let mut members = vec![];
        for (&vid, net) in nets.iter() {
            let (machine, root) = (net.owner.machine.as_str(), net.owner.root);
            let its = match record.tree(machine) {
                None => (Standing::Unresolved, vid),
                Some(Tree::Under(head)) if head != machine => {
                    members.push((head, vid, net));
                    continue;
                }
                // Another of its nets may have the limit, see `taken_along`. One that is only watched
                // spends nobody's.
                Some(tree) => {
                    let its = standing(net, policies);
                    let shares = tree != Tree::Free
                        && its != Standing::Watch
                        && nets.get(&root).is_some_and(|n| n.owner.machine == machine);
                    (its, if shares { root } else { vid })
                }
            };
            heads.insert((machine, net.owner.net.as_str()), vid);
            now.insert(vid, its);
        }
        for (head, vid, net) in members {
            let of = heads.get(&(head, net.owner.net.as_str()));
            let its = match of.and_then(|of| now.get(of)) {
                Some((rules, root)) => (follows(net, rules, policies), *root),
                // Nobody holds this tree to anything any more.
                None if record.tree(head) == Some(Tree::Free) => (Standing::Watch, vid),
                None => (Standing::Unresolved, vid),
            };
            now.insert(vid, its);
        }
        for (vid, (standing, root)) in now {
            if let Some(net) = nets.get_mut(&vid) {
                net.owner.root = root;
                if standing != net.standing {
                    let was = net.standing.limits();
                    let had_none = net.standing != Standing::Unresolved && !was.bytes();
                    // What it sent before anybody limited it is not spent.
                    if root == vid && had_none && standing.limits().bytes() {
                        net.resets += 1;
                        net.spent = (0, 0);
                    }
                    net.standing = standing;
                    net.epoch += 1;
                }
            }
        }
        self.bind();
    }

    fn bind(&mut self) {
        let mut by_name: HashMap<String, Vec<&Net>> = HashMap::new();
        // The TAP of a machine that virtax no longer has is nobody's.
        for net in self.kept.nets.values().filter(|net| !net.gone) {
            let name = tap_name(&net.owner.machine, &net.owner.net);
            by_name.entry(name).or_default().push(net);
        }
        let bound = self.live.iter().filter_map(|(&ifindex, tap)| {
            let nets = by_name.get(&tap.name)?;
            let here = |net: &&&Net| net.address.is_none_or(|address| address == tap.ip);
            let here: Vec<_> = nets.iter().filter(here).collect();
            // Two machines with one name: nobody can tell, so it is nobody's.
            (here.len() == 1).then(|| (ifindex, here[0].owner.vid))
        });
        self.bound = bound.collect();
    }

    fn meta(&self, net: &Net, ip: Ipv4Addr) -> TapMeta {
        let (state, flags, east_west) = match &net.standing {
            Standing::Unresolved => (tap_state::UNRESOLVED, 0, 0),
            Standing::Watch => (tap_state::OBSERVE, 0, 1),
            Standing::Enforce(rules) => (tap_state::ENFORCE, rules.flags, rules.east_west.into()),
        };
        TapMeta {
            vid: net.owner.vid,
            vm_ip: ip.into(),
            flags,
            epoch: net.epoch,
            root: net.owner.root,
            state,
            east_west,
            _p: [0; 10],
        }
    }

    /// The entry of SENTRY_TAPS_V2 that `ifindex` should have.
    pub fn wanted(&self, ifindex: u32) -> Option<TapMeta> {
        let net = self.kept.nets.get(self.bound.get(&ifindex)?)?;
        Some(self.meta(net, self.live.get(&ifindex)?.ip))
    }

    /// The writes that are missing. For each machine the entry of its TAP comes last, so whatever that
    /// entry promises is there before it.
    pub fn plan(&self) -> Vec<MapWrite> {
        let mut out = Vec::new();
        let kernel = &self.kernel;
        for ifindex in kernel.taps.keys() {
            if !self.bound.contains_key(ifindex) {
                out.push(MapWrite::DropTap(*ifindex));
            }
        }
        let mut roots = BTreeSet::new();
        // The kernel gives the memory of a replaced entry to the next one, and a program can still read it.
        // With the watched ones first, that of an armed TAP only ever gets what drops a foreign frame.
        let bound = self.bound.iter();
        let mut bound: Vec<_> = bound
            .filter_map(|(ifindex, vid)| Some((ifindex, vid, self.wanted(*ifindex)?)))
            .collect();
        bound.sort_by_key(|(.., meta)| meta.state != tap_state::OBSERVE);
        for (ifindex, vid, meta) in bound {
            let Some(net) = self.kept.nets.get(vid) else {
                continue;
            };
            let root = self.kept.nets.get(&net.owner.root).unwrap_or(net);
            // One that is shut spends nothing, and its vid may never be used.
            if net.standing != Standing::Unresolved && roots.insert(root.owner.vid) {
                self.plan_budget(root, &mut out);
            }
            let vid = *vid;
            let limits = net.limits();
            if kernel.rate.get(&vid) != Some(&(limits.rate, limits.burst)) {
                out.push(MapWrite::Rate(vid, (limits.rate, limits.burst)));
            }
            if !kernel.counters.contains(&vid) {
                out.push(MapWrite::NewCounters(vid));
            }
            let ports = match &net.standing {
                Standing::Enforce(rules) => rules.port_keys(vid),
                _ => BTreeSet::new(),
            };
            let there = kernel.ports.range((vid, 0, 0)..=(vid, u16::MAX, u8::MAX));
            let there: BTreeSet<_> = there.copied().collect();
            out.extend(
                there
                    .difference(&ports)
                    .map(|key| MapWrite::DropPort(port_key(key))),
            );
            let entry = kernel.taps.get(ifindex);
            // With the epoch already there, this was done before that was written.
            if entry.is_none_or(|entry| (entry.vid, entry.epoch) != (meta.vid, meta.epoch)) {
                self.plan_grants(net, &mut out);
            }
            out.extend(
                ports
                    .difference(&there)
                    .map(|key| MapWrite::Port(port_key(key))),
            );
            if entry != Some(&meta) {
                out.push(MapWrite::Tap(*ifindex, meta));
            }
        }
        // A reset or another limit while the machine is asleep: sentryd acts on what the kernel has.
        for (vid, net) in &self.kept.nets {
            if roots.contains(vid) {
                continue;
            }
            if kernel.spent.get(vid).is_some_and(|r| *r < net.resets) {
                let reset = net.resets;
                let spent = Spent {
                    reset,
                    ..Spent::default()
                };
                out.push(MapWrite::ResetSpent(*vid, spent));
            }
            let budget = net.limits().budget();
            let heads = net.standing != Standing::Unresolved && net.owner.root == *vid;
            if heads && kernel.budget.get(vid).is_some_and(|b| *b != budget) {
                out.push(MapWrite::Budget(*vid, budget));
            }
        }
        self.plan_forgotten(&mut out);
        out
    }

    /// The count first and the limit last: a limit without a count could not be kept.
    fn plan_budget(&self, root: &Net, out: &mut Vec<MapWrite>) {
        let vid = root.owner.vid;
        let spent = |(tx, rx)| Spent {
            tx,
            rx,
            // The kernel reports a breach only when it happens.
            tripped: root.limits().passed(tx, rx).into(),
            reset: root.resets,
        };
        match self.kernel.spent.get(&vid) {
            None => out.push(MapWrite::NewSpent(vid, spent(root.spent))),
            Some(&reset) if reset < root.resets => {
                out.push(MapWrite::ResetSpent(vid, spent((0, 0))));
            }
            Some(_) => {}
        }
        let budget = root.limits().budget();
        if self.kernel.budget.get(&vid) != Some(&budget) {
            out.push(MapWrite::Budget(vid, budget));
        }
    }

    /// Takes away the grants that the rules of now would not give.
    fn plan_grants(&self, net: &Net, out: &mut Vec<MapWrite>) {
        let Standing::Enforce(rules) = &net.standing else {
            let all = self.kernel.grants_of(net.owner.vid);
            out.extend(all.map(|(key, _)| MapWrite::DropGrant(key)));
            return;
        };
        let exact = rules.allow.iter().filter(|pattern| !pattern.contains('*'));
        let exact: BTreeSet<u64> = exact
            .map(|name| siphash_2_4_lower(self.key, name.as_bytes()))
            .collect();
        for (key, val) in self.kernel.grants_of(net.owner.vid) {
            let mut left = *val;
            for slot in left.slot.iter_mut().filter(|slot| slot.hash != 0) {
                // One given in the seconds before sentryd was killed may have no name: it goes, and
                // comes back with the next question.
                let name = self.names.get(&slot.hash);
                if !exact.contains(&slot.hash) && !name.is_some_and(|name| rules.allows(name)) {
                    *slot = Grant::default();
                }
            }
            // A range or an address that was closed.
            let ip = Ipv4Addr::from(key.dst_ip);
            let refused = self.own.as_ref().map(|own| own.refuse(ip, &rules.cidrs()));
            if left == GrantVal::default() || refused != Some(None) {
                out.push(MapWrite::DropGrant(key));
            } else if left != *val {
                out.push(MapWrite::Grant(key, left));
            }
        }
    }

    /// Gone for good, as far as lists can say.
    fn over(&self, net: &Net) -> bool {
        net.gone && self.over.contains(&net.owner.machine)
    }

    fn plan_forgotten(&self, out: &mut Vec<MapWrite>) {
        let mut used: BTreeSet<u32> = self.bound.values().copied().collect();
        // Also while all who spend it are asleep: virtax is told of a breach by what the kernel has. And
        // while an old list may just lack them.
        let there = self.kept.nets.values().filter(|net| !self.over(net));
        used.extend(there.map(|net| net.owner.root));
        for vid in self.kernel.vids().difference(&used) {
            // Not at once: a list of long ago may lack it, and then its connections go on. What it spent
            // stays on its record, for a fork that nobody has looked at yet.
            if self.kept.nets.get(vid).is_some_and(|net| !self.over(net)) {
                continue;
            }
            let grants = self.kernel.grants_of(*vid);
            out.extend(grants.map(|(key, _)| MapWrite::DropGrant(key)));
            let ports = self
                .kernel
                .ports
                .range((*vid, 0, 0)..=(*vid, u16::MAX, u8::MAX));
            out.extend(ports.map(|key| MapWrite::DropPort(port_key(key))));
            let kernel = &self.kernel;
            if kernel.counters.contains(vid)
                || kernel.rate.contains_key(vid)
                || kernel.budget.contains_key(vid)
            {
                out.push(MapWrite::Forget(*vid));
            }
            if kernel.spent.contains_key(vid) {
                out.push(MapWrite::ForgetSpent(*vid));
            }
        }
    }

    /// The machine that asks from `ip`. The gateway has its id from virtax; both must fit.
    fn asker(&self, ip: Ipv4Addr, machine: &str) -> Result<&Net> {
        let vid = self
            .vid_at(ip)
            .with_context(|| format!("no known machine at {ip}"))?;
        let net = self.kept.nets.get(&vid).context("no such machine")?;
        ensure!(
            net.owner.machine == machine,
            "{ip} belongs to {}, not to {machine:?}",
            net.owner.machine
        );
        Ok(net)
    }

    pub fn decide(
        &self,
        ip: Ipv4Addr,
        machine: &str,
        name: &str,
        qtype: u16,
        outside: Result<Outside>,
    ) -> CtrlResponse {
        let answer = |allow, policy: &str, reason: &str, max_ttl| CtrlResponse::Decision {
            allow,
            policy: policy.into(),
            reason: reason.into(),
            max_ttl,
            local: None,
        };
        // Not a refusal: sentry-gw asks again, for sentryd may learn of a new machine in a moment.
        let not_yet = |error: String| CtrlResponse::Error { error };
        let net = match self.asker(ip, machine) {
            Ok(net) => net,
            Err(e) => return not_yet(e.to_string()),
        };
        let (policy, peers) = match &net.standing {
            Standing::Unresolved => {
                return not_yet(format!("nobody said what holds for {machine}"));
            }
            Standing::Watch => ("", true),
            Standing::Enforce(rules) => (&*rules.name, rules.east_west),
        };
        if peers && let Some(addresses) = self.on_its_network(net, name) {
            let addresses = addresses.iter().map(ToString::to_string);
            return CtrlResponse::Decision {
                allow: true,
                policy: policy.into(),
                reason: "on its own network".into(),
                max_ttl: LOCAL_TTL,
                // 1 is A.
                local: Some(if qtype == 1 {
                    addresses.collect()
                } else {
                    vec![]
                }),
            };
        }
        let outside = match outside {
            Ok(outside) => outside,
            Err(e) => return not_yet(format!("{e:#}")),
        };
        // Names and networks are not kept on disk: after a start this may be the name of a neighbour.
        if peers && self.row_of(net).is_none() {
            let bare = !name.strip_suffix('.').unwrap_or(name).contains('.');
            let unsure = match &net.standing {
                Standing::Enforce(rules) => {
                    let mut exact = rules.allow.iter().filter(|pattern| !pattern.contains('*'));
                    bare && !exact.any(|pattern| covers(pattern, name))
                        || !outside.observing && !rules.allows(name)
                }
                _ => bare,
            };
            if unsure {
                return not_yet("no list of machines since the start".into());
            }
        }
        if let Some(why) = outside.shut {
            return answer(false, policy, why, 0);
        }
        match &net.standing {
            Standing::Enforce(rules) if !outside.observing && !rules.allows(name) => {
                answer(false, policy, "not in the policy", 0)
            }
            Standing::Enforce(rules) if rules.allows(name) => {
                answer(true, policy, "in the policy", MOST_TTL as u32)
            }
            _ => answer(true, policy, "only watched", MOST_TTL as u32),
        }
    }

    fn row_of(&self, net: &Net) -> Option<&MachineRow> {
        let mut rows = self.rows.iter();
        rows.find(|row| row.machine == net.owner.machine && row.net == net.owner.net)
    }

    fn on_its_network(&self, net: &Net, name: &str) -> Option<BTreeSet<Ipv4Addr>> {
        let network = &self.row_of(net)?.network;
        let name = name.strip_suffix('.').unwrap_or(name);
        let same = |given: &String| given.trim_end_matches('.').eq_ignore_ascii_case(name);
        let rows = self
            .rows
            .iter()
            .filter(|row| row.network == *network && row.answers && row.names.iter().any(same));
        let addresses: BTreeSet<Ipv4Addr> = rows.filter_map(|row| row.address).collect();
        (!addresses.is_empty()).then_some(addresses)
    }

    /// `now` is `CLOCK_MONOTONIC`; `outside` as in [`Self::decide`].
    #[allow(clippy::too_many_arguments)]
    pub fn grant(
        &mut self,
        ip: Ipv4Addr,
        machine: &str,
        name: &str,
        ips: &[Ipv4Addr],
        ttl: u64,
        now: u64,
        outside: Result<Outside>,
    ) -> Result<Granted> {
        let net = self.asker(ip, machine)?;
        let outside = outside?;
        if let Some(why) = outside.shut {
            bail!("{machine}: {why}");
        }
        let mut granted = Granted {
            ttl_secs: ttl.min(MOST_TTL) as u32,
            accepted: vec![],
            refused: vec![],
            writes: vec![],
        };
        let rules = match &net.standing {
            Standing::Unresolved => bail!("nobody said what holds for {machine}"),
            Standing::Watch => {
                granted.accepted = ips.to_vec();
                return Ok(granted);
            }
            Standing::Enforce(rules) => rules,
        };
        ensure!(
            rules.allows(name) || outside.observing,
            "{name:?} is not in the policy {}",
            rules.name
        );
        let own = self.own.as_ref();
        let own = own.context("the addresses of the cluster are not known")?;
        if !rules.allows(name) {
            // The guest gets its answer, and no grant that would outlive the watching.
            let public = |to: &&Ipv4Addr| own.refuse(**to, &rules.cidrs()).is_none();
            granted.accepted = ips.iter().filter(public).copied().collect();
            return Ok(granted);
        }
        let vid = net.owner.vid;
        let hash = siphash_2_4_lower(self.key, name.as_bytes());
        let expires_ns = now + (ttl.min(MOST_TTL) + GRACE) * S;
        let listed = rules.cidrs();
        let mut there: BTreeMap<u32, GrantVal> = {
            let all = self.kernel.grants_of(vid);
            all.map(|(key, val)| (key.dst_ip, *val)).collect()
        };
        let asked: BTreeSet<u32> = ips.iter().copied().map(u32::from).collect();
        for &to in ips {
            if let Some(why) = own.refuse(to, &listed) {
                granted.refused.push((to, why.into()));
                continue;
            }
            let dst_ip = u32::from(to);
            if !there.contains_key(&dst_ip) && there.len() >= MOST_GRANTS {
                // Never one of this answer: the guest is told of all that were accepted.
                let others = there.iter().filter(|(ip, _)| !asked.contains(*ip));
                let first = others.min_by_key(|(_, val)| ends(val)).map(|(ip, _)| *ip);
                let Some(first) = first else {
                    let why = "the list of granted addresses is full";
                    granted.refused.push((to, why.into()));
                    continue;
                };
                there.remove(&first);
                let key = GrantKey { vid, dst_ip: first };
                granted.writes.push(MapWrite::DropGrant(key));
            }
            let val = there.entry(dst_ip).or_default();
            let same = val.slot.iter().position(|slot| slot.hash == hash);
            // An empty slot ends at 0, so it is taken first.
            let first = (0..val.slot.len()).min_by_key(|&i| val.slot[i].expires_ns);
            let slot = &mut val.slot[same.or(first).unwrap_or(0)];
            let expires_ns = match same {
                Some(_) => slot.expires_ns.max(expires_ns),
                None => expires_ns,
            };
            *slot = Grant { hash, expires_ns };
            granted
                .writes
                .push(MapWrite::Grant(GrantKey { vid, dst_ip }, *val));
            granted.accepted.push(to);
        }
        self.names.insert(hash, name.into());
        Ok(granted)
    }

    /// Grants that were over at `before`, when somebody began to look for the `flows` there are (vid and peer).
    /// While a connection lives its grant stays: after a policy change the kernel asks for it again.
    pub fn stale(&mut self, before: u64, flows: &HashSet<(u32, u32)>) -> Vec<MapWrite> {
        let used = self.kernel.grants.values().flat_map(|val| val.slot);
        let used: BTreeSet<u64> = used.map(|slot| slot.hash).collect();
        self.names.retain(|hash, _| used.contains(hash));
        let all = self.kernel.grants.iter();
        let over = all.filter(|(key, val)| ends(val) < before && !flows.contains(key));
        over.map(|(&(vid, dst_ip), _)| MapWrite::DropGrant(GrantKey { vid, dst_ip }))
            .collect()
    }

    /// Whether its policy is no longer in policies.toml; what it said last still holds.
    pub fn policy_gone(&self, net: &Net) -> bool {
        let head = match (self.kept.record.tree(&net.owner.machine), &net.choice) {
            (_, Choice::Arm { .. }) => None,
            (Some(Tree::Under(head)), _) => self.net_of(head, &net.owner.net),
            _ => None,
        };
        let given = matches!(
            &head.unwrap_or(net).choice,
            Choice::Arm {
                policy: ArmPolicy::Allow(_),
                ..
            }
        );
        let name = net.policy();
        !given && name.is_some_and(|name| self.policies.named(name).is_none())
    }

    /// Nets that virtax has, that are held to something and that have no TAP now.
    pub fn away(&self) -> Vec<&Net> {
        let bound: BTreeSet<&u32> = self.bound.values().collect();
        let nets = self.kept.nets.iter().filter(|(vid, net)| {
            !net.gone && net.standing != Standing::Watch && !bound.contains(vid)
        });
        nets.map(|(_, net)| net).collect()
    }

    /// vids whose flows may stay, as in [`Self::plan_forgotten`].
    pub fn present(&self) -> BTreeSet<u32> {
        let nets = self.kept.nets.iter().filter(|(_, net)| !self.over(net));
        nets.map(|(vid, _)| *vid).collect()
    }

    /// Budgets that need counting: they have a limit.
    pub fn limited(&self) -> Vec<u32> {
        let nets = self
            .kept
            .nets
            .values()
            .filter(|net| net.owner.root == net.owner.vid && net.limits().bytes());
        nets.map(|net| net.owner.vid).collect()
    }
}

impl Standing {
    fn limits(&self) -> Limits {
        match self {
            Self::Enforce(rules) => rules.limits,
            _ => Limits::default(),
        }
    }
}

impl Net {
    pub fn limits(&self) -> Limits {
        self.standing.limits()
    }

    pub fn policy(&self) -> Option<&str> {
        match &self.standing {
            Standing::Enforce(rules) => Some(&rules.name),
            _ => None,
        }
    }
}

fn ends(val: &GrantVal) -> u64 {
    val.slot
        .iter()
        .map(|slot| slot.expires_ns)
        .max()
        .unwrap_or(0)
}

const BYTES: &str = "with --max-tx-bytes or --max-rx-bytes";

/// Why an order is refused.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub why: String,
    /// The same order may be taken in a moment.
    pub soon: bool,
}

fn order(choice: &Choice) -> Order {
    match choice {
        Choice::Disarm => Order::Disarm,
        Choice::Arm {
            budget: Some(budget),
            ..
        } if budget.tx_bytes != 0 || budget.rx_bytes != 0 => Order::Budget,
        Choice::Arm {
            budget: Some(budget),
            ..
        } if budget.rate_bytes_per_sec != 0 => Order::Rate,
        _ => Order::Policy,
    }
}

/// Whether waiting does not help.
fn needs_order(why: &Why) -> bool {
    matches!(why, Why::Hidden | Why::Layer | Why::Conflict)
}

fn reason(why: Option<&Why>) -> &'static str {
    match why {
        None | Some(Why::OnRecord) => "not looked at yet",
        Some(Why::NoMemory) => "it sleeps, or its memory layers cannot be read",
        Some(Why::NoDisk) => "the layers of its boot disk cannot be read",
        Some(Why::Awaited) => "a machine it was made from is not known either",
        Some(Why::Layer) => "its memory layers have names of a new kind; arm it with a byte limit",
        Some(Why::Conflict) => "its memory names two origins; arm it with a byte limit",
        Some(Why::Hidden) => "nothing tells where it comes from; arm it with a byte limit",
    }
}

/// What holds for a net of a machine that spends the budget of another, whose own net of that name has
/// `head`. An order of the operator changes the rules, never the limits.
fn follows(net: &Net, head: &Standing, policies: &Policies) -> Standing {
    match (&net.choice, standing(net, policies)) {
        (Choice::Arm { .. }, Standing::Enforce(rules)) => Standing::Enforce(Rules {
            limits: match head {
                Standing::Enforce(head) => head.limits,
                _ => Limits::default(),
            },
            ..rules
        }),
        (Choice::Arm { .. }, other) => other,
        _ => head.clone(),
    }
}

/// What a net's own order, its label or the default says.
fn standing(net: &Net, policies: &Policies) -> Standing {
    // A policy that the file no longer has stays as it was last, the default one too.
    let or_as_it_was = |rules: Option<Rules>| match (rules, &net.standing) {
        (Some(rules), _) => Standing::Enforce(rules),
        (None, Standing::Enforce(rules)) => Standing::Enforce(rules.clone()),
        (None, _) => Standing::Unresolved,
    };
    match &net.choice {
        Choice::Arm {
            policy,
            ports,
            budget,
        } => or_as_it_was(policies.armed(policy, ports, budget.as_ref()).ok()),
        Choice::Disarm => Standing::Watch,
        Choice::Label(name) => or_as_it_was(policies.named(name).cloned()),
        Choice::Unsaid => or_as_it_was(policies.default_policy().cloned()),
        Choice::None => match or_as_it_was(policies.default_policy().cloned()) {
            Standing::Unresolved => Standing::Watch,
            standing => standing,
        },
    }
}

/// One input: into memory, onto the disk, into the maps. What cannot be saved does not hold. A write that
/// fails stops the later ones for its vid alone; the next step tries them again. Returns those by vid.
pub fn change(
    machines: &mut Machines,
    bpf: &mut SentryBpf,
    store: &mut Store,
    input: Input,
) -> Result<BTreeMap<u32, anyhow::Error>> {
    if matches!(input, Input::Policies(_) | Input::Choose(..)) {
        let own = bpf.own().context("nothing was changed")?;
        machines.own = Some(own);
    }
    take_in(machines, store, input, |write| bpf.write(write))
}

fn take_in(
    machines: &mut Machines,
    store: &mut Store,
    input: Input,
    put: impl FnMut(&MapWrite) -> Result<()>,
) -> Result<BTreeMap<u32, anyhow::Error>> {
    // All but `kernel`, which only a write changes.
    let kernel = std::mem::take(&mut machines.kernel);
    let before = machines.clone();
    machines.kernel = kernel;
    let writes = machines.step(input);
    if machines.kept != *store.kept()
        && let Err(e) = store.keep(&machines.kept)
    {
        let kernel = std::mem::take(&mut machines.kernel);
        *machines = Machines { kernel, ..before };
        return Err(e.context("nothing was changed: it cannot be saved"));
    }
    Ok(carry_out(&mut machines.kernel, writes, put))
}

fn carry_out(
    kernel: &mut Kernel,
    writes: Vec<MapWrite>,
    mut put: impl FnMut(&MapWrite) -> Result<()>,
) -> BTreeMap<u32, anyhow::Error> {
    let mut failed = BTreeMap::new();
    for write in writes {
        let mut needs = vec![write.vid()];
        // A fork spends the budget of its root: without that one it may not start either.
        if let MapWrite::Tap(_, meta) = &write {
            needs.push(meta.root);
        }
        if needs
            .iter()
            .any(|vid| *vid != 0 && failed.contains_key(vid))
        {
            continue;
        }
        match put(&write) {
            Ok(()) => kernel.did(&write),
            Err(e) => _ = failed.insert(write.vid(), e.context(format!("{write:?}"))),
        }
    }
    failed
}

/// [`change`] on the running daemon.
pub async fn apply(state: &DaemonState, input: Input) -> Result<BTreeMap<u32, anyhow::Error>> {
    let mut machines = state.machines.write().await;
    let mut bpf = state.bpf.lock().await;
    let mut store = state.store.lock().await;
    change(&mut machines, &mut bpf, &mut store, input)
}

/// For those who can only try again later.
pub fn report(done: Result<BTreeMap<u32, anyhow::Error>>) {
    match done {
        Ok(failed) => {
            for (vid, error) in failed {
                warn!(vid, error = %format!("{error:#}"), "a map could not be written; trying again");
            }
        }
        Err(e) => warn!(error = %format!("{e:#}"), "could not bring the machines in line"),
    }
}

/// Takes in what the cluster reports. Without a control API nothing ever comes.
pub fn spawn(state: &Arc<DaemonState>, mut inputs: mpsc::Receiver<ClusterInput>) {
    let state = state.clone();
    tokio::spawn(async move {
        while let Some(input) = inputs.recv().await {
            let created = matches!(input, ClusterInput::Created { .. });
            if let ClusterInput::Created { machine } = &input {
                info!(machine, "created");
            }
            // It does not come again by itself, so it is tried until it is saved.
            loop {
                let done = apply(&state, Input::Cluster(input.clone())).await;
                let saved = done.is_ok();
                report(done);
                if saved {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            if created {
                sources::wake();
            }
            if let ClusterInput::Removed { machine } = &input
                && let Err(e) = state.store.lock().await.forget_machine(machine)
            {
                warn!(machine, error = %format!("{e:#}"), "its old egress stays on disk");
            }
        }
    });
}

#[cfg(test)]
#[path = "identity_check.rs"]
mod check;
