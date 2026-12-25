//! Every order of events, crashes and lost messages for two machines that have one address after the
//! other, over the shipped [`Machines::step`]. The logic of the version before, which kept everything by
//! address, runs through the same search and has to fail it.
//!
//! What is searched: `a` and `b` on one address, `b` made after `a` was removed; TAPs that come and go;
//! lists that arrive late or never; events lost or late; upstream's TAP map empty for a while; sentryd
//! killed before the disk write and after every single map write. [`Left`] bounds how often.
//!
//! [`Family`] is the same for one machine, its fork and the fork of that one, which spend one budget.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt::Debug;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::Ipv4Addr;

use sentry_common::ctrl::{ArmPolicy, BudgetSpec, CtrlResponse, PortRule};
use sentry_common::v2::{Spent, tap_state};
use sentry_common::{SipHashKey, quota_action};

use super::*;
use crate::enforce;
use crate::sources::Region;
use crate::store::PendingAction;

const IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 2);
/// Where the allowed name leads.
const SITE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const LIMIT: u64 = 1;
const KEY: SipHashKey = SipHashKey { k0: 7, k1: 9 };

fn own(node: &[Ipv4Addr]) -> Option<Ours> {
    Some(Ours {
        gateway: Ipv4Addr::new(10, 64, 0, 1),
        machines: Cidr::new(Ipv4Addr::new(10, 64, 0, 0), 16),
        services: vec![],
        node: node.to_vec(),
    })
}

type Machine = &'static str;

/// What enforce.rs has virtax do for these counts, whether or not anybody read the event.
fn owed(m: &Machines, kernel: &Kernel, spent: &BTreeMap<u32, Spent>) -> Vec<PendingAction> {
    let watched = enforce::watched(
        kernel.budget.clone(),
        |root| spent.get(&root).copied(),
        false,
    );
    enforce::wanted(&watched, true, |root| m.members(root)).actions
}

/// What the kernel does with a frame to SITE from one TAP.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Dropped,
    /// Passes unseen: nothing holds for the machine.
    Watched,
    Enforced {
        granted: bool,
        /// What the kernel has counted, if it counts, and the limit.
        budget: Option<(Option<u64>, u64)>,
    },
}

/// One way to run sentryd. A step gives what goes to disk first and then the writes, one by one.
trait Logic: Clone + Debug + Sized {
    /// Whether a step without news writes nothing.
    const RESTS: bool;
    type Disk: Clone + Debug + Default;
    type Maps: Clone + Debug + Default;
    type Write: Clone + Debug;
    fn start(disk: &Self::Disk, maps: &Self::Maps, taps: &Taps) -> Self;
    fn cluster(&mut self, input: ClusterInput) -> Vec<Self::Write>;
    fn look(&mut self, taps: &Taps) -> Vec<Self::Write>;
    fn read(&mut self, sources: Sources) -> Vec<Self::Write>;
    /// `None`: refused.
    fn arm(&mut self, machine: Machine) -> Option<Vec<Self::Write>>;
    fn ask(&mut self, machine: Machine) -> Vec<Self::Write>;
    /// Reads the events of the kernel; whom virtax is told to shut.
    fn drain(&mut self, maps: &mut Self::Maps) -> BTreeSet<String>;
    fn disk(&self) -> Self::Disk;
    fn write(maps: &mut Self::Maps, write: &Self::Write);
    fn wrote(&mut self, write: &Self::Write);
    fn verdict(maps: &Self::Maps, ifindex: u32) -> Verdict;
    /// Counts one frame.
    fn spend(maps: &mut Self::Maps, ifindex: u32);
}

/// Devices that exist, and whether upstream's map has them.
#[derive(Clone, Debug, Default)]
struct Taps {
    there: BTreeMap<u32, Machine>,
    map_empty: bool,
}

impl Taps {
    fn listed(&self) -> Vec<(u32, Ipv4Addr)> {
        match self.map_empty {
            true => vec![],
            false => self.there.keys().map(|&ifindex| (ifindex, IP)).collect(),
        }
    }
    fn devices(&self) -> BTreeMap<u32, String> {
        let named = self
            .there
            .iter()
            .map(|(&i, machine)| (i, tap_name(machine, "eth0")));
        named.collect()
    }
}

fn row(machine: &str, answers: bool) -> MachineRow {
    MachineRow {
        machine: machine.into(),
        net: "eth0".into(),
        network: "net".into(),
        address: Some(IP),
        answers,
        ..MachineRow::default()
    }
}

/// Every machine with the layers that its memory stands on, `<maker>.<time>`, lowest first. Its disk is
/// a copy of its parent's.
fn sources(at: u64, all: &[(&str, &[&str])]) -> Sources {
    let region = |id: &str, under: &[&str]| Region {
        under: under.iter().map(ToString::to_string).collect(),
        own: format!("{id}.9"),
        unsure: false,
    };
    let layers = |id: &str, under: &[&str]| {
        let made = under.iter().filter_map(|layer| layer.split('.').next());
        let made = made.chain([id]).map(|id| format!("lyr_{id}"));
        ["image".to_string()].into_iter().chain(made).collect()
    };
    let held = all
        .iter()
        .map(|(id, under)| (id.to_string(), vec![region(id, under)]));
    let disks = all
        .iter()
        .map(|(id, under)| (format!("dsk_{id}"), layers(id, under)));
    Sources {
        at,
        held: Some(held.collect()),
        disks: Some(disks.collect()),
    }
}

fn arm() -> Choice {
    Choice::Arm {
        policy: ArmPolicy::Allow(vec!["example.com".into()]),
        ports: vec![],
        budget: Some(BudgetSpec {
            tx_bytes: LIMIT,
            rx_bytes: 0,
            action: "egress_none".into(),
            rate_bytes_per_sec: 0,
            burst_bytes: 0,
        }),
    }
}

// ---- the shipped logic

#[derive(Clone, Debug, Default)]
struct Maps {
    kernel: Kernel,
    tx: BTreeMap<u32, u64>,
    tripped: BTreeSet<u32>,
}

impl Logic for Machines {
    const RESTS: bool = true;
    type Disk = Kept;
    type Maps = Maps;
    type Write = MapWrite;

    fn start(disk: &Kept, maps: &Maps, _: &Taps) -> Self {
        started(disk.clone(), maps.kernel.clone(), Policies::default())
    }
    fn cluster(&mut self, input: ClusterInput) -> Vec<MapWrite> {
        self.step(Input::Cluster(input))
    }
    fn look(&mut self, taps: &Taps) -> Vec<MapWrite> {
        self.step(Input::Taps {
            listed: taps.listed(),
            devices: taps.devices(),
        })
    }
    fn read(&mut self, sources: Sources) -> Vec<MapWrite> {
        let writes = self.step(Input::Sources(sources));
        // Only words for the operator; without them the search has fewer states.
        self.why.clear();
        writes
    }
    fn arm(&mut self, machine: Machine) -> Option<Vec<MapWrite>> {
        let vid = self.named(machine, None).ok()?;
        Some(self.step(Input::Choose(vid, arm())))
    }
    fn ask(&mut self, machine: Machine) -> Vec<MapWrite> {
        let granted = self.grant(IP, machine, "example.com", &[SITE], 60, 0, outside(None));
        granted.map_or(vec![], |granted| granted.writes)
    }
    fn drain(&mut self, maps: &mut Maps) -> BTreeSet<String> {
        let spent = maps.kernel.budget.keys().filter_map(|&vid| {
            let spent = Spent {
                tx: *maps.tx.get(&vid)?,
                rx: 0,
                tripped: maps.tripped.contains(&vid).into(),
                reset: 0,
            };
            Some((vid, spent))
        });
        owed(self, &maps.kernel, &spent.collect())
            .into_iter()
            .map(|action| action.machine)
            .collect()
    }
    fn disk(&self) -> Kept {
        self.kept.clone()
    }
    fn write(maps: &mut Maps, write: &MapWrite) {
        match write {
            MapWrite::NewSpent(vid, spent) => _ = maps.tx.entry(*vid).or_insert(spent.tx),
            MapWrite::ResetSpent(vid, _) => _ = maps.tx.insert(*vid, 0),
            MapWrite::ForgetSpent(vid) => _ = maps.tx.remove(vid),
            _ => {}
        }
        maps.kernel.did(write);
    }
    fn wrote(&mut self, write: &MapWrite) {
        self.kernel.did(write);
    }
    fn verdict(maps: &Maps, ifindex: u32) -> Verdict {
        let Some(meta) = maps.kernel.taps.get(&ifindex) else {
            return Verdict::Dropped;
        };
        match meta.state {
            tap_state::OBSERVE => Verdict::Watched,
            tap_state::ENFORCE => Verdict::Enforced {
                granted: maps.kernel.grants.contains_key(&(meta.vid, SITE.into())),
                budget: maps
                    .kernel
                    .budget
                    .get(&meta.root)
                    .map(|budget| (maps.tx.get(&meta.root).copied(), budget.limit_tx)),
            },
            _ => Verdict::Dropped,
        }
    }
    fn spend(maps: &mut Maps, ifindex: u32) {
        let root = maps.kernel.taps[&ifindex].root;
        let tx = maps.tx.entry(root).or_default();
        *tx += 1;
        if *tx > LIMIT {
            maps.tripped.insert(root);
        }
    }
}

// ---- the logic of the version before (commit 75b4a00: sweep.rs, policy.rs, maps_io.rs, store.rs)

#[derive(Clone, Debug, Default)]
struct Old {
    attached: BTreeSet<u32>,
    /// By address, as everything below.
    vm_policy: BTreeSet<Ipv4Addr>,
    by_ip: BTreeMap<Ipv4Addr, String>,
}

#[derive(Clone, Debug, Default)]
struct OldMaps {
    /// Address and whether a policy is on.
    taps: BTreeMap<u32, (Ipv4Addr, bool)>,
    grants: BTreeSet<Ipv4Addr>,
    quotas: BTreeSet<Ipv4Addr>,
    rate: BTreeMap<Ipv4Addr, u64>,
    ring: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug)]
enum OldWrite {
    Tap(u32, Ipv4Addr, bool),
    DropTap(u32),
    Grant(Ipv4Addr),
    Quota(Ipv4Addr),
    Rate(Ipv4Addr),
    /// `reset_vm_epoch`, which the fork command asked for.
    DropGrants(Ipv4Addr),
}

impl Logic for Old {
    const RESTS: bool = false;
    type Disk = ();
    type Maps = OldMaps;
    type Write = OldWrite;

    fn start(_: &(), maps: &OldMaps, taps: &Taps) -> Self {
        // `restorable_policy`
        let live = taps.listed();
        let armed = maps
            .taps
            .iter()
            .filter(|(i, (ip, armed))| *armed && live.contains(&(**i, *ip)));
        Self {
            vm_policy: armed.map(|(_, (ip, _))| *ip).collect(),
            ..Self::default()
        }
    }
    fn cluster(&mut self, input: ClusterInput) -> Vec<OldWrite> {
        match input {
            ClusterInput::List(list) => {
                let by_ip = list
                    .rows
                    .into_iter()
                    .filter_map(|row| Some((row.address?, row.machine)));
                self.by_ip = by_ip.collect();
                vec![]
            }
            // `b` is a fork, and the fork command asked for a reset.
            ClusterInput::Created { machine } if machine == "mch_b" => {
                vec![OldWrite::Rate(IP), OldWrite::DropGrants(IP)]
            }
            _ => vec![],
        }
    }
    fn look(&mut self, taps: &Taps) -> Vec<OldWrite> {
        let live: BTreeMap<_, _> = taps.listed().into_iter().collect();
        let gone = self.attached.iter().filter(|i| !live.contains_key(i));
        let mut out: Vec<_> = gone.map(|i| OldWrite::DropTap(*i)).collect();
        self.attached = live.keys().copied().collect();
        let entry =
            |(i, ip): (&u32, &Ipv4Addr)| OldWrite::Tap(*i, *ip, self.vm_policy.contains(ip));
        out.extend(live.iter().map(entry));
        out
    }
    fn read(&mut self, _: Sources) -> Vec<OldWrite> {
        vec![]
    }
    fn arm(&mut self, _: Machine) -> Option<Vec<OldWrite>> {
        self.vm_policy.insert(IP);
        let taps = self.attached.iter().map(|i| OldWrite::Tap(*i, IP, true));
        Some(
            taps.chain([OldWrite::Quota(IP), OldWrite::Rate(IP)])
                .collect(),
        )
    }
    fn ask(&mut self, _: Machine) -> Vec<OldWrite> {
        vec![OldWrite::Grant(IP)]
    }
    fn drain(&mut self, maps: &mut OldMaps) -> BTreeSet<String> {
        let events = std::mem::take(&mut maps.ring);
        events
            .iter()
            .filter_map(|ip| self.by_ip.get(ip).cloned())
            .collect()
    }
    fn disk(&self) {}
    fn write(maps: &mut OldMaps, write: &OldWrite) {
        match write {
            OldWrite::Tap(i, ip, armed) => _ = maps.taps.insert(*i, (*ip, *armed)),
            OldWrite::DropTap(i) => _ = maps.taps.remove(i),
            OldWrite::Grant(ip) => _ = maps.grants.insert(*ip),
            OldWrite::Quota(ip) => _ = maps.quotas.insert(*ip),
            OldWrite::Rate(ip) => _ = maps.rate.insert(*ip, 0),
            OldWrite::DropGrants(ip) => _ = maps.grants.remove(ip),
        }
    }
    fn wrote(&mut self, _: &OldWrite) {}
    fn verdict(maps: &OldMaps, ifindex: u32) -> Verdict {
        match maps.taps.get(&ifindex) {
            Some((ip, true)) => Verdict::Enforced {
                granted: maps.grants.contains(ip),
                budget: maps
                    .quotas
                    .contains(ip)
                    .then(|| (maps.rate.get(ip).copied(), LIMIT)),
            },
            _ => Verdict::Watched,
        }
    }
    fn spend(maps: &mut OldMaps, ifindex: u32) {
        let ip = maps.taps[&ifindex].0;
        let spent = maps.rate.entry(ip).or_default();
        *spent += 1;
        if *spent == LIMIT + 1 {
            maps.ring.push(ip);
        }
    }
}

// ---- the search

/// How often each of these may still happen.
#[derive(Clone, Copy, Debug)]
struct Left {
    taps: u8,
    lists: u8,
    kills: u8,
    /// Times that upstream's map is empty.
    empty: u8,
    sent: u8,
    machines: u8,
}

#[derive(Clone, Debug)]
struct World<L: Logic> {
    left: Left,
    exists: Option<Machine>,
    taps: Taps,
    last_ifindex: u32,
    /// A list that virtax gave out and sentryd has not read yet.
    list: Option<List>,
    events: Vec<ClusterInput>,
    daemon: Option<L>,
    disk: L::Disk,
    maps: L::Maps,
    /// Machines for which sentryd answered that they are armed.
    armed: BTreeSet<Machine>,
    /// Machines that asked for the name and were given it.
    asked: BTreeSet<Machine>,
    /// Frames of each machine that passed while it was armed.
    used: BTreeMap<Machine, u64>,
    told: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug)]
enum Act {
    Make(Machine),
    Remove,
    TapUp,
    TapDown,
    MapEmpty,
    MapBack,
    TakeList,
    ReadList,
    LoseList,
    ReadEvent,
    LoseEvent,
    Look,
    Arm,
    Ask,
    Send,
    Drain,
    Start,
}

const ACTS: [Act; 18] = [
    Act::Make("mch_a"),
    Act::Make("mch_b"),
    Act::Remove,
    Act::TapUp,
    Act::TapDown,
    Act::MapEmpty,
    Act::MapBack,
    Act::TakeList,
    Act::ReadList,
    Act::LoseList,
    Act::ReadEvent,
    Act::LoseEvent,
    Act::Look,
    Act::Arm,
    Act::Ask,
    Act::Send,
    Act::Drain,
    Act::Start,
];

/// Runs one step; with `kill` it dies after so many things: the disk, then each write.
/// False if there was less to do, or the step was refused.
fn run<L: Logic>(
    running: &mut Option<L>,
    disk: &mut L::Disk,
    maps: &mut L::Maps,
    step: impl FnOnce(&mut L) -> Option<Vec<L::Write>>,
    kill: Option<usize>,
) -> bool {
    let Some(mut daemon) = running.take() else {
        return false;
    };
    let Some(writes) = step(&mut daemon) else {
        *running = Some(daemon);
        return false;
    };
    if kill == Some(0) {
        return true;
    }
    *disk = daemon.disk();
    for (done, write) in writes.iter().enumerate() {
        if kill == Some(done + 1) {
            return true;
        }
        L::write(maps, write);
        daemon.wrote(write);
    }
    if kill == Some(writes.len() + 1) {
        return true;
    }
    *running = Some(daemon);
    kill.is_none()
}

impl<L: Logic> World<L> {
    fn new(left: Left) -> Self {
        let mut world = Self {
            left,
            exists: None,
            taps: Taps::default(),
            last_ifindex: 0,
            list: None,
            events: vec![],
            daemon: None,
            disk: L::Disk::default(),
            maps: L::Maps::default(),
            armed: BTreeSet::new(),
            asked: BTreeSet::new(),
            used: BTreeMap::new(),
            told: BTreeSet::new(),
        };
        // The first list of a new installation was empty.
        world.start();
        world.run(
            |daemon| Some(daemon.cluster(ClusterInput::List(List::of(vec![])))),
            None,
        );
        world
    }

    fn start(&mut self) {
        self.daemon = Some(L::start(&self.disk, &self.maps, &self.taps));
    }

    fn run(
        &mut self,
        step: impl FnOnce(&mut L) -> Option<Vec<L::Write>>,
        kill: Option<usize>,
    ) -> bool {
        run(&mut self.daemon, &mut self.disk, &mut self.maps, step, kill)
    }

    fn up(&self) -> Option<(u32, Machine)> {
        self.taps
            .there
            .iter()
            .next()
            .map(|(i, machine)| (*i, *machine))
    }

    /// The world after `act`; `None` if it cannot happen here.
    fn after(&self, act: Act, kill: Option<usize>) -> Option<Self> {
        let mut w = self.clone();
        if kill.is_some() {
            w.left.kills = w.left.kills.checked_sub(1)?;
        }
        let fits = match act {
            Act::Make(machine) => {
                w.left.machines = w.left.machines.checked_sub(1)?;
                // `b` gets the address that `a` had.
                let turn = match w.used.contains_key("mch_a") {
                    true => "mch_b",
                    false => "mch_a",
                };
                w.exists = Some(machine);
                w.used.insert(machine, 0);
                w.events.push(ClusterInput::Created {
                    machine: machine.into(),
                });
                kill.is_none() && self.exists.is_none() && machine == turn
            }
            Act::Remove => {
                let machine = w.exists.take()?.to_string();
                w.events.push(ClusterInput::Removed { machine });
                kill.is_none() && w.taps.there.is_empty()
            }
            Act::TapUp => {
                w.left.taps = w.left.taps.checked_sub(1)?;
                w.last_ifindex += 1;
                w.taps.there.insert(w.last_ifindex, w.exists?);
                kill.is_none() && w.taps.there.len() == 1
            }
            Act::TapDown => kill.is_none() && w.taps.there.pop_first().is_some(),
            Act::MapEmpty => {
                w.left.empty = w.left.empty.checked_sub(1)?;
                w.taps.map_empty = true;
                kill.is_none() && !self.taps.map_empty
            }
            Act::MapBack => {
                w.taps.map_empty = false;
                kill.is_none() && self.taps.map_empty
            }
            Act::TakeList => {
                w.left.lists = w.left.lists.checked_sub(1)?;
                w.list = Some(w.listed());
                kill.is_none() && self.list.is_none()
            }
            Act::LoseList => kill.is_none() && w.list.take().is_some(),
            Act::ReadList => {
                let list = w.list.take()?;
                w.run(
                    |daemon| Some(daemon.cluster(ClusterInput::List(list))),
                    kill,
                )
            }
            Act::LoseEvent => {
                kill.is_none() && !w.events.is_empty() && {
                    w.events.remove(0);
                    true
                }
            }
            Act::ReadEvent => {
                let event = w.events.first().cloned()?;
                w.events.remove(0);
                w.run(|daemon| Some(daemon.cluster(event)), kill)
            }
            // The layers are read at once here; the search of trees has late ones.
            Act::Look => {
                let (taps, sources) = (w.taps.clone(), w.sources());
                let look = |daemon: &mut L| {
                    let mut writes = daemon.look(&taps);
                    writes.extend(daemon.read(sources));
                    Some(writes)
                };
                w.run(look, kill)
            }
            Act::Arm => {
                let machine = w.exists?;
                let new = !w.armed.contains(machine);
                let done = w.run(|daemon| daemon.arm(machine), kill);
                // Only an answer is a promise.
                if kill.is_none() {
                    w.armed.insert(machine);
                }
                new && done
            }
            Act::Ask => {
                let (_, machine) = w.up()?;
                let new = w.asked.insert(machine);
                new && w.run(|daemon| Some(daemon.ask(machine)), kill)
            }
            Act::Send => {
                let (ifindex, machine) = w.up()?;
                w.left.sent = w.left.sent.checked_sub(1)?;
                let budget = match L::verdict(&w.maps, ifindex) {
                    Verdict::Enforced {
                        granted: true,
                        budget: Some((Some(spent), limit)),
                    } => (spent, limit),
                    _ => return None,
                };
                // Past the limit the kernel counts no more.
                if budget.0 > budget.1 || kill.is_some() {
                    return None;
                }
                L::spend(&mut w.maps, ifindex);
                *w.used.entry(machine).or_default() += 1;
                true
            }
            Act::Drain => {
                let told = w.daemon.as_mut()?.drain(&mut w.maps);
                w.told.extend(told);
                kill.is_none()
            }
            Act::Start => {
                w.start();
                kill.is_none() && self.daemon.is_none()
            }
        };
        fits.then_some(w)
    }

    fn listed(&self) -> List {
        let running = !self.taps.there.is_empty();
        let rows = self.exists.iter().map(|machine| row(machine, running));
        List::of(rows.collect())
    }

    /// Both machines are nobody's fork. One that sleeps has no memory.
    fn sources(&self) -> Sources {
        let runs = self.up().map(|(_, machine)| (machine, &[][..]));
        sources(EVENT_WAITS, &Vec::from_iter(runs))
    }

    /// What must hold at every moment, in the middle of a step too.
    fn wrong(&self) -> Option<&'static str> {
        let (ifindex, machine) = self.up()?;
        match L::verdict(&self.maps, ifindex) {
            Verdict::Dropped => None,
            Verdict::Watched if self.armed.contains(machine) => {
                Some("an armed machine is only watched")
            }
            Verdict::Watched => None,
            Verdict::Enforced { granted: true, .. } if !self.asked.contains(machine) => {
                Some("a grant of another machine")
            }
            Verdict::Enforced { budget: None, .. } if self.armed.contains(machine) => {
                Some("an armed machine has no limit")
            }
            Verdict::Enforced {
                budget: Some((None, _)),
                ..
            } => Some("a limit that nothing is counted for"),
            Verdict::Enforced {
                budget: Some((Some(spent), _)),
                ..
            } if spent != self.used[machine] => {
                Some("the bytes of another machine, or forgotten ones")
            }
            Verdict::Enforced { .. } => None,
        }
    }

    /// What must hold once nothing happens any more: sentryd runs, looks, gets a list and reads.
    fn wrong_at_rest(&self) -> Option<&'static str> {
        let mut w = self.clone();
        w.taps.map_empty = false;
        if w.daemon.is_none() {
            w.start();
        }
        let taps = w.taps.clone();
        let list = ClusterInput::List(w.listed());
        let sources = w.sources();
        for _ in 0..2 {
            w.run(|daemon| Some(daemon.look(&taps)), None);
            let told = w.daemon.as_mut()?.drain(&mut w.maps);
            w.told.extend(told);
            w.run(|daemon| Some(daemon.cluster(list.clone())), None);
            w.run(|daemon| Some(daemon.read(sources.clone())), None);
        }
        if let Some(wrong) = w.wrong() {
            return Some(wrong);
        }
        if w.run(
            |daemon| Some(daemon.look(&taps)).filter(|writes| !writes.is_empty()),
            None,
        ) && L::RESTS
        {
            return Some("sentryd never comes to rest");
        }
        let (ifindex, machine) = w.up()?;
        if !w.armed.contains(machine) {
            let shut = L::verdict(&w.maps, ifindex) == Verdict::Dropped;
            return shut.then_some("a machine of nobody's stays shut");
        }
        match L::verdict(&w.maps, ifindex) {
            Verdict::Enforced {
                budget: Some((Some(spent), limit)),
                ..
            } if spent > limit && !w.told.contains(machine) => {
                Some("virtax never hears of a breach")
            }
            Verdict::Enforced { .. } => None,
            _ => Some("an armed machine is not enforced"),
        }
    }
}

/// Something to search: worlds and what can happen in them.
trait Space: Clone + Debug {
    type Act: Copy + Debug + 'static;
    const ACTS: &'static [Self::Act];
    /// The world after `act`, or killed in the middle of it; `None` if it cannot happen here.
    fn after(&self, act: Self::Act, kill: Option<usize>) -> Option<Self>;
    /// What must hold at every moment, in the middle of a step too.
    fn wrong(&self) -> Option<&'static str>;
    /// What must hold once nothing happens any more.
    fn wrong_at_rest(&self) -> Option<&'static str>;
}

impl<L: Logic> Space for World<L> {
    type Act = Act;
    const ACTS: &'static [Act] = &ACTS;
    fn after(&self, act: Act, kill: Option<usize>) -> Option<Self> {
        World::after(self, act, kill)
    }
    fn wrong(&self) -> Option<&'static str> {
        World::wrong(self)
    }
    fn wrong_at_rest(&self) -> Option<&'static str> {
        World::wrong_at_rest(self)
    }
}

struct Found {
    states: usize,
    wrong: BTreeMap<&'static str, Vec<String>>,
}

/// Breadth first, so each thing that goes wrong is found with its shortest history.
fn search<W: Space>(first: W, most: usize) -> Found {
    let key = |world: &W| {
        let mut hasher = DefaultHasher::new();
        format!("{world:?}").hash(&mut hasher);
        hasher.finish()
    };
    let mut seen = HashSet::from([key(&first)]);
    let mut trail: Vec<(usize, String)> = vec![(0, "start".into())];
    let mut queue = VecDeque::from([(0, first)]);
    let mut wrong = BTreeMap::new();
    while let Some((at, world)) = queue.pop_front() {
        if let Some(what) = world.wrong().or_else(|| world.wrong_at_rest()) {
            wrong.entry(what).or_insert_with(|| {
                let mut history = vec![];
                let mut at = at;
                while at != 0 {
                    history.push(trail[at].1.clone());
                    at = trail[at].0;
                }
                history.reverse();
                history
            });
            continue;
        }
        for &act in W::ACTS {
            let mut kills = (0..).map(Some);
            let mut kill = None;
            // Without a kill, then killed at each point for as long as there is one.
            while let Some(next) = world.after(act, kill) {
                if seen.insert(key(&next)) {
                    assert!(seen.len() <= most, "more than {most} states");
                    trail.push((
                        at,
                        format!(
                            "{act:?}{}",
                            kill.map_or(String::new(), |k| format!(" killed at {k}"))
                        ),
                    ));
                    queue.push_back((trail.len() - 1, next));
                }
                kill = kills.next().flatten();
            }
        }
    }
    Found {
        states: seen.len(),
        wrong,
    }
}

/// Two machines, a TAP each or two for one, one kill.
const SMALL: Left = Left {
    taps: 2,
    lists: 1,
    kills: 1,
    empty: 0,
    sent: 0,
    machines: 2,
};

fn holds(left: Left) {
    let found = search(World::<Machines>::new(left), 2_000_000);
    println!("{left:?}: {} states", found.states);
    assert!(found.wrong.is_empty(), "{:#?}", found.wrong);
    assert!(found.states > 1_000);
}

// A search in the normal tests takes at most half a minute in a debug build.

#[test]
fn an_address_that_goes_to_another_machine_brings_nothing_along() {
    holds(Left { kills: 0, ..SMALL });
}

#[test]
fn no_order_of_events_and_crashes_breaks_the_shipped_logic() {
    let one = Left {
        machines: 1,
        ..SMALL
    };
    holds(Left { sent: 1, ..one });
    holds(Left {
        taps: 1,
        empty: 1,
        ..one
    });
}

/// `cargo test --release -p sentryd -- --ignored --nocapture wider`; needs 1 GB.
#[test]
#[ignore = "takes minutes without --release"]
fn wider_bounds() {
    let one = Left {
        machines: 1,
        ..SMALL
    };
    holds(SMALL);
    holds(Left { sent: 2, ..one });
    holds(Left { empty: 1, ..one });
    holds(Left {
        lists: 2,
        sent: 1,
        ..SMALL
    });
}

#[test]
fn the_logic_by_address_fails_the_same_search() {
    let quick = Left { kills: 0, ..SMALL };
    let one = Left {
        machines: 1,
        taps: 1,
        lists: 2,
        sent: 1,
        ..SMALL
    };
    let mut all = BTreeSet::new();
    for left in [
        // The next machine on the address.
        quick,
        Left { sent: 1, ..quick },
        // One machine, sentryd killed: S2, S5.
        one,
        // A breach that nobody was there for: S1.
        Left {
            sent: 2,
            lists: 1,
            ..one
        },
        // Upstream's map empty at the start: S3.
        Left {
            empty: 1,
            sent: 0,
            ..one
        },
    ] {
        let found = search(World::<Old>::new(left), 2_000_000);
        println!("{left:?}: {} states", found.states);
        for (what, history) in found.wrong {
            println!("  {what}: {}", history.join(", "));
            all.insert(what);
        }
    }
    let want = [
        "a grant of another machine",
        "a limit that nothing is counted for",
        "an armed machine is only watched",
        "the bytes of another machine, or forgotten ones",
        "virtax never hears of a breach",
    ];
    for want in want {
        assert!(all.contains(want), "not found: {want}");
    }
}

/// The findings S1, S2, S3, S5 and S8 of the review of the version before, each as one history. `Look`
/// killed at 0 is sentryd dying between two steps.
#[test]
fn each_finding_of_the_review_breaks_the_old_logic_and_not_the_shipped_one() {
    use Act::*;
    fn end<L: Logic>(history: &[(Act, Option<usize>)]) -> Option<&'static str> {
        let mut world = World::<L>::new(Left {
            sent: 9,
            kills: 9,
            empty: 9,
            taps: 9,
            lists: 9,
            machines: 2,
        });
        for &(act, kill) in history {
            // The shipped logic has fewer or more writes, so a kill may find nothing left to stop.
            if let Some(next) = world.after(act, kill).or_else(|| world.after(act, None)) {
                world = next;
            }
            if let Some(wrong) = world.wrong() {
                return Some(wrong);
            }
        }
        world.wrong_at_rest()
    }
    const DIES: (Act, Option<usize>) = (Look, Some(0));
    let ready = [Make("mch_a"), ReadEvent, TapUp, TakeList, ReadList].map(|act| (act, None));
    let does = |acts: &[Act]| acts.iter().map(|act| (*act, None)).collect::<Vec<_>>();
    let armed = does(&[Look, Arm]);
    let s1 = [
        armed.clone(),
        does(&[Ask]),
        vec![DIES],
        does(&[Send, Send, Start, Drain]),
    ]
    .concat();
    let s3 = [
        armed,
        does(&[MapEmpty]),
        vec![DIES],
        does(&[Start, MapBack, Look]),
    ]
    .concat();
    let s5 = [does(&[Arm]), vec![DIES], does(&[Start, Look])].concat();
    // For the old logic `mch_b` is a fork on the same address, and the clean-up for it stops half-way.
    let s8 = [
        does(&[
            Look,
            Arm,
            Ask,
            TapDown,
            Remove,
            ReadEvent,
            Make("mch_b"),
            Look,
        ]),
        vec![(ReadEvent, Some(2))],
        does(&[Start, TapUp, Look, Arm]),
    ]
    .concat();
    for (finding, history, want) in [
        ("S1", s1, "virtax never hears of a breach"),
        ("S3", s3, "an armed machine is only watched"),
        ("S5", s5, "an armed machine is only watched"),
        ("S8", s8, "a grant of another machine"),
    ] {
        let history = [&ready[..], &history].concat();
        assert_eq!(end::<Old>(&history), Some(want), "{finding}");
        assert_eq!(end::<Machines>(&history), None, "{finding}");
    }
    let s2 = |kill| {
        [
            &ready[..],
            &does(&[Look]),
            &[(Arm, Some(kill))],
            &does(&[Start]),
        ]
        .concat()
    };
    // Between SENTRY_QUOTAS and SENTRY_RATE.
    assert_eq!(
        end::<Old>(&s2(3)),
        Some("a limit that nothing is counted for")
    );
    for kill in 0..12 {
        assert_eq!(end::<Machines>(&s2(kill)), None, "S2, killed at {kill}");
    }
}

// ---- one tree

/// `mch_a`, its fork and the fork of that one: name, index of the TAP, layers of the memory.
const TREE: [(Machine, u32, &[&str]); 3] = [
    ("mch_a", 7, &[]),
    ("mch_b", 8, &["mch_a.1"]),
    ("mch_c", 9, &["mch_a.1", "mch_b.2"]),
];

fn address(machine: &str) -> Ipv4Addr {
    let nr = TREE.iter().position(|(id, ..)| *id == machine).unwrap();
    Ipv4Addr::new(10, 64, 0, 2 + nr as u8)
}

fn tap(machine: &str) -> u32 {
    TREE.iter().find(|(id, ..)| *id == machine).unwrap().1
}

/// These run; there is a Point of each of `points`.
fn listed(at: u64, machines: &[Machine], points: &[Machine]) -> List {
    let rows = machines.iter().map(|id| MachineRow {
        address: Some(address(id)),
        ..row(id, true)
    });
    let point = |of: &Machine| Captured {
        of: of.to_string(),
        disk: Some(format!("dsk_point_of_{of}")),
    };
    List {
        at,
        points: Some(points.iter().map(point).collect()),
        ..List::of(rows.collect())
    }
}

fn layers(at: u64, machines: &[Machine]) -> Sources {
    let of = |id: &Machine| *TREE.iter().find(|(its, ..)| its == id).unwrap();
    let all: Vec<_> = machines
        .iter()
        .map(of)
        .map(|(id, _, under)| (id, under))
        .collect();
    sources(at, &all)
}

fn devices(machines: &[Machine]) -> Input {
    let taps = machines.iter().map(|id| (tap(id), *id, address(id)));
    up(&Vec::from_iter(taps))
}

/// How often each of these may still happen.
#[derive(Clone, Copy, Debug)]
struct Chances {
    forks: u8,
    lists: u8,
    /// Looks at the layers.
    reads: u8,
    kills: u8,
    orders: u8,
    /// Times that a minute goes by.
    later: u8,
    sent: u8,
    /// Times that `mch_b` sleeps, or stops and starts.
    naps: u8,
}

/// What a machine stands on, lowest first: the layers of its memory and those of its boot disk.
#[derive(Clone, Debug, Default)]
struct Under {
    memory: Vec<String>,
    disk: Vec<String>,
}

impl Under {
    /// Of a machine made from `point`.
    fn a_fork(machine: Machine, point: &Self) -> Self {
        let mut disk = point.disk.clone();
        disk.push(format!("lyr_{machine}"));
        let memory = point.memory.clone();
        Self { memory, disk }
    }
}

#[derive(Clone, Debug)]
struct Family {
    left: Chances,
    minutes: u64,
    there: BTreeSet<Machine>,
    ever: BTreeSet<Machine>,
    asleep: BTreeSet<Machine>,
    /// As the worker and the disks have it now.
    stands: BTreeMap<Machine, Under>,
    /// The same as it was captured, by the machine.
    points: BTreeMap<Machine, Under>,
    events: Vec<ClusterInput>,
    /// Taken and not read yet.
    list: Option<List>,
    sources: Option<Sources>,
    daemon: Option<Machines>,
    policies: Policies,
    disk: Kept,
    maps: Maps,
    /// Heads for which sentryd answered that they are armed.
    armed: BTreeSet<Machine>,
    /// Heads that may have got a policy without a limit since: it takes the limit from the whole tree.
    unlimited: BTreeSet<Machine>,
    /// Whose budget a machine must spend. Nothing is claimed of one that is missing here.
    under: BTreeMap<Machine, Machine>,
    /// Frames that got out, by the head of who sent them.
    passed: BTreeMap<Machine, u64>,
    /// Heads whose count may start anew once, when the kernel hears of it.
    anew: BTreeSet<Machine>,
}

#[derive(Clone, Copy, Debug)]
enum Do {
    Capture(Machine),
    DropPoint(Machine),
    /// Parent and child.
    Fork(Machine, Machine),
    Remove(Machine),
    Later,
    TakeList,
    ReadList,
    TakeLayers,
    ReadLayers,
    ReadEvent,
    /// All that are on their way are lost, and sentryd knows.
    Gap,
    Look,
    Limit(Machine),
    Rules(Machine),
    Disarm(Machine),
    /// The spent bytes, by the name of this one.
    Reset(Machine),
    Send(Machine),
    Sleep(Machine),
    Wake(Machine),
    /// And start: its memory names nobody any more, only its disk does.
    Stop(Machine),
    Start,
}

impl Family {
    /// `mch_a` runs, and nobody has looked for it.
    fn new(left: Chances, file: &str) -> Self {
        let a = "mch_a";
        let policies = Policies::parse(file).unwrap();
        let mut w = Self {
            left,
            minutes: 0,
            there: [a].into(),
            ever: [a].into(),
            asleep: BTreeSet::new(),
            stands: [(a, Under::a_fork(a, &Under::default()))].into(),
            points: BTreeMap::new(),
            events: vec![],
            list: None,
            sources: None,
            daemon: Some(started(
                Kept::default(),
                Kernel::default(),
                policies.clone(),
            )),
            policies,
            disk: Kept::default(),
            maps: Maps::default(),
            armed: BTreeSet::new(),
            unlimited: BTreeSet::new(),
            under: BTreeMap::new(),
            passed: BTreeMap::new(),
            anew: BTreeSet::new(),
        };
        // The first list of a new installation was empty.
        w.step(
            Input::Cluster(ClusterInput::List(listed(0, &[], &[]))),
            None,
        );
        w
    }

    /// `mch_a` is armed by a policy of the file, and its layers were never read.
    fn waiting(left: Chances) -> Self {
        let web = format!(
            "[policy.web]\nallow = [\"example.com\"]\nbudget = {{ tx_bytes = {LIMIT}, rx_bytes = 0, action = \"egress_none\" }}"
        );
        let mut w = Self::new(left, &web);
        w.step(devices(&["mch_a"]), None);
        w.step(Input::Cluster(ClusterInput::List(w.list())), None);
        assert!(w.order("mch_a", named("web"), None));
        assert_eq!(w.disk.record.tree("mch_a"), None);
        w.armed.insert("mch_a");
        w.under.insert("mch_a", "mch_a");
        w
    }

    /// The number of the count that the kernel has for this head.
    fn count(&self, head: Machine) -> Option<u32> {
        let mut nets = self.disk.nets.values();
        let net = nets.find(|net| net.owner.machine == head)?;
        self.maps.kernel.spent.get(&net.owner.vid).copied()
    }

    /// Whether the next limit for this head is its first, or the first since it had none.
    fn starts_anew(&self, head: Machine) -> bool {
        !self.armed.contains(head) || self.unlimited.contains(head)
    }

    /// It is a head from now on, as far as anybody knows: nothing is claimed of it any more, nor of its
    /// fork that sentryd has no answer for yet. Returns both.
    fn leaves(&mut self, machine: Machine, known: &Record) -> Vec<Machine> {
        let fork = (machine == "mch_b" && known.tree("mch_c").is_none()).then_some("mch_c");
        let fork = fork.filter(|fork| self.ever.contains(fork));
        let both = [machine].into_iter().chain(fork).collect::<Vec<_>>();
        self.under.retain(|id, _| !both.contains(id));
        both
    }

    fn step(&mut self, input: Input, kill: Option<usize>) -> bool {
        let step = |daemon: &mut Machines| Some(daemon.step(input));
        run(&mut self.daemon, &mut self.disk, &mut self.maps, step, kill)
    }

    /// As in ctrl.rs. `None`: refused.
    fn order(&mut self, machine: Machine, choice: Choice, kill: Option<usize>) -> bool {
        let step = |daemon: &mut Machines| {
            let vid = daemon.named(machine, None).ok()?;
            daemon.ordered(vid, &choice).ok()?;
            Some(daemon.step(Input::Choose(vid, choice)))
        };
        run(&mut self.daemon, &mut self.disk, &mut self.maps, step, kill)
    }

    fn at(&self) -> u64 {
        self.minutes * STAYS
    }

    fn list(&self) -> List {
        let there = Vec::from_iter(self.there.iter().copied());
        let points = Vec::from_iter(self.points.keys().copied());
        let mut list = listed(self.at(), &there, &points);
        for its in &mut list.machines {
            its.runs = !self.asleep.contains(&*its.machine);
        }
        list
    }

    fn layers(&self) -> Sources {
        let there = self.there.iter().map(|id| (*id, &self.stands[id]));
        let runs = there.clone().filter(|(id, _)| !self.asleep.contains(id));
        let region = |(id, under): (Machine, &Under)| Region {
            under: under.memory.clone(),
            own: format!("{id}.9"),
            unsure: false,
        };
        let points = self.points.iter();
        let points = points.map(|(of, under)| (format!("dsk_point_of_{of}"), under.disk.clone()));
        let disks = there.map(|(id, under)| (format!("dsk_{id}"), under.disk.clone()));
        Sources {
            at: self.at() + EVENT_WAITS,
            held: Some(
                runs.map(|its| (its.0.to_string(), vec![region(its)]))
                    .collect(),
            ),
            disks: Some(disks.chain(points).collect()),
        }
    }

    /// The TAPs of those that run.
    fn devices(&self) -> Input {
        let runs = self.there.difference(&self.asleep);
        devices(&Vec::from_iter(runs.copied()))
    }

    fn phase(&mut self, machine: Machine, runs: bool) {
        let machine = machine.into();
        self.events.push(ClusterInput::Phase { machine, runs });
    }

    fn start(&mut self) {
        let (disk, kernel) = (self.disk.clone(), self.maps.kernel.clone());
        self.daemon = Some(started(disk, kernel, self.policies.clone()));
        self.events.clear();
    }

    /// sentryd runs, and everything reaches it.
    fn settle(&mut self) {
        if self.daemon.is_none() {
            self.start();
        }
        for _ in 0..2 {
            self.step(self.devices(), None);
            self.step(Input::Cluster(ClusterInput::List(self.list())), None);
            self.step(Input::Sources(self.layers()), None);
        }
    }

    fn head(&self, machine: Machine) -> Option<Machine> {
        let head = self.under.get(machine).copied();
        head.filter(|head| self.armed.contains(head))
    }
}

impl Space for Family {
    type Act = Do;
    const ACTS: &'static [Do] = &[
        Do::Capture("mch_a"),
        Do::Capture("mch_b"),
        Do::DropPoint("mch_a"),
        Do::DropPoint("mch_b"),
        Do::Fork("mch_a", "mch_b"),
        Do::Fork("mch_b", "mch_c"),
        Do::Remove("mch_a"),
        Do::Remove("mch_b"),
        Do::Later,
        Do::TakeList,
        Do::ReadList,
        Do::TakeLayers,
        Do::ReadLayers,
        Do::ReadEvent,
        Do::Gap,
        Do::Look,
        Do::Limit("mch_a"),
        Do::Limit("mch_b"),
        Do::Rules("mch_b"),
        Do::Disarm("mch_a"),
        Do::Disarm("mch_b"),
        Do::Reset("mch_b"),
        Do::Send("mch_a"),
        Do::Send("mch_b"),
        Do::Send("mch_c"),
        Do::Sleep("mch_b"),
        Do::Wake("mch_b"),
        Do::Stop("mch_b"),
        Do::Start,
    ];

    fn after(&self, act: Do, kill: Option<usize>) -> Option<Self> {
        let mut w = self.clone();
        if kill.is_some() {
            w.left.kills = w.left.kills.checked_sub(1)?;
        }
        let fits = match act {
            Do::Capture(of) => {
                let first = !self.ever.contains(match of {
                    "mch_a" => "mch_b",
                    _ => "mch_c",
                });
                let fits = kill.is_none()
                    && w.left.forks > 0
                    && first
                    && w.there.contains(of)
                    && !w.points.contains_key(of);
                if fits {
                    let mut point = w.stands[of].clone();
                    point.memory.push(match of {
                        "mch_a" => "mch_a.1".into(),
                        _ => format!("{of}.2"),
                    });
                    w.points.insert(of, point);
                }
                fits
            }
            Do::DropPoint(of) => kill.is_none() && w.points.remove(of).is_some(),
            Do::Fork(of, machine) => {
                w.left.forks = w.left.forks.checked_sub(1)?;
                w.there.insert(machine);
                // A fork of a free machine is free, and so is one of a tree whose head was disarmed.
                if let Some(head) = self.head(of) {
                    w.under.insert(machine, head);
                }
                let created = ClusterInput::Created {
                    machine: machine.into(),
                };
                w.events.push(created);
                if w.left.naps > 0 {
                    w.phase(machine, true);
                }
                let under = Under::a_fork(machine, w.points.get(of)?);
                w.stands.insert(machine, under);
                kill.is_none() && w.ever.insert(machine)
            }
            Do::Remove(machine) => {
                let removed = ClusterInput::Removed {
                    machine: machine.into(),
                };
                w.events.push(removed);
                w.asleep.remove(machine);
                kill.is_none() && w.there.remove(machine)
            }
            Do::Later => {
                w.left.later = w.left.later.checked_sub(1)?;
                w.minutes += 1;
                kill.is_none()
            }
            Do::TakeList => {
                w.left.lists = w.left.lists.checked_sub(1)?;
                w.list = Some(w.list());
                kill.is_none()
            }
            Do::ReadList => {
                let list = w.list.take()?;
                w.step(Input::Cluster(ClusterInput::List(list)), kill)
            }
            Do::TakeLayers => {
                w.left.reads = w.left.reads.checked_sub(1)?;
                w.sources = Some(w.layers());
                kill.is_none()
            }
            Do::ReadLayers => {
                let sources = w.sources.take()?;
                let read = |daemon: &mut Machines| Some(daemon.read(sources));
                run(&mut w.daemon, &mut w.disk, &mut w.maps, read, kill)
            }
            Do::ReadEvent => {
                let event = w.events.first().cloned()?;
                w.events.remove(0);
                w.step(Input::Cluster(event), kill)
            }
            Do::Gap => {
                w.events.clear();
                let again = Input::Cluster(ClusterInput::Again);
                !self.events.is_empty() && kill.is_none() && w.step(again, kill)
            }
            Do::Look => w.step(w.devices(), kill),
            Do::Limit(machine) => {
                w.left.orders = w.left.orders.checked_sub(1)?;
                let done = w.order(machine, arm(), kill);
                if kill != Some(0) {
                    if self.starts_anew(machine) {
                        w.anew.insert(machine);
                    }
                    // Only an answer is a promise, but without one it may be a head already.
                    let both = w.leaves(machine, &self.disk.record);
                    if kill.is_none() {
                        w.under.extend(both.into_iter().map(|id| (id, machine)));
                    }
                }
                if kill.is_none() {
                    w.armed.insert(machine);
                    w.unlimited.remove(machine);
                }
                done
            }
            Do::Rules(machine) => {
                w.left.orders = w.left.orders.checked_sub(1)?;
                if kill != Some(0) && self.under.get(machine) == Some(&machine) {
                    w.unlimited.insert(machine);
                } else if kill != Some(0) && self.head(machine).is_none() {
                    // Nobody holds it to anything any more, so these rules make it a head.
                    w.leaves(machine, &self.disk.record);
                }
                w.order(machine, allow(&["example.com"]), kill)
            }
            Do::Disarm(machine) => {
                w.left.orders = w.left.orders.checked_sub(1)?;
                // Whoever has no answer by now is as free as the head will be.
                let record = &self.disk.record;
                if kill != Some(0) {
                    w.under.retain(|id, head| {
                        *head != machine
                            || *id != machine && record.tree(id) == Some(Tree::Under(head))
                    });
                    w.armed.remove(machine);
                }
                w.order(machine, Choice::Disarm, kill)
            }
            Do::Reset(machine) => {
                w.left.orders = w.left.orders.checked_sub(1)?;
                if kill != Some(0)
                    && let Some(head) = self.head(machine)
                {
                    w.anew.insert(head);
                }
                let step = |daemon: &mut Machines| {
                    let root = daemon.payer(machine, None).ok()?;
                    Some(daemon.step(Input::ResetBudget(root)))
                };
                run(&mut w.daemon, &mut w.disk, &mut w.maps, step, kill)
            }
            Do::Send(machine) => {
                w.left.sent = w.left.sent.checked_sub(1)?;
                let runs = w.there.contains(machine) && !w.asleep.contains(machine);
                if !runs || kill.is_some() {
                    return None;
                }
                let Verdict::Enforced {
                    budget: Some((Some(spent), limit)),
                    ..
                } = Machines::verdict(&w.maps, tap(machine))
                else {
                    return None;
                };
                // Past the limit the kernel counts no more.
                if limit == 0 || spent > limit {
                    return None;
                }
                Machines::spend(&mut w.maps, tap(machine));
                if let Some(head) = w.head(machine)
                    && spent < limit
                {
                    *w.passed.entry(head).or_default() += 1;
                }
                true
            }
            Do::Sleep(machine) => {
                w.left.naps = w.left.naps.checked_sub(1)?;
                w.phase(machine, false);
                kill.is_none() && w.there.contains(machine) && w.asleep.insert(machine)
            }
            Do::Wake(machine) => {
                w.phase(machine, true);
                kill.is_none() && w.asleep.remove(machine)
            }
            Do::Stop(machine) => {
                w.left.naps = w.left.naps.checked_sub(1)?;
                w.phase(machine, false);
                w.phase(machine, true);
                let under = w.stands.get_mut(machine)?;
                under.memory.clear();
                under.disk.push(format!("dsk_{machine}.1"));
                kill.is_none() && w.there.contains(machine) && !w.asleep.contains(machine)
            }
            Do::Start => {
                w.start();
                kill.is_none() && self.daemon.is_none()
            }
        };
        for head in w.anew.clone() {
            if w.count(head) != self.count(head) {
                w.passed.remove(head);
                w.anew.remove(head);
            }
        }
        fits.then_some(w)
    }

    fn wrong(&self) -> Option<&'static str> {
        if self.passed.values().any(|frames| *frames > LIMIT) {
            return Some("a tree sent more than the limit of its head");
        }
        self.there.iter().find_map(|machine| {
            let head = self.head(machine)?;
            match Machines::verdict(&self.maps, tap(machine)) {
                Verdict::Dropped => None,
                Verdict::Watched => Some("a member has no rules while its head has some"),
                Verdict::Enforced {
                    budget: Some((Some(_), LIMIT)),
                    ..
                } => {
                    let root = self.maps.kernel.taps[&tap(machine)].root;
                    let root = &self.disk.nets[&root].owner.machine;
                    (root != head).then_some("a member spends another budget than that of its head")
                }
                Verdict::Enforced {
                    budget: None | Some((_, 0)),
                    ..
                } if self.unlimited.contains(head) => None,
                Verdict::Enforced { .. } => Some("a member has no limit while its head has one"),
            }
        })
    }

    fn wrong_at_rest(&self) -> Option<&'static str> {
        let mut w = self.clone();
        // Whoever sleeps has nothing that could be read.
        w.asleep.clear();
        w.settle();
        w.minutes += 1;
        w.settle();
        if let Some(wrong) = w.wrong() {
            return Some(wrong);
        }
        if !w.daemon.as_ref()?.plan().is_empty() {
            return Some("sentryd never comes to rest");
        }
        let mut there = w.there.iter();
        there.find_map(|machine| match Machines::verdict(&w.maps, tap(machine)) {
            Verdict::Dropped => Some("a machine stays shut"),
            _ => None,
        })
    }
}

/// "Bytes of a tree never exceed the limit of its head, and no member is without rules while the head
/// has some."
fn holds_for_a_tree(before: &[Do], left: Chances) {
    let mut first = Family::new(
        Chances {
            orders: 9,
            forks: 9,
            ..left
        },
        "",
    );
    first.settle();
    for act in before {
        first = first.after(*act, None).unwrap();
        first.settle();
    }
    first.left = left;
    println!("{before:?}");
    holds_from(first);
}

fn holds_from(first: Family) {
    let left = first.left;
    let found = search(first, 2_000_000);
    println!("{left:?}: {} states", found.states);
    assert!(found.wrong.is_empty(), "{:#?}", found.wrong);
    assert!(found.states > 1_000);
}

const NONE: Chances = Chances {
    forks: 0,
    lists: 0,
    reads: 0,
    kills: 0,
    orders: 0,
    later: 0,
    sent: 0,
    naps: 0,
};
const ARMED: &[Do] = &[Do::Limit("mch_a")];
/// An armed machine and its fork, both with an answer.
const FORKED: &[Do] = &[
    Do::Limit("mch_a"),
    Do::Capture("mch_a"),
    Do::Fork("mch_a", "mch_b"),
];

/// The fork is made at any moment, sentryd is killed at any moment.
#[test]
fn no_order_of_forks_orders_and_crashes_frees_a_member() {
    let one = Chances { forks: 1, ..NONE };
    let (lists, reads, kills, orders) = (1, 1, 1, 1);
    let with_a_list = Chances {
        lists,
        orders,
        ..one
    };
    holds_for_a_tree(ARMED, with_a_list);
    holds_for_a_tree(
        ARMED,
        Chances {
            reads,
            kills,
            ..one
        },
    );
}

#[test]
fn no_order_frees_a_fork_of_a_fork() {
    let (forks, orders) = (1, 1);
    let left = Chances {
        forks,
        orders,
        ..NONE
    };
    holds_for_a_tree(FORKED, left);
    // Two orders, one after the other.
    let (forks, orders) = (0, 2);
    let left = Chances {
        forks,
        orders,
        ..NONE
    };
    holds_for_a_tree(FORKED, left);
}

#[test]
fn no_order_and_no_crash_gives_a_tree_more_bytes() {
    let (kills, orders, sent) = (1, 1, 2);
    let left = Chances {
        kills,
        orders,
        sent,
        ..NONE
    };
    holds_for_a_tree(FORKED, left);
}

/// The fork stops and starts before or after sentryd has an answer for it.
#[test]
fn no_stop_and_no_sleep_frees_a_fork() {
    let (forks, reads, naps) = (1, 1, 1);
    let left = Chances {
        forks,
        reads,
        naps,
        ..NONE
    };
    holds_for_a_tree(ARMED, left);
}

/// Parent and fork get their answers in one look, or one after the other.
#[test]
fn no_order_of_events_frees_a_fork_of_a_machine_that_waits_for_its_answer() {
    let (forks, lists, reads) = (1, 1, 1);
    holds_from(Family::waiting(Chances {
        forks,
        lists,
        reads,
        ..NONE
    }));
}

/// `cargo test --release -p sentryd -- --ignored --nocapture wider`; needs 2 GB and ten minutes, the next one too.
#[test]
#[ignore = "takes minutes without --release"]
fn wider_bounds_for_a_tree() {
    for (before, [forks, lists, reads, kills, orders, later, sent]) in [
        (ARMED, [1, 1, 1, 1, 1, 0, 0]),
        (ARMED, [2, 1, 0, 0, 1, 0, 0]),
        (ARMED, [2, 0, 1, 0, 1, 0, 0]),
        (ARMED, [1, 0, 0, 1, 2, 0, 2]),
        (FORKED, [1, 1, 0, 0, 1, 0, 0]),
        (FORKED, [1, 0, 1, 0, 1, 0, 0]),
        (FORKED, [1, 0, 0, 1, 1, 0, 0]),
        (FORKED, [1, 0, 0, 0, 2, 0, 2]),
        (FORKED, [1, 0, 0, 0, 1, 1, 0]),
        (FORKED, [0, 1, 1, 1, 1, 0, 0]),
        (FORKED, [0, 1, 1, 0, 1, 0, 2]),
        (FORKED, [0, 1, 1, 0, 0, 1, 0]),
        (FORKED, [0, 1, 0, 1, 2, 0, 0]),
    ] {
        let left = Chances {
            forks,
            lists,
            reads,
            kills,
            orders,
            later,
            sent,
            ..NONE
        };
        holds_for_a_tree(before, left);
    }
}

/// The fork sleeps, or stops and starts, at any moment.
#[test]
#[ignore = "takes minutes without --release"]
fn wider_bounds_for_a_fork_that_sleeps() {
    for (before, [forks, lists, reads, kills, orders, naps]) in [
        (ARMED, [1, 1, 1, 0, 0, 1]),
        (ARMED, [1, 0, 1, 1, 0, 1]),
        (ARMED, [1, 0, 0, 0, 1, 2]),
        // With a list and a read at once there are more than two million states.
        (FORKED, [1, 1, 0, 0, 0, 1]),
        (FORKED, [1, 0, 1, 0, 0, 1]),
        (FORKED, [1, 0, 0, 0, 1, 1]),
        (FORKED, [0, 1, 0, 1, 1, 1]),
    ] {
        let left = Chances {
            forks,
            lists,
            reads,
            kills,
            orders,
            naps,
            ..NONE
        };
        holds_for_a_tree(before, left);
    }
    for [forks, lists, reads, kills, orders] in [[1, 1, 1, 1, 0], [1, 1, 1, 0, 1], [2, 1, 1, 0, 0]]
    {
        holds_from(Family::waiting(Chances {
            forks,
            lists,
            reads,
            kills,
            orders,
            ..NONE
        }));
    }
}

// ---- single cases

fn started(kept: Kept, kernel: Kernel, policies: Policies) -> Machines {
    let mut m = Machines::new(kept, kernel, policies, KEY);
    m.own = own(&[]);
    m
}

/// One machine `a` with a TAP, known and at rest.
fn settled(choice: Option<Choice>, policies: &str) -> Machines {
    let policies = Policies::parse(policies).unwrap();
    let mut m = started(Kept::default(), Kernel::default(), policies);
    step(&mut m, list(vec![row("a", true)]));
    step(&mut m, up(&[(7, "a", IP)]));
    if let Some(choice) = choice {
        step(&mut m, Input::Choose(1, choice));
    }
    m
}

fn step(m: &mut Machines, input: Input) -> Vec<MapWrite> {
    let writes = m.step(input);
    writes.iter().for_each(|write| m.kernel.did(write));
    assert_eq!(m.plan(), []);
    writes
}

fn up(taps: &[(u32, &str, Ipv4Addr)]) -> Input {
    Input::Taps {
        listed: taps.iter().map(|&(i, _, ip)| (i, ip)).collect(),
        devices: taps
            .iter()
            .map(|&(i, machine, _)| (i, tap_name(machine, "eth0")))
            .collect(),
    }
}

fn list(rows: Vec<MachineRow>) -> Input {
    Input::Cluster(ClusterInput::List(List::of(rows)))
}

fn created(machine: &str) -> Input {
    let machine = machine.into();
    Input::Cluster(ClusterInput::Created { machine })
}

fn removed(machine: &str) -> Input {
    let machine = machine.into();
    Input::Cluster(ClusterInput::Removed { machine })
}

fn allow(names: &[&str]) -> Choice {
    Choice::Arm {
        policy: ArmPolicy::Allow(names.iter().map(ToString::to_string).collect()),
        ports: vec![],
        budget: None,
    }
}

fn named(policy: &str) -> Choice {
    Choice::Arm {
        policy: ArmPolicy::Named(policy.into()),
        ports: vec![],
        budget: None,
    }
}

fn outside(shut: Option<&'static str>) -> Result<Outside> {
    let observing = false;
    Ok(Outside { shut, observing })
}

fn give(m: &mut Machines, name: &str, to: Ipv4Addr, now: u64) {
    let granted = m
        .grant(IP, "a", name, &[to], 60, now, outside(None))
        .unwrap();
    assert_eq!(granted.accepted, [to]);
    granted.writes.iter().for_each(|write| m.kernel.did(write));
}

/// Names of live machines on the hosted runner: run 50903980678, `script.log` lines 341 to 352. The TAP
/// with index 11 went when this machine was hibernated.
#[test]
fn a_tap_has_the_name_that_upstream_gives_it() {
    assert_eq!(
        tap_name("mch_ff09ce0581b0324becea", "eth0"),
        "virtax-xb1061c9"
    );
}

/// S1: the kernel's count is enough, without the event and before a list has come.
#[test]
fn a_breach_while_sentryd_was_down_is_owed_at_the_next_start() {
    let m = settled(Some(arm()), "");
    let mut again = started(m.kept.clone(), m.kernel.clone(), Policies::default());
    assert_eq!(again.limited(), [1]);
    let spent = |tx, tripped| {
        let spent = Spent {
            tx,
            tripped,
            reset: 1,
            ..Spent::default()
        };
        BTreeMap::from([(1, spent)])
    };
    assert_eq!(owed(&again, &again.kernel, &spent(LIMIT, 0)), []);
    let owed = owed(&again, &again.kernel, &spent(LIMIT + 1, 1));
    let want = PendingAction {
        machine: "a".into(),
        net: "eth0".into(),
        action: quota_action::EGRESS_NONE,
        reset: 1,
    };
    assert_eq!(owed, [want]);
    // A node that restarts has empty maps: the copy goes back in, already past its limit.
    step(&mut again, Input::Spent(spent(LIMIT + 1, 1)));
    let mut rebooted = started(again.kept, Kernel::default(), Policies::default());
    let writes = rebooted.step(up(&[(3, "a", IP)]));
    let there = Spent {
        tx: LIMIT + 1,
        tripped: 1,
        reset: 1,
        ..Spent::default()
    };
    assert!(writes.contains(&MapWrite::NewSpent(1, there)), "{writes:?}");
}

/// S2, S8: the count is there before the limit, both before the TAP's entry; a reset comes after a crash too.
#[test]
fn whatever_a_tap_entry_promises_is_written_before_it() {
    let mut m = settled(None, "");
    m.kernel = Kernel::default();
    let writes = m.step(Input::Choose(1, arm()));
    let at = |wanted: fn(&MapWrite) -> bool| writes.iter().position(wanted).unwrap();
    let spent = at(|w| matches!(w, MapWrite::NewSpent(..)));
    let budget = at(|w| matches!(w, MapWrite::Budget(..)));
    let tap = at(|w| matches!(w, MapWrite::Tap(..)));
    assert!(
        spent < budget && budget < tap && tap == writes.len() - 1,
        "{writes:?}"
    );

    let mut m = settled(Some(arm()), "");
    let lost = m.step(Input::ResetBudget(1));
    assert!(matches!(
        lost[..],
        [MapWrite::ResetSpent(
            1,
            Spent {
                reset: 2,
                tx: 0,
                ..
            }
        )]
    ));
    let mut again = started(m.kept, m.kernel, Policies::default());
    assert_eq!(again.step(up(&[(7, "a", IP)])), lost);
}

/// S5: a policy given before the TAP is there holds, and a narrower one takes grants away.
#[test]
fn a_new_policy_replaces_the_old_one_whole() {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    step(&mut m, list(vec![row("a", false)]));
    assert_eq!(
        step(
            &mut m,
            Input::Choose(1, allow(&["a.com", "*.b.com", "c.com"]))
        ),
        []
    );
    let mut m = started(m.kept, Kernel::default(), Policies::default());
    step(&mut m, up(&[(7, "a", IP)]));
    assert_eq!(m.kernel.taps[&7].state, tap_state::ENFORCE);

    let site = |d| Ipv4Addr::new(1, 1, 1, d);
    give(&mut m, "a.com", site(1), 0);
    give(&mut m, "x.b.com", site(1), 0);
    give(&mut m, "x.b.com", site(2), 0);
    give(&mut m, "c.com", site(3), 0);
    let epoch = m.kernel.taps[&7].epoch;
    let writes = step(&mut m, Input::Choose(1, allow(&["a.com", "*.b.com"])));
    assert!(
        matches!(writes[..], [MapWrite::DropGrant(_), MapWrite::Tap(..)]),
        "{writes:?}"
    );
    assert_eq!(m.kernel.taps[&7].epoch, epoch + 1);
    assert_eq!(m.kernel.grants.len(), 2);

    // Killed before the maps were touched: the next start takes away what no rule covers any more. The
    // names behind the hashes are on disk since the last count, but not one that came after it.
    step(&mut m, Input::Spent(BTreeMap::new()));
    give(&mut m, "y.b.com", site(4), 0);
    _ = m.step(Input::Choose(1, allow(&["*.b.com", "d.com"])));
    let mut again = started(m.kept, m.kernel, Policies::default());
    step(&mut again, up(&[(7, "a", IP)]));
    let names = |val: &GrantVal| val.slot.iter().filter(|slot| slot.hash != 0).count();
    let left = again.kernel.grants.iter();
    let left: Vec<_> = left.map(|(key, val)| (key.1, names(val))).collect();
    assert_eq!(left, [(site(1).into(), 1), (site(2).into(), 1)]);
}

#[test]
fn ports_follow_the_policy() {
    let tcp = |port| PortRule {
        port,
        proto: "tcp".into(),
    };
    let with = |ports| Choice::Arm {
        policy: ArmPolicy::Allow(vec![]),
        ports,
        budget: None,
    };
    let mut m = settled(Some(with(vec![tcp(1), tcp(2)])), "");
    assert_eq!(m.kernel.ports, [(1, 1, 6), (1, 2, 6)].into());
    step(&mut m, Input::Choose(1, with(vec![tcp(2), tcp(3)])));
    assert_eq!(m.kernel.ports, [(1, 2, 6), (1, 3, 6)].into());
    step(&mut m, Input::Choose(1, Choice::Disarm));
    assert!(m.kernel.ports.is_empty() && m.kernel.taps[&7].state == tap_state::OBSERVE);
}

#[test]
fn a_label_sticks_and_an_order_beats_it() {
    let file = "[policy.web]\nallow = [\"a.com\"]\n[policy.db]\nallow = [\"b.com\"]";
    let labelled = |name: &str| MachineRow {
        labels: [(POLICY_LABEL.to_string(), name.to_string())].into(),
        ..row("a", true)
    };
    let policy = |m: &Machines| m.kept.nets[&1].policy().map(String::from);
    let mut m = settled(None, file);
    assert_eq!(policy(&m), None);
    for (label, want) in [
        (labelled("web"), "web"),
        // Another label was set and virtax dropped this one.
        (row("a", true), "web"),
        (labelled("db"), "db"),
        (labelled("no such policy"), "db"),
    ] {
        step(&mut m, list(vec![label]));
        assert_eq!(policy(&m).as_deref(), Some(want));
    }
    step(&mut m, Input::Choose(1, allow(&[])));
    step(&mut m, list(vec![labelled("web")]));
    assert_eq!(policy(&m).as_deref(), Some("allow"));

    // The file is empty at the next start: who had a policy keeps it.
    let mut m = settled(None, file);
    step(&mut m, list(vec![labelled("web")]));
    let mut again = started(m.kept, m.kernel, Policies::default());
    assert_eq!(step(&mut again, up(&[(7, "a", IP)])), []);
    assert_eq!(policy(&again).as_deref(), Some("web"));
    // A name nobody knows, on a machine that had nothing before: shut.
    let mut m = settled(None, file);
    step(&mut m, list(vec![labelled("no such policy")]));
    assert_eq!(m.kernel.taps[&7].state, tap_state::UNRESOLVED);
}

/// `mch_a` with this order, its fork and the fork of that one, all with a TAP and an answer. vids 1 to 3.
fn family(choice: Choice) -> Machines {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    whole(&mut m, 0, &["mch_a"], &[]);
    step(&mut m, Input::Choose(1, choice));
    whole(&mut m, 0, &["mch_a", "mch_b", "mch_c"], &[]);
    m
}

/// A list, a look at the layers a second later and one at the TAPs.
fn whole(m: &mut Machines, at: u64, machines: &[Machine], points: &[Machine]) {
    step(
        m,
        Input::Cluster(ClusterInput::List(listed(at, machines, points))),
    );
    step(m, Input::Sources(layers(at + EVENT_WAITS, machines)));
    step(m, devices(machines));
}

/// State of its TAP and the vid whose budget it spends.
fn is(m: &Machines, machine: &str) -> (u8, u32) {
    let meta = m.kernel.taps[&tap(machine)];
    (meta.state, meta.root)
}

/// The order is refused and nothing of it is kept.
fn refused(m: &mut Machines, vid: u32, choice: Choice) -> Refusal {
    let refusal = m.ordered(vid, &choice).unwrap_err();
    let before = m.kept.clone();
    assert_eq!(step(m, Input::Choose(vid, choice)), []);
    assert_eq!(m.kept, before);
    refusal
}

/// A limit of its own, but on another number of bytes than [`arm`].
fn arm_with(tx_bytes: u64, rate_bytes_per_sec: u64) -> Choice {
    let Choice::Arm { policy, ports, .. } = arm() else {
        unreachable!()
    };
    let budget = Some(BudgetSpec {
        tx_bytes,
        rx_bytes: 0,
        action: "none".into(),
        rate_bytes_per_sec,
        burst_bytes: 0,
    });
    Choice::Arm {
        policy,
        ports,
        budget,
    }
}

const ENFORCE: u8 = tap_state::ENFORCE;
const OBSERVE: u8 = tap_state::OBSERVE;
const SHUT: u8 = tap_state::UNRESOLVED;

/// One budget and one policy hold for the whole tree.
#[test]
fn a_removed_head_holds_its_members_until_the_last_one_is_gone() {
    let mut m = family(arm());
    let all = |m: &Machines, want| {
        for machine in ["mch_b", "mch_c"] {
            assert_eq!(is(m, machine), want, "{machine}");
        }
    };
    all(&m, (ENFORCE, 1));
    assert_eq!((m.sharers(1), m.limited()), (3, vec![1]));
    step(&mut m, removed("mch_a"));
    for minute in [1, 2, 3] {
        whole(&mut m, minute * STAYS, &["mch_b", "mch_c"], &[]);
        all(&m, (ENFORCE, 1));
    }
    // Orders for the head still reach them: another policy, a reset, another limit, the end of it.
    assert_eq!((m.named("mch_a", None).unwrap(), m.sharers(1)), (1, 2));
    let epoch = m.kernel.taps[&8].epoch;
    step(&mut m, Input::Choose(1, arm_with(9, 0)));
    all(&m, (ENFORCE, 1));
    assert_eq!(m.kernel.budget[&1].limit_tx, 9);
    assert!(m.kernel.taps[&8].epoch > epoch);
    step(&mut m, Input::ResetBudget(1));
    assert_eq!(m.kernel.spent[&1], 2);
    // All asleep: a breach is still told by what the kernel has.
    step(&mut m, up(&[]));
    assert!(m.kernel.budget.contains_key(&1));
    whole(&mut m, 4 * STAYS, &["mch_b", "mch_c"], &[]);
    step(&mut m, Input::Choose(1, Choice::Disarm));
    all(&m, (OBSERVE, 1));
    step(&mut m, Input::Choose(1, arm()));
    all(&m, (ENFORCE, 1));

    // A Point of a member can be forked, so it holds the head as well.
    whole(&mut m, 5 * STAYS, &[], &["mch_c"]);
    whole(&mut m, 7 * STAYS, &["mch_c"], &[]);
    assert_eq!(is(&m, "mch_c"), (ENFORCE, 1));
    whole(&mut m, 8 * STAYS - 1, &[], &[]);
    assert!(m.kept.nets.contains_key(&1), "it may be a list of long ago");
    whole(&mut m, 9 * STAYS, &[], &[]);
    assert!(m.kept.nets.is_empty() && m.kernel.vids().is_empty());
    assert!(m.named("mch_a", None).is_err());
}

/// Virtax is told to shut everybody who spends the budget, also whoever comes later.
#[test]
fn a_breach_is_owed_by_every_member_and_by_a_fork_made_after_it() {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    whole(&mut m, 0, &["mch_a"], &[]);
    step(&mut m, Input::Choose(1, arm()));
    whole(&mut m, 0, &["mch_a", "mch_b"], &[]);
    let gone = Spent {
        tx: LIMIT + 1,
        rx: 0,
        tripped: 1,
        reset: 0,
    };
    let owe = |m: &Machines| {
        let spent = [(1, gone), (2, Spent::default())].into();
        let owed = owed(m, &m.kernel, &spent).into_iter();
        owed.map(|action| action.machine).collect::<Vec<_>>()
    };
    assert_eq!(owe(&m), ["mch_a", "mch_b"]);
    whole(&mut m, 0, &["mch_a", "mch_b", "mch_c"], &[]);
    assert_eq!(owe(&m), ["mch_a", "mch_b", "mch_c"]);
    // One with a budget of its own owes nothing for the old one.
    step(&mut m, Input::Choose(2, arm()));
    assert_eq!(owe(&m), ["mch_a", "mch_c"]);
    step(&mut m, removed("mch_a"));
    assert_eq!(owe(&m), ["mch_c"]);
}

/// A control node that has just started answers from what it had before; Point/List can fail.
#[test]
fn a_list_that_is_old_or_not_whole_frees_nobody() {
    let mut m = family(arm());
    let without = |points| {
        let list = List {
            points,
            ..listed(9 * STAYS, &[], &[])
        };
        Input::Cluster(ClusterInput::List(list))
    };
    step(&mut m, without(None));
    whole(&mut m, 9 * STAYS, &["mch_a", "mch_b"], &[]);
    assert_eq!(is(&m, "mch_a"), (ENFORCE, 1));
    step(&mut m, without(Some(vec![])));
    assert!(m.kernel.taps.is_empty());
    whole(&mut m, 9 * STAYS + S, &["mch_a", "mch_b"], &[]);
    assert_eq!(is(&m, "mch_a"), (ENFORCE, 1));
    assert_eq!(is(&m, "mch_b"), (ENFORCE, 1));
}

/// Else a machine that was armed before sentry's file was lost would be called free by the next one.
#[test]
fn nobody_is_known_before_the_first_list_with_points() {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    let list = List {
        points: None,
        ..listed(0, &["mch_a"], &[])
    };
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    step(&mut m, devices(&["mch_a"]));
    assert!(m.kept.nets.is_empty() && m.kernel.taps.is_empty());
    assert!(m.named("mch_a", None).is_err());
    whole(&mut m, 0, &["mch_a"], &[]);
    assert_eq!(is(&m, "mch_a"), (OBSERVE, 1));
}

/// Decisions 2 and 3: only a limit on bytes makes a head of a fork.
#[test]
fn a_fork_leaves_its_tree_with_a_limit_of_its_own_and_with_nothing_else() {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    whole(&mut m, 0, &["mch_a"], &[]);
    step(&mut m, Input::Choose(1, arm()));
    let list = listed(0, &["mch_a", "mch_b"], &[]);
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    // Nobody looked at the layers yet: sentryctl may ask again in a moment.
    for choice in [Choice::Disarm, arm_with(0, 5)] {
        let refusal = refused(&mut m, 2, choice);
        assert!(refusal.soon, "{refusal:?}");
    }
    whole(&mut m, 0, &["mch_a", "mch_b"], &[]);
    for choice in [Choice::Disarm, arm_with(0, 5)] {
        let refusal = refused(&mut m, 2, choice);
        assert!(
            !refusal.soon && refusal.why.contains("the budget of mch_a"),
            "{refusal:?}"
        );
    }
    // Other rules, the same budget.
    step(&mut m, Input::Choose(2, allow(&["b.com"])));
    let net = &m.kept.nets[&2];
    let Standing::Enforce(rules) = &net.standing else {
        panic!("{net:?}")
    };
    assert!(rules.allows("b.com") && !rules.allows("example.com"));
    assert_eq!((is(&m, "mch_b"), rules.limits.tx), ((ENFORCE, 1), LIMIT));

    // Its fork from before stays where it was, and one from after is its own.
    let mut before = m.clone();
    whole(&mut before, 0, &["mch_a", "mch_b", "mch_c"], &[]);
    step(&mut before, Input::Choose(2, arm_with(9, 5)));
    assert_eq!((is(&before, "mch_c"), before.sharers(1)), ((ENFORCE, 1), 2));
    step(&mut m, Input::Choose(2, arm_with(9, 5)));
    // The first reset: what it sent on the budget of its head is not spent of its own.
    assert_eq!((m.kernel.budget[&2].limit_tx, m.kernel.spent[&2]), (9, 1));
    whole(&mut m, 0, &["mch_a", "mch_b", "mch_c"], &[]);
    assert_eq!(
        (is(&m, "mch_b"), is(&m, "mch_c")),
        ((ENFORCE, 2), (ENFORCE, 2))
    );
    // It is a head now, so it can be disarmed.
    step(&mut m, Input::Choose(2, Choice::Disarm));
    assert_eq!((is(&m, "mch_b").0, is(&m, "mch_c").0), (OBSERVE, OBSERVE));
    assert_eq!(is(&m, "mch_a"), (ENFORCE, 1));
}

/// A label or the default makes a head as an order does. A fork has the labels of its parent.
#[test]
fn a_fork_of_a_machine_armed_by_the_file_spends_its_budget() {
    let web = "[policy.web]\nallow = [\"a.com\"]\nbudget = { tx_bytes = 9, rx_bytes = 0, action = \"egress_none\" }";
    let default = format!("default = \"web\"\n{web}");
    for (file, label) in [(default.as_str(), None), (web, Some("web"))] {
        let policies = Policies::parse(file).unwrap();
        let mut m = started(Kept::default(), Kernel::default(), policies);
        for there in [&["mch_a"][..], &["mch_a", "mch_b", "mch_c"]] {
            let mut list = listed(0, there, &[]);
            for row in &mut list.rows {
                let labels = label.iter();
                row.labels = labels
                    .map(|it| (POLICY_LABEL.to_string(), it.to_string()))
                    .collect();
            }
            step(&mut m, Input::Cluster(ClusterInput::List(list)));
            step(&mut m, Input::Sources(layers(EVENT_WAITS, there)));
            step(&mut m, devices(there));
        }
        for machine in ["mch_a", "mch_b", "mch_c"] {
            assert_eq!(is(&m, machine), (ENFORCE, 1), "{machine} {file}");
        }
        assert_eq!((m.kernel.budget[&1].limit_tx, m.sharers(1)), (9, 3));
    }
}

/// Without a limit in it the whole tree has none left.
#[test]
fn a_new_order_for_the_head_reaches_every_member() {
    let mut m = family(arm());
    step(&mut m, Input::Choose(1, allow(&["b.com"])));
    for (vid, machine) in (1..).zip(["mch_a", "mch_b", "mch_c"]) {
        let Standing::Enforce(rules) = &m.kept.nets[&vid].standing else {
            panic!("{machine}")
        };
        assert!(rules.allows("b.com") && !rules.allows("example.com"));
        assert_eq!(is(&m, machine), (ENFORCE, 1), "{machine}");
    }
    assert_eq!(m.kernel.budget[&1].limit_tx, 0);
}

/// Decision 3: the end of the rules is the end for all, also for one with rules of its own.
#[test]
fn a_disarmed_head_leaves_no_member_with_rules() {
    let mut m = family(arm());
    step(&mut m, Input::Choose(2, allow(&["b.com"])));
    step(&mut m, Input::Choose(1, Choice::Disarm));
    for machine in ["mch_a", "mch_b", "mch_c"] {
        assert_eq!(is(&m, machine).0, OBSERVE, "{machine}");
    }
    // Rules given after that hold, and make it a head: nobody else holds its forks to anything.
    step(&mut m, Input::Choose(2, allow(&["b.com"])));
    assert_eq!(is(&m, "mch_b"), (ENFORCE, 2));
    assert_eq!(m.kernel.budget[&2].limit_tx, 0);
    // Armed again, the old head has those back that are still under it.
    step(&mut m, Input::Choose(1, arm()));
    assert_eq!(
        (is(&m, "mch_c"), is(&m, "mch_b")),
        ((ENFORCE, 1), (ENFORCE, 2))
    );
}

/// The same with a second net, `eth1`, which has no TAP.
fn with_eth1(at: u64, all: &[Machine], also: &[Machine]) -> List {
    let mut list = listed(at, all, &[]);
    list.rows.extend(also.iter().map(|id| MachineRow {
        net: "eth1".into(),
        address: None,
        ..row(id, true)
    }));
    list
}

/// Decision 4: a limit on one net of a fork would leave the others with none.
#[test]
fn a_fork_leaves_its_tree_with_all_its_nets() {
    let two = ["mch_a", "mch_b"];
    let policies = Policies::parse("[policy.web]\nallow = [\"b.com\"]").unwrap();
    let mut m = started(Kept::default(), Kernel::default(), policies);
    let list = |list| Input::Cluster(ClusterInput::List(list));
    step(&mut m, list(with_eth1(0, &["mch_a"], &["mch_a"])));
    let vid = |m: &Machines, machine: &str, net: &str| m.named(machine, Some(net)).unwrap();
    let head = [vid(&m, "mch_a", "eth0"), vid(&m, "mch_a", "eth1")];
    let web = Choice::Arm {
        policy: ArmPolicy::Named("web".into()),
        ports: vec![],
        budget: None,
    };
    step(&mut m, Input::Choose(head[0], arm()));
    step(&mut m, Input::Choose(head[1], web));
    step(&mut m, list(with_eth1(0, &two, &two)));
    step(&mut m, Input::Sources(layers(EVENT_WAITS, &two)));
    let its = [vid(&m, "mch_b", "eth0"), vid(&m, "mch_b", "eth1")];
    let roots = |m: &Machines| its.map(|vid| m.kept.nets[&vid].owner.root);
    assert_eq!(roots(&m), head);
    step(&mut m, Input::Choose(its[0], arm()));
    assert_eq!(roots(&m), [its[0]; 2]);
    assert_eq!(m.kept.nets[&its[1]].policy(), Some("web"));
    // Without its limit the other net would have none.
    let mut gone = m.clone();
    step(&mut gone, removed("mch_b"));
    for m in [&mut gone, &mut m] {
        let refusal = refused(m, its[0], Choice::Disarm);
        assert!(refusal.why.contains("mch_b/eth1"), "{refusal:?}");
    }
    step(&mut m, Input::Choose(its[1], Choice::Disarm));
    step(&mut m, Input::Choose(its[0], Choice::Disarm));
    assert!(
        its.iter()
            .all(|vid| m.kept.nets[vid].standing == Standing::Watch)
    );
}

/// A fork without an answer, and one with a net that its head does not have.
#[test]
fn an_order_with_a_limit_holds_for_nets_that_have_no_rules_yet() {
    for answered in [false, true] {
        let mut m = started(Kept::default(), Kernel::default(), Policies::default());
        whole(&mut m, 0, &["mch_a"], &[]);
        step(&mut m, Input::Choose(1, arm()));
        let two = ["mch_a", "mch_b"];
        let list = with_eth1(0, &two, &["mch_b"]);
        step(&mut m, Input::Cluster(ClusterInput::List(list)));
        if answered {
            step(&mut m, Input::Sources(layers(EVENT_WAITS, &two)));
        }
        assert_eq!(m.kept.record.tree("mch_b").is_some(), answered);
        let its = ["eth0", "eth1"].map(|net| m.named("mch_b", Some(net)).unwrap());
        step(&mut m, Input::Choose(its[0], arm()));
        for vid in its {
            let net = &m.kept.nets[&vid];
            let holds = matches!(net.standing, Standing::Enforce(_));
            assert!(holds && net.owner.root == its[0], "{answered} {net:?}");
        }
    }
}

#[test]
fn a_net_that_nobody_spoke_of_is_shut_on_an_armed_machine() {
    let mut m = family(arm());
    let all = ["mch_a", "mch_b", "mch_c"];
    let list = with_eth1(0, &all, &["mch_a"]);
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    let new = m.named("mch_a", Some("eth1")).unwrap();
    let net = &m.kept.nets[&new];
    assert_eq!(net.standing, Standing::Unresolved);
    assert!(m.shut(net).unwrap().contains("arm it with --net eth1"));
    step(&mut m, Input::Choose(new, Choice::Disarm));
    assert_eq!(m.kept.nets[&new].standing, Standing::Watch);
    // This head has no such net, so there are no rules to follow.
    let mut m = family(arm());
    let list = with_eth1(0, &all, &["mch_b"]);
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    let new = m.named("mch_b", Some("eth1")).unwrap();
    assert_eq!(m.kept.nets[&new].standing, Standing::Unresolved);
    assert!(
        m.shut(&m.kept.nets[&new])
            .unwrap()
            .contains("has no net eth1")
    );
    let refusal = refused(&mut m, new, allow(&[]));
    assert!(refusal.why.contains("has no net eth1"), "{refusal:?}");
    step(&mut m, Input::Choose(new, arm()));
    assert_eq!(m.kept.nets[&new].owner.root, new);
}

/// Decision 6: whoever is given a policy again starts anew, and its forks are found under it.
#[test]
fn after_a_lost_file_a_policy_makes_one_tree_of_a_machine_and_its_forks() {
    let web = Policies::parse("[policy.web]\nallow = []").unwrap();
    let all = ["mch_a", "mch_b", "mch_c"];
    let lost = |labels: &[Machine]| {
        let kernel = family(arm()).kernel;
        let mut m = started(Kept::default(), kernel, web.clone());
        let mut list = listed(0, &all, &[]);
        for row in &mut list.rows {
            if labels.contains(&&*row.machine) {
                row.labels.insert(POLICY_LABEL.into(), "web".into());
            }
        }
        step(&mut m, Input::Cluster(ClusterInput::List(list)));
        step(&mut m, Input::Sources(layers(EVENT_WAITS, &all)));
        step(&mut m, devices(&all));
        m
    };
    for labels in [&["mch_a", "mch_b"][..], &["mch_a"]] {
        let m = lost(labels);
        let root = m.named("mch_a", None).unwrap();
        for machine in all {
            assert_eq!(is(&m, machine), (ENFORCE, root), "{machine}");
        }
    }
    let mut m = lost(&[]);
    assert!(all.iter().all(|machine| is(&m, machine).0 == SHUT));
    let root = m.named("mch_a", None).unwrap();
    let refusal = refused(&mut m, root, Choice::Disarm);
    assert!(
        !refusal.soon && refusal.why.contains("--max-tx-bytes"),
        "{refusal:?}"
    );
    let unknown = m.unknown();
    assert_eq!(unknown.len(), 3);
    assert!(
        unknown
            .iter()
            .any(|(machine, _, order)| *machine == "mch_a" && *order)
    );
    step(&mut m, Input::Choose(root, allow(&[])));
    step(&mut m, Input::Sources(layers(EVENT_WAITS, &all)));
    for machine in all {
        assert_eq!(is(&m, machine), (ENFORCE, root), "{machine}");
    }
    assert!(m.unknown().is_empty());
}

/// A fork that was started from the disk alone has no memory of its parent's. Its disk is a copy of the
/// Point's: with the parent's live layer on top, or one that was the live layer before sentry came.
#[test]
fn a_fork_without_the_memory_of_its_parent_is_known_by_its_disk() {
    for copied in ["lyr_mch_a", "lyr_before"] {
        let mut m = started(Kept::default(), Kernel::default(), Policies::default());
        let disk = |layers: &[&str]| layers.iter().map(ToString::to_string).collect::<Vec<_>>();
        let see = |m: &mut Machines, machines: &[Machine]| {
            let mut sources = sources(
                EVENT_WAITS,
                &machines.iter().map(|id| (*id, &[][..])).collect::<Vec<_>>(),
            );
            let disks = sources.disks.as_mut().unwrap();
            disks.insert("dsk_point_of_mch_a".into(), disk(&["image", copied]));
            if copied == "lyr_before" {
                disks.insert("dsk_mch_a".into(), disk(&["image", copied, "lyr_mch_a"]));
            }
            if machines.contains(&"mch_b") {
                disks.insert("dsk_mch_b".into(), disk(&["image", copied, "lyr_mch_b"]));
            }
            step(m, Input::Sources(sources));
        };
        let list = |machines: &[Machine], runs: bool| {
            let mut list = listed(0, machines, &["mch_a"]);
            if let Some(b) = list.machines.iter_mut().find(|its| its.machine == "mch_b") {
                b.runs = runs;
                b.from = (!runs).then(|| "pnt_1".into());
            }
            Input::Cluster(ClusterInput::List(list))
        };
        step(&mut m, list(&["mch_a"], true));
        step(&mut m, Input::Choose(1, arm()));
        see(&mut m, &["mch_a"]);
        step(&mut m, created("mch_b"));
        step(&mut m, list(&["mch_a", "mch_b"], false));
        step(&mut m, list(&["mch_a", "mch_b"], true));
        see(&mut m, &["mch_a", "mch_b"]);
        step(&mut m, devices(&["mch_a", "mch_b"]));
        assert_eq!(is(&m, "mch_b"), (ENFORCE, 1), "{copied}");
    }
}

/// An answer is final, so it waits for the event that says that the machine is new.
#[test]
fn a_machine_that_no_event_told_of_is_looked_at_a_second_later() {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    whole(&mut m, 0, &["mch_a"], &[]);
    let b = |m: &mut Machines| {
        let list = listed(5 * S, &["mch_a", "mch_b"], &[]);
        step(m, Input::Cluster(ClusterInput::List(list)));
    };
    let mut told = m.clone();
    b(&mut m);
    assert_eq!(m.waiting(6 * S - 1), []);
    step(
        &mut m,
        Input::Sources(layers(6 * S - 1, &["mch_a", "mch_b"])),
    );
    assert_eq!(m.kept.record.tree("mch_b"), None);
    assert_eq!(m.waiting(6 * S), [("mch_b", true)]);
    step(&mut told, created("mch_b"));
    b(&mut told);
    assert_eq!(told.waiting(5 * S), [("mch_b", true)]);
    // Only what was read says nothing new until it changes.
    let mut nothing = layers(6 * S, &["mch_a"]);
    step(&mut m, Input::Sources(nothing.clone()));
    assert_eq!(m.waiting(6 * S), [("mch_b", false)]);
    nothing = layers(6 * S, &["mch_a", "mch_b"]);
    nothing.disks = None;
    step(&mut m, Input::Sources(nothing));
    assert_eq!(m.waiting(6 * S), [("mch_b", true)]);
}

/// The fork is asked about first, and the answer for its parent comes in the same look.
#[test]
fn one_look_finds_an_answer_for_a_whole_family() {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    step(&mut m, list(vec![]));
    let new = ["mch_1", "mch_2"].map(|id| MachineRow {
        address: None,
        ..row(id, true)
    });
    step(&mut m, list(new.into()));
    let its = sources(EVENT_WAITS, &[("mch_1", &["mch_2.1"]), ("mch_2", &[])]);
    step(&mut m, Input::Sources(its));
    assert!(m.unknown().is_empty(), "{:?}", m.unknown());
}

#[test]
fn a_member_follows_a_policy_that_left_the_file_as_its_head_does() {
    let mut m = family(arm());
    let gone = |m: &Machines| [1, 2].map(|vid| m.policy_gone(&m.kept.nets[&vid]));
    assert_eq!(gone(&m), [false; 2]);
    let web = Policies::parse("[policy.web]\nallow = []").unwrap();
    step(&mut m, Input::Policies(web));
    let named = Choice::Arm {
        policy: ArmPolicy::Named("web".into()),
        ports: vec![],
        budget: None,
    };
    step(&mut m, Input::Choose(1, named));
    assert_eq!(gone(&m), [false; 2]);
    step(&mut m, Input::Policies(Policies::default()));
    assert_eq!(gone(&m), [true; 2]);
}

#[test]
fn without_its_file_sentryd_trusts_nobody_and_gives_no_vid_twice() {
    let m = settled(Some(arm()), "");
    let mut lost = started(Kept::default(), m.kernel, Policies::default());
    step(&mut lost, list(vec![row("a", true)]));
    step(&mut lost, up(&[(7, "a", IP)]));
    let meta = lost.kernel.taps[&7];
    assert_eq!((meta.vid, meta.state), (2, tap_state::UNRESOLVED));
    assert!(!lost.kernel.vids().contains(&1));
}

#[test]
fn machines_armed_by_the_version_before_stay_shut() {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    m.hold([IP]);
    step(&mut m, list(vec![row("a", true)]));
    step(&mut m, up(&[(7, "a", IP)]));
    assert_eq!(m.kernel.taps[&7].state, tap_state::UNRESOLVED);
    // The next machine with its address is another one.
    step(&mut m, created("mch_b"));
    step(&mut m, list(vec![row("mch_b", true)]));
    step(&mut m, up(&[(8, "mch_b", IP)]));
    step(&mut m, Input::Sources(sources(0, &[("mch_b", &[])])));
    assert_eq!(m.kernel.taps[&8].state, tap_state::OBSERVE);
}

#[test]
fn a_grant_needs_the_right_machine_name_and_address() {
    let mut m = settled(Some(allow(&["a.com"])), "");
    let mut ask = |machine: &str, name: &str, ip: Ipv4Addr, to: Ipv4Addr| {
        m.grant(ip, machine, name, &[to], 9_999, 5 * S, outside(None))
            .map(|g| (g.accepted.len(), g))
    };
    let other = Ipv4Addr::new(10, 64, 0, 9);
    assert!(ask("b", "a.com", IP, SITE).is_err());
    assert!(ask("", "a.com", IP, SITE).is_err());
    assert!(ask("a", "b.com", IP, SITE).is_err());
    assert!(ask("a", "a.com", other, SITE).is_err());
    assert_eq!(ask("a", "a.com", IP, other).unwrap().0, 0);
    let (taken, granted) = ask("a", "A.com.", IP, SITE).unwrap();
    assert_eq!((taken, granted.ttl_secs), (1, 300));
    let [MapWrite::Grant(key, val)] = granted.writes[..] else {
        panic!("{:?}", granted.writes)
    };
    assert_eq!(
        key,
        GrantKey {
            vid: 1,
            dst_ip: SITE.into()
        }
    );
    assert_eq!(val.slot[0].expires_ns, (5 + 300 + 30) * S);
}

#[test]
fn grants_end_one_name_at_a_time_and_one_machine_cannot_fill_the_map() {
    let mut m = settled(Some(allow(&["*"])), "");
    give(&mut m, "a.com", SITE, 100 * S);
    give(&mut m, "b.com", SITE, 0);
    let val = m.kernel.grants[&(1, SITE.into())];
    assert_eq!(val.slot.map(|slot| slot.expires_ns / S), [190, 90, 0, 0]);
    // An older answer does not shorten a newer one.
    give(&mut m, "a.com", SITE, 0);
    assert_eq!(m.kernel.grants[&(1, SITE.into())], val);
    let none = HashSet::new();
    assert_eq!(m.stale(150 * S, &none), []);
    assert_eq!(m.stale(191 * S, &none).len(), 1);
    // A connection still stands on it, and the policy changes: the kernel looks for the name again.
    assert_eq!(m.stale(191 * S, &[(1, SITE.into())].into()), []);
    step(&mut m, Input::Choose(1, allow(&["a.com", "c.com"])));
    let held = m.kernel.grants[&(1, SITE.into())].slot;
    assert_eq!(held.map(|slot| slot.expires_ns / S), [190, 0, 0, 0]);
    step(&mut m, Input::Choose(1, allow(&["*"])));

    for i in 0..MOST_GRANTS as u32 + 5 {
        give(
            &mut m,
            "a.com",
            Ipv4Addr::from(0x0101_0000 + i),
            u64::from(i) + 200 * S,
        );
    }
    assert_eq!(m.kernel.grants.len(), MOST_GRANTS);
    assert!(
        !m.kernel.grants.contains_key(&(1, SITE.into())),
        "the oldest goes first"
    );
}

#[test]
fn every_address_that_the_guest_is_told_has_its_grant() {
    let mut m = settled(Some(allow(&["*"])), "");
    let ask = |m: &mut Machines, first: u32, many: u32, ttl: u64| {
        let ips: Vec<_> = (first..first + many).map(Ipv4Addr::from).collect();
        let granted = m.grant(IP, "a", "a.com", &ips, ttl, 0, outside(None));
        let granted = granted.unwrap();
        granted.writes.iter().for_each(|write| m.kernel.did(write));
        granted
    };
    // One answer alone does not go beyond the limit either.
    let all = ask(&mut m, 0x0101_0000, MOST_GRANTS as u32 + 5, 300);
    assert_eq!((all.accepted.len(), all.refused.len()), (MOST_GRANTS, 5));
    assert_eq!(m.kernel.grants.len(), MOST_GRANTS);
    // These end before all that are there.
    let few = ask(&mut m, 0x0102_0000, 4, 60);
    assert_eq!(few.accepted.len(), 4);
    for ip in few.accepted {
        assert!(m.kernel.grants.contains_key(&(1, ip.into())), "{ip}");
    }
    assert_eq!(m.kernel.grants.len(), MOST_GRANTS);
}

#[test]
fn names_are_judged_by_the_policy_the_network_and_the_egress() {
    let mut m = settled(Some(allow(&["a.com"])), "");
    let peer = |name: &str, network: &str, answers, d| MachineRow {
        network: network.into(),
        names: vec![name.into()],
        address: Some(Ipv4Addr::new(10, 64, 0, d)),
        ..row(&format!("peer{d}"), answers)
    };
    let rows = vec![
        row("a", true),
        peer("db", "net", true, 3),
        peer("db", "net", true, 4),
        peer("off", "net", false, 5),
        peer("far", "elsewhere", true, 6),
    ];
    step(&mut m, list(rows));
    let ask = |name: &str, qtype, shut| match m.decide(IP, "a", name, qtype, outside(shut)) {
        CtrlResponse::Decision { allow, local, .. } => (allow, local),
        other => panic!("{other:?}"),
    };
    let both = Some(vec!["10.64.0.3".to_string(), "10.64.0.4".to_string()]);
    assert_eq!(ask("a.com", 1, None), (true, None));
    assert_eq!(ask("b.com", 1, None), (false, None));
    assert_eq!(ask("DB.", 1, None), (true, both.clone()));
    assert_eq!(ask("db", 28, None), (true, Some(vec![])));
    assert!(!ask("off", 1, None).0);
    assert!(!ask("far", 1, None).0);
    // After a breach no question may leave, but the own network still answers.
    assert_eq!(ask("a.com", 1, Some("shut")), (false, None));
    assert_eq!(ask("db", 1, Some("shut")), (true, both));
    // Without east-west a neighbour is a name like any other, and a peer that is gone is none.
    let alone = "[policy.alone]\nallow = [\"a.com\"]\neast_west = false";
    step(&mut m, Input::Policies(Policies::parse(alone).unwrap()));
    step(&mut m, removed("peer3"));
    let ask = |m: &Machines, name: &str| match m.decide(IP, "a", name, 1, outside(None)) {
        CtrlResponse::Decision { allow, local, .. } => (allow, local),
        other => panic!("{other:?}"),
    };
    assert_eq!(ask(&m, "db").1, Some(vec!["10.64.0.4".to_string()]));
    let alone = Choice::Arm {
        policy: ArmPolicy::Named("alone".into()),
        ports: vec![],
        budget: None,
    };
    step(&mut m, Input::Choose(1, alone));
    assert_eq!(m.kernel.taps[&7].east_west, 0);
    assert_eq!(ask(&m, "db"), (false, None));
    assert_eq!(ask(&m, "a.com"), (true, None));
    // The egress or the budget cannot be read: no refusal either, but the own network answers.
    let ask = |name| m.decide(IP, "a", name, 1, Err(anyhow::anyhow!("no entry yet")));
    assert!(matches!(ask("a.com"), CtrlResponse::Error { .. }));
    // Not known, or not yet: no refusal, so that the gateway asks again.
    for (ip, machine) in [(IP, "b"), (Ipv4Addr::new(10, 64, 0, 9), "a")] {
        let said = m.decide(ip, machine, "a.com", 1, outside(None));
        assert!(matches!(said, CtrlResponse::Error { .. }), "{said:?}");
    }
}

/// The state file has no names of neighbours. Until a list comes nobody can say that one is none.
#[test]
fn after_a_start_a_name_that_may_be_a_neighbours_waits_for_the_first_list() {
    let said = |m: &Machines, name: &str, shut, observing| {
        let outside = Ok(Outside { shut, observing });
        match m.decide(IP, "a", name, 1, outside) {
            CtrlResponse::Decision { allow, .. } => Some(allow),
            _ => None,
        }
    };
    let again = |choice: Option<Choice>| {
        let before = settled(choice, "");
        let mut m = started(before.kept, before.kernel, Policies::default());
        step(&mut m, up(&[(7, "a", IP)]));
        m
    };
    let mut m = again(Some(allow(&["a.com"])));
    let any = again(Some(allow(&["*"])));
    for m in [&m, &any] {
        for name in ["db", "DB."] {
            assert_eq!(said(m, name, None, false), None);
            assert_eq!(said(m, name, None, true), None);
            assert_eq!(said(m, name, Some("shut"), false), None);
        }
        assert_eq!(said(m, "a.com", None, false), Some(true));
        assert_eq!(said(m, "a.com", Some("shut"), false), Some(false));
    }
    // A neighbour's name can have a dot, but one that may be asked outside goes on.
    assert_eq!(said(&m, "b.com", None, false), None);
    assert_eq!(said(&m, "b.com", None, true), Some(true));
    assert_eq!(said(&any, "b.com", None, false), Some(true));
    let listed = again(Some(allow(&["db"])));
    assert_eq!(said(&listed, "db", None, false), Some(true));
    let watched = again(None);
    assert_eq!(said(&watched, "db", None, false), None);
    assert_eq!(said(&watched, "b.com", None, false), Some(true));
    step(&mut m, list(vec![row("a", true)]));
    assert_eq!(said(&m, "db", None, false), Some(false));
    assert_eq!(said(&m, "b.com", None, false), Some(false));
}

/// The operator's way out: while the kernel drops nothing, no name is refused for the policy either.
#[test]
fn a_node_that_observes_refuses_no_name_of_an_armed_machine() {
    let mut m = settled(Some(allow(&["a.com"])), "");
    let observing = |shut| {
        let observing = true;
        Ok(Outside { shut, observing })
    };
    let said = |m: &Machines, shut| match m.decide(IP, "a", "b.com", 1, observing(shut)) {
        CtrlResponse::Decision { allow, reason, .. } => (allow, reason),
        other => panic!("{other:?}"),
    };
    assert_eq!(said(&m, None), (true, "only watched".into()));
    m.own = own(&[]);
    let granted = m.grant(IP, "a", "b.com", &[SITE, IP], 60, 0, observing(None));
    let granted = granted.unwrap();
    assert_eq!(granted.accepted, [SITE]);
    assert!(granted.writes.is_empty(), "it would outlive the mode");
    // virtax itself lets nothing out.
    assert!(!said(&m, Some("its egress is nothing")).0);
}

#[test]
fn a_request_names_a_net_when_there_are_several() {
    let second = MachineRow {
        net: "eth1".into(),
        ..row("a", true)
    };
    let mut m = settled(None, "");
    assert_eq!(m.named("a", None).unwrap(), 1);
    step(&mut m, list(vec![row("a", true), second]));
    assert_eq!(m.named("a", Some("eth1")).unwrap(), 2);
    for (machine, net) in [("a", None), ("a", Some("eth2"))] {
        let error = m.named(machine, net).unwrap_err().to_string();
        assert!(error.contains("eth0, eth1"), "{error}");
    }
    assert!(m.named("b", None).is_err());
}

/// S4: a write that fails holds up its own machine alone, and is tried again.
#[test]
fn a_failed_write_stops_one_machine_and_is_repeated() {
    let two = Ipv4Addr::new(10, 64, 0, 3);
    let second = MachineRow {
        address: Some(two),
        ..row("b", true)
    };
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    step(&mut m, list(vec![row("a", true), second]));
    let writes = m.step(up(&[(7, "a", IP), (8, "b", two)]));
    let failed = carry_out(&mut m.kernel, writes, |write| match write {
        MapWrite::NewCounters(1) => anyhow::bail!("no memory"),
        _ => Ok(()),
    });
    assert_eq!(failed.into_keys().collect::<Vec<_>>(), [1]);
    assert_eq!(m.kernel.taps.keys().collect::<Vec<_>>(), [&8]);
    step(&mut m, up(&[(7, "a", IP), (8, "b", two)]));
    assert_eq!(m.kernel.taps.len(), 2);
}

/// `mch_a` and `mch_b`, a fork of it, without TAPs.
fn forked(choice: Choice) -> (Machines, Ipv4Addr) {
    let two = Ipv4Addr::new(10, 64, 0, 3);
    let fork = MachineRow {
        address: Some(two),
        ..row("mch_b", true)
    };
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    step(&mut m, list(vec![row("mch_a", true)]));
    step(&mut m, Input::Choose(1, choice));
    step(&mut m, list(vec![row("mch_a", true), fork]));
    let fork = sources(EVENT_WAITS, &[("mch_b", &["mch_a.1"])]);
    step(&mut m, Input::Sources(fork));
    (m, two)
}

#[test]
fn a_fork_does_not_start_without_the_budget_of_its_root_and_resets_it_once() {
    let (mut m, two) = forked(arm());
    // The fork's TAP comes before the root's, so that it would be written first.
    let taps = [(7, "mch_b", two), (8, "mch_a", IP)];
    let writes = m.step(up(&taps));
    let failed = carry_out(&mut m.kernel, writes, |write| match write {
        MapWrite::Budget(1, _) => bail!("no memory"),
        _ => Ok(()),
    });
    assert_eq!(failed.into_keys().collect::<Vec<_>>(), [1]);
    assert!(m.kernel.taps.is_empty(), "{:?}", m.kernel.taps);
    step(&mut m, up(&taps));
    assert_eq!(m.kernel.taps.len(), 2);
    let resets = |writes: &[MapWrite]| {
        let resets = writes
            .iter()
            .filter(|w| matches!(w, MapWrite::ResetSpent(1, _)));
        resets.count()
    };
    // Twice would lose what was counted in between.
    assert_eq!(resets(&step(&mut m, Input::ResetBudget(1))), 1);
    // Asleep, all of them: the answer says that the bytes are 0, so they are.
    step(&mut m, up(&[]));
    assert_eq!(resets(&step(&mut m, Input::ResetBudget(1))), 1);
    // The root is gone: the fork keeps its budget.
    step(&mut m, up(&taps));
    step(&mut m, removed("mch_a"));
    assert!(m.kernel.budget.contains_key(&1) && m.kept.nets.contains_key(&1));
    assert_eq!(m.kernel.taps.keys().collect::<Vec<_>>(), [&7]);
}

#[test]
fn a_failed_removal_does_not_hold_up_another() {
    let (mut m, two) = forked(Choice::Disarm);
    step(&mut m, up(&[(7, "mch_a", IP), (8, "mch_b", two)]));
    let writes = m.step(up(&[]));
    let failed = carry_out(&mut m.kernel, writes, |write| match write {
        MapWrite::DropTap(7) => bail!("busy"),
        _ => Ok(()),
    });
    assert_eq!(failed.len(), 1);
    assert_eq!(m.kernel.taps.keys().collect::<Vec<_>>(), [&7]);
}

#[test]
fn the_tap_of_a_removed_machine_is_nobodys() {
    let mut m = settled(Some(Choice::Disarm), "");
    let writes = step(&mut m, removed("a"));
    assert!(writes.contains(&MapWrite::DropTap(7)), "{writes:?}");
    // Not before a list has it again.
    step(&mut m, up(&[(7, "a", IP), (8, "a", IP)]));
    assert!(m.kernel.taps.is_empty());
}

#[test]
fn an_index_or_an_address_that_changes_hands_takes_nothing_along() {
    let two = Ipv4Addr::new(10, 64, 0, 3);
    let second = |address| MachineRow {
        address: Some(address),
        ..row("mch_b", true)
    };
    let mut m = settled(Some(allow(&["*"])), "");
    step(&mut m, list(vec![row("a", true), second(two)]));
    let free = sources(EVENT_WAITS, &[("mch_b", &[])]);
    step(&mut m, Input::Sources(free));
    step(&mut m, Input::Choose(2, allow(&["b.com"])));
    give(&mut m, "a.com", SITE, 0);
    // The device at 7 is b's now, and upstream has not said its address yet.
    let devices: BTreeMap<_, _> = [(7, tap_name("mch_b", "eth0"))].into();
    let listed = vec![];
    step(
        &mut m,
        Input::Taps {
            listed,
            devices: devices.clone(),
        },
    );
    assert!(
        m.live.is_empty() && m.kernel.taps.is_empty(),
        "{:?}",
        m.live
    );
    let listed = vec![(7, two)];
    step(&mut m, Input::Taps { listed, devices });
    assert_eq!(m.kernel.taps[&7].vid, 2);
    // The same right after a start, when only the maps say what was there.
    let mut again = started(m.kept.clone(), m.kernel.clone(), Policies::default());
    let devices = [(7, tap_name("a", "eth0"))].into();
    let listed = vec![];
    step(&mut again, Input::Taps { listed, devices });
    assert!(again.kernel.taps.is_empty());

    // a's TAP is still there while b has its address already: b is the one that asks.
    step(&mut m, up(&[(7, "a", IP), (8, "mch_b", IP)]));
    step(&mut m, list(vec![second(IP)]));
    assert!(
        m.grant(IP, "mch_b", "b.com", &[SITE], 60, 0, outside(None))
            .is_ok()
    );
    assert!(
        m.grant(IP, "a", "b.com", &[SITE], 60, 0, outside(None))
            .is_err()
    );
    // A TAP with another address than virtax has for the machine is not bound.
    step(&mut m, up(&[(8, "mch_b", two)]));
    assert!(m.kernel.taps.is_empty());
}

#[test]
fn an_address_of_the_cluster_closes_with_its_line_and_a_shut_machine_gets_no_grant() {
    let policy = |cidrs: &str| {
        let text = format!("[policy.web]\nallow = [\"*\"]\ncidrs = [{cidrs}]");
        Input::Policies(Policies::parse(&text).unwrap())
    };
    let web = Choice::Arm {
        policy: ArmPolicy::Named("web".into()),
        ports: vec![],
        budget: None,
    };
    let mut m = settled(None, "");
    let far = Ipv4Addr::new(1, 1, 1, 1);
    // The node has a public address, and the policy lets names lead there.
    m.own = own(&[SITE]);
    step(&mut m, policy(&format!("\"{SITE}/32\"")));
    step(&mut m, Input::Choose(1, web));
    give(&mut m, "a.com", SITE, 0);
    give(&mut m, "a.com", far, 0);
    step(&mut m, policy(""));
    assert_eq!(
        m.kernel.grants.keys().collect::<Vec<_>>(),
        [&(1, far.into())]
    );

    let shut = m.grant(
        IP,
        "a",
        "a.com",
        &[far],
        60,
        0,
        outside(Some("its budget is spent")),
    );
    assert!(shut.is_err_and(|e| e.to_string().contains("spent")));
    m.own = None;
    assert!(
        m.grant(IP, "a", "a.com", &[far], 60, 0, outside(None))
            .is_err()
    );
}

#[test]
fn a_default_or_a_policy_that_leaves_the_file_lowers_nobody() {
    let file = "default = \"web\"\n[policy.web]\nallow = [\"a.com\"]";
    let mut m = settled(None, file);
    assert_eq!(m.kernel.taps[&7].state, tap_state::ENFORCE);
    let gone = |m: &Machines| m.policy_gone(&m.kept.nets[&1]);
    assert!(!gone(&m));
    step(&mut m, Input::Policies(Policies::default()));
    assert_eq!(m.kernel.taps[&7].state, tap_state::ENFORCE);
    assert!(gone(&m));
    // Asleep it is on the list of those who would come back without a filter.
    assert!(m.away().is_empty());
    step(&mut m, up(&[]));
    assert_eq!(m.away().len(), 1);
    step(&mut m, up(&[(9, "a", IP)]));
    step(&mut m, Input::Choose(1, allow(&["b.com"])));
    assert!(!gone(&m));
    step(&mut m, Input::Choose(1, Choice::Disarm));
    assert_eq!(m.kernel.taps[&9].state, tap_state::OBSERVE);
    step(&mut m, up(&[]));
    assert!(m.away().is_empty());
}

#[test]
fn bytes_from_before_a_reset_are_not_kept_and_routed_nets_get_no_record() {
    let mut m = settled(Some(arm()), "");
    let count = |tx, reset| {
        let spent = Spent {
            tx,
            reset,
            ..Spent::default()
        };
        Input::Spent([(1, spent)].into())
    };
    step(&mut m, count(1, 1));
    step(&mut m, Input::ResetBudget(1));
    step(&mut m, count(9, 1));
    assert_eq!(m.kept.nets[&1].spent, (0, 0));
    step(&mut m, count(2, 2));
    assert_eq!(m.kept.nets[&1].spent, (2, 0));
    // The file is older than the maps: the next reset still gets a number of its own.
    let mut kept = m.kept.clone();
    kept.nets.get_mut(&1).unwrap().resets = 0;
    let again = started(kept, m.kernel.clone(), Policies::default());
    assert_eq!(again.kept.nets[&1].resets, 2);

    let routed = MachineRow {
        scope: Some(5),
        ..row("r", true)
    };
    step(&mut m, list(vec![row("a", true), routed]));
    assert_eq!(m.kept.nets.len(), 1);
}

#[test]
fn what_cannot_be_saved_leaves_no_trace_in_memory() {
    let dir = crate::store::tests::dir("take-in");
    let mut store = Store::open(&dir).unwrap();
    let mut m = settled(None, "");
    store.keep(&m.kept).unwrap();
    let blocked = dir.join("state.json.new");
    std::fs::create_dir(&blocked).unwrap();
    let before = format!("{m:?}");
    let default = "default = \"web\"\n[policy.web]\nallow = []";
    let second = row("b", true);
    for input in [
        Input::Choose(1, arm()),
        Input::Policies(Policies::parse(default).unwrap()),
        list(vec![second]),
        removed("a"),
    ] {
        let done = take_in(&mut m, &mut store, input, |write| panic!("{write:?}"));
        assert!(done.is_err());
        assert_eq!(format!("{m:?}"), before);
    }
    std::fs::remove_dir(&blocked).unwrap();
    take_in(&mut m, &mut store, Input::Choose(1, arm()), |_| Ok(())).unwrap();
    assert_eq!(m.kernel.taps[&7].state, tap_state::ENFORCE);
    assert_eq!(store.kept(), &m.kept);
    std::fs::remove_dir_all(&dir).unwrap();
}

// ---- rules that nothing held before the review of 23 December

const TWO: [Machine; 2] = ["mch_a", "mch_b"];

/// `mch_b` stands on a copy of `mch_a`'s disk, and its memory names nobody.
fn bare(at: u64, machines: &[Machine]) -> Sources {
    let mut all = layers(at, machines);
    all.held.as_mut().unwrap().get_mut("mch_b").unwrap()[0]
        .under
        .clear();
    all
}

fn seen_by_list(m: &mut Machines, machines: &[Machine], points: &[Machine]) {
    let list = listed(0, machines, points);
    step(m, Input::Cluster(ClusterInput::List(list)));
}

fn armed_a() -> Machines {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    whole(&mut m, 0, &["mch_a"], &[]);
    step(&mut m, Input::Choose(1, arm()));
    m
}

#[test]
fn a_stop_that_only_an_event_told_of_counts() {
    let mut m = armed_a();
    step(&mut m, created("mch_b"));
    seen_by_list(&mut m, &TWO, &[]);
    for runs in [false, true] {
        let machine = "mch_b".to_string();
        step(
            &mut m,
            Input::Cluster(ClusterInput::Phase { machine, runs }),
        );
    }
    seen_by_list(&mut m, &TWO, &[]);
    step(&mut m, Input::Sources(bare(EVENT_WAITS, &TWO)));
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Under("mch_a")));
}

#[test]
fn a_gap_in_the_events_may_hide_a_stop() {
    let mut m = armed_a();
    step(&mut m, created("mch_b"));
    seen_by_list(&mut m, &TWO, &[]);
    step(&mut m, Input::Cluster(ClusterInput::Again));
    seen_by_list(&mut m, &TWO, &[]);
    step(&mut m, Input::Sources(bare(EVENT_WAITS, &TWO)));
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Under("mch_a")));
}

/// Head and fork with two nets each: eth0 has the limit, eth1 has rules and a rate.
fn two_nets() -> (Machines, [u32; 2], [u32; 2]) {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    let list = |list| Input::Cluster(ClusterInput::List(list));
    step(&mut m, list(with_eth1(0, &["mch_a"], &["mch_a"])));
    let vids = |m: &Machines, machine: &str| {
        ["eth0", "eth1"].map(|net| m.named(machine, Some(net)).unwrap())
    };
    let head = vids(&m, "mch_a");
    step(&mut m, Input::Choose(head[0], arm()));
    let slow = Choice::Arm {
        policy: ArmPolicy::Allow(vec!["b.com".into()]),
        ports: vec![],
        budget: Some(BudgetSpec {
            tx_bytes: 0,
            rx_bytes: 0,
            action: "none".into(),
            rate_bytes_per_sec: 5,
            burst_bytes: 9,
        }),
    };
    step(&mut m, Input::Choose(head[1], slow));
    step(&mut m, list(with_eth1(0, &TWO, &TWO)));
    step(&mut m, Input::Sources(layers(EVENT_WAITS, &TWO)));
    let its = vids(&m, "mch_b");
    (m, head, its)
}

fn lets(m: &Machines, vid: u32, name: &str) -> bool {
    matches!(&m.kept.nets[&vid].standing, Standing::Enforce(rules) if rules.allows(name))
}

#[test]
fn a_limit_on_the_second_net_is_that_nets_own() {
    let (mut m, _, its) = two_nets();
    step(&mut m, Input::Choose(its[0], arm()));
    step(&mut m, Input::Choose(its[1], arm_with(9, 0)));
    assert_eq!(its.map(|vid| m.kept.nets[&vid].owner.root), its);
}

#[test]
fn a_limit_on_one_net_of_a_fork_leaves_the_other_its_rate() {
    for ordered in [false, true] {
        let (mut m, _, its) = two_nets();
        if ordered {
            step(&mut m, Input::Choose(its[1], allow(&["c.com"])));
        }
        let taps = Input::Taps {
            listed: vec![(8, address("mch_b")), (18, Ipv4Addr::new(10, 64, 0, 9))],
            devices: [(8, "eth0"), (18, "eth1")]
                .map(|(ifindex, net)| (ifindex, tap_name("mch_b", net)))
                .into(),
        };
        step(&mut m, taps);
        assert_eq!(m.kernel.rate[&its[1]], (5, 9));
        step(&mut m, Input::Choose(its[0], arm()));
        assert_eq!(m.kept.nets[&its[1]].owner.root, its[0]);
        assert_eq!(m.kernel.rate[&its[1]], (5, 9), "{ordered}");
    }
}

#[test]
fn the_end_of_eth0_leaves_the_orders_of_eth1() {
    let (mut m, head, its) = two_nets();
    step(&mut m, Input::Choose(its[1], allow(&["c.com"])));
    assert!(lets(&m, its[1], "c.com"));
    step(&mut m, Input::Choose(head[0], Choice::Disarm));
    assert!(lets(&m, its[1], "c.com"));
}

#[test]
fn a_machine_that_an_event_told_of_outlives_an_older_list() {
    let mut m = armed_a();
    step(&mut m, created("mch_b"));
    seen_by_list(&mut m, &["mch_a"], &[]);
    seen_by_list(&mut m, &TWO, &[]);
    step(&mut m, Input::Sources(bare(EVENT_WAITS, &TWO)));
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Free));
}

#[test]
fn a_removed_head_is_known_by_the_disk_of_its_point() {
    let mut m = armed_a();
    let disk = |layers: &[&str]| layers.iter().map(ToString::to_string).collect::<Vec<_>>();
    step(&mut m, removed("mch_a"));
    seen_by_list(&mut m, &["mch_b"], &["mch_a"]);
    let mut all = bare(EVENT_WAITS, &["mch_b"]);
    let disks = all.disks.as_mut().unwrap();
    disks.insert("dsk_point_of_mch_a".into(), disk(&["image", "lyr_before"]));
    disks.insert(
        "dsk_mch_b".into(),
        disk(&["image", "lyr_before", "lyr_mch_b"]),
    );
    step(&mut m, Input::Sources(all));
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Under("mch_a")));

    // A free one too: else the nearest that has a mark is the armed machine below it.
    let mut m = armed_a();
    step(&mut m, Input::Choose(1, Choice::Disarm));
    whole(&mut m, 0, &TWO, &[]);
    step(&mut m, Input::Choose(1, arm()));
    step(&mut m, removed("mch_b"));
    seen_by_list(&mut m, &["mch_a", "mch_c"], &["mch_b"]);
    let mut all = sources(EVENT_WAITS, &[("mch_a", &[]), ("mch_c", &[])]);
    let disks = all.disks.as_mut().unwrap();
    let below = ["image", "lyr_mch_a", "lyr_b", "lyr_mch_c"];
    disks.insert("dsk_point_of_mch_b".into(), disk(&below[..3]));
    disks.insert("dsk_mch_c".into(), disk(&below));
    step(&mut m, Input::Sources(all));
    assert_eq!(m.kept.record.tree("mch_c"), Some(Tree::Free));
}

#[test]
fn a_policy_that_comes_later_makes_no_head_of_a_removed_template() {
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    whole(&mut m, 0, &["mch_a"], &["mch_a"]);
    step(&mut m, removed("mch_a"));
    seen_by_list(&mut m, &[], &["mch_a"]);
    let file = "default = \"web\"\n[policy.web]\nallow = []";
    step(&mut m, Input::Policies(Policies::parse(file).unwrap()));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Free));
}

#[test]
fn a_shut_net_has_no_count() {
    let mut m = armed_a();
    seen_by_list(&mut m, &TWO, &[]);
    step(&mut m, devices(&TWO));
    assert_eq!(is(&m, "mch_b").0, SHUT);
    assert!(!m.kernel.spent.contains_key(&2));
}

#[test]
fn the_count_stays_while_an_old_list_misses_the_head() {
    let mut m = armed_a();
    step(
        &mut m,
        Input::Taps {
            listed: vec![],
            devices: BTreeMap::new(),
        },
    );
    seen_by_list(&mut m, &[], &[]);
    assert!(m.kept.nets.contains_key(&1), "its record stays");
    assert!(m.kernel.spent.contains_key(&1));
}

#[test]
fn a_label_says_what_holds_for_a_new_net() {
    let web = Policies::parse("[policy.web]\nallow = []").unwrap();
    let mut m = started(Kept::default(), Kernel::default(), web);
    whole(&mut m, 0, &["mch_a"], &[]);
    step(&mut m, Input::Choose(1, arm()));
    let mut list = with_eth1(0, &["mch_a"], &["mch_a"]);
    step(&mut m, Input::Cluster(ClusterInput::List(list.clone())));
    let new = m.named("mch_a", Some("eth1")).unwrap();
    assert_eq!(m.kept.nets[&new].standing, Standing::Unresolved);
    for row in &mut list.rows {
        row.labels.insert(POLICY_LABEL.into(), "web".into());
    }
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    assert_eq!(m.kept.nets[&new].policy(), Some("web"));
}

#[test]
fn the_other_net_keeps_its_own_order() {
    let (mut m, _, its) = two_nets();
    step(&mut m, Input::Choose(its[1], allow(&["c.com"])));
    step(&mut m, Input::Choose(its[0], arm()));
    assert!(lets(&m, its[1], "c.com") && !lets(&m, its[1], "b.com"));
    assert_eq!(m.kept.nets[&its[1]].owner.root, its[0]);
}

/// With its bytes: a control node that has just started may lack the head for a moment.
#[test]
fn a_head_that_an_old_list_misses_keeps_its_bytes_and_its_connections() {
    let mut m = armed_a();
    let spent = Spent {
        tx: 1,
        reset: 1,
        ..Spent::default()
    };
    step(&mut m, devices(&["mch_a"]));
    step(&mut m, Input::Spent([(1, spent)].into()));
    seen_by_list(&mut m, &[], &[]);
    assert!(m.kernel.taps.is_empty());
    // What the sweep keeps flows by, and MADE, which must not start again below GONE.
    assert!(m.present().contains(&1) && m.kernel.counters.contains(&1));
    let list = listed(S, &["mch_a"], &[]);
    let writes = step(&mut m, Input::Cluster(ClusterInput::List(list)));
    let anew = |w: &MapWrite| matches!(w, MapWrite::NewSpent(..) | MapWrite::NewCounters(_));
    assert!(!writes.iter().any(anew), "{writes:?}");
    assert_eq!(
        (m.kept.nets[&1].spent, is(&m, "mch_a")),
        ((1, 0), (ENFORCE, 1))
    );
}

/// These machines, nobody's forks, and a look at their layers a second later.
fn alone(m: &mut Machines, at: u64, machines: &[Machine]) {
    let rows = machines.iter().map(|id| MachineRow {
        address: None,
        ..row(id, true)
    });
    let list = List {
        at,
        ..List::of(rows.collect())
    };
    step(m, Input::Cluster(ClusterInput::List(list)));
    let layers: Vec<_> = machines.iter().map(|id| (*id, &[][..])).collect();
    step(m, Input::Sources(sources(at + EVENT_WAITS, &layers)));
}

/// The state file is gone, and a control node that has just started answers with nothing at first.
#[test]
fn a_lost_file_is_not_forgotten_after_an_empty_list() {
    let lost = || {
        let mut kept = Kept::default();
        kept.record.install(&BTreeSet::new(), true);
        started(kept, Kernel::default(), Policies::default())
    };
    for empty in [&[0][..], &[0, 2 * STAYS]] {
        let mut m = lost();
        for at in empty {
            alone(&mut m, *at, &[]);
        }
        // One that is new has its answer at once. It says nothing about the others.
        let last = empty[empty.len() - 1];
        step(&mut m, created("mch_d"));
        alone(&mut m, last + S, &["mch_d"]);
        assert_eq!(m.kept.record.tree("mch_d"), Some(Tree::Free));
        alone(&mut m, last + 2 * S, &["mch_d"]);
        // Nor does a list without anybody a minute later.
        let mut late = m.clone();
        alone(&mut late, last + 2 * STAYS, &[]);
        alone(&mut m, last + 3 * S, &["mch_d", "mch_e"]);
        alone(&mut late, last + 2 * STAYS + S, &["mch_d", "mch_e"]);
        for m in [m, late] {
            assert_eq!(m.kept.record.tree("mch_e"), None, "{empty:?}");
        }
    }
    // It ends once everybody has an answer and the first list is a minute old.
    for (at, tree) in [(STAYS - 1, None), (STAYS, Some(Tree::Free))] {
        let mut m = lost();
        alone(&mut m, 0, &["mch_e"]);
        let vid = m.named("mch_e", None).unwrap();
        step(&mut m, Input::Choose(vid, arm()));
        alone(&mut m, at, &["mch_e"]);
        alone(&mut m, at, &["mch_e", "mch_f"]);
        assert_eq!(m.kept.record.tree("mch_f"), tree, "{at}");
    }
}

#[test]
fn a_removed_head_with_rules_on_another_net_stays_the_head() {
    let (mut m, head, its) = two_nets();
    step(&mut m, removed("mch_a"));
    step(&mut m, Input::Choose(head[0], Choice::Disarm));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Under("mch_a")));
    assert_eq!(m.kept.nets[&its[0]].standing, Standing::Watch);
    assert!(lets(&m, its[1], "b.com"));
    // With the last rules the tree ends.
    step(&mut m, Input::Choose(head[1], Choice::Disarm));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Free));

    // A Point of it is all that is left, and nobody was made from it yet.
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    let list = |m: &mut Machines, machines: &[Machine]| {
        let list = List {
            points: listed(0, &[], &["mch_a"]).points,
            ..with_eth1(0, machines, machines)
        };
        step(m, Input::Cluster(ClusterInput::List(list)));
    };
    list(&mut m, &["mch_a"]);
    let head = ["eth0", "eth1"].map(|net| m.named("mch_a", Some(net)).unwrap());
    step(&mut m, Input::Choose(head[0], arm()));
    step(&mut m, Input::Choose(head[1], allow(&["b.com"])));
    step(&mut m, removed("mch_a"));
    list(&mut m, &[]);
    step(&mut m, Input::Choose(head[0], Choice::Disarm));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Under("mch_a")));
    list(&mut m, &["mch_b"]);
    step(&mut m, Input::Sources(layers(EVENT_WAITS, &["mch_b"])));
    let its = m.named("mch_b", Some("eth1")).unwrap();
    assert!(lets(&m, its, "b.com"));
}

/// sentryd has virtax shut whoever the pinned budget calls spent, also one that sleeps.
#[test]
fn another_limit_for_a_machine_that_sleeps_is_in_the_kernel_at_once() {
    let mut m = settled(Some(arm()), "");
    step(&mut m, up(&[]));
    for (choice, limit) in [(arm_with(9, 0), 9), (Choice::Disarm, 0)] {
        step(&mut m, Input::Choose(1, choice));
        assert_eq!(m.kernel.budget[&1].limit_tx, limit);
    }
}

#[test]
fn a_reset_by_the_name_of_a_fork_is_for_the_budget_it_spends() {
    let mut m = family(arm());
    assert_eq!(m.payer("mch_c", None), Ok(1));
    assert!(!m.payer("mch_z", None).unwrap_err().soon);
    // Before its answer is known: its own vid would be nobody's budget.
    let mut new = armed_a();
    seen_by_list(&mut new, &TWO, &[]);
    assert!(new.payer("mch_b", None).unwrap_err().soon);
    let root = m.payer("mch_b", None).unwrap();
    step(&mut m, Input::ResetBudget(root));
    assert_eq!((m.kernel.spent[&1], m.kernel.spent.get(&2)), (2, None));
}

/// `sentryctl arm` right after a fork was made: an answer from before that is known names an epoch that
/// the kernel never has, and sentryctl then leaves the machine shut.
#[test]
fn an_order_for_a_new_fork_is_answered_when_its_tree_is_known() {
    let mut m = armed_a();
    seen_by_list(&mut m, &TWO, &[]);
    let b = m.named("mch_b", None).unwrap();
    assert!(m.soon(b, &allow(&["b.com"])));
    // Such an order is the answer itself.
    assert!(!m.soon(b, &arm_with(9, 0)));
    whole(&mut m, 0, &TWO, &[]);
    assert!(!m.soon(b, &allow(&["b.com"])));
    step(&mut m, Input::Choose(b, allow(&["b.com"])));
    let net = &m.kept.nets[&b];
    let said = (net.policy().is_some(), net.epoch);
    step(&mut m, devices(&TWO));
    assert_eq!(said, (true, m.kept.nets[&b].epoch));
}

/// Else the next order for the machine is refused by what was found before.
#[test]
fn an_order_ends_what_was_known_of_those_who_wait() {
    let mut kept = Kept::default();
    kept.record.install(&BTreeSet::new(), true);
    let mut m = started(kept, Kernel::default(), Policies::default());
    whole(&mut m, 0, &TWO, &[]);
    let [a, b] = TWO.map(|id| m.named(id, None).unwrap());
    let soon = |m: &Machines, vid| m.ordered(vid, &Choice::Disarm).unwrap_err().soon;
    assert!(!soon(&m, a) && !m.soon(a, &allow(&[])));
    assert_eq!(m.waiting(EVENT_WAITS), [("mch_a", false), ("mch_b", false)]);
    step(&mut m, Input::Choose(a, allow(&[])));
    assert!(soon(&m, a) && soon(&m, b));
    assert_eq!(m.waiting(EVENT_WAITS), [("mch_a", true), ("mch_b", true)]);
}

/// A program can still read the memory of an entry that was just replaced, and the next one gets it.
#[test]
fn taps_that_are_only_watched_are_written_first() {
    let two = Ipv4Addr::new(10, 64, 0, 3);
    let web = Policies::parse("[policy.web]\nallow = []").unwrap();
    let mut m = started(Kept::default(), Kernel::default(), web);
    let mut rows = vec![row("mch_e", true), row("mch_f", true)];
    rows[0].labels.insert(POLICY_LABEL.into(), "web".into());
    rows[1].address = Some(two);
    step(&mut m, list(vec![]));
    step(&mut m, list(rows));
    step(&mut m, up(&[(7, "mch_e", IP), (8, "mch_f", two)]));
    let layers = sources(EVENT_WAITS, &[("mch_e", &[]), ("mch_f", &[])]);
    let writes = step(&mut m, Input::Sources(layers));
    let taps = writes.iter().filter_map(|write| match write {
        MapWrite::Tap(ifindex, meta) => Some((*ifindex, meta.state)),
        _ => None,
    });
    assert_eq!(taps.collect::<Vec<_>>(), [(8, OBSERVE), (7, ENFORCE)]);
}

// ---- the review of the tree, 23 December

const WEB: &str = "[policy.web]\nallow = [\"a.com\"]\nbudget = { tx_bytes = 9, rx_bytes = 0, action = \"egress_none\" }";
const ALL: [Machine; 3] = ["mch_a", "mch_b", "mch_c"];

/// Nobody was there at the first list.
fn with_file(file: &str) -> Machines {
    let mut m = started(
        Kept::default(),
        Kernel::default(),
        Policies::parse(file).unwrap(),
    );
    whole(&mut m, 0, &[], &[]);
    m
}

/// As [`whole`], with the label of the policy `web` on some.
fn labelled(m: &mut Machines, machines: &[Machine], on: &[Machine]) {
    let mut list = listed(S, machines, &[]);
    for row in list
        .rows
        .iter_mut()
        .filter(|row| on.contains(&&*row.machine))
    {
        row.labels.insert(POLICY_LABEL.into(), "web".into());
    }
    step(m, Input::Cluster(ClusterInput::List(list)));
    step(m, Input::Sources(layers(S + EVENT_WAITS, machines)));
    step(m, devices(machines));
}

/// Made while sentryd was down: one look has to do for all three.
#[test]
fn a_parent_armed_by_the_file_is_a_head_before_its_forks_are_judged() {
    let default = format!("default = \"web\"\n{WEB}");
    let first = |m: &mut Machines| seen_by_list(m, &ALL[..1], &[]);
    let order = |m: &mut Machines| {
        first(m);
        step(m, Input::Choose(1, named("web")));
    };
    // Only the parent's label: a fork that is made with labels of its own loses the inherited ones.
    let nothing = |_: &mut Machines| {};
    type Before<'a> = &'a dyn Fn(&mut Machines);
    let ways: [(&str, &str, &[Machine], Before); 3] = [
        ("default", &default, &[], &nothing),
        ("label", WEB, &["mch_a"], &nothing),
        ("order", WEB, &[], &order),
    ];
    for (way, file, on, before) in ways {
        let mut m = with_file(file);
        before(&mut m);
        labelled(&mut m, &ALL, on);
        for machine in ALL {
            assert_eq!(is(&m, machine), (ENFORCE, 1), "{way} {machine}");
        }
        assert_eq!(
            (m.kernel.budget[&1].limit_tx, m.sharers(1)),
            (9, 3),
            "{way}"
        );
    }
}

#[test]
fn a_fork_of_a_member_armed_after_the_head_was_disarmed_has_its_rules() {
    let mut m = family(arm());
    step(&mut m, Input::Choose(1, Choice::Disarm));
    step(&mut m, removed("mch_a"));
    // Rules and a rate alike: nobody else has a rate for it any more.
    for choice in [allow(&["b.com"]), arm_with(0, 5)] {
        let mut m = m.clone();
        step(&mut m, removed("mch_c"));
        whole(&mut m, 9 * STAYS, &["mch_b"], &[]);
        whole(&mut m, 11 * STAYS, &["mch_b"], &[]);
        step(&mut m, Input::Choose(2, choice));
        whole(&mut m, 12 * STAYS, &["mch_b", "mch_c"], &[]);
        assert_eq!(
            (is(&m, "mch_b"), is(&m, "mch_c")),
            ((ENFORCE, 2), (ENFORCE, 2))
        );
    }
}

/// A label or the default holds for whoever is made after the disarm, also from a member.
#[test]
fn a_fork_made_after_the_disarm_is_nobodys() {
    let default = format!("default = \"web\"\n{WEB}");
    for (file, on) in [(default.as_str(), &[][..]), (WEB, &["mch_c"][..])] {
        let mut m = with_file(file);
        labelled(&mut m, &ALL[..1], &[]);
        step(&mut m, Input::Choose(1, arm()));
        labelled(&mut m, &ALL[..2], &[]);
        step(&mut m, Input::Choose(1, Choice::Disarm));
        labelled(&mut m, &ALL, on);
        let all = ALL.map(|machine| is(&m, machine));
        assert_eq!(all, [(OBSERVE, 1), (OBSERVE, 1), (ENFORCE, 3)]);
    }
}

/// `disarm` was refused with the advice to disarm the head, which had been done.
#[test]
fn a_net_that_a_disarmed_head_does_not_have_is_open() {
    let mut m = family(arm());
    let list = with_eth1(0, &ALL, &["mch_b"]);
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    let vid = m.named("mch_b", Some("eth1")).unwrap();
    assert_eq!(m.kept.nets[&vid].standing, Standing::Unresolved);
    let refusal = refused(&mut m, vid, allow(&["b.com"]));
    assert!(refusal.why.contains("has no net eth1"), "{refusal:?}");
    step(&mut m, Input::Choose(1, Choice::Disarm));
    assert_eq!(m.kept.nets[&vid].standing, Standing::Watch);
    let mut armed = m.clone();
    step(&mut armed, Input::Choose(vid, allow(&["b.com"])));
    assert!(lets(&armed, vid, "b.com"));
    assert_eq!(armed.kept.record.tree("mch_b"), Some(Tree::Under("mch_b")));
    // An order that changes nothing: with its head it is held again.
    step(&mut m, Input::Choose(2, Choice::Disarm));
    step(&mut m, Input::Choose(1, arm()));
    assert_eq!(is(&m, "mch_b"), (ENFORCE, 1));
}

/// 50 armed machines, one after the other. One stays without an answer all the time, so no record goes.
#[test]
fn machines_that_are_gone_leave_no_count_in_the_kernel() {
    let point = Captured {
        of: "mch_beef".into(),
        disk: None,
    };
    let never_ran = MachineRow {
        address: None,
        ..row("mch_dead", false)
    };
    for (points, dead) in [
        (vec![], None),
        (vec![point], None),
        (vec![], Some(never_ran)),
    ] {
        let mut m = with_file(&format!("default = \"web\"\n{WEB}"));
        for n in 1..=50 {
            let id = format!("mch_{n:x}0");
            for (at, there) in [(3 * n, true), (3 * n + 1, false)] {
                let mut rows = Vec::from_iter(dead.clone());
                rows.extend(there.then(|| row(&id, true)));
                let list = List {
                    at: at * STAYS,
                    points: Some(points.clone()),
                    ..List::of(rows)
                };
                step(&mut m, Input::Cluster(ClusterInput::List(list)));
                let its = there.then_some((id.as_str(), &[][..]));
                let read = sources(at * STAYS + EVENT_WAITS, &Vec::from_iter(its));
                step(&mut m, Input::Sources(read));
                step(
                    &mut m,
                    up(&Vec::from_iter(there.then_some((7, id.as_str(), IP)))),
                );
                assert_eq!(m.kernel.taps.len(), usize::from(there));
            }
        }
        let vids = m.kernel.vids();
        assert!(vids.len() <= 1, "{points:?} {dead:?}: {vids:?}");
        assert!(m.present().len() <= 1 + usize::from(dead.is_some()));
        let stuck = points.len() + usize::from(dead.is_some());
        assert_eq!(m.kept.nets.len() >= 50, stuck == 1);
    }
}

/// The place in the kernel went to others, the count did not.
#[test]
fn a_fork_judged_long_after_its_head_was_removed_goes_on_with_its_count() {
    let mut m = armed_a();
    let spent = Spent {
        tx: 1,
        reset: 1,
        ..Spent::default()
    };
    step(&mut m, Input::Spent([(1, spent)].into()));
    seen_by_list(&mut m, &TWO, &[]);
    step(&mut m, removed("mch_a"));
    let list = |at| Input::Cluster(ClusterInput::List(listed(at, &["mch_b"], &[])));
    step(&mut m, list(STAYS - 1));
    assert!(m.kernel.spent.contains_key(&1));
    step(&mut m, list(STAYS));
    assert!(!m.kernel.spent.contains_key(&1) && !m.present().contains(&1));
    step(
        &mut m,
        Input::Sources(layers(STAYS + EVENT_WAITS, &["mch_b"])),
    );
    let writes = step(&mut m, devices(&["mch_b"]));
    assert!(writes.contains(&MapWrite::NewSpent(1, spent)), "{writes:?}");
    assert_eq!(is(&m, "mch_b"), (ENFORCE, 1));
}

/// Else an order for a machine that has run for days shuts it at its first frame.
#[test]
fn bytes_from_before_a_limit_are_not_spent() {
    let counted = |m: &mut Machines, tx| {
        let reset = m.kernel.spent[&1];
        let spent = Spent {
            tx,
            reset,
            ..Spent::default()
        };
        step(m, Input::Spent([(1, spent)].into()));
    };
    let resets = |m: &Machines| m.kernel.spent[&1];
    // Order, order after a disarm, order after rules without a limit.
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    whole(&mut m, 0, &["mch_a"], &[]);
    for (nr, before) in (1..).zip([None, Some(Choice::Disarm), Some(allow(&["b.com"]))]) {
        if let Some(choice) = before {
            step(&mut m, Input::Choose(1, choice));
        }
        counted(&mut m, 1000);
        let writes = step(&mut m, Input::Choose(1, arm_with(9, 0)));
        let is = |want: fn(&MapWrite) -> bool| writes.iter().position(want).unwrap();
        // Else the kernel finds the old count above the new limit in between.
        assert!(
            is(|w| matches!(w, MapWrite::ResetSpent(1, _)))
                < is(|w| matches!(w, MapWrite::Budget(1, _)))
        );
        assert_eq!((resets(&m), m.kept.nets[&1].spent), (nr, (0, 0)));
    }
    // Another limit, or the same order again, gives no new bytes.
    counted(&mut m, 8);
    for limit in [arm_with(99, 0), arm_with(5, 0), arm_with(5, 0)] {
        step(&mut m, Input::Choose(1, limit));
        assert_eq!((resets(&m), m.kept.nets[&1].spent), (3, (8, 0)));
    }
    // Nor does a start: what holds is on disk.
    let mut again = started(m.kept.clone(), m.kernel.clone(), Policies::default());
    whole(&mut again, 0, &["mch_a"], &[]);
    assert_eq!((resets(&again), again.kept.nets[&1].spent), (3, (8, 0)));

    // A policy that comes with the file or a label.
    let mut m = with_file("");
    labelled(&mut m, &ALL[..1], &[]);
    counted(&mut m, 1000);
    let mut file = m.clone();
    let default = format!("default = \"web\"\n{WEB}");
    step(
        &mut file,
        Input::Policies(Policies::parse(&default).unwrap()),
    );
    assert_eq!((is(&file, "mch_a"), resets(&file)), ((ENFORCE, 1), 1));
    // Shut in between, as nobody had written that policy yet: then it all counts.
    let mut late = m.clone();
    labelled(&mut late, &ALL[..1], &ALL[..1]);
    assert_eq!(late.kept.nets[&1].standing, Standing::Unresolved);
    let web = || Input::Policies(Policies::parse(WEB).unwrap());
    step(&mut late, web());
    assert_eq!((resets(&late), late.kept.nets[&1].spent), (0, (1000, 0)));
    step(&mut m, web());
    labelled(&mut m, &ALL[..1], &ALL[..1]);
    assert_eq!((is(&m, "mch_a"), resets(&m)), ((ENFORCE, 1), 1));
}

// ---- every order of orders, forks, plugs and removals for machines with two nets

const LINE: [Machine; 4] = ["mch_a", "mch_b", "mch_c", "mch_d"];
const ETH: [&str; 2] = ["eth0", "eth1"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Two {
    /// A limit in bytes.
    Limit(Machine, &'static str),
    /// Rules without one.
    Rules(Machine, &'static str),
    Off(Machine, &'static str),
    /// The next of [`LINE`] is made from this one.
    Fork(Machine),
    Capture(Machine),
    /// The same as `Fork`, from the Point of this one, with the nets that it had then.
    FromPoint(Machine),
    /// Its eth1 is taken away or given back.
    Plug(Machine),
    Remove(Machine),
    /// A minute after a removal.
    Later,
    Restart,
    /// The file with the policies is another now.
    File(&'static str),
    /// It gets the label of the policy `web`; forks made from then on have it too.
    Label(Machine),
}

/// How often each of these may still happen.
#[derive(Clone, Copy, Debug)]
struct Most {
    orders: u8,
    forks: u8,
    plugs: u8,
    removals: u8,
    minutes: u8,
    restarts: u8,
    points: u8,
    /// Of the file, and labels.
    changes: u8,
}

/// Machines at rest: after each act sentryd reads a list and the layers. What holds is read from its
/// records; that the maps follow is checked by [`step`].
#[derive(Clone)]
struct Nets {
    m: Machines,
    at: u64,
    /// Those that are there, and whether they have eth1.
    there: BTreeMap<Machine, bool>,
    /// The layers below the memory of each that ever was.
    under: BTreeMap<Machine, Vec<String>>,
    /// Whether it had eth1 when it was captured.
    points: BTreeMap<Machine, bool>,
    /// The file with the policies.
    file: &'static str,
    labelled: BTreeSet<Machine>,
    left: Most,
}

impl Nets {
    fn new(file: &'static str) -> Self {
        let policies = Policies::parse(file).unwrap();
        let mut w = Self {
            m: started(Kept::default(), Kernel::default(), policies),
            file,
            labelled: BTreeSet::new(),
            at: 0,
            there: BTreeMap::from([(LINE[0], true)]),
            under: BTreeMap::from([(LINE[0], vec![])]),
            points: BTreeMap::new(),
            left: Most {
                orders: 9,
                forks: 9,
                plugs: 9,
                removals: 9,
                minutes: 9,
                restarts: 9,
                points: 9,
                changes: 9,
            },
        };
        w.rest();
        w
    }

    fn rest(&mut self) {
        let row = |id: &Machine, net: &str| MachineRow {
            net: net.into(),
            address: None,
            labels: self
                .labelled
                .get(id)
                .map(|_| (POLICY_LABEL.to_string(), "web".to_string()))
                .into_iter()
                .collect(),
            ..row(id, true)
        };
        let mut list = List::of(self.there.keys().map(|id| row(id, ETH[0])).collect());
        let also = self.there.iter().filter(|(_, both)| **both);
        list.rows.extend(also.map(|(id, _)| row(id, ETH[1])));
        list.at = self.at;
        let disk = |of: &Machine| format!("dsk_point_of_{of}");
        let points = self.points.keys().map(|of| Captured {
            of: of.to_string(),
            disk: Some(disk(of)),
        });
        list.points = Some(points.collect());
        step(&mut self.m, Input::Cluster(ClusterInput::List(list)));
        let under: Vec<(Machine, Vec<&str>)> = self
            .there
            .keys()
            .map(|id| (*id, self.under[id].iter().map(String::as_str).collect()))
            .collect();
        let under: Vec<(&str, &[&str])> = under.iter().map(|(id, all)| (*id, &all[..])).collect();
        let mut all = sources(self.at + EVENT_WAITS, &under);
        let layers = |of: &Machine| {
            let made = self.under[of]
                .iter()
                .filter_map(|its| its.split('.').next());
            let made = made.chain([*of]).map(|id| format!("lyr_{id}"));
            ["image".to_string()].into_iter().chain(made).collect()
        };
        let points = self.points.keys().map(|of| (disk(of), layers(of)));
        all.disks.as_mut().unwrap().extend(points);
        step(&mut self.m, Input::Sources(all));
    }

    /// `None`: it cannot happen now, or sentryd refuses it.
    fn after(&self, act: Two) -> Option<Self> {
        let mut w = self.clone();
        let left = &mut w.left;
        let chance = match act {
            Two::Limit(..) | Two::Rules(..) | Two::Off(..) => &mut left.orders,
            Two::Fork(_) | Two::FromPoint(_) => &mut left.forks,
            Two::Capture(_) => &mut left.points,
            Two::Plug(_) => &mut left.plugs,
            Two::Remove(_) => &mut left.removals,
            Two::Restart => &mut left.restarts,
            Two::Later => &mut left.minutes,
            Two::File(_) | Two::Label(_) => &mut left.changes,
        };
        *chance = chance.checked_sub(1)?;
        match act {
            Two::Limit(id, net) => w.order(id, net, arm())?,
            Two::Rules(id, net) => w.order(id, net, allow(&["b.com"]))?,
            Two::Off(id, net) => w.order(id, net, Choice::Disarm)?,
            Two::Capture(id) => {
                w.points.insert(id, *w.there.get(id)?);
            }
            Two::Fork(id) | Two::FromPoint(id) => {
                let of = match act {
                    Two::Fork(_) => &w.there,
                    _ => &w.points,
                };
                let both = *of.get(id)?;
                let new = LINE.into_iter().find(|id| !w.under.contains_key(id))?;
                let mut under = w.under[id].clone();
                under.push(format!("{id}.1"));
                w.under.insert(new, under);
                w.there.insert(new, both);
                if w.labelled.contains(id) {
                    w.labelled.insert(new);
                }
            }
            Two::Plug(id) => {
                let both = w.there.get_mut(id)?;
                *both = !*both;
            }
            Two::Remove(id) => {
                w.there.remove(id)?;
                step(&mut w.m, removed(id));
            }
            Two::Later => {
                if w.there.len() == w.under.len() {
                    return None;
                }
                w.at += STAYS;
            }
            Two::File(file) => {
                if file == w.file {
                    return None;
                }
                w.file = file;
                step(&mut w.m, Input::Policies(Policies::parse(file).unwrap()));
            }
            Two::Label(id) => {
                if !w.there.contains_key(id) || !w.labelled.insert(id) {
                    return None;
                }
            }
            Two::Restart => {
                let policies = Policies::parse(w.file).unwrap();
                w.m = started(w.m.kept, w.m.kernel, policies);
            }
        }
        w.rest();
        Some(w)
    }

    fn order(&mut self, machine: Machine, net: &str, choice: Choice) -> Option<()> {
        let vid = self.m.named(machine, Some(net)).ok()?;
        self.m.ordered(vid, &choice).ok()?;
        step(&mut self.m, Input::Choose(vid, choice));
        Some(())
    }

    fn limited(&self, net: &Net) -> bool {
        let root = self.m.kept.nets.get(&net.owner.root);
        root.is_some_and(|root| root.limits().bytes())
    }

    /// What `act` did to a net that it had no business with.
    fn wrong(&self, act: Two, then: &Self) -> Option<&'static str> {
        let enforced = |net: &Net| matches!(net.standing, Standing::Enforce(_));
        let tree = |of: &str| self.m.kept.record.tree(of);
        let ordered = |net: &Net| matches!(net.choice, Choice::Arm { .. } | Choice::Label(_));
        for id in ALL {
            let head = then.m.kept.record.tree(id) == Some(Tree::Under(id));
            let mut its = then.m.kept.nets.values().filter(|n| n.owner.machine == id);
            let held = its.any(|n| enforced(n) && (!n.gone || ordered(n)));
            if tree(id) == Some(Tree::Free) && head && !held {
                return Some("the default makes a head by a net that is not there");
            }
        }
        for net in then.m.kept.nets.values() {
            let Owner { machine, vid, .. } = &net.owner;
            let watched = net.standing == Standing::Watch;
            let free = net.standing != Standing::Unresolved && !then.limited(net);
            if let Some(was) = self.m.kept.nets.get(vid) {
                let of = |id: Machine| machine == id || tree(machine) == Some(Tree::Under(id));
                let (off, limit_off) = match act {
                    Two::Off(id, name) => {
                        let its = net.owner.net == name && of(id);
                        (its, its)
                    }
                    Two::Rules(id, name) => {
                        let vid = self.m.named(id, Some(name)).ok();
                        (false, vid == Some(was.owner.root))
                    }
                    _ => (false, false),
                };
                if enforced(was) && watched && !off {
                    return Some("a net has no rules any more");
                }
                if self.limited(was) && free && !limit_off {
                    return Some("a net has no limit any more");
                }
                let shut = |net: &Net| net.standing == Standing::Unresolved;
                // A label that names no policy shuts it.
                let label = matches!(act, Two::Label(_));
                if !net.gone && !shut(was) && shut(net) && !label {
                    return Some("a net is shut");
                }
            } else if let Two::Fork(id) | Two::FromPoint(id) = act {
                // A member's own rules are its own alone: what is made from it follows the head.
                let from = match tree(id) {
                    Some(Tree::Under(head)) => head,
                    _ => id,
                };
                let mut nets = self.m.kept.nets.values();
                let from = nets.find(|n| n.owner.machine == from && n.owner.net == net.owner.net);
                let Some(from) = from else {
                    continue;
                };
                let free_tree = !matches!(tree(id), Some(Tree::Under(_)));
                if free_tree
                    && watched
                    && (self.file == DEFAULT
                        || self.file == NO_DEFAULT && self.labelled.contains(id))
                {
                    return Some("a fork begins without the default");
                }
                // Held by the default alone, and not there: what is made from it has the default of now.
                if free_tree && from.gone && !ordered(from) {
                    continue;
                }
                if enforced(from) && watched {
                    return Some("a fork begins without rules");
                }
                if self.limited(from) && free {
                    return Some("a fork begins without the limit");
                }
                if self.limited(from) && from.owner.root != net.owner.root {
                    return Some("a fork spends another budget");
                }
            }
            // Whoever names no net must hear of all that are armed.
            let one = then.m.named(machine, None).ok();
            if enforced(net) && one.is_some_and(|one| one != *vid) {
                return Some("an order leaves out a net that is armed");
            }
            let named = |of: &Owner| then.m.named(&of.machine, Some(&of.net)).is_ok();
            if enforced(net) {
                let nets = &then.m.kept.nets;
                if !nets
                    .get(&net.owner.root)
                    .is_some_and(|root| named(&root.owner))
                {
                    return Some("a budget has no name");
                }
                let head = nets.values().find(|head| {
                    let of = &head.owner;
                    let its = then.m.kept.record.tree(machine) == Some(Tree::Under(&of.machine));
                    its && of.net == net.owner.net
                });
                if head.is_some_and(|head| !named(&head.owner)) {
                    return Some("rules have no name");
                }
            }
        }
        None
    }

    fn key(&self) -> u64 {
        let m = &self.m;
        let nets = m.kept.nets.values();
        let nets = nets.map(|n| (&n.owner, n.gone, &n.choice, &n.standing));
        let nets: Vec<_> = nets.collect();
        let known = (&m.kept.record, nets, &m.lives, &m.why, &m.last, &m.over);
        let mut hasher = DefaultHasher::new();
        format!(
            "{:?}",
            (
                known,
                m.first,
                self.at,
                &self.there,
                &self.points,
                (self.file, &self.labelled),
                self.left
            )
        )
        .hash(&mut hasher);
        hasher.finish()
    }
}

#[derive(Default)]
struct Walk {
    seen: HashSet<u64>,
    trail: Vec<Two>,
    /// The shortest way to each fault.
    wrong: BTreeMap<&'static str, Vec<Two>>,
}

impl Walk {
    fn go(&mut self, from: &Nets, acts: &[Two]) {
        for &act in acts {
            let Some(then) = from.after(act) else {
                continue;
            };
            self.trail.push(act);
            if let Some(what) = from.wrong(act, &then) {
                let trail = &self.trail;
                let best = self.wrong.entry(what).or_insert_with(|| trail.clone());
                if trail.len() < best.len() {
                    best.clone_from(trail);
                }
                // One without a name can lead to more.
                if !what.ends_with("no name") {
                    self.trail.pop();
                    continue;
                }
            }
            if self.seen.insert(then.key()) {
                self.go(&then, acts);
            }
            self.trail.pop();
        }
    }
}

/// After the acts in `before`, `[orders, forks, plugs, removals, restarts, points]` in every order.
fn holds_for_two_nets(file: &'static str, changes: u8, all: &[(&[Two], [u8; 6])]) {
    let mut acts = vec![Two::Later, Two::Restart];
    acts.extend(["", NO_DEFAULT, DEFAULT].map(Two::File));
    for id in LINE {
        let orders = |net| [Two::Limit(id, net), Two::Rules(id, net), Two::Off(id, net)];
        acts.extend(ETH.into_iter().flat_map(orders));
        acts.extend([Two::Fork(id), Two::Capture(id), Two::FromPoint(id)]);
        acts.extend([Two::Plug(id), Two::Remove(id), Two::Label(id)]);
    }
    let mut wrong = vec![];
    for (before, [orders, forks, plugs, removals, restarts, points]) in all {
        let mut first = Nets::new(file);
        for &act in *before {
            let then = first.after(act).unwrap();
            assert_eq!(first.wrong(act, &then), None, "{act:?}");
            first = then;
        }
        first.left = Most {
            orders: *orders,
            forks: *forks,
            plugs: *plugs,
            removals: *removals,
            minutes: *removals,
            restarts: *restarts,
            points: *points,
            changes,
        };
        let mut walk = Walk::default();
        walk.go(&first, &acts);
        println!("{before:?} {:?}: {} states", first.left, walk.seen.len());
        assert!(walk.seen.len() > 100);
        wrong.extend(walk.wrong.into_iter().map(|its| (before, its)));
    }
    wrong.iter().for_each(|its| println!("{its:?}"));
    assert!(wrong.is_empty());
}

/// The same policy for those who name it, by an order or a label.
const NO_DEFAULT: &str = "[policy.web]\nallow = [\"b.com\"]\nbudget = { tx_bytes = 9, rx_bytes = 0, action = \"egress_none\" }\n";

/// Every net has rules and a limit without an order.
const DEFAULT: &str = "default = \"web\"\n[policy.web]\nallow = [\"b.com\"]\nbudget = { tx_bytes = 9, rx_bytes = 0, action = \"egress_none\" }\n";

/// eth0 has the limit, eth1 rules, and there is a fork.
const HEAD_OF_TWO: &[Two] = &[
    Two::Limit("mch_a", "eth0"),
    Two::Rules("mch_a", "eth1"),
    Two::Fork("mch_a"),
];
/// The fork has a limit of its own for both nets, and a fork.
const FORK_WITH_ITS_OWN: &[Two] = &[
    Two::Limit("mch_a", "eth0"),
    Two::Fork("mch_a"),
    Two::Limit("mch_b", "eth0"),
    Two::Fork("mch_b"),
];
const BOTH_LIMITED: &[Two] = &[
    Two::Limit("mch_a", "eth0"),
    Two::Limit("mch_a", "eth1"),
    Two::Fork("mch_a"),
    Two::Fork("mch_b"),
];

#[test]
fn no_order_and_no_plug_frees_a_net_of_two() {
    holds_for_two_nets(DEFAULT, 1, &[(&[], [1, 1, 1, 0, 0, 0])]);
    holds_for_two_nets(
        "",
        0,
        &[
            (HEAD_OF_TWO, [1, 1, 1, 0, 0, 0]),
            (FORK_WITH_ITS_OWN, [1, 1, 1, 0, 0, 0]),
            (BOTH_LIMITED, [1, 1, 1, 0, 0, 0]),
            (&BOTH_LIMITED[..2], [1, 1, 1, 0, 0, 1]),
        ],
    );
}

/// `cargo test --release -p sentryd -- --ignored --nocapture wider_bounds_for_two_nets`
#[test]
#[ignore = "takes minutes without --release"]
fn wider_bounds_for_two_nets() {
    let first = &[Two::Fork("mch_a")];
    holds_for_two_nets(
        "",
        2,
        &[
            (&[], [1, 1, 1, 0, 0, 0]),
            (first, [1, 1, 1, 0, 0, 0]),
            (&[], [1, 1, 1, 0, 0, 1]),
        ],
    );
    holds_for_two_nets(
        NO_DEFAULT,
        2,
        &[(first, [1, 1, 1, 1, 0, 0]), (first, [1, 1, 1, 0, 1, 0])],
    );
    holds_for_two_nets(
        DEFAULT,
        1,
        &[
            (&[], [2, 2, 2, 0, 0, 0]),
            (first, [2, 1, 1, 1, 1, 0]),
            (&[], [2, 1, 2, 0, 0, 1]),
        ],
    );
    holds_for_two_nets(
        "",
        0,
        &[
            (&[], [3, 2, 1, 0, 0, 0]),
            (HEAD_OF_TWO, [2, 1, 1, 1, 0, 0]),
            (HEAD_OF_TWO, [2, 1, 1, 0, 1, 0]),
            (FORK_WITH_ITS_OWN, [2, 1, 1, 1, 0, 0]),
            (FORK_WITH_ITS_OWN, [2, 1, 2, 0, 0, 0]),
            (BOTH_LIMITED, [2, 1, 1, 1, 0, 0]),
            (BOTH_LIMITED, [3, 0, 1, 0, 0, 0]),
            (HEAD_OF_TWO, [1, 1, 2, 1, 0, 1]),
            (&BOTH_LIMITED[..2], [2, 1, 2, 1, 0, 1]),
            (&FORK_WITH_ITS_OWN[..3], [1, 1, 2, 1, 1, 1]),
        ],
    );
}

// ---- found by the review of the closing round

/// A control node that has just started again lacks a fork whose head is long gone.
#[test]
fn an_old_list_does_not_wipe_the_count_of_a_head_that_is_gone() {
    let mut m = family(arm());
    step(&mut m, removed("mch_a"));
    for at in [S, 2 * STAYS] {
        whole(&mut m, at, &["mch_b"], &[]);
    }
    assert!(m.over.contains("mch_a"));
    let old = Input::Cluster(ClusterInput::List(listed(2 * STAYS + S, &[], &[])));
    step(&mut m, old);
    step(&mut m, devices(&[]));
    assert!(m.kernel.spent.contains_key(&1) && m.kernel.budget.contains_key(&1));
}

/// Its head is disarmed one net after the other, and it has rules of its own for the first.
#[test]
fn a_member_with_rules_of_its_own_is_a_head_once_the_tree_ends() {
    let (mut m, head, its) = two_nets();
    step(&mut m, Input::Choose(head[0], Choice::Disarm));
    step(&mut m, Input::Choose(its[0], allow(&["c.com"])));
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Under("mch_a")));
    step(&mut m, Input::Choose(head[1], Choice::Disarm));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Free));
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Under("mch_b")));
    assert!(lets(&m, its[0], "c.com"));
    assert_eq!(m.kept.nets[&its[1]].standing, Standing::Watch);
}

/// The head lost eth1 while a fork goes on with it.
#[test]
fn a_net_that_was_unplugged_keeps_its_head_while_a_fork_has_it() {
    let (mut m, head, its) = two_nets();
    let list = with_eth1(0, &TWO, &["mch_b"]);
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    assert!(m.kept.nets[&head[1]].gone);
    step(&mut m, Input::Choose(head[0], Choice::Disarm));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Under("mch_a")));
    assert!(lets(&m, its[1], "b.com"));
    // It still has a name, or the tree could never end.
    assert_eq!(m.named("mch_a", Some("eth1")).unwrap(), head[1]);
    step(&mut m, Input::Choose(head[1], Choice::Disarm));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Free));
}

/// The same with one limit for both nets of a head: then what is made from it spends that of eth0.
#[test]
fn a_net_that_was_unplugged_keeps_its_head_also_with_one_limit_for_all() {
    let (mut m, _, head) = two_nets();
    step(&mut m, Input::Choose(head[0], arm()));
    let list = |at, all: &[Machine], also: &[Machine]| {
        Input::Cluster(ClusterInput::List(with_eth1(at, all, also)))
    };
    step(&mut m, list(S, &ALL, &ALL));
    step(&mut m, Input::Sources(layers(S + EVENT_WAITS, &ALL)));
    let its = m.named("mch_c", Some("eth1")).unwrap();
    assert_eq!(m.kept.record.tree("mch_c"), Some(Tree::Under("mch_b")));
    assert_eq!(m.kept.nets[&its].owner.root, head[0]);

    step(&mut m, list(2 * S, &ALL, &["mch_a", "mch_c"]));
    assert!(m.kept.nets[&head[1]].gone);
    // As with the net still there: the limit would end for the fork's eth1.
    refused(&mut m, head[0], Choice::Disarm);
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Under("mch_b")));
    assert_eq!(m.kept.nets[&its].owner.root, head[0]);
    // The way out that the refusal names.
    assert_eq!(m.named("mch_b", Some("eth1")).unwrap(), head[1]);
    step(&mut m, Input::Choose(head[1], Choice::Disarm));
    step(&mut m, Input::Choose(head[0], Choice::Disarm));
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Free));
}

/// No fork has the net now, but the machine may get it back, and a Point has it.
#[test]
fn a_net_that_was_unplugged_keeps_its_rules_and_its_limit() {
    let mut w = Nets::new("");
    let acts = [
        Two::Limit("mch_a", "eth0"),
        Two::Limit("mch_a", "eth1"),
        Two::Capture("mch_a"),
        Two::Plug("mch_a"),
        Two::Off("mch_a", "eth0"),
        Two::FromPoint("mch_a"),
    ];
    for act in acts {
        w = w.after(act).unwrap();
    }
    let its = w.m.named("mch_b", Some("eth1")).unwrap();
    assert!(lets(&w.m, its, "example.com") && w.limited(&w.m.kept.nets[&its]));

    // The fork's eth1 spends the limit of its eth0.
    let (mut m, _, its) = two_nets();
    step(&mut m, Input::Choose(its[0], arm()));
    let list = with_eth1(S, &TWO, &["mch_a"]);
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    refused(&mut m, its[0], Choice::Disarm);
    let error = m.named("mch_b", None).unwrap_err().to_string();
    assert!(error.contains("eth0, eth1 (not there now)"), "{error}");
    assert_eq!(m.named("mch_b", Some("eth1")).unwrap(), its[1]);
    step(&mut m, Input::Choose(its[1], Choice::Disarm));
    step(&mut m, Input::Choose(its[0], Choice::Disarm));
    assert_eq!(m.kept.record.tree("mch_b"), Some(Tree::Free));
}

/// `disarm` of a template before it is captured, as the texts advise, when one of its nets is unplugged.
#[test]
fn a_template_is_not_half_disarmed_unnoticed() {
    let mut m = with_file(DEFAULT);
    let list =
        |at, also: &[Machine]| Input::Cluster(ClusterInput::List(with_eth1(at, &ALL[..1], also)));
    step(&mut m, list(0, &["mch_a"]));
    step(&mut m, Input::Sources(layers(EVENT_WAITS, &ALL[..1])));
    step(&mut m, list(S, &[]));
    let error = m.named("mch_a", None).unwrap_err().to_string();
    assert!(error.contains("eth0, eth1 (not there now)"), "{error}");
    let both = ["eth0", "eth1"].map(|net| m.named("mch_a", Some(net)).unwrap());
    step(&mut m, Input::Choose(both[0], Choice::Disarm));
    assert_eq!(m.still_armed("mch_a"), ["eth1"]);
    step(&mut m, Input::Choose(both[1], Choice::Disarm));
    assert!(m.still_armed("mch_a").is_empty());
    whole(&mut m, 2 * S, &TWO, &[]);
    let vid = m.named("mch_b", None).unwrap();
    assert!(lets(&m, vid, "b.com"));
}

/// The template was disarmed when there was no default yet, and nobody said anything about the net that is
/// unplugged.
#[test]
fn a_default_that_comes_later_holds_for_the_forks_of_a_disarmed_template() {
    let mut m = with_file("");
    let list =
        |at, also: &[Machine]| Input::Cluster(ClusterInput::List(with_eth1(at, &ALL[..1], also)));
    step(&mut m, list(0, &["mch_a"]));
    step(&mut m, Input::Sources(layers(EVENT_WAITS, &ALL[..1])));
    let vid = m.named("mch_a", Some("eth0")).unwrap();
    step(&mut m, Input::Choose(vid, Choice::Disarm));
    step(&mut m, list(S, &[]));
    step(&mut m, Input::Policies(Policies::parse(DEFAULT).unwrap()));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Free));
    whole(&mut m, 2 * S, &TWO, &[]);
    let vid = m.named("mch_b", None).unwrap();
    assert!(lets(&m, vid, "b.com"));
}

/// eth0 gets a limit before it is known what the machine was made from.
#[test]
fn a_label_outlives_a_limit_on_another_net() {
    let mut m = with_file(WEB);
    whole(&mut m, 0, &ALL[..1], &[]);
    let mut list = with_eth1(S, &TWO, &["mch_b"]);
    for row in list.rows.iter_mut().filter(|row| row.machine == "mch_b") {
        row.labels.insert(POLICY_LABEL.into(), "web".into());
    }
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    assert_eq!(m.kept.record.tree("mch_b"), None);
    let its = ["eth0", "eth1"].map(|net| m.named("mch_b", Some(net)).unwrap());
    step(&mut m, Input::Choose(its[0], arm()));
    assert!(lets(&m, its[0], "example.com"));
    assert!(lets(&m, its[1], "a.com") && !lets(&m, its[1], "example.com"));
    assert_eq!(m.kept.nets[&its[1]].owner.root, its[0]);
}

/// Its head has no eth1 and is disarmed: eth1 was open and counted, then spent the limit of eth0, and now
/// gets one of its own.
#[test]
fn a_net_that_gets_its_own_limit_begins_at_nothing() {
    let mut m = family(arm());
    let list = with_eth1(0, &ALL, &["mch_b"]);
    step(&mut m, Input::Cluster(ClusterInput::List(list)));
    let vid = m.named("mch_b", Some("eth1")).unwrap();
    step(&mut m, Input::Choose(1, Choice::Disarm));
    assert_eq!(m.kept.nets[&vid].standing, Standing::Watch);
    step(&mut m, Input::Choose(2, arm()));
    let its = |m: &Machines| (m.kept.nets[&vid].owner.root, m.kept.nets[&vid].resets);
    let (root, was) = its(&m);
    assert_eq!(root, 2);
    step(&mut m, Input::Choose(vid, arm()));
    assert_eq!(its(&m), (vid, was + 1));
    // The same order again renews nothing.
    step(&mut m, Input::Choose(vid, arm()));
    assert_eq!(its(&m), (vid, was + 1));
}

/// An order for eth0 of a fork whose head is disarmed.
#[test]
fn a_limit_on_one_net_leaves_the_other_disarmed() {
    let (mut m, head, its) = two_nets();
    for vid in [head[0], head[1], its[1]] {
        step(&mut m, Input::Choose(vid, Choice::Disarm));
    }
    step(&mut m, Input::Choose(its[0], arm()));
    assert_eq!(m.kept.nets[&its[1]].choice, Choice::Disarm);
}

/// eth1 spent the limit of eth0 until it got a policy with one of its own in the file.
#[test]
fn the_limit_in_a_policy_is_that_nets_own() {
    let (mut m, _, its) = two_nets();
    step(&mut m, Input::Policies(Policies::parse(WEB).unwrap()));
    step(&mut m, Input::Choose(its[0], arm()));
    assert_eq!(m.kept.nets[&its[1]].owner.root, its[0]);
    step(&mut m, Input::Choose(its[1], named("web")));
    assert_eq!(m.kept.nets[&its[1]].owner.root, its[1]);
    assert_eq!(m.kept.nets[&its[1]].limits().budget().limit_tx, 9);
}

#[test]
fn a_net_that_is_only_watched_spends_nobodys_budget() {
    let (mut m, _, its) = two_nets();
    step(&mut m, Input::Choose(its[0], arm()));
    assert_eq!(m.members(its[0]).len(), 2);
    step(&mut m, Input::Choose(its[1], Choice::Disarm));
    assert_eq!(m.members(its[0]).len(), 1);
    assert_eq!(m.kept.nets[&its[1]].owner.root, its[1]);
}

/// Armed by a policy, captured, forked and removed before it had an answer. The Point stays.
#[test]
fn a_point_of_a_removed_machine_does_not_keep_its_forks_shut() {
    let mut m = with_file(WEB);
    seen_by_list(&mut m, &ALL[..1], &[]);
    step(&mut m, Input::Choose(1, named("web")));
    step(&mut m, removed("mch_a"));
    let look = |m: &mut Machines, at| whole(m, at, &["mch_b"], &["mch_a"]);
    look(&mut m, STAYS - 1);
    assert_eq!(m.kept.record.tree("mch_b"), None);
    look(&mut m, STAYS);
    assert_eq!(is(&m, "mch_b"), (ENFORCE, 1));
    assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Under("mch_a")));
}

/// Each list that has it, or the Point of it, starts the minute anew.
#[test]
fn who_was_listed_again_is_not_gone_for_good() {
    let mut m = family(arm());
    let over = |m: &Machines| m.over.contains("mch_a");
    whole(&mut m, 2 * STAYS, &["mch_b"], &[]);
    assert!(over(&m));
    whole(&mut m, 3 * STAYS, &TWO, &[]);
    whole(&mut m, 3 * STAYS + S, &["mch_b"], &[]);
    assert!(!over(&m));

    // The source of a Point has no net, and was there before sentry.
    let mut m = started(Kept::default(), Kernel::default(), Policies::default());
    for (at, points) in [(0, &ALL[..1]), (S, &ALL[..0])] {
        whole(&mut m, at, &[], points);
        assert_eq!(m.kept.record.tree("mch_a"), Some(Tree::Free));
    }
}
