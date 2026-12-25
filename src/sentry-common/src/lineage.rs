//! Whose budget a machine spends: the decision, and the record it needs. Reading the sources and
//! writing the record to disk is the work of sentryd's `sources` and `store`. What each source says
//! was measured, see `evidence/lineage`.
//!
//! An armed machine is the head of a tree: every fork made of it or of its forks from then on is
//! under it, with its policy and its one budget, until a fork is given a budget of its own and is a
//! head itself. A machine under no head is free, and so are its forks: a thousand machines from a
//! template whose source was never armed have nothing in common. With its head disarmed a tree takes
//! nobody in any more: forks made then are free too.
//!
//! So what has to be found is the nearest ancestor on record. In this order:
//! 1. The machine's own entry. It is final; only an order of the operator changes it.
//! 2. The memory. A fork's stands on layers named `<machine that made it>.<time>`, its parent's on
//!    top. Layers can be merged into one that is named after the machine they are merged in, which
//!    hides whoever made them; such a name is younger than the one above it, and nothing below it is
//!    believed. A stop and start empties the list.
//! 3. The boot disk, whose layers are never merged and outlive a stop. But Virtax takes any disk for
//!    a fork: one that is not a copy of its parent's says nothing of the parent.
//!
//! Labels, tags, the machine's name and anything read inside the guest are not asked.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Whose policy and budget hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree<'a> {
    Free,
    /// Those of this machine, which may be the asked one itself.
    Under(&'a str),
}

/// What sentryd knows for good. It goes to disk whole, in the same write as policies and budgets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    installed: bool,
    /// Somebody was armed and nobody knows who.
    doubt: bool,
    /// Machine -> its head, `None` if it is free.
    heads: BTreeMap<String, Option<String>>,
    /// Layer of a boot disk -> the machine that wrote it.
    marks: BTreeMap<String, String>,
}

/// An entry for the record. Only this file makes one, so none comes without the marks of its disk.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Answer {
    machine: String,
    head: Option<String>,
    marks: Vec<String>,
}

/// The boot disk of a machine.
#[derive(Clone, Copy, Debug, Default)]
pub struct Disk<'a> {
    /// Lowest first, the live one last. None at all: they could not be read.
    pub layers: &'a [&'a str],
    /// The topmost layer of the boot disk in each Point of the machine.
    pub points: &'a [&'a str],
}

/// One region of a machine's memory in the worker's `held.json`.
#[derive(Clone, Copy, Debug)]
pub struct Region<'a> {
    /// The layers below the machine's own, lowest first.
    pub under: &'a [&'a str],
    pub own: &'a str,
    /// The worker itself does not know whether the list is whole.
    pub unsure: bool,
}

/// What was seen of a machine since it was made. Lives in memory only: every machine begins with the
/// default, and all do again after a gap in the events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Life {
    /// Followed from its creation, and has not stopped or slept since.
    first: bool,
    ran: bool,
    fork: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    pub machine: &'a str,
    pub life: Life,
    /// A label, the default or the operator gives it a policy that enforces.
    pub policy: bool,
    /// `None` if there is no entry, as for a machine that sleeps, or it could not be read.
    pub memory: Option<&'a [Region<'a>]>,
    pub disk: Disk<'a>,
    /// Every machine that exists, those that sleep too. Read before the memory, and the memory before
    /// the disk: then a stop in between shows in what is read later.
    pub there: &'a BTreeSet<String>,
}

/// Why there is no answer. Until there is one the machine sends nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It has an entry, and that holds.
    OnRecord,
    /// It sleeps, or its memory is not there yet.
    NoMemory,
    NoDisk,
    /// A layer's name is not `<machine>.<time>`: the format has changed.
    Layer,
    /// Two regions name different ancestors.
    Conflict,
    /// An ancestor exists and has no answer yet.
    Awaited,
    /// It may come from an armed machine that nothing names any more. Only an order helps.
    Hidden,
}

/// Who wants a machine armed or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// A label, the default policy, or the operator without any limit.
    Policy,
    /// The operator, with a rate and no limit on bytes.
    Rate,
    /// The operator, with a limit on the bytes of this very machine.
    Budget,
    /// A head is free again, and so are the forks made from then on.
    Disarm,
}

/// The machine that made a memory layer, or that a hibernated machine's hidden point belongs to,
/// and when.
pub fn maker(name: &str) -> Option<(&str, u64)> {
    let (machine, time) = name.split_once('.')?;
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let good = hex(machine.strip_prefix("mch_")?) && hex(time);
    good.then_some((machine, u64::from_str_radix(time, 16).ok()?))
}

impl Life {
    /// On `MachineCreated`. A list can have shown the machine before.
    #[must_use]
    pub fn made(self) -> Self {
        let first = true;
        Self { first, ..self }
    }

    /// On each `MachinePhase` and each row of a list. `runs`: running or paused. `from`: the row's.
    #[must_use]
    pub fn now(self, machine: &str, runs: bool, from: Option<&str>) -> Self {
        // A machine that wakes comes from itself.
        let other = from.is_some_and(|point| maker(point).is_none_or(|(of, _)| of != machine));
        Self {
            first: self.first && (runs || !self.ran),
            ran: self.ran || runs,
            fork: self.fork || other,
        }
    }
}

impl Disk<'_> {
    /// Layers that every later copy of the disk has, and no other disk.
    fn marks(&self) -> Vec<String> {
        // One that stopped has an empty live layer named after the disk; a copy may rename that.
        let own = match self.layers {
            [.., below, live] if live.starts_with("dsk_") => vec![*below, *live],
            [.., live] => vec![*live],
            [] => vec![],
        };
        let all = own.iter().chain(self.points);
        all.map(|layer| layer.to_string()).collect()
    }
}

impl Answer {
    fn new(machine: &str, tree: Tree, disk: &Disk) -> Self {
        Self {
            machine: machine.into(),
            head: match tree {
                Tree::Free => None,
                Tree::Under(head) => Some(head.into()),
            },
            marks: disk.marks(),
        }
    }

    /// `None`: the order changes the machine's policy at most, not whose budget it spends. One
    /// without an answer then waits for it: forks inherit labels. An error is a refusal, and nothing
    /// of the order may be saved: the machine is under this head, or `None`: that is not known yet.
    pub fn ordered<'a>(
        machine: &str,
        order: Order,
        disk: &Disk,
        record: &'a Record,
    ) -> Result<Option<Self>, Option<&'a str>> {
        use Order::*;
        // The rules of a disarmed head are over: rules of its own make a head of a member too.
        let tree = match (record.heir(machine), order) {
            (Some(Tree::Free), Policy | Rate) | (_, Budget) => Tree::Under(machine),
            (Some(Tree::Under(head)), Disarm) if head == machine => Tree::Free,
            (Some(Tree::Under(head)), Rate | Disarm) if head != machine => return Err(Some(head)),
            (None, Disarm) => return Err(None),
            // With the doubt any policy will do, see `resolve`.
            (None, Rate) if !record.doubt => return Err(None),
            _ => return Ok(None),
        };
        Ok(Some(Self::new(machine, tree, disk)))
    }
}

impl Record {
    /// At the first list ever: `free` are all machines and the sources of all Points, but those that
    /// were armed. `doubt`: some were, by a version or a state file that is gone.
    pub fn install(&mut self, free: &BTreeSet<String>, doubt: bool) {
        if !self.installed {
            self.installed = true;
            self.doubt = doubt;
            self.heads = free.iter().map(|id| (id.clone(), None)).collect();
        }
    }

    pub fn installed(&self) -> bool {
        self.installed
    }

    pub fn tree(&self, machine: &str) -> Option<Tree<'_>> {
        let head = self.heads.get(machine)?;
        Some(head.as_deref().map_or(Tree::Free, Tree::Under))
    }

    /// Whose a machine that is made from this one is. With the head disarmed nobody's, though those
    /// that were there stay under it.
    fn heir(&self, machine: &str) -> Option<Tree<'_>> {
        match self.tree(machine)? {
            Tree::Under(head) if self.tree(head) == Some(Tree::Free) => Some(Tree::Free),
            tree => Some(tree),
        }
    }

    /// All that have an entry.
    pub fn machines(&self) -> impl Iterator<Item = &String> {
        self.heads.keys()
    }

    pub fn save(&mut self, answer: Answer) {
        self.mark(&answer.machine, answer.marks);
        self.heads.insert(answer.machine, answer.head);
    }

    fn mark(&mut self, machine: &str, layers: Vec<String>) {
        for layer in layers {
            self.marks.entry(layer).or_insert(machine.into());
        }
    }

    /// For each machine on record, at every look: a live layer that was never written can have been
    /// renamed since.
    pub fn look(&mut self, machine: &str, disk: &Disk) {
        let marked = |layer: &&str| self.marks.get(*layer).is_some_and(|of| of == machine);
        if self.heads.contains_key(machine) && !disk.layers.iter().any(marked) {
            self.mark(machine, disk.marks());
        }
    }

    /// Drops who is no longer needed. A head is, as long as somebody under it is there. `there` are
    /// the sources of all Points, then all machines, then the sources again, listed in this order: a
    /// machine can be captured and removed between two lists, or a Point be forked and deleted. The
    /// doubt ends only if they are `sure`: a control node that has just started may name nobody.
    pub fn forget(&mut self, there: &BTreeSet<String>, sure: bool) {
        // Somebody without an answer may still come from one that is gone.
        if self.installed && there.iter().all(|id| self.heads.contains_key(id)) {
            self.doubt &= !sure;
            let heads = there.iter().filter_map(|id| self.heads[id].clone());
            let needed: BTreeSet<String> = heads.chain(there.iter().cloned()).collect();
            self.heads.retain(|id, _| needed.contains(id));
            self.marks.retain(|_, id| needed.contains(id));
        }
    }

    fn on_disk(&self, layers: &[&str]) -> Tree<'_> {
        let nearest = layers.iter().rev().find_map(|layer| self.marks.get(*layer));
        let tree = nearest.and_then(|machine| self.heir(machine));
        tree.unwrap_or(Tree::Free)
    }
}

/// The entry of a machine that has none.
pub fn resolve(facts: &Facts, record: &Record) -> Result<Answer, Why> {
    let (me, life) = (facts.machine, facts.life);
    if record.tree(me).is_some() {
        return Err(Why::OnRecord);
    }
    let regions = facts.memory.filter(|regions| !regions.is_empty());
    let regions = regions.ok_or(Why::NoMemory)?;
    let live = facts.disk.layers.last().ok_or(Why::NoDisk)?;

    let (mut found, mut awaited, mut hidden) = (None, false, false);
    for region in regions {
        let mut above = maker(region.own).ok_or(Why::Layer)?.1;
        let mut whole = !region.unsure;
        for layer in region.under.iter().rev() {
            let (machine, time) = maker(layer).ok_or(Why::Layer)?;
            if !whole {
                break;
            }
            if let Some(tree) = record.heir(machine) {
                if found.replace(tree).is_some_and(|other| other != tree) {
                    return Err(Why::Conflict);
                }
                break;
            }
            awaited |= machine != me && facts.there.contains(machine);
            // Merged, if it is younger than the one above.
            whole = time <= above;
            above = time;
        }
        hidden |= !whole;
    }

    // Nobody else's layers: it never stood on another's, or a stop has emptied the list.
    let mut layers = regions.iter().flat_map(|region| region.under);
    let cold = !hidden && layers.all(|layer| maker(layer).is_some_and(|(of, _)| of == me));
    // A live layer named after the disk was made by a stop, whether or not its event is here yet.
    let first = life.first && !live.starts_with("dsk_");
    let tree = match found {
        Some(tree) => tree,
        None if awaited => return Err(Why::Awaited),
        // New, even if its disk is a copy of another machine's.
        None if cold && first && !life.fork => Tree::Free,
        None => match record.on_disk(facts.disk.layers) {
            // The record was lost: whoever has a policy starts anew.
            Tree::Free if record.doubt && facts.policy => Tree::Under(me),
            Tree::Free if hidden || record.doubt || (cold && life.fork) => return Err(Why::Hidden),
            tree => tree,
        },
    };
    Ok(Answer::new(me, tree, &facts.disk))
}

#[cfg(test)]
mod tests {
    use super::{Order::*, Tree::*, *};

    fn set(ids: &[&str]) -> BTreeSet<String> {
        ids.iter().map(|id| id.to_string()).collect()
    }

    fn disk<'a>(layers: &'a [&'a str]) -> Disk<'a> {
        let points = &[];
        Disk { layers, points }
    }

    fn on<'a>(under: &'a [&'a str], own: &'a str) -> Region<'a> {
        let unsure = false;
        Region { under, own, unsure }
    }

    fn seen(from: Option<&str>) -> Life {
        let made = Life::default().made().now("mch_d", false, from);
        made.now("mch_d", true, None)
    }

    /// As sentryd gives an order; a refusal changes nothing.
    fn order(record: &mut Record, id: &str, order: Order, disk: &Disk) {
        if let Ok(Some(answer)) = Answer::ordered(id, order, disk, record) {
            record.save(answer);
        }
    }

    /// e is a template's source, never armed. a is its fork and was armed, b is a fork of a, c a
    /// fork of b that got a budget of its own. d is asked about and has no entry, f neither.
    fn record() -> Record {
        let mut record = Record::default();
        record.install(&set(&["mch_e"]), false);
        record.look("mch_e", &disk(&["image", "lyr_e"]));
        for (id, budget, under, layers) in [
            ("mch_a", true, "mch_e.1", &["image", "lyr_e", "lyr_a"][..]),
            ("mch_b", false, "mch_a.3", &["lyr_e", "lyr_a", "lyr_b"]),
            ("mch_c", true, "mch_b.5", &["lyr_a", "lyr_b", "lyr_c"]),
        ] {
            let (under, there) = ([under], set(&[]));
            let facts = Facts {
                machine: id,
                life: Life::default(),
                policy: false,
                memory: Some(&[on(&under, "mch_9.9")]),
                disk: disk(layers),
                there: &there,
            };
            let answer = resolve(&facts, &record).unwrap();
            record.save(answer);
            if budget {
                order(&mut record, id, Budget, &disk(layers));
            }
        }
        record
    }

    fn ask(
        record: &Record,
        life: Life,
        memory: &[Region],
        layers: &[&str],
        there: &[&str],
    ) -> Result<Option<String>, Why> {
        let facts = Facts {
            machine: "mch_d",
            life,
            policy: false,
            memory: Some(memory),
            disk: disk(layers),
            there: &set(there),
        };
        resolve(&facts, record).map(|answer| answer.head)
    }

    #[test]
    fn makers() {
        // Names as the worker writes them (run 51022888595).
        assert_eq!(
            maker("mch_85540a8f1c70199ea2e4.18f389ba32890bed"),
            Some(("mch_85540a8f1c70199ea2e4", 0x18f3_89ba_3289_0bed))
        );
        let bad = "|mch_|mch_a|mch_a.|mch_.1|lyr_a.1|mch_a.1.2|mch_A.1|image-a.1|mch_a.+1";
        for bad in bad.split('|') {
            assert_eq!(maker(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_first_start_ends_with_the_first_stop() {
        let me = "mch_d";
        let made = Life::default().made();
        assert!(made.now(me, false, None).now(me, true, None).first);
        assert!(!made.now(me, true, None).now(me, false, None).first);
        let again = made.now(me, true, None).now(me, false, None);
        assert!(!again.now(me, true, None).first);
        assert!(!Life::default().now(me, true, None).first);
        // A list had it before its event came: what the list showed stays.
        let listed = Life::default().now(me, false, Some("pnt_1"));
        assert_eq!(listed.made(), made.now(me, false, Some("pnt_1")));
        for (from, fork) in [
            ("pnt_1", true),
            ("mch_a.1", true),
            ("mch_dd.1", true),
            ("mch_d.1", false),
        ] {
            let life = made.now(me, false, Some(from));
            assert_eq!(life.now(me, true, None).fork, fork, "{from}");
        }
    }

    #[test]
    fn one_running_machine() {
        let (new, fork, later) = (seen(None), seen(Some("pnt_1")), Life::default());
        let (free, a, c) = (Ok(None), Ok(Some("mch_a")), Ok(Some("mch_c")));
        let (blank, of_a) = (&["image", "lyr_d"][..], &["lyr_e", "lyr_a", "lyr_d"][..]);
        let slept = &["lyr_a", "lyr_d", "dsk_d.1"][..];
        type Row<'a> = (
            &'a str,
            Life,
            &'a [&'a str],
            &'a [&'a str],
            Result<Option<&'a str>, Why>,
        );
        let rows: &[Row] = &[
            ("new", new, &[], blank, free),
            ("new, on a copied disk", new, &[], of_a, free),
            ("its stop is not told yet", new, &[], slept, a),
            (
                "a fork without its layers",
                fork,
                &[],
                blank,
                Err(Why::Hidden),
            ),
            ("the same, its disk knows", fork, &[], of_a, a),
            ("disk not read", new, &["mch_a.1"], &[], Err(Why::NoDisk)),
            ("fork", fork, &["mch_a.1"], blank, a),
            ("fork of a fork", new, &["mch_a.1", "mch_b.2"], blank, a),
            (
                "fork of a head within a tree",
                new,
                &["mch_e.1", "mch_a.2", "mch_b.3", "mch_c.4"],
                of_a,
                c,
            ),
            ("its siblings are armed", fork, &["mch_e.1"], of_a, free),
            // f came and went while sentryd was down.
            ("from an unknown template", fork, &["mch_f.1"], blank, free),
            (
                "of an unknown fork",
                later,
                &["mch_a.1", "mch_f.2"],
                blank,
                a,
            ),
            ("of one that was stopped", later, &["mch_f.2"], of_a, a),
            ("slept", later, &["mch_a.1", "mch_d.2", "mch_d.3"], blank, a),
            ("merged", later, &["mch_e.1", "mch_d.7", "mch_d.3"], of_a, a),
            ("own on top", later, &["mch_e.1", "mch_d.9"], of_a, a),
            (
                "merged, on another disk",
                later,
                &["mch_a.1", "mch_d.9"],
                blank,
                Err(Why::Hidden),
            ),
            (
                "a parent merged, then came d",
                new,
                &["mch_e.1", "mch_f.4", "mch_f.3"],
                blank,
                Err(Why::Hidden),
            ),
            (
                "merged, but b is known",
                new,
                &["mch_b.4", "mch_b.3"],
                blank,
                a,
            ),
            ("stopped and started", later, &[], of_a, a),
            // Nobody can tell it from one that is new since sentryd was down.
            ("the same on another disk", later, &[], blank, free),
            ("another form", new, &["mem-1"], of_a, Err(Why::Layer)),
        ];
        for (name, life, under, layers, want) in rows {
            let got = ask(&record(), *life, &[on(under, "mch_d.8")], layers, &[]);
            assert_eq!(got, want.map(|head| head.map(Into::into)), "{name}");
        }
        let (record, there) = (record(), set(&[]));
        let bare = Facts {
            machine: "mch_d",
            life: new,
            policy: false,
            memory: None,
            disk: disk(of_a),
            there: &there,
        };
        assert_eq!(resolve(&bare, &record), Err(Why::NoMemory));
        let known = Facts {
            machine: "mch_b",
            ..bare
        };
        assert_eq!(resolve(&known, &record), Err(Why::OnRecord));
    }

    #[test]
    fn one_that_exists_and_has_no_answer_is_waited_for() {
        let record = record();
        let ask = |under: &[&str], there: &[&str]| {
            let memory = [on(under, "mch_d.8")];
            ask(&record, seen(None), &memory, &["image", "lyr_d"], there)
        };
        // f may be a stopped fork of a, on a's disk.
        assert_eq!(ask(&["mch_f.2"], &["mch_f"]), Err(Why::Awaited));
        assert_eq!(ask(&["mch_f.2"], &["mch_d"]), Ok(None));
        assert_eq!(ask(&["mch_d.2"], &["mch_d"]), Ok(None));
        // What f will hear is known already.
        let under = ["mch_a.1", "mch_f.2"];
        assert_eq!(ask(&under, &["mch_f"]), Ok(Some("mch_a".into())));
    }

    #[test]
    fn regions() {
        let record = record();
        let blank = ["image", "lyr_d"];
        let ask = |memory: &[Region]| ask(&record, seen(None), memory, &blank, &[]);
        let a = Ok(Some("mch_a".to_string()));
        let (of_a, merged) = (on(&["mch_a.1"], "mch_d.8"), on(&["mch_d.9"], "mch_d.8"));
        // Memory added later, and one region merged before the other.
        assert_eq!(ask(&[of_a, on(&[], "mch_d.8")]), a);
        assert_eq!(ask(&[merged, of_a]), a);
        assert_eq!(ask(&[merged, on(&[], "mch_d.8")]), Err(Why::Hidden));
        let of_e = on(&["mch_e.1"], "mch_d.8");
        assert_eq!(ask(&[of_a, of_e]), Err(Why::Conflict));
        for under in [&["mch_e.1"][..], &[]] {
            let own = "mch_d.8";
            let unsure = true;
            let unsure = Region { under, own, unsure };
            assert_eq!(ask(&[unsure]), Err(Why::Hidden), "{under:?}");
            assert_eq!(ask(&[unsure, of_a]), a, "{under:?}");
        }
        assert_eq!(ask(&[]), Err(Why::NoMemory));
    }

    #[test]
    fn orders() {
        let had = record();
        let disk = Disk {
            layers: &["lyr_x", "lyr_y", "dsk_d.1"],
            points: &["lyr_p"],
        };
        for (machine, order, head) in [
            ("mch_e", Policy, Ok(Some(Some("mch_e")))),
            ("mch_e", Rate, Ok(Some(Some("mch_e")))),
            ("mch_e", Budget, Ok(Some(Some("mch_e")))),
            ("mch_e", Disarm, Ok(None)),
            // Forks inherit a label: it must not give one a budget of its own.
            ("mch_b", Policy, Ok(None)),
            ("mch_b", Rate, Err(Some("mch_a"))),
            ("mch_b", Budget, Ok(Some(Some("mch_b")))),
            ("mch_b", Disarm, Err(Some("mch_a"))),
            ("mch_a", Policy, Ok(None)),
            ("mch_a", Rate, Ok(None)),
            ("mch_a", Disarm, Ok(Some(None))),
            // The same order must not end differently because it came early.
            ("mch_d", Policy, Ok(None)),
            ("mch_d", Rate, Err(None)),
            ("mch_d", Budget, Ok(Some(Some("mch_d")))),
            ("mch_d", Disarm, Err(None)),
        ] {
            let mut record = had.clone();
            let answer = Answer::ordered(machine, order, &disk, &had);
            let got = answer.as_ref().map_err(|head| *head);
            let got = got.map(|answer| answer.as_ref().map(|answer| answer.head.as_deref()));
            assert_eq!(got, head, "{machine} {order:?}");
            let Ok(Some(answer)) = answer else { continue };
            record.save(answer);
            // A copy made asleep has only the layer below, one from an old Point only that one's.
            for layer in ["lyr_y", "lyr_p", "dsk_d.1"] {
                assert_eq!(record.marks[layer], machine, "{layer}");
            }
            assert!(!record.marks.contains_key("lyr_x"));
        }
    }

    #[test]
    fn the_record() {
        let mut record = record();
        let before = record.clone();
        record.install(&set(&["mch_a", "mch_d"]), true);
        assert_eq!(record, before, "installed twice");
        // f has no entry and may come from a, which is gone.
        record.forget(&set(&["mch_c", "mch_f"]), true);
        assert_eq!(record, before);
        record.forget(&set(&["mch_c"]), true);
        assert_eq!((record.heads.len(), record.marks.len()), (1, 1));
        // The head of one that is there stays, with its marks, and so does its budget.
        let mut head_gone = before.clone();
        head_gone.forget(&set(&["mch_b"]), true);
        assert_eq!(head_gone.tree("mch_a"), Some(Under("mch_a")));
        assert_eq!((head_gone.heads.len(), head_gone.marks.len()), (2, 2));
        let new = ask(
            &head_gone,
            seen(None),
            &[on(&["mch_a.1"], "mch_d.8")],
            &["lyr_d"],
            &[],
        );
        assert_eq!(new, Ok(Some("mch_a".into())));

        record.look("mch_c", &disk(&["lyr_c", "lyr_new"]));
        record.look("mch_f", &disk(&["lyr_f"]));
        assert_eq!(record.marks.len(), 1, "marked, or without an entry");
        record.look("mch_c", &disk(&["lyr_renamed"]));
        assert_eq!(record.marks["lyr_renamed"], "mch_c");
        order(
            &mut record,
            "mch_f",
            Budget,
            &disk(&["lyr_renamed", "dsk_1.9"]),
        );
        assert_eq!(record.marks["lyr_renamed"], "mch_c", "a mark stays");

        // Somebody was armed before, nobody knows who.
        let mut record = Record::default();
        record.install(&set(&[]), true);
        let cold = [on(&[], "mch_d.8")];
        let ask = |record: &Record, life| ask(record, life, &cold, &["image", "lyr_d"], &[]);
        assert_eq!(ask(&record, seen(None)), Ok(None));
        assert_eq!(ask(&record, Life::default()), Err(Why::Hidden));
        record.forget(&set(&[]), false);
        assert_eq!(ask(&record, Life::default()), Err(Why::Hidden));
        record.forget(&set(&[]), true);
        assert_eq!(ask(&record, Life::default()), Ok(None));
    }

    /// The state file is gone. a was armed, d is its fork and wears its label.
    #[test]
    fn a_policy_starts_anew_after_a_loss() {
        let (there, layers) = (set(&["mch_a", "mch_d"]), ["image", "lyr_x"]);
        let ask = |record: &Record, machine: &str, policy, under: &[&str]| {
            let live = machine.replace("mch", "lyr");
            let layers = ["image", live.as_str()];
            let facts = Facts {
                machine,
                life: Life::default(),
                policy,
                memory: Some(&[on(under, "mch_9.9")]),
                disk: disk(&layers),
                there: &there,
            };
            resolve(&facts, record)
        };
        let mut record = Record::default();
        record.install(&set(&[]), true);
        for (order, want) in [(Policy, Ok(None)), (Rate, Ok(None)), (Disarm, Err(None))] {
            assert_eq!(
                Answer::ordered("mch_a", order, &disk(&layers), &record),
                want
            );
        }
        assert_eq!(ask(&record, "mch_a", false, &[]), Err(Why::Hidden));
        // It still waits for whoever its memory names.
        assert_eq!(ask(&record, "mch_d", true, &["mch_a.1"]), Err(Why::Awaited));
        let answer = ask(&record, "mch_a", true, &[]).unwrap();
        record.save(answer);
        assert_eq!(record.tree("mch_a"), Some(Under("mch_a")));
        let answer = ask(&record, "mch_d", true, &["mch_a.1"]).unwrap();
        record.save(answer);
        assert_eq!(record.tree("mch_d"), Some(Under("mch_a")));
        // The doubt is over: a policy is no way out of a tree.
        record.forget(&there, true);
        assert_eq!(ask(&record, "mch_b", true, &[]).unwrap().head, None);
        assert_eq!(ask(&record, "mch_b", true, &["mch_b.a"]), Err(Why::Hidden));
    }

    /// a is disarmed, b stays under it. d is made from b then.
    #[test]
    fn a_disarmed_head_passes_nothing_on() {
        let mut had = record();
        order(&mut had, "mch_a", Disarm, &disk(&[]));
        assert_eq!(had.tree("mch_b"), Some(Under("mch_a")));
        let (of_b, blank) = (["lyr_e", "lyr_a", "lyr_b", "lyr_d"], ["image", "lyr_d"]);
        let ask = |had: &Record, under: &[&str], layers: &[&str]| {
            ask(had, Life::default(), &[on(under, "mch_d.8")], layers, &[])
        };
        assert_eq!(ask(&had, &["mch_b.6"], &blank), Ok(None));
        assert_eq!(ask(&had, &[], &of_b), Ok(None));
        for (order, head) in [
            (Policy, Some(Some("mch_b"))),
            (Rate, Some(Some("mch_b"))),
            (Disarm, None),
        ] {
            let answer = Answer::ordered("mch_b", order, &disk(&[]), &had).unwrap();
            let head = head.map(|head| head.map(str::to_string));
            assert_eq!(answer.map(|answer| answer.head), head, "{order:?}");
        }
        // Armed again, it has b back, and what is made from b.
        order(&mut had, "mch_a", Budget, &disk(&[]));
        let a = Ok(Some("mch_a".to_string()));
        assert_eq!(ask(&had, &["mch_b.6"], &blank), a);
        assert_eq!(ask(&had, &[], &of_b), a);
    }

    /// Every one of these is a line in LIMITS.md. Change them together.
    #[test]
    fn known_to_be_wrong() {
        let (new, fork) = (seen(None), seen(Some("pnt_1")));
        let slept = fork.now("mch_d", false, None).now("mch_d", true, None);
        let (free, a) = (Ok(None), Ok(Some("mch_a")));
        type Row<'a> = (
            &'a str,
            Life,
            &'a [&'a str],
            &'a [&'a str],
            Result<Option<&'a str>, Why>,
        );
        let rows: &[Row] = &[
            (
                "new, on the disk that a left",
                new,
                &[],
                &["lyr_a", "dsk_a.1"],
                a,
            ),
            (
                "of a; no `from`, a stop without its event, a capture before the first answer",
                new,
                &["mch_d.7"],
                &["lyr_a", "lyr_d", "dsk_d.1", "lyr_dd"],
                free,
            ),
            (
                "of a free template, stopped before its first answer",
                slept,
                &[],
                &["image", "lyr_e", "lyr_d", "dsk_d.1"],
                Err(Why::Hidden),
            ),
            (
                "of an unknown template, the clock set back since the capture",
                fork,
                &["mch_f.9"],
                &["image", "lyr_d"],
                Err(Why::Hidden),
            ),
        ];
        for (name, life, under, layers, want) in rows {
            let got = ask(&record(), *life, &[on(under, "mch_d.8")], layers, &[]);
            assert_eq!(got, want.map(|head| head.map(Into::into)), "{name}");
        }

        // 5, a template's source, was stopped when sentryd came, and removed. a was made on its disk
        // and armed. d, a fork of a, lost its memory: it is free, or under 5 if that was a head.
        let mut record = Record::default();
        record.install(&set(&["mch_5"]), false);
        let left = ["image", "lyr_5", "dsk_5.1"];
        record.look("mch_5", &disk(&left));
        order(&mut record, "mch_a", Budget, &disk(&left));
        record.look("mch_a", &disk(&["image", "lyr_5", "dsk_5.1", "lyr_a"]));
        let of_d = ["image", "lyr_5", "dsk_5.1", "lyr_d", "dsk_d.6"];
        let got = ask(&record, Life::default(), &[on(&[], "mch_d.8")], &of_d, &[]);
        assert_eq!(got, Ok(None));
    }

    /// Run 51033057111: head and kid come from a template, head is gone, kid sleeps 12 times. Its
    /// layers before and after the merge at the 6th.
    #[test]
    fn a_head_that_only_the_disk_still_names() {
        const SOURCE: &str = "mch_73832e355f049b1b345e";
        const HEAD: &str = "mch_72ebc003396cf2fc262c";
        let mut record = Record::default();
        record.install(&set(&[SOURCE]), false);
        record.look(SOURCE, &disk(&["lyr_2de5e3dc4dcd66f5485b"]));
        let of_head = disk(&["lyr_2de5e3dc4dcd66f5485b", "lyr_f3e59ac5e7a06282de92"]);
        order(&mut record, HEAD, Budget, &of_head);
        let fifth = [
            "mch_73832e355f049b1b345e.18f38c91e25ccd27",
            "mch_72ebc003396cf2fc262c.18f38c928c699d18",
            "mch_65a765dc0342690e78e3.18f38c92fe48cccb",
            "mch_65a765dc0342690e78e3.18f38c9320c12cce",
            "mch_65a765dc0342690e78e3.18f38c93710a1685",
            "mch_65a765dc0342690e78e3.18f38c93c29f2567",
            "mch_65a765dc0342690e78e3.18f38c9414d27195",
        ];
        let twelfth = [
            "mch_73832e355f049b1b345e.18f38c91e25ccd27",
            "mch_65a765dc0342690e78e3.18f38c96d70f314a",
        ];
        let its = [
            "image-4f79a90d95a1db6161796422-n1",
            "lyr_2de5e3dc4dcd66f5485b",
            "lyr_f3e59ac5e7a06282de92",
            "lyr_b22a4fd84293c160279c",
            "dsk_55e3a585165c60301293.18f38c930dbe73c6",
        ];
        let blank = [
            "image-4f79a90d95a1db6161796422-n1",
            "lyr_009e5a41b4bb08c4a8f4",
        ];
        let under = Ok(Some(HEAD.to_string()));
        for (memory, layers, want) in [
            (&fifth[..], &blank[..], under.clone()),
            (&twelfth, &its, under),
            (&twelfth, &blank, Err(Why::Hidden)),
        ] {
            let facts = Facts {
                machine: "mch_65a765dc0342690e78e3",
                life: Life::default(),
                policy: false,
                memory: Some(&[on(memory, "mch_65a765dc0342690e78e3.18f38c96d10ffe38")]),
                disk: disk(layers),
                there: &set(&["mch_65a765dc0342690e78e3"]),
            };
            assert_eq!(resolve(&facts, &record).map(|answer| answer.head), want);
        }
    }

    #[derive(Clone)]
    struct Mem {
        under: Vec<String>,
        own: String,
        /// The worker's list still has the topmost layer as the machine's own, and it knows that it may.
        unsure: bool,
    }

    /// A machine or a Point as Virtax keeps it.
    #[derive(Clone)]
    struct Vm {
        of: Option<String>,
        memory: Vec<Mem>,
        /// A machine's last layer is the live one.
        disk: Vec<String>,
        asleep: bool,
        /// Stopped and started: the memory says nothing of what was before.
        forgot: bool,
        /// Some layers of its memory were merged.
        merged: bool,
    }

    /// What only the test knows of a machine, also when it is gone.
    struct Past {
        of: Option<String>,
        /// The machine whose disk its own is a copy of.
        disk_of: Option<String>,
        /// The heads of these two when it was made.
        head: Option<String>,
        disk_head: Option<String>,
        /// Whether `of` had forgotten by then.
        of_forgot: bool,
    }

    type Pasts = BTreeMap<String, Past>;

    /// The head that the nearest ancestor on record has now.
    fn head_now<'a>(
        past: &Pasts,
        record: &'a Record,
        id: &str,
        next: fn(&Past) -> &Option<String>,
    ) -> Tree<'a> {
        let mut at = id;
        while let Some(of) = next(&past[at]) {
            if let Some(tree) = record.heir(of) {
                return tree;
            }
            at = of;
        }
        Free
    }

    /// What the sources can say of the way from a machine up to its nearest ancestor on record.
    struct Way {
        /// There is one.
        ends: bool,
        /// Somebody on it had forgotten: the machine itself, or one that is gone.
        forgot: bool,
        /// Some disk on it is no copy.
        other_disk: bool,
    }

    fn way(past: &Pasts, record: &Record, vms: &BTreeMap<String, Vm>, id: &str) -> Way {
        let mut way = Way {
            ends: false,
            forgot: vms[id].forgot,
            other_disk: false,
        };
        let mut at = id;
        while let Some(of) = &past[at].of {
            way.other_disk |= past[at].disk_of != past[at].of;
            if record.tree(of).is_some() {
                way.ends = true;
                break;
            }
            way.forgot |= past[at].of_forgot && !vms.contains_key(of);
            at = of;
        }
        way
    }

    fn under(head: &Option<String>) -> Tree<'_> {
        head.as_deref().map_or(Free, Under)
    }

    #[derive(Debug, Default)]
    struct Count {
        free: u32,
        member: u32,
        /// Under the head of its disk, though it is nobody's fork or another's.
        by_disk: u32,
        /// Free, and a fork of a head: nothing named it any more.
        open: u32,
        waited: u32,
        merges: u32,
        two_regions: u32,
        unsure: u32,
        late_stops: u32,
        /// Under a head further down its disk: the nearest machine on record came there after the Point
        /// was deleted, so nobody marked the layer.
        unmarked: u32,
        forgotten: u32,
        heads: u32,
        /// Without an answer at the end, by reason: they wait for an order.
        left: BTreeMap<String, u32>,
    }

    /// Random lives of machines and Points, with sentryd installed at some time, then up and down. In
    /// the end it is up, everybody is awake and everything can be read.
    fn life_of_a_node(seed: u64, count: &mut Count) {
        const STEPS: usize = 60;
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut dice = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 33) as usize % n.max(1)
        };
        let mut clock = 0;
        let mut name = move |of: &str| {
            clock += 1;
            format!("{of}.{clock:x}")
        };
        let mut vms: BTreeMap<String, Vm> = BTreeMap::new();
        let mut points: Vec<Vm> = vec![];
        let mut past = Pasts::new();
        let mut record = Record::default();
        let mut lives: BTreeMap<String, Life> = BTreeMap::new();
        let (mut up, mut installed) = (false, false);
        // A stop whose event comes a step later.
        let mut late: Option<String> = None;
        for step in 0..=STEPS {
            let last = step == STEPS;
            let made = format!("mch_{step:x}");
            let picked = vms.keys().nth(dice(vms.len())).cloned();
            let told = late.take();
            let mut fresh = None;
            let roll = if last { 99 } else { dice(25) };
            // Points are listed before what happens in this step, machines and Points again after it.
            let sources = |points: &[Vm]| -> BTreeSet<String> {
                points.iter().filter_map(|point| point.of.clone()).collect()
            };
            let mut needed = sources(&points);
            match (roll, picked) {
                (99, _) => up = true,
                (0, _) | (_, None) => fresh = Some((None, None, vec![], false)),
                // A new machine on a copy of a disk.
                (1, _) if !points.is_empty() => {
                    let from = points[dice(points.len())].clone();
                    fresh = Some((None, from.of, from.disk, false));
                }
                // A Point. At 24 the machine is removed at once.
                (2..=4 | 24, Some(id)) => {
                    let vm = vms.get_mut(&id).unwrap();
                    if vm.asleep {
                        // Its live layer is empty: not in the Point, and named anew.
                        vm.disk.pop();
                    } else {
                        for region in &mut vm.memory {
                            let own = std::mem::replace(&mut region.own, name(&id));
                            region.under.push(own);
                            region.unsure = false;
                        }
                    }
                    let mut point = vm.clone();
                    point.of = Some(id.clone());
                    points.push(point);
                    vm.disk.push(name("lyr"));
                    if roll == 24 {
                        vms.remove(&id);
                    }
                }
                // A fork, now and then on another disk.
                (5..=9, _) if !points.is_empty() => {
                    let from = points[dice(points.len())].clone();
                    let (disk_of, disk) = match dice(6) {
                        0 => (None, vec![]),
                        1 => {
                            let other = points[dice(points.len())].clone();
                            (other.of, other.disk)
                        }
                        _ => (from.of.clone(), from.disk.clone()),
                    };
                    let of_forgot = from.forgot;
                    let of = from.of.clone();
                    fresh = Some((of.map(|of| (of, from)), disk_of, disk, of_forgot));
                }
                // Stop and start.
                (10, Some(id)) => {
                    let vm = vms.get_mut(&id).unwrap();
                    if !std::mem::take(&mut vm.asleep) {
                        vm.disk.push(name("dsk_1"));
                    }
                    vm.memory.truncate(1);
                    vm.memory[0] = Mem {
                        under: vec![],
                        own: name(&id),
                        unsure: false,
                    };
                    (vm.forgot, vm.merged) = (true, false);
                    if dice(2) == 0 {
                        late = Some(id);
                    } else if let Some(life) = lives.get_mut(&id) {
                        *life = life.now(&id, false, None).now(&id, true, None);
                    }
                }
                (11, Some(id)) => _ = vms.remove(&id),
                (12, _) if !points.is_empty() => _ = points.remove(dice(points.len())),
                (13..=17, Some(id)) => {
                    let asleep = vms[&id].asleep;
                    if !asleep {
                        let vm = vms.get_mut(&id).unwrap();
                        vm.disk.push(name("dsk_1"));
                        for region in &mut vm.memory {
                            region.under.push(region.own.clone());
                            region.unsure = false;
                        }
                        vm.asleep = true;
                    } else {
                        wake(&id, &mut vms, &points, &mut name, count);
                    }
                    if let Some(life) = lives.get_mut(&id) {
                        *life = life.now(&id, asleep, None);
                    }
                }
                // Memory is added.
                (18, Some(id)) => {
                    let vm = vms.get_mut(&id).unwrap();
                    if !vm.asleep && vm.memory.len() < 2 {
                        vm.memory.push(Mem {
                            under: vec![],
                            own: name(&id),
                            unsure: false,
                        });
                        count.two_regions += 1;
                    }
                }
                // A capture cut short: the layer is there, the list does not have it.
                (19, Some(id)) if dice(3) == 0 => {
                    let vm = vms.get_mut(&id).unwrap();
                    if !vm.asleep {
                        let region = &mut vm.memory[0];
                        let own = std::mem::replace(&mut region.own, name(&id));
                        region.under.push(own);
                        region.unsure = true;
                        count.unsure += 1;
                    }
                }
                (20..=21, Some(id)) if up => {
                    let order = [Policy, Rate, Budget, Disarm][dice(4)];
                    let layers = refs(&vms[&id].disk);
                    let tops = tops(&points, &id);
                    let disk = Disk {
                        layers: if dice(4) == 0 { &[] } else { &layers },
                        points: &tops,
                    };
                    // Without the disk the marks come with the look that follows.
                    if let Ok(Some(answer)) = Answer::ordered(&id, order, &disk, &record) {
                        // Told to be free though it came from a head: then so be it.
                        let this = past.get_mut(&id).unwrap();
                        this.head.clone_from(&answer.head);
                        this.disk_head.clone_from(&answer.head);
                        count.heads += u32::from(answer.head.is_some());
                        record.save(answer);
                    }
                }
                _ => {
                    up = !up;
                    lives.clear();
                }
            }
            if let Some(life) = told.and_then(|id| lives.get_mut(&id)) {
                let me = "";
                *life = life.now(me, false, None).now(me, true, None);
            }
            if let Some((from, disk_of, mut disk, of_forgot)) = fresh {
                disk.push(name("lyr"));
                let head = |id: &Option<String>, was: fn(&Past) -> &Option<String>| {
                    let id = id.as_ref()?;
                    match record.heir(id) {
                        Some(Under(head)) => Some(head.to_string()),
                        Some(Free) => None,
                        None => was(&past[id]).clone(),
                    }
                };
                let of = from.as_ref().map(|(of, _)| of.clone());
                let this = Past {
                    head: head(&of, |past| &past.head),
                    disk_head: head(&disk_of, |past| &past.disk_head),
                    of: of.clone(),
                    disk_of,
                    of_forgot,
                };
                past.insert(made.clone(), this);
                let cold = || Mem {
                    under: vec![],
                    own: String::new(),
                    unsure: false,
                };
                let merged = from.as_ref().is_some_and(|(_, point)| point.merged);
                let mut memory = from.map_or(vec![cold()], |(_, point)| point.memory);
                for region in &mut memory {
                    region.own = name(&made);
                }
                let vm = Vm {
                    of: of.clone(),
                    memory,
                    disk,
                    asleep: false,
                    forgot: false,
                    merged,
                };
                vms.insert(made.clone(), vm);
                if up {
                    // Now and then `from` is empty again before it was read.
                    let from = of.filter(|_| dice(10) != 0).map(|_| "pnt_1");
                    let life = Life::default().now(&made, false, from).made();
                    lives.insert(made.clone(), life.now(&made, true, None));
                }
            }
            if last {
                let ids: Vec<String> = vms.keys().cloned().collect();
                for id in ids.iter().filter(|id| vms[*id].asleep).collect::<Vec<_>>() {
                    wake(id, &mut vms, &points, &mut name, count);
                    lives.remove(id);
                }
            }
            if !up {
                continue;
            }
            let there: BTreeSet<String> = vms.keys().cloned().collect();
            needed.extend(there.iter().cloned().chain(sources(&points)));
            if !installed {
                installed = true;
                record.install(&needed, false);
            }
            let mut why = BTreeMap::new();
            loop {
                let mut news = false;
                why.clear();
                for (id, vm) in &vms {
                    let layers = refs(&vm.disk);
                    let tops = tops(&points, id);
                    let mut disk = Disk {
                        layers: &layers,
                        points: &tops,
                    };
                    if record.tree(id).is_some() {
                        record.look(id, &disk);
                        continue;
                    }
                    if !last && dice(4) == 0 {
                        disk.layers = &[];
                    }
                    let lists: Vec<Vec<&str>> = vm.memory.iter().map(|m| refs(&m.under)).collect();
                    let regions = vm.memory.iter().zip(&lists);
                    let regions: Vec<Region> = regions
                        .map(|(region, list)| match list.split_last() {
                            Some((own, under)) if region.unsure => Region {
                                under,
                                own,
                                unsure: true,
                            },
                            _ => on(list, &region.own),
                        })
                        .collect();
                    let life = lives.get(id).copied().unwrap_or_default();
                    let late = life.first && vm.forgot;
                    let facts = Facts {
                        machine: id,
                        life,
                        policy: dice(2) == 0,
                        memory: (!vm.asleep && (last || dice(4) != 0)).then_some(&regions),
                        disk,
                        there: &there,
                    };
                    let answer = match resolve(&facts, &record) {
                        Ok(answer) => answer,
                        Err(e) => {
                            count.waited += 1;
                            why.insert(id.clone(), e);
                            continue;
                        }
                    };
                    let (tree, this) = (under(&answer.head), &past[id]);
                    let now = head_now(&past, &record, id, |past| &past.of);
                    let place = format!("seed {seed} step {step} {id}: {tree:?}, not {now:?}");
                    let unsure = regions.iter().any(|region| region.unsure);
                    let new = life.first && !vm.forgot && !unsure && this.of.is_none();
                    assert!(!new || tree == Free, "{place}, and new");
                    if tree != under(&this.head) && tree != now {
                        let way = way(&past, &record, &vms, id);
                        if tree == Free {
                            assert!(way.forgot && way.other_disk, "{place}");
                            count.open += 1;
                        } else {
                            // Too strict or another's: only what the disk says, and only if the
                            // memory does not lead to anybody on record.
                            let known = way.ends && !(way.forgot || vm.merged || unsure);
                            let by_disk = head_now(&past, &record, id, |past| &past.disk_of);
                            assert!(!known, "{place}, and known");
                            if tree != under(&this.disk_head) && tree != by_disk {
                                let up = |id: &&String| past[*id].disk_of.as_ref();
                                let marks = |of: &&String| {
                                    let mut layers = vm.disk.iter();
                                    layers.any(|layer| record.marks.get(layer) == Some(*of))
                                };
                                let nearest =
                                    std::iter::successors(this.disk_of.as_ref(), up).find(marks);
                                let by_mark = nearest.and_then(|of| record.heir(of));
                                assert!(by_mark == Some(tree), "{place}");
                                count.unmarked += 1;
                            }
                            count.by_disk += 1;
                        }
                    }
                    count.late_stops += u32::from(late);
                    match tree {
                        Free => count.free += 1,
                        Under(_) => count.member += 1,
                    }
                    record.save(answer);
                    news = true;
                }
                if !news {
                    break;
                }
            }
            let before = record.heads.len();
            let on_record = there.iter().cloned().chain(sources(&points));
            let on_record: Vec<String> = on_record
                .filter(|id| record.heads.contains_key(id))
                .collect();
            record.forget(&needed, true);
            count.forgotten += (before - record.heads.len()) as u32;
            for id in on_record {
                let tree = record.tree(&id);
                let its = matches!(tree, Some(Under(head)) if record.tree(head).is_none());
                assert!(
                    tree.is_some() && !its,
                    "seed {seed} step {step} {id}: {tree:?}"
                );
            }
            if !last {
                continue;
            }
            // Whoever is left has lost a layer or its parent, or waits for one of these.
            for (id, reason) in &why {
                *count.left.entry(format!("{reason:?}")).or_default() += 1;
                let vm = &vms[id];
                let unsure = vm.memory.iter().any(|region| region.unsure);
                let lost = vm.merged || unsure || vm.forgot && past[id].of.is_some();
                let above = std::iter::successors(past[id].of.as_ref(), |id| past[*id].of.as_ref());
                let waits = above.filter(|id| why.contains_key(*id)).count() > 0;
                match reason {
                    Why::Hidden => assert!(lost, "seed {seed} {id}"),
                    Why::Awaited => assert!(waits, "seed {seed} {id}"),
                    other => panic!("seed {seed} {id}: {other:?}"),
                }
            }
        }
    }

    fn refs(layers: &[String]) -> Vec<&str> {
        layers.iter().map(String::as_str).collect()
    }

    fn tops<'a>(points: &'a [Vm], id: &str) -> Vec<&'a str> {
        let its = points
            .iter()
            .filter(|point| point.of.as_deref() == Some(id));
        its.filter_map(|point| Some(point.disk.last()?.as_str()))
            .collect()
    }

    /// Merges what nobody else stands on, as upstream does, but from two layers on.
    fn wake(
        id: &str,
        vms: &mut BTreeMap<String, Vm>,
        points: &[Vm],
        name: &mut impl FnMut(&str) -> String,
        count: &mut Count,
    ) {
        let others = vms.iter().filter(|(other, _)| *other != id);
        let others = others.map(|(_, vm)| vm).chain(points);
        let others = others.flat_map(|vm| &vm.memory);
        let others: BTreeSet<String> = others.flat_map(|region| region.under.clone()).collect();
        let vm = vms.get_mut(id).unwrap();
        vm.asleep = false;
        for region in &mut vm.memory {
            region.own = name(id);
        }
        for region in &mut vm.memory {
            let mut runs = region.under.split(|layer| others.contains(layer));
            if let Some(run) = runs.find(|run| run.len() > 1).map(<[_]>::to_vec) {
                let at = region.under.iter().position(|l| *l == run[0]).unwrap();
                region.under.splice(at..at + run.len(), [name(id)]);
                vm.merged = true;
                count.merges += 1;
            }
        }
    }

    #[test]
    fn never_a_wrong_tree() {
        let mut count = Count::default();
        for seed in 1..=10_000 {
            life_of_a_node(seed, &mut count);
        }
        println!("{count:?}");
        // The walk has to reach all of it, or it shows nothing.
        let often = [count.free, count.member, count.waited, count.merges];
        assert!(often.iter().all(|n| *n > 5_000));
        let rare = [count.by_disk, count.two_regions, count.unsure, count.heads];
        assert!(rare.iter().all(|n| *n > 1_000));
        assert!(count.unmarked < 10);
        assert!(count.open.min(count.late_stops).min(count.forgotten) > 10);
    }
}
