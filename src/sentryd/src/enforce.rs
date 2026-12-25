//! Control API actions on a quota breach.
//!
//! What has to hold in virtax is read from the pinned budgets every second, never from an event: an
//! event can be lost, sentryd can be down at the breach, and virtax can fail to answer. An action is
//! in the store before virtax hears of it and stays there until `Machine/Get` shows it done, or until
//! no budget asks for it any more. A spent budget holds until it is reset: a net that somebody opens in
//! virtax before that is shut again.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use aya::maps::HashMap as BpfMap;
use sentry_common::quota_action;
use sentry_common::v2::{self, node_mode};
use sentry_proto::virtax::machine::Phase;
use tokio::sync::{Mutex, Notify, oneshot};
use tokio::task::{Id, JoinError, JoinSet};
use tracing::{info, warn};

use crate::DaemonState;
use crate::identity::{Input, Machines, Owner, change};
use crate::maps_io::{SentryBpf, passed};
use crate::store::{PendingAction, Store};
use crate::virtax_api::{NOTHING, VirtaxControl, lets_nothing_out};

/// The action of a `PendingAction` that puts back the egress from before a breach.
const PUT_BACK: u8 = quota_action::NONE;
/// Not in the store: whether someone opened the net since, against a spent budget or without one.
const LOOK: u8 = u8::MAX;
const LOOK_EVERY: Duration = Duration::from_secs(10);
/// How long after a failed try to shut a net virtax may still do it.
const LATE: Duration = Duration::from_secs(300);
const AT_ONCE: usize = 32;
const LONGEST_PAUSE: Duration = Duration::from_secs(10);
/// For a machine that does not run yet: it is not to go on for long once it is woken.
const LONGEST_WAIT: Duration = Duration::from_secs(2);
/// One try takes three calls at most, and the one before it may have to end first.
const RESET_WAITS: Duration = Duration::from_secs(15);

/// (machine, net)
type Net = (String, String);

fn net_of(action: &PendingAction) -> Net {
    (action.machine.clone(), action.net.clone())
}

/// A budget whose breach virtax has to be told of.
#[derive(Clone, Copy, Debug)]
pub struct Watched {
    root: u32,
    action: u8,
    tripped: bool,
    reset: u32,
}

fn told(action: u8) -> bool {
    matches!(action, quota_action::EGRESS_NONE | quota_action::PAUSE_VM)
}

/// Those of the kernel's budgets that virtax has to hear of. A node that observes holds nothing back, so
/// virtax is not to do it either.
pub fn watched(
    budgets: impl IntoIterator<Item = (u32, v2::Budget)>,
    spent: impl Fn(u32) -> Option<v2::Spent>,
    observing: bool,
) -> Vec<Watched> {
    let budgets = budgets.into_iter();
    let all = budgets.filter(|(_, budget)| told(budget.action));
    // One without `Spent` is just being made or removed: it says nothing yet.
    all.filter_map(|(root, budget)| {
        let spent = spent(root)?;
        Some(Watched {
            root,
            action: budget.action,
            tripped: spent.tripped != 0 && passed(&budget, &spent) && !observing,
            reset: spent.reset,
        })
    })
    .collect()
}

impl SentryBpf {
    fn watched_budgets(&self) -> Result<Vec<Watched>> {
        let (Some(budgets), Some(spent)) = (
            self.ebpf.map(v2::maps::BUDGET),
            self.ebpf.map(v2::maps::SPENT),
        ) else {
            return Ok(vec![]);
        };
        let budgets: BpfMap<_, u32, v2::Budget> = BpfMap::try_from(budgets)?;
        let spent: BpfMap<_, u32, v2::Spent> = BpfMap::try_from(spent)?;
        let budgets: Vec<_> = budgets.iter().collect::<Result<_, _>>()?;
        let observing = self.node()?.mode == node_mode::OBSERVE;
        Ok(watched(budgets, |root| spent.get(&root, 0).ok(), observing))
    }
}

/// A breach is over with the reset, also while the kernel has not heard of that yet.
fn since_reset(mut budgets: Vec<Watched>, resets: impl Fn(u32) -> u32) -> Vec<Watched> {
    for budget in &mut budgets {
        budget.tripped &= budget.reset >= resets(budget.root);
    }
    budgets
}

/// What the budgets ask of virtax now.
#[derive(Default)]
pub struct Wanted {
    pub actions: Vec<PendingAction>,
    /// Nets whose budget is there and not spent. One in both has two budgets, and the spent one counts.
    fine: HashSet<Net>,
    /// Nets of which the kernel just reported a breach.
    anew: HashSet<Net>,
    /// Whether the machines are known. If not, an action nobody asks for may only lack its owner.
    known: bool,
}

pub fn wanted(budgets: &[Watched], known: bool, owners: impl Fn(u32) -> Vec<Owner>) -> Wanted {
    let mut wanted = Wanted {
        known,
        ..Wanted::default()
    };
    for budget in budgets {
        for Owner { machine, net, .. } in owners(budget.root) {
            if budget.tripped {
                wanted.actions.push(PendingAction {
                    machine,
                    net,
                    action: budget.action,
                    reset: budget.reset,
                });
            } else {
                wanted.fine.insert((machine, net));
            }
        }
    }
    wanted
}

/// Everyone on the budget that the machine of a breach spends.
fn who_pays_with(machines: &Machines, vid: u32, address: Ipv4Addr) -> Vec<Owner> {
    let root = machines.of(vid, address).map(|owner| owner.root);
    root.map_or(vec![], |root| machines.members(root))
}

/// An action that virtax does not show yet.
struct Open {
    action: PendingAction,
    /// When it was asked for.
    since: Instant,
    tries: u32,
    next: Instant,
    /// False while there is only something to wait for.
    failed: bool,
}

impl Open {
    fn new(action: PendingAction) -> Self {
        let now = Instant::now();
        Self {
            action,
            since: now,
            tries: 0,
            next: now,
            failed: false,
        }
    }

    fn again(&mut self, failed: bool) {
        self.tries += 1;
        self.failed = failed;
        let pause = Duration::from_millis(250) * (1 << self.tries.min(6));
        let longest = if failed { LONGEST_PAUSE } else { LONGEST_WAIT };
        self.next = Instant::now() + pause.min(longest);
    }
}

type Answer = Result<(), String>;

/// What need not outlive the process.
#[derive(Default)]
struct Book {
    /// Done for the breach that still stands. Lost with the process: then virtax is asked again.
    done: HashMap<Net, PendingAction>,
    /// Nets that somebody opened although their budget is spent, and that were shut again.
    by_hand: BTreeSet<Net>,
    /// Nets that virtax still shows shut although nothing asks for it, and whose egress is saved.
    left: BTreeSet<Net>,
    open: HashMap<Net, Open>,
    /// On the way to virtax. Never two for one net: the older one could arrive last.
    running: HashMap<Id, PendingAction>,
    /// Nets that were shut or have a saved egress, with nothing to do, and when virtax last showed them shut.
    saved: HashMap<Net, Instant>,
    /// Nets of which a try to shut them failed since virtax last showed them shut, and when the last one did:
    /// virtax may have taken it and still do it, for as long as `LATE`. Lost with the process.
    late: HashMap<Net, Instant>,
    /// Who waits for a `PUT_BACK`. Dropped unanswered if something else takes its place.
    waiting: HashMap<Net, oneshot::Sender<Answer>>,
    /// What went wrong on this node since the last turn.
    trouble: Option<String>,
    /// The last turn without trouble, and the trouble since.
    well: Option<Instant>,
    why: Option<String>,
}

/// How enforcement stands: for /healthz and /metrics.
#[derive(Clone, Debug, Default)]
pub struct Standing {
    /// How many actions virtax has not taken, and since when.
    pub failing: usize,
    pub oldest: Option<Instant>,
    /// When the budgets and the store were last read and written without an error.
    pub well: Option<Instant>,
    pub why: Option<String>,
    /// "machine/net" of those opened by hand against a spent budget.
    pub by_hand: Vec<String>,
    /// The same of those still shut from a breach although nothing asks for it any more.
    pub left: Vec<String>,
}

#[derive(Default)]
struct Desk {
    /// Held from reading the budgets to planning on them, so that a reset cannot fall in between.
    /// Never while virtax is asked.
    book: Mutex<Book>,
    wake: Notify,
    /// Whose breaches were reported since the last turn: vid and address of the machine.
    breaches: std::sync::Mutex<HashSet<(u32, Ipv4Addr)>>,
    standing: std::sync::Mutex<Standing>,
}

static DESK: LazyLock<Desk> = LazyLock::new(Desk::default);

pub fn standing() -> Standing {
    let standing = DESK.standing.lock();
    standing.unwrap_or_else(PoisonError::into_inner).clone()
}

/// The kernel reported a breach: look at the budgets now, not at the next second. Never waits.
pub fn breach(vid: u32, address: Ipv4Addr) {
    DESK.breach(vid, address);
}

impl Desk {
    fn breach(&self, vid: u32, address: Ipv4Addr) {
        let breaches = self.breaches.lock();
        let mut breaches = breaches.unwrap_or_else(PoisonError::into_inner);
        breaches.insert((vid, address));
        self.wake.notify_one();
    }

    fn breaches(&self) -> HashSet<(u32, Ipv4Addr)> {
        let breaches = self.breaches.lock();
        std::mem::take(&mut *breaches.unwrap_or_else(PoisonError::into_inner))
    }
}

pub fn spawn(state: &Arc<DaemonState>) {
    // Without a control API the kernel's drop is all there is.
    let Some(api) = state.virtax_api.clone() else {
        return;
    };
    let state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut crew = JoinSet::new();
        loop {
            let ended = tokio::select! {
                _ = tick.tick() => None,
                () = DESK.wake.notified() => None,
                Some(ended) = crew.join_next_with_id() => Some(ended),
            };
            let mut book = DESK.book.lock().await;
            let read = {
                let known = api.listed();
                let machines = state.machines.read().await;
                let breaches = DESK.breaches().into_iter();
                let anew = breaches.flat_map(|(vid, ip)| who_pays_with(&machines, vid, ip));
                let anew = anew.map(|owner| (owner.machine, owner.net)).collect();
                let budgets = state.bpf.lock().await.watched_budgets();
                budgets.map(|b| Wanted {
                    anew,
                    ..wanted(
                        &since_reset(b, |root| machines.resets(root)),
                        known,
                        |root| machines.members(root),
                    )
                })
            };
            let mut store = state.store.lock().await;
            turn(
                &mut book,
                &mut store,
                &mut crew,
                ended,
                read,
                |action, late| {
                    let (api, state) = (api.clone(), state.clone());
                    async move { attempt(&api, &state.store, &action, late).await }
                },
            );
            *DESK.standing.lock().unwrap_or_else(PoisonError::into_inner) = book.standing();
        }
    });
}

type Ended = Result<(Id, Result<End>), JoinError>;

/// Takes in what has ended, plans on what the budgets say now and sends off what is due.
fn turn<F>(
    book: &mut Book,
    store: &mut Store,
    crew: &mut JoinSet<Result<End>>,
    ended: Option<Ended>,
    wanted: Result<Wanted>,
    call: impl Fn(PendingAction, bool) -> F,
) where
    F: Future<Output = Result<End>> + Send + 'static,
{
    // Before the looks are taken in: a net that is open after that long is not kept for a reset.
    book.late.retain(|_, failed| failed.elapsed() < LATE);
    let more = std::iter::from_fn(|| crew.try_join_next_with_id());
    for ended in ended.into_iter().chain(more) {
        book.settle(store, ended);
    }
    match wanted {
        Ok(wanted) => book.plan(store, wanted),
        Err(e) => book.note(Err(e.context("read the budgets"))),
    }
    for action in book.due() {
        let late = action.action == PUT_BACK && book.late.contains_key(&net_of(&action));
        let id = crew.spawn(call(action.clone(), late)).id();
        book.running.insert(id, action);
    }
    book.close_turn();
}

/// Every write of the store goes through here, so that a test can fill the disk.
fn write(store: &mut Store, change: impl FnOnce(&mut Store) -> Result<()>) -> Result<()> {
    #[cfg(test)]
    tests::WRITES.set(tests::WRITES.get() + 1);
    #[cfg(test)]
    if tests::DISK_FULL.get() {
        bail!("No space left on device");
    }
    change(store)
}

impl Book {
    fn note(&mut self, done: Result<()>) {
        if let Err(e) = done {
            self.trouble.get_or_insert(format!("{e:#}"));
        }
    }

    fn close_turn(&mut self) {
        let trouble = self.trouble.take();
        if trouble.is_none() {
            self.well = Some(Instant::now());
        } else if trouble != self.why {
            warn!(error = trouble, "enforcement goes on, but not all of it");
        }
        self.why = trouble;
    }

    fn standing(&self) -> Standing {
        let failing = self.open.values().filter(|open| open.failed);
        let names = |nets: &BTreeSet<Net>| nets.iter().map(|(m, n)| format!("{m}/{n}")).collect();
        Standing {
            failing: failing.clone().count(),
            oldest: failing.map(|open| open.since).min(),
            well: self.well,
            why: self.why.clone(),
            by_hand: names(&self.by_hand),
            left: names(&self.left),
        }
    }

    /// Brings store and book in line with the budgets. What cannot be written down is done all the
    /// same: the pinned budget asks for it again.
    fn plan(&mut self, store: &mut Store, wanted: Wanted) {
        let Wanted {
            actions,
            fine,
            anew,
            known,
        } = wanted;
        let asked: HashMap<Net, PendingAction> =
            actions.into_iter().map(|a| (net_of(&a), a)).collect();
        // A limit raised and passed again within one turn leaves no other trace: `reset` stays the same.
        self.done
            .retain(|net, _| asked.contains_key(net) && !anew.contains(net));
        self.by_hand.retain(|net| asked.contains_key(net));
        let mut all = HashMap::new();
        for old in store.pending().to_vec() {
            let net = net_of(&old);
            let stands = match asked.get(&net) {
                Some(new) => self.done.get(&net) != Some(new),
                None => old.action == PUT_BACK || !known && !fine.contains(&net),
            };
            if stands {
                all.insert(net, old);
            } else {
                self.note(write(store, |store| store.finish(&old)));
            }
        }
        let mut new = vec![];
        for (net, action) in asked {
            if self.done.get(&net) != Some(&action) && all.get(&net) != Some(&action) {
                new.push(action.clone());
                all.insert(net, action);
            }
        }
        if !new.is_empty() {
            self.note(write(store, |store| store.add_all_pending(new)));
        }
        let mut before = std::mem::take(&mut self.open);
        for (net, action) in all {
            let same = before.remove(&net).filter(|open| open.action == action);
            self.open
                .insert(net, same.unwrap_or_else(|| Open::new(action)));
        }
        let open = &self.open;
        self.waiting
            .retain(|net, _| open.get(net).is_some_and(|o| o.action.action == PUT_BACK));

        let mut looked = std::mem::take(&mut self.saved);
        // Those of before too: without a budget now, but one may come back.
        let nets: HashSet<Net> = looked.keys().cloned().chain(fine).collect();
        for net in nets.into_iter().chain(self.done.keys().cloned()) {
            let held = self.shut_for(&net) || store.saved_egress(&net.0, &net.1).is_some();
            if held && !self.open.contains_key(&net) {
                let last = looked.remove(&net);
                self.saved
                    .entry(net)
                    .or_insert(last.unwrap_or_else(Instant::now));
            }
        }
        let mut left = std::mem::take(&mut self.left);
        left.retain(|net| self.saved.contains_key(net) && !self.shut_for(net));
        self.left = left;
    }

    /// Whether the net was shut for a budget that is still spent.
    fn shut_for(&self, net: &Net) -> bool {
        let done = self.done.get(net);
        done.is_some_and(|a| a.action == quota_action::EGRESS_NONE)
    }

    /// As much as there is room for: what was tried least comes first, then what was asked for last,
    /// so that machines that never answer do not stand in the way of a new breach.
    fn due(&self) -> Vec<PendingAction> {
        let now = Instant::now();
        let busy: HashSet<Net> = self.running.values().map(net_of).collect();
        let open = self.open.iter();
        let mut due: Vec<_> = open
            .filter(|(net, open)| open.next <= now && !busy.contains(*net))
            .map(|(_, open)| open)
            .collect();
        due.sort_by_key(|open| (open.tries, Reverse(open.since)));
        let due = due.into_iter().map(|open| open.action.clone());
        let looks = self.saved.iter();
        let looks = looks.filter(|(net, last)| !busy.contains(*net) && now - **last >= LOOK_EVERY);
        let looks = looks.map(|((machine, net), _)| PendingAction {
            machine: machine.clone(),
            net: net.clone(),
            action: LOOK,
            reset: 0,
        });
        let room = AT_ONCE.saturating_sub(self.running.len());
        due.chain(looks).take(room).collect()
    }

    /// Writes down how a try ended.
    fn settle(&mut self, store: &mut Store, ended: Ended) {
        let (id, end) = match ended {
            Ok(ended) => ended,
            Err(e) => (e.id(), Err(e.into())),
        };
        let Some(action) = self.running.remove(&id) else {
            return;
        };
        let its = net_of(&action);
        let (machine, net) = (&its.0, &its.1);
        if action.action == quota_action::EGRESS_NONE {
            // An egress may be saved now, even if its budget is gone by the time the try ends.
            self.saved.entry(its.clone()).or_insert_with(Instant::now);
        }
        match (action.action, &end) {
            (quota_action::EGRESS_NONE, Err(_)) => {
                self.late.insert(its.clone(), Instant::now());
            }
            // Shown shut, or opened after the shut that was late.
            (quota_action::EGRESS_NONE | PUT_BACK, Ok(_)) | (LOOK, Ok(End::Shut | End::Gone)) => {
                self.late.remove(&its);
            }
            _ => {}
        }
        if action.action == LOOK {
            if let Some(last) = self.saved.get_mut(&its) {
                *last = Instant::now();
            }
            if matches!(end, Ok(End::Done)) && self.shut_for(&its) {
                // Asked for anew, and the try saves what was set by hand: a reset puts that back.
                warn!(
                    machine,
                    net,
                    "opened by hand although its budget is spent: it is shut again until `sentryctl reset-budget`"
                );
                self.done.remove(&its);
                self.by_hand.insert(its);
            } else if matches!(end, Ok(End::Shut)) {
                if !self.shut_for(&its) && store.saved_egress(machine, net).is_some() {
                    self.left.insert(its);
                }
            } else if matches!(end, Ok(End::Done | End::Gone)) && !self.late.contains_key(&its) {
                self.note(write(store, |store| store.forget_egress(machine, net)));
            }
            return;
        }
        // Something else is asked for by now.
        let Some(open) = self.open.get_mut(&its).filter(|o| o.action == action) else {
            return;
        };
        let answer: Answer = match end {
            Ok(End::Later(why)) => {
                open.again(false);
                if open.tries == 1 {
                    info!(machine, net, why, "breach action waits");
                }
                Err(format!("{why}; trying on"))
            }
            Err(e) => {
                open.again(true);
                let (action, tries) = (action.action, open.tries);
                if tries <= 3 || tries.is_multiple_of(30) {
                    warn!(machine, net, action, tries, error = %format!("{e:#}"), "not done in virtax yet; trying again");
                }
                Err(format!("not back yet, trying on: {e:#}"))
            }
            Ok(end) => {
                let finished = write(store, |store| {
                    if action.action == PUT_BACK || matches!(end, End::Gone) {
                        store.forget_egress(machine, net)?;
                    }
                    store.finish(&action)
                });
                match finished {
                    Ok(()) => drop(self.open.remove(&its)),
                    // It is still in the store, so it is looked at again, but not at once.
                    Err(_) => open.again(true),
                }
                self.note(finished);
                match (end, action.action) {
                    (End::Gone, _) => info!(machine, net, "gone: nothing left to do"),
                    (End::Shut, _) => warn!(machine, net, "{SHUT}"),
                    (_, PUT_BACK) => info!(machine, net, "the net is open again after a reset"),
                    (_, quota_action::PAUSE_VM) => {
                        info!(machine, "enforced Machine/Pause on quota breach");
                    }
                    _ => info!(machine, net, "enforced Machine/Egress(NOTHING)"),
                }
                if action.action != PUT_BACK {
                    self.done.insert(its.clone(), action.clone());
                }
                match end {
                    End::Shut => Err(SHUT.into()),
                    _ => Ok(()),
                }
            }
        };
        if let Some(waiting) = self.waiting.remove(&its) {
            let _ = waiting.send(answer);
        }
    }

    /// Has the egress of `owners` put back, where it was sentryd that shut it.
    fn put_back(
        &mut self,
        store: &mut Store,
        owners: &[Owner],
    ) -> Vec<(Net, oneshot::Receiver<Answer>)> {
        let mut actions = Vec::new();
        for Owner { machine, net, .. } in owners {
            let its = (machine.clone(), net.clone());
            let known = store.pending().iter().chain(self.done.values());
            let known = known.chain(self.running.values());
            let known = known.chain(self.open.values().map(|open| &open.action));
            let shut = known
                .filter(|a| net_of(a) == its)
                .any(|a| matches!(a.action, quota_action::EGRESS_NONE | PUT_BACK));
            if !shut && store.saved_egress(machine, net).is_none() {
                continue;
            }
            actions.push(PendingAction {
                machine: machine.clone(),
                net: net.clone(),
                action: PUT_BACK,
                reset: 0,
            });
        }
        if actions.is_empty() {
            return vec![];
        }
        // One write for the whole tree: `machines` is held.
        let written = write(store, |store| store.add_all_pending(actions.clone()));
        let mut answers = Vec::new();
        for action in actions {
            let its = net_of(&action);
            let (tell, answer) = oneshot::channel();
            match &written {
                Ok(()) => {
                    self.done.remove(&its);
                    self.open.insert(its.clone(), Open::new(action));
                    self.waiting.insert(its.clone(), tell);
                }
                Err(e) => drop(tell.send(Err(format!("not tried, reset it again: {e:#}")))),
            }
            answers.push((its, answer));
        }
        answers
    }
}

const SHUT: &str = "it lets nothing out; sentryd did not shut it, or no longer knows what it let out before. If you want it open, open it by hand";

/// How a try ended, if virtax answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Virtax shows it. For `LOOK`: the net is open.
    Done,
    /// The machine is, or for `PUT_BACK` its net.
    Gone,
    /// Nothing to be done now, but maybe later.
    Later(&'static str),
    /// The net stays shut, for want of an egress to put back.
    Shut,
}

/// One try: looks, changes what is not so yet, and looks again, as virtax's yes is not enough. `late`: a
/// shut may still come, so a `PUT_BACK` also sets an egress that is open.
async fn attempt(
    api: &VirtaxControl,
    store: &Mutex<Store>,
    action: &PendingAction,
    late: bool,
) -> Result<End> {
    let PendingAction { machine, net, .. } = action;
    const REMOVED: End = End::Later("the machine is being removed");
    let Some(now) = api.get(machine).await? else {
        return Ok(End::Gone);
    };
    if action.action == quota_action::PAUSE_VM {
        match now.phase {
            Phase::Paused => return Ok(End::Done),
            Phase::Running => api.pause(machine).await?,
            _ => return Ok(End::Later("the machine does not run")),
        }
        return match api.get(machine).await? {
            None => Ok(REMOVED),
            Some(now) if now.phase == Phase::Paused => Ok(End::Done),
            Some(_) => bail!("virtax took the pause but does not show it"),
        };
    }
    let shutting = action.action == quota_action::EGRESS_NONE;
    let Some(before) = now.egress(net) else {
        if !shutting {
            return Ok(End::Gone);
        }
        // The table of machines has a wrong name; a new list ends this action. Until then it counts as
        // failed, for /healthz.
        api.list_again();
        let nets: Vec<_> = now.nets.iter().map(|(name, _)| name.as_str()).collect();
        bail!("the machine has no net {net:?}, but {nets:?}");
    };
    let egress = match (shutting, lets_nothing_out(before)) {
        // virtax does its changes in the order they came, so this one after the late one.
        (false, false) if late => before.clone(),
        // Opened by someone else's hand is as good: that setting is newer than the saved one.
        (true, true) | (false, false) => return Ok(End::Done),
        (true, false) => {
            let mut store = store.lock().await;
            if store.saved_egress(machine, net) != Some(before) {
                // The newest counts, or a reset would undo what an operator set since an older breach.
                let saved = write(&mut store, |store| {
                    store.forget_egress(machine, net)?;
                    store.save_egress(machine, net, before.clone())
                });
                if let Err(e) = saved {
                    if store.saved_egress(machine, net).is_some() {
                        return Err(e.context("an older egress is still saved"));
                    }
                    warn!(machine, net, ?before, error = %format!("{e:#}"), "egress not saved: it will not come back by itself");
                }
            }
            NOTHING
        }
        (false, true) => {
            let store = store.lock().await;
            let saved = store.saved_egress(machine, net);
            match saved.filter(|saved| action.action == PUT_BACK && !lets_nothing_out(saved)) {
                Some(saved) => saved.clone(),
                None => return Ok(End::Shut),
            }
        }
    };
    api.set_egress(machine, net, egress).await?;
    let now = api.get(machine).await;
    if now.is_err() && !shutting {
        // Virtax took it. If the net is shut at the next try, somebody shut it since, and it stays so.
        write(&mut *store.lock().await, |store| {
            store.forget_egress(machine, net)
        })?;
    }
    match now? {
        None => Ok(REMOVED),
        Some(now) => match now.egress(net) {
            Some(now) if lets_nothing_out(now) == shutting => Ok(End::Done),
            _ => bail!("virtax took the egress but does not show it"),
        },
    }
}

/// Sets to 0 what the net and all who share its budget have spent, and puts back the egress of each of
/// them. A paused machine stays paused. The error says for each net that is not open whether it is tried
/// on, also by the next sentryd, or needs a hand.
///
/// The wish for the egress is on disk before the reset is. Killed in between, the budget is still spent
/// and [`Book::plan`] drops the wish; killed after both, the next sentryd goes on with it.
pub async fn reset(state: &DaemonState, machine: &str, net: Option<&str>) -> Result<String> {
    let (said, failed, answers, no_api) = {
        let mut book = DESK.book.lock().await;
        let mut machines = state.machines.write().await;
        let mut bpf = state.bpf.lock().await;
        let mut store = state.store.lock().await;
        let root = machines.payer(machine, net).map_err(|e| anyhow!(e.why))?;
        let owners = machines.members(root);
        let head = machines.kept.nets.get(&root);
        let head = head.map_or(machine, |net| net.owner.machine.as_str());
        let said = match (head == machine, machines.sharers(root)) {
            (true, 0 | 1) => format!("{machine}: spent bytes are 0"),
            (_, n) => format!("the budget of {head}, for {n} machines: spent bytes are 0"),
        };
        // Without an API sentryd shuts nothing, and nobody would ever end a `PUT_BACK`.
        let shut = |o: &Owner| store.saved_egress(&o.machine, &o.net).is_some();
        let no_api = state.virtax_api.is_none() && owners.iter().any(shut);
        let answers = match &state.virtax_api {
            Some(_) => book.put_back(&mut store, &owners),
            None => vec![],
        };
        let input = Input::ResetBudget(root);
        let mut failed = change(&mut machines, &mut bpf, &mut store, input)?;
        (said, failed.remove(&root), answers, no_api)
    };
    DESK.wake.notify_one();
    if let Some(e) = failed {
        return Err(e.context("saved, but not in the kernel yet; sentryd tries on"));
    }
    const NOT_BACK: &str = "the budget is reset, but the egress is not back yet";
    if no_api {
        bail!("{NOT_BACK}: no control API is set, so no egress was put back");
    }
    all_back(answers).await.context(NOT_BACK)?;
    Ok(said)
}

async fn all_back(answers: Vec<(Net, oneshot::Receiver<Answer>)>) -> Result<()> {
    let end = tokio::time::Instant::now() + RESET_WAITS;
    let mut shut = Vec::new();
    for ((machine, net), answer) in answers {
        let why = match tokio::time::timeout_at(end, answer).await {
            Ok(Ok(Ok(()))) => continue,
            Ok(Ok(Err(why))) => why,
            Ok(Err(_)) => "the budget is spent again, or was reset once more".into(),
            Err(_) => "no answer from virtax yet, trying on".into(),
        };
        shut.push(format!("{machine}:{net}: {why}"));
    }
    if !shut.is_empty() {
        bail!(shut.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{ClusterInput, Input, List, MachineRow};
    use crate::virtax_api::fake::{Fake, everything, machine};
    use sentry_proto::virtax::machine::{Egress, Rules, egress};
    use std::cell::Cell;

    const NONE: u8 = quota_action::EGRESS_NONE;
    const PAUSE: u8 = quota_action::PAUSE_VM;

    thread_local! {
        /// A tokio test runs on one thread, and no other test does.
        pub(super) static DISK_FULL: Cell<bool> = const { Cell::new(false) };
        pub(super) static WRITES: Cell<u32> = const { Cell::new(0) };
    }

    fn owner(machine: &str, net: &str) -> Owner {
        Owner {
            machine: machine.into(),
            net: net.into(),
            vid: 1,
            root: 1,
        }
    }

    fn budget(action: u8, tripped: bool, reset: u32) -> Watched {
        Watched {
            root: 1,
            action,
            tripped,
            reset,
        }
    }

    fn rules() -> Egress {
        Egress {
            egress: Some(egress::Egress::Rules(Rules::default())),
        }
    }

    /// One sentryd and its pinned budget; a new `Book` with the same store is a restart.
    struct Rig {
        fake: Fake,
        api: VirtaxControl,
        store: Arc<Mutex<Store>>,
        book: Book,
        crew: JoinSet<Result<End>>,
        _serving: JoinSet<()>,
    }

    impl Rig {
        async fn new(nets: &[(&str, &[&str])]) -> Self {
            let fake = Fake::default();
            fake.world().machines = nets
                .iter()
                .map(|(id, nets)| machine(id, &nets.iter().map(|n| (*n, None)).collect::<Vec<_>>()))
                .collect();
            let (address, serving) = fake.serve("127.0.0.1:0").await;
            Self {
                fake,
                api: VirtaxControl::connect(&address, None).await.unwrap(),
                store: Arc::default(),
                book: Book::default(),
                crew: JoinSet::new(),
                _serving: serving,
            }
        }

        async fn turn(&mut self, ended: Option<Ended>, wanted: Wanted) {
            let mut store = self.store.lock().await;
            let (book, crew) = (&mut self.book, &mut self.crew);
            turn(book, &mut store, crew, ended, Ok(wanted), |action, late| {
                let (api, store) = (self.api.clone(), self.store.clone());
                async move { attempt(&api, &store, &action, late).await }
            });
        }

        /// Everything is tried once, whatever pause it is in: those have a test of their own.
        async fn round_of(&mut self, wanted: impl Fn() -> Wanted) {
            for open in self.book.open.values_mut() {
                open.next = Instant::now();
            }
            let mut ended = None;
            loop {
                self.turn(ended, wanted()).await;
                ended = self.crew.join_next_with_id().await;
                if ended.is_none() {
                    return;
                }
            }
        }

        async fn round(&mut self, budget: Watched, owners: &[Owner]) {
            self.round_of(|| asks(budget, owners)).await;
        }

        /// Every net that is looked at now and then is due for it.
        fn look_time(&mut self) {
            for last in self.book.saved.values_mut() {
                *last -= LOOK_EVERY;
            }
        }

        /// As `round`, and the kernel has just reported it.
        async fn reported(&mut self, budget: Watched, owners: &[Owner]) {
            let nets = owners.iter().map(|o| (o.machine.clone(), o.net.clone()));
            let anew = Cell::new(nets.collect());
            let wanted = || Wanted {
                anew: anew.take(),
                ..asks(budget, owners)
            };
            self.round_of(wanted).await;
        }

        async fn reset(&mut self, owners: &[Owner]) -> Result<()> {
            let answers = self.book.put_back(&mut *self.store.lock().await, owners);
            self.round(budget(NONE, false, 9), owners).await;
            all_back(answers).await
        }

        /// How long after the breach of `machine` virtax shows it shut.
        async fn shut_after(&mut self, machine: &str, owners: &[Owner]) -> Duration {
            let (began, mut ended) = (Instant::now(), None);
            loop {
                self.turn(ended, asks(budget(NONE, true, 0), owners)).await;
                if self.egress(machine, "eth0").await == NOTHING {
                    return began.elapsed();
                }
                ended = self.crew.join_next_with_id().await;
            }
        }

        async fn egress(&self, machine: &str, net: &str) -> Egress {
            let now = self.api.get(machine).await.unwrap().unwrap();
            now.egress(net).unwrap().clone()
        }

        fn asked(&self) -> Vec<String> {
            self.fake.world().asked.clone()
        }

        async fn pending(&self) -> usize {
            self.store.lock().await.pending().len()
        }
    }

    fn asks(budget: Watched, owners: &[Owner]) -> Wanted {
        wanted(&[budget], true, |root| {
            assert_eq!(root, 1);
            owners.to_vec()
        })
    }

    fn nobody_asks() -> Wanted {
        wanted(&[], true, |_| Vec::new())
    }

    /// The breach's event is long gone, and the machine list comes late.
    #[tokio::test]
    async fn a_breach_from_before_the_start_is_enforced_once_the_machines_are_known() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        rig.round(budget(NONE, true, 0), &[]).await;
        assert!(rig.asked().is_empty());
        rig.round(budget(NONE, true, 0), &[owner("a", "eth0")])
            .await;
        assert_eq!(rig.egress("a", "eth0").await, NOTHING);
        assert_eq!(rig.pending().await, 0);
    }

    /// Whatever the net is called; and only that one.
    #[tokio::test]
    async fn the_net_that_spent_its_budget_is_closed_whatever_its_name() {
        let mut rig = Rig::new(&[("a", &["lan0", "wan0"])]).await;
        // A wrong name leads to no action and does not stay once the list is right.
        rig.round(budget(NONE, true, 0), &[owner("a", "eth0")])
            .await;
        assert!(rig.asked().is_empty());
        rig.round(budget(NONE, true, 0), &[owner("a", "wan0")])
            .await;
        assert_eq!(rig.pending().await, 0);
        assert_eq!(rig.egress("a", "wan0").await, NOTHING);
        assert_eq!(rig.egress("a", "lan0").await, everything());
    }

    #[tokio::test]
    async fn an_answer_is_not_enough_until_get_shows_it() {
        let mut rig = Rig::new(&[("a", &["eth0"]), ("b", &["eth0"])]).await;
        let both = [owner("a", "eth0"), owner("b", "eth0")];
        rig.fake.world().forgets = 2;
        rig.round(budget(NONE, true, 0), &both).await;
        assert_eq!(rig.pending().await, 2);
        assert_eq!(rig.book.standing().failing, 2);
        rig.round(budget(NONE, true, 0), &both).await;
        assert_eq!(rig.pending().await, 0);
        assert_eq!(rig.book.standing().failing, 0);
        for id in ["a", "b"] {
            assert_eq!(rig.egress(id, "eth0").await, NOTHING);
        }
        assert_eq!(rig.asked().len(), 4);
    }

    #[tokio::test]
    async fn the_egress_from_before_comes_back_after_a_reset_and_not_earlier() {
        let mut rig = Rig::new(&[("a", &["eth0"]), ("fork", &["eth0"])]).await;
        rig.api.set_egress("a", "eth0", rules()).await.unwrap();
        let both = [owner("a", "eth0"), owner("fork", "eth0")];
        rig.round(budget(NONE, true, 0), &both[..1]).await;
        // A fork made after the breach spends the same budget.
        rig.round(budget(NONE, true, 0), &both).await;
        // A restart sees `nothing` and must not take it for the egress from before.
        rig.book = Book::default();
        rig.round(budget(NONE, true, 0), &both).await;
        for id in ["a", "fork"] {
            assert_eq!(rig.egress(id, "eth0").await, NOTHING);
        }

        // The first answer is lost: the action stays, and the next round does it.
        rig.fake.world().forgets = 1;
        assert!(rig.reset(&both).await.is_err());
        rig.round(budget(NONE, false, 1), &both).await;
        assert_eq!(rig.egress("a", "eth0").await, rules());
        assert_eq!(rig.egress("fork", "eth0").await, everything());
        assert_eq!(rig.pending().await, 0);
        assert_eq!(rig.store.lock().await.saved_egress("a", "eth0"), None);

        // The next breach is a new one.
        rig.round(budget(NONE, true, 1), &both).await;
        assert_eq!(rig.egress("a", "eth0").await, NOTHING);
    }

    #[tokio::test]
    async fn a_reset_brings_back_what_an_operator_set_last() {
        for restart in [true, false] {
            let mut rig = Rig::new(&[("a", &["eth0"])]).await;
            let one = [owner("a", "eth0")];
            rig.round(budget(NONE, true, 0), &one).await;
            rig.api.set_egress("a", "eth0", rules()).await.unwrap();
            if restart {
                rig.book = Book::default();
            } else {
                // The budget is set anew, and nobody asks for the egress back.
                rig.round(budget(NONE, false, 1), &one).await;
            }
            rig.round(budget(NONE, true, 1), &one).await;
            assert_eq!(rig.egress("a", "eth0").await, NOTHING);
            rig.reset(&one).await.unwrap();
            assert_eq!(rig.egress("a", "eth0").await, rules(), "restart {restart}");
        }
    }

    #[tokio::test]
    async fn an_action_that_no_budget_asks_for_any_more_is_not_done() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        rig.fake.world().stuck = ["a".to_string()].into();
        rig.round(budget(NONE, true, 0), &[owner("a", "eth0")])
            .await;
        assert_eq!(rig.pending().await, 1);
        // The budget is gone, or says "drop" now.
        rig.fake.world().stuck.clear();
        rig.round_of(nobody_asks).await;
        assert_eq!(rig.egress("a", "eth0").await, everything());
        assert_eq!(rig.pending().await, 0);
        assert!(rig.asked().is_empty());
    }

    #[tokio::test]
    async fn a_full_disk_keeps_no_net_open() {
        let mut rig = Rig::new(&[("a", &["eth0"]), ("b", &["eth0"])]).await;
        let both = [owner("a", "eth0"), owner("b", "eth0")];
        DISK_FULL.set(true);
        rig.round(budget(NONE, true, 0), &both).await;
        for id in ["a", "b"] {
            assert_eq!(rig.egress(id, "eth0").await, NOTHING);
        }
    }

    #[tokio::test]
    async fn a_reset_that_leaves_the_net_shut_says_so() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        // Shut when the breach is seen: by an operator, or by a sentryd whose memory is lost.
        rig.api.set_egress("a", "eth0", NOTHING).await.unwrap();
        rig.round(budget(NONE, true, 0), &one).await;
        let said = rig.reset(&one).await.expect_err("still shut").to_string();
        assert!(said.contains("open it by hand"), "{said}");
        assert_eq!(rig.pending().await, 0);
    }

    #[tokio::test]
    async fn machines_that_never_answer_do_not_keep_another_open() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let silent: Vec<_> = (0..96).map(|n| format!("s{n}")).collect();
        rig.fake.world().stuck = silent.iter().cloned().collect();
        let mut owners: Vec<_> = silent.iter().map(|id| owner(id, "eth0")).collect();
        rig.turn(None, asks(budget(NONE, true, 0), &owners)).await;
        owners.push(owner("a", "eth0"));
        let after = rig.shut_after("a", &owners).await;
        assert!(after < Duration::from_secs(4), "{after:?}");
    }

    /// The drop in the kernel ends with sentry; what virtax was told does not.
    #[tokio::test]
    async fn a_net_opened_by_hand_is_shut_again_until_its_budget_is_reset() {
        for shut_before in [true, false] {
            let mut rig = Rig::new(&[("a", &["eth0"])]).await;
            let one = [owner("a", "eth0")];
            if shut_before {
                rig.api.set_egress("a", "eth0", NOTHING).await.unwrap();
            }
            rig.round(budget(NONE, true, 0), &one).await;
            for _ in 0..2 {
                rig.api.set_egress("a", "eth0", rules()).await.unwrap();
                rig.look_time();
                rig.round(budget(NONE, true, 0), &one).await;
                assert_eq!(rig.egress("a", "eth0").await, NOTHING);
                assert_eq!(rig.pending().await, 0);
            }
            assert_eq!(rig.book.standing().by_hand, ["a/eth0"]);
            // It is not asked about again and again.
            let asked = rig.asked().len();
            rig.round(budget(NONE, true, 0), &one).await;
            assert_eq!(rig.asked().len(), asked);
            rig.reset(&one).await.unwrap();
            assert_eq!(rig.egress("a", "eth0").await, rules());
            assert!(rig.book.standing().by_hand.is_empty());
        }
    }

    #[tokio::test]
    async fn an_action_ends_with_its_breach_or_its_machine() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let both = [owner("a", "eth0"), owner("gone", "eth0")];
        rig.fake.world().stuck = ["a".to_string()].into();
        rig.round(budget(NONE, true, 0), &both).await;
        assert_eq!(rig.pending().await, 1);
        rig.fake.world().stuck.clear();
        rig.round(budget(NONE, false, 1), &both).await;
        assert_eq!(rig.pending().await, 0);
        assert!(rig.asked().is_empty());
    }

    #[tokio::test]
    async fn a_pause_waits_for_a_machine_that_runs() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.fake.world().machines[0].set_phase(Phase::Hibernated);
        rig.round(budget(PAUSE, true, 0), &one).await;
        assert!(rig.asked().is_empty());
        assert_eq!((rig.pending().await, rig.book.standing().failing), (1, 0));
        rig.fake.world().machines[0].set_phase(Phase::Running);
        rig.round(budget(PAUSE, true, 0), &one).await;
        rig.round(budget(PAUSE, true, 0), &one).await;
        assert_eq!(rig.asked(), ["pause a"]);
        assert_eq!(rig.pending().await, 0);
    }

    #[tokio::test]
    async fn virtax_down_at_the_breach_and_a_new_sentryd_end_in_nothing_all_the_same() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let (address, serving) = rig.fake.serve("127.0.0.1:0").await;
        rig.api = VirtaxControl::connect(&address, None).await.unwrap();
        drop(serving);
        rig.round(budget(NONE, true, 0), &[owner("a", "eth0")])
            .await;
        assert_eq!(rig.pending().await, 1);
        assert_eq!(rig.book.standing().failing, 1);

        // The stored action is enough, even before the machines are known.
        let (_, _serving) = rig.fake.serve(&address).await;
        rig.book = Book::default();
        rig.round_of(Wanted::default).await;
        assert_eq!(rig.asked(), ["egress a eth0"]);
        assert_eq!(rig.pending().await, 0);
    }

    /// The limit was raised, so nothing asks for the net to be shut, and nobody asked for its egress back.
    #[tokio::test]
    async fn an_egress_that_was_replaced_by_hand_is_not_kept_for_a_reset() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.round(budget(NONE, true, 0), &one).await;
        rig.round(budget(NONE, false, 0), &one).await;
        rig.api.set_egress("a", "eth0", rules()).await.unwrap();
        rig.look_time();
        rig.round(budget(NONE, false, 0), &one).await;
        assert_eq!(rig.store.lock().await.saved_egress("a", "eth0"), None);
        rig.api.set_egress("a", "eth0", NOTHING).await.unwrap();
        rig.reset(&one).await.unwrap();
        assert_eq!(rig.egress("a", "eth0").await, NOTHING);
    }

    #[tokio::test]
    async fn trouble_with_the_store_shows_and_ends() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        DISK_FULL.set(true);
        rig.round(budget(NONE, true, 0), &one).await;
        rig.fake.world().stuck = ["b".to_string()].into();
        rig.round(budget(NONE, true, 0), &[owner("b", "eth0")])
            .await;
        let standing = rig.book.standing();
        assert!(standing.why.unwrap().contains("No space left"));
        assert!(standing.well.is_none());
        DISK_FULL.set(false);
        rig.fake.world().stuck.clear();
        rig.round(budget(NONE, true, 0), &one).await;
        let standing = rig.book.standing();
        assert!(standing.why.is_none() && standing.well.is_some());

        // Budgets that cannot be read are trouble too.
        rig.book = Book::default();
        let (book, crew) = (&mut rig.book, &mut rig.crew);
        let mut store = Store::default();
        let read = Err(anyhow::anyhow!("no such map"));
        turn(book, &mut store, crew, None, read, |_, _| async {
            Ok(End::Done)
        });
        assert!(book.standing().why.unwrap().contains("read the budgets"));
        assert!(book.standing().well.is_none());
    }

    #[tokio::test]
    async fn a_full_disk_brings_back_neither_an_old_egress_nor_an_old_reset() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.round(budget(NONE, true, 0), &one).await;
        rig.api.set_egress("a", "eth0", rules()).await.unwrap();
        rig.book = Book::default();
        DISK_FULL.set(true);
        // `everything` is saved and cannot be replaced: shutting the net now would lose the rules.
        rig.round(budget(NONE, true, 0), &one).await;
        assert_eq!(rig.egress("a", "eth0").await, rules());
        assert_eq!(rig.book.standing().failing, 1);
        DISK_FULL.set(false);
        rig.round(budget(NONE, true, 0), &one).await;
        assert_eq!(rig.egress("a", "eth0").await, NOTHING);

        // The reset waits for virtax when the budget is spent again.
        rig.fake.world().stuck = ["a".to_string()].into();
        assert!(rig.reset(&one).await.is_err());
        assert_eq!(rig.pending().await, 1);
        rig.fake.world().stuck.clear();
        DISK_FULL.set(true);
        for _ in 0..2 {
            rig.round(budget(NONE, true, 1), &one).await;
            assert_eq!(rig.egress("a", "eth0").await, NOTHING);
        }
    }

    #[tokio::test]
    async fn a_reset_while_the_net_is_being_shut_ends_open() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.turn(None, asks(budget(NONE, true, 0), &one)).await;
        assert_eq!(rig.book.running.len(), 1);
        rig.reset(&one).await.unwrap();
        assert_eq!(rig.asked(), ["egress a eth0", "egress a eth0"]);
        assert_eq!(rig.egress("a", "eth0").await, everything());
        assert_eq!(rig.pending().await, 0);
    }

    /// virtax agrees on a change some time after the try for it has failed.
    #[tokio::test]
    async fn a_shut_that_comes_late_does_not_outlast_a_reset() {
        // The reset comes first: the egress that is shown is set once more, behind the late change.
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.api.set_egress("a", "eth0", rules()).await.unwrap();
        rig.fake.world().asked.clear();
        rig.fake.world().forgets = 1;
        rig.round(budget(NONE, true, 0), &one).await;
        assert_eq!(rig.egress("a", "eth0").await, rules());
        rig.reset(&one).await.unwrap();
        assert_eq!(rig.asked(), ["egress a eth0"; 2]);
        assert_eq!(rig.egress("a", "eth0").await, rules());
        assert_eq!(rig.pending().await, 0);

        // The limit is raised, and the late change comes before the reset: what to put back is still known.
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        rig.fake.world().forgets = 1;
        rig.round(budget(NONE, true, 0), &one).await;
        rig.round(budget(NONE, false, 0), &one).await;
        for late in [false, true] {
            if late {
                rig.api.set_egress("a", "eth0", NOTHING).await.unwrap();
            }
            rig.look_time();
            rig.round(budget(NONE, false, 0), &one).await;
        }
        assert_eq!(rig.book.standing().left, ["a/eth0"]);
        rig.reset(&one).await.unwrap();
        assert_eq!(rig.egress("a", "eth0").await, everything());
    }

    /// The limit was raised after the failed try, and long after that an operator shuts the net himself.
    #[tokio::test]
    async fn a_shut_that_never_came_is_not_waited_for_for_ever() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.fake.world().forgets = 1;
        rig.round(budget(NONE, true, 0), &one).await;
        rig.round(budget(NONE, false, 0), &one).await;
        for (age, kept) in [(Duration::ZERO, true), (LATE, false)] {
            *rig.book.late.values_mut().next().unwrap() -= age;
            rig.look_time();
            rig.round(budget(NONE, false, 0), &one).await;
            let store = rig.store.lock().await;
            assert_eq!(store.saved_egress("a", "eth0").is_some(), kept);
        }
        rig.api.set_egress("a", "eth0", NOTHING).await.unwrap();
        rig.look_time();
        rig.round(budget(NONE, false, 0), &one).await;
        assert!(rig.book.standing().left.is_empty());
        rig.reset(&one).await.unwrap();
        assert_eq!(rig.egress("a", "eth0").await, NOTHING);
    }

    #[tokio::test]
    async fn a_reset_that_a_new_breach_overtakes_says_so() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.round(budget(NONE, true, 0), &one).await;
        let answers = rig.book.put_back(&mut *rig.store.lock().await, &one);
        rig.round(budget(NONE, true, 1), &one).await;
        let said = all_back(answers).await.unwrap_err().to_string();
        assert!(said.contains("spent again"), "{said}");
        assert_eq!(rig.egress("a", "eth0").await, NOTHING);
    }

    #[tokio::test]
    async fn a_net_that_sentryd_never_shut_is_no_business_of_a_reset() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.api.set_egress("a", "eth0", NOTHING).await.unwrap();
        rig.reset(&one).await.unwrap();
        assert_eq!(rig.pending().await, 0);
    }

    /// A limit is raised, the net opened by hand and the limit passed again before the next turn.
    #[tokio::test]
    async fn a_second_breach_between_two_turns_shuts_the_net_again() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.reported(budget(NONE, true, 0), &one).await;
        rig.api.set_egress("a", "eth0", rules()).await.unwrap();
        rig.reported(budget(NONE, true, 0), &one).await;
        assert_eq!(rig.egress("a", "eth0").await, NOTHING);
        rig.reset(&one).await.unwrap();
        assert_eq!(rig.egress("a", "eth0").await, rules());
    }

    /// Each write syncs the disk twice, and new TAPs wait for the store meanwhile.
    #[test]
    fn a_breach_of_a_whole_tree_is_one_write() {
        let (mut store, mut book) = (Store::default(), Book::default());
        let tree: Vec<_> = (0..50).map(|n| owner(&format!("m{n}"), "eth0")).collect();
        let wanted = wanted(&[budget(NONE, true, 0)], true, |_| tree.clone());
        book.plan(&mut store, wanted);
        assert_eq!((store.pending().len(), WRITES.get()), (50, 1));
    }

    #[test]
    fn a_breach_is_told_once_and_leads_to_who_pays() {
        let (desk, ip) = (Desk::default(), Ipv4Addr::new(10, 64, 0, 3));
        desk.breach(7, ip);
        desk.breach(7, ip);
        assert_eq!(desk.breaches(), [(7, ip)].into());
        assert!(desk.breaches().is_empty());
        // The fork at vid 2 spends the budget of the one at 1.
        let mut machines = Machines::default();
        let row = |machine: &str| MachineRow {
            machine: machine.into(),
            net: "eth0".into(),
            ..MachineRow::default()
        };
        let list = List::of(vec![row("root"), row("fork"), row("other")]);
        machines.step(Input::Cluster(ClusterInput::List(list)));
        machines.kept.nets.get_mut(&2).unwrap().owner.root = 1;
        let pays: Vec<_> = who_pays_with(&machines, 2, ip)
            .into_iter()
            .map(|owner| owner.machine)
            .collect();
        assert_eq!(pays, ["root", "fork"]);
        // A frame of nobody that is known.
        assert!(who_pays_with(&machines, 0, ip).is_empty());
    }

    /// Two budgets name one machine.
    #[tokio::test]
    async fn of_two_budgets_the_spent_one_counts_and_its_action_keeps_its_place() {
        let one = [owner("a", "eth0")];
        for spent_last in [true, false] {
            let mut rig = Rig::new(&[("a", &["eth0"])]).await;
            rig.fake.world().stuck = ["a".to_string()].into();
            let mut both = [budget(NONE, false, 0), budget(NONE, true, 3)];
            if !spent_last {
                both.reverse();
            }
            let both = || wanted(&both, true, |_| one.to_vec());
            rig.round_of(both).await;
            let first = rig.book.standing();
            rig.round_of(both).await;
            let standing = rig.book.standing();
            assert_eq!((standing.failing, standing.oldest), (1, first.oldest));
            assert_eq!(
                rig.book.open[&net_of(&rig.store.lock().await.pending()[0])].tries,
                2
            );
            rig.fake.world().stuck.clear();
            rig.round_of(both).await;
            assert_eq!(rig.egress("a", "eth0").await, NOTHING);
            rig.round_of(both).await;
            assert_eq!(rig.asked().len(), 1);
            // Both spent: one action, and it ends.
            let spent = [budget(NONE, true, 0), budget(NONE, true, 3)];
            for _ in 0..2 {
                rig.round_of(|| wanted(&spent, true, |_| one.to_vec()))
                    .await;
            }
            assert_eq!((rig.pending().await, rig.asked().len()), (0, 1));
        }
    }

    /// /healthz fails for an action that is ten seconds old, so its age must be kept.
    #[tokio::test]
    async fn a_wrong_net_name_counts_as_failed_since_the_first_try_and_asks_for_a_list() {
        let mut rig = Rig::new(&[("a", &["wan0"])]).await;
        let wrong = [owner("a", "eth0")];
        rig.round(budget(NONE, true, 0), &wrong).await;
        let first = rig.book.standing();
        assert_eq!(first.failing, 1);
        assert!(rig.api.asked_for_a_list().await);
        for _ in 0..3 {
            rig.round(budget(NONE, true, 0), &wrong).await;
        }
        let standing = rig.book.standing();
        assert_eq!((standing.failing, standing.oldest), (1, first.oldest));
        assert_eq!(rig.book.open.values().next().unwrap().tries, 4);
    }

    #[tokio::test]
    async fn what_failed_is_not_tried_again_before_its_pause_is_over() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.fake.world().forgets = 1;
        rig.round(budget(NONE, true, 0), &one).await;
        rig.turn(None, asks(budget(NONE, true, 0), &one)).await;
        assert!(rig.book.running.is_empty());
        tokio::time::sleep(Duration::from_millis(600)).await;
        rig.turn(None, asks(budget(NONE, true, 0), &one)).await;
        assert_eq!(rig.book.running.len(), 1);
    }

    /// The answer to the look after it is lost, and then an operator shuts the net himself.
    #[tokio::test]
    async fn an_egress_that_virtax_took_is_not_put_back_twice() {
        for shut_by_hand in [true, false] {
            let mut rig = Rig::new(&[("a", &["eth0"])]).await;
            let one = [owner("a", "eth0")];
            rig.round(budget(NONE, true, 0), &one).await;
            rig.fake.world().unseen = 1;
            assert!(rig.reset(&one).await.is_err());
            assert_eq!(rig.egress("a", "eth0").await, everything());
            if shut_by_hand {
                rig.api.set_egress("a", "eth0", NOTHING).await.unwrap();
            }
            rig.round(budget(NONE, false, 1), &one).await;
            let left = if shut_by_hand { NOTHING } else { everything() };
            assert_eq!(rig.egress("a", "eth0").await, left);
            assert_eq!(rig.pending().await, 0);
        }
    }

    /// The same while the machine has no budget.
    #[tokio::test]
    async fn an_egress_that_was_replaced_while_disarmed_is_not_kept_for_a_reset() {
        for gone_in_flight in [true, false] {
            let mut rig = Rig::new(&[("a", &["eth0"])]).await;
            let one = [owner("a", "eth0")];
            if gone_in_flight {
                rig.turn(None, asks(budget(NONE, true, 0), &one)).await;
            } else {
                rig.round(budget(NONE, true, 0), &one).await;
            }
            rig.round_of(nobody_asks).await;
            assert_eq!(rig.egress("a", "eth0").await, NOTHING);
            rig.api.set_egress("a", "eth0", rules()).await.unwrap();
            rig.look_time();
            rig.round_of(nobody_asks).await;
            assert_eq!(rig.store.lock().await.saved_egress("a", "eth0"), None);
        }
    }

    #[tokio::test]
    async fn a_machine_that_is_gone_leaves_nothing_behind() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.round(budget(NONE, true, 0), &one).await;
        rig.fake.world().machines.clear();
        rig.book = Book::default();
        rig.round(budget(NONE, true, 0), &one).await;
        assert_eq!(rig.pending().await, 0);
        assert_eq!(rig.store.lock().await.saved_egress("a", "eth0"), None);
    }

    #[test]
    fn what_was_tried_least_and_asked_for_last_comes_first() {
        let mut book = Book::default();
        let now = Instant::now();
        for (n, tries) in [(1, 3), (2, 0), (3, 1), (4, 0)] {
            let mut open = Open::new(PendingAction {
                machine: n.to_string(),
                net: "eth0".into(),
                action: NONE,
                reset: 0,
            });
            (open.tries, open.since) = (tries, now - Duration::from_secs(9 - n));
            book.open.insert(net_of(&open.action), open);
        }
        let due: Vec<_> = book.due().into_iter().map(|a| a.machine).collect();
        assert_eq!(due, ["4", "2", "3", "1"]);
    }

    #[test]
    fn the_pause_between_tries_grows_to_ten_seconds() {
        let mut open = Open::new(PendingAction {
            machine: "a".into(),
            net: "eth0".into(),
            action: NONE,
            reset: 0,
        });
        let mut last = Duration::ZERO;
        for _ in 0..40 {
            open.again(true);
            let pause = open.next - Instant::now();
            assert!(pause + Duration::from_millis(50) >= last && pause <= LONGEST_PAUSE);
            last = pause;
        }
        assert!(last > Duration::from_secs(9));
        // One that only sleeps is looked at more often, as it goes on once it is woken.
        open.again(false);
        assert!(open.next - Instant::now() <= LONGEST_WAIT);
    }

    /// The operator's way out: what was shut stays so, and what he opens stays open.
    #[tokio::test]
    async fn a_node_that_observes_has_virtax_shut_nothing() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.round(budget(NONE, true, 0), &one).await;
        rig.api.set_egress("a", "eth0", rules()).await.unwrap();
        for (observing, egress) in [(true, rules()), (false, NOTHING)] {
            let limit = v2::Budget {
                limit_tx: 1,
                action: NONE,
                ..v2::Budget::default()
            };
            let spent = v2::Spent {
                tx: 2,
                tripped: 1,
                ..v2::Spent::default()
            };
            let all = watched([(1, limit)], |_| Some(spent), observing);
            rig.look_time();
            rig.round_of(|| wanted(&all, true, |_| one.to_vec())).await;
            assert_eq!(rig.egress("a", "eth0").await, egress);
        }
    }

    /// The kernel's mark can come from the limit of before; what was counted is within the new one.
    #[test]
    fn a_mark_on_a_budget_that_is_not_passed_is_no_breach() {
        let limit = v2::Budget {
            limit_tx: 5,
            action: NONE,
            ..v2::Budget::default()
        };
        for (tx, tripped) in [(5, false), (6, true)] {
            let spent = v2::Spent {
                tx,
                tripped: 1,
                ..v2::Spent::default()
            };
            assert_eq!(
                watched([(1, limit)], |_| Some(spent), false)[0].tripped,
                tripped
            );
        }
    }

    /// `reset` writes the wish for the egress first and the reset after it, and then tells the kernel.
    #[tokio::test]
    async fn a_reset_that_was_cut_off_holds_whole_or_not_at_all() {
        let one = [owner("a", "eth0")];
        let cut = [
            (false, false, NOTHING),
            (true, false, everything()),
            (true, true, everything()),
        ];
        for (saved, told, egress) in cut {
            let mut rig = Rig::new(&[("a", &["eth0"])]).await;
            rig.round(budget(NONE, true, 0), &one).await;
            assert_eq!(rig.egress("a", "eth0").await, NOTHING);
            rig.book.put_back(&mut *rig.store.lock().await, &one);
            rig.book = Book::default();
            let kernel = vec![budget(NONE, !told, told.into())];
            let after = since_reset(kernel, |_| saved.into())[0];
            rig.round(after, &one).await;
            assert_eq!(rig.egress("a", "eth0").await, egress, "{saved} {told}");
            assert_eq!(rig.pending().await, 0);
            // Not lost either way.
            rig.reset(&one).await.unwrap();
            assert_eq!(rig.egress("a", "eth0").await, everything());
        }
    }

    #[tokio::test]
    async fn a_net_that_a_breach_left_shut_is_named_until_it_is_open() {
        let mut rig = Rig::new(&[("a", &["eth0"])]).await;
        let one = [owner("a", "eth0")];
        rig.round(budget(NONE, true, 0), &one).await;
        rig.look_time();
        rig.round(budget(NONE, true, 0), &one).await;
        assert!(rig.book.standing().left.is_empty(), "its budget is spent");
        // The limit is raised, and nobody resets it.
        rig.round(budget(NONE, false, 0), &one).await;
        rig.look_time();
        rig.round(budget(NONE, false, 0), &one).await;
        assert_eq!(rig.book.standing().left, ["a/eth0"]);
        rig.reset(&one).await.unwrap();
        assert!(rig.book.standing().left.is_empty());
    }

    #[test]
    fn only_budgets_that_virtax_must_hear_of_count() {
        assert!(told(NONE) && told(PAUSE));
        assert!(!told(quota_action::NONE) && !told(quota_action::DROP_ONLY));
    }
}
