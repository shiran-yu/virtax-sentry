//! Keeps links, maps and files in line with what exists, and clears away what is over.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use aya::programs::TcAttachType;
use sentry_common::v2::{
    self, FlowKey, FlowVal, HELLO_GONE_NS, HelloBuf, HelloKey, NodeCfg, TapMeta, node_mode,
};
use sentry_common::{SENTRY_PIN_DIR, SENTRY_PIN_DIR_V2, flow};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::identity::{Input, Machines, apply, change, report};
use crate::links::query_chains;
use crate::maps_io::{
    Loaded, SentryBpf, monotonic_ns, open, read_scoped_taps, read_virtax_taps, remove_old_pins,
    tap_devices,
};
use crate::netlink::LinkChange;
use crate::policy::Policies;
use crate::store::Store;
use crate::{DaemonState, failpoint, sources};

/// `BPF_EXIST`
const IF_THERE: u64 = 2;

impl SentryBpf {
    /// Has both programs on every TAP that is there. One that fails does not hold up the others. A TAP
    /// without an entry in SENTRY_TAPS_V2 drops everything, so the links may come first.
    fn attach_all(
        &mut self,
        devices: &BTreeMap<u32, String>,
        scoped: &BTreeSet<u32>,
    ) -> Result<()> {
        let wanted = |ifindex: &u32| devices.contains_key(ifindex) && !scoped.contains(ifindex);
        let mut pinned: BTreeSet<u32> = self.attached.keys().copied().collect();
        for sub in ["ingress", "egress"] {
            for entry in std::fs::read_dir(self.pin_dir.join(sub))? {
                let name = entry?.file_name();
                let index = name.to_str().and_then(|name| name.strip_prefix("if_"));
                pinned.extend(index.and_then(|index| index.parse::<u32>().ok()));
            }
        }
        for ifindex in pinned {
            // Or another device has the index by now.
            let before = self.attached.get(&ifindex);
            if wanted(&ifindex) && before.is_none_or(|name| devices.get(&ifindex) == Some(name)) {
                continue;
            }
            self.attached.remove(&ifindex);
            self.detach_one(ifindex);
            info!(ifindex, "cleaned up stale TAP links");
        }
        self.refused.retain(|ifindex, _| wanted(ifindex));
        self.overtaken.retain(|ifindex, _| wanted(ifindex));
        for (&ifindex, name) in devices {
            if self.attached.contains_key(&ifindex) || !wanted(&ifindex) {
                continue;
            }
            failpoint::pass();
            let done = self
                .attach_one(ifindex, TcAttachType::Ingress, "sentry_ingress", "ingress")
                .and_then(|()| {
                    failpoint::pass();
                    self.attach_one(ifindex, TcAttachType::Egress, "sentry_egress", "egress")
                });
            match done {
                Ok(()) => {
                    self.attached.insert(ifindex, name.clone());
                    self.refused.remove(&ifindex);
                    info!(ifindex, name, "attached sentry tcx chain");
                }
                Err(e) => {
                    let why = format!("{e:#}");
                    if self.refused.get(&ifindex) != Some(&why) {
                        warn!(ifindex, name, error = %why, "TAP not guarded; trying again");
                    }
                    self.refused.insert(ifindex, why);
                }
            }
        }
        Ok(())
    }

    /// Someone may have taken a link off; the next look puts it back. Or another program got ahead.
    fn recheck_links(&mut self) {
        let taps: Vec<u32> = self.attached.keys().copied().collect();
        for ifindex in taps {
            let (ingress, egress) = query_chains(ifindex);
            let runs = |chain: &[String], name| chain.iter().any(|p| p.starts_with(name));
            if !runs(&ingress, "sentry_ingress") || !runs(&egress, "sentry_egress") {
                self.attached.remove(&ifindex);
            } else if !ingress[0].starts_with("sentry_ingress") {
                self.overtaken(ifindex);
            }
        }
    }

    /// Puts sentry_ingress first again. What the machine sends meanwhile has no stamp, so this is done only
    /// while the exit gate drops such frames. sentry_egress is left where it is: nothing stands in for it.
    fn overtaken(&mut self, ifindex: u32) {
        let holds = |node: NodeCfg| node.gate_off == 0 && node.mode == node_mode::ENFORCE;
        let gate = self.no_gate.is_none() && self.node().is_ok_and(holds);
        let before = self.overtaken.get(&ifindex).copied();
        let now = Overtaken::after(before, gate);
        if before == Some(now) {
            return;
        }
        self.overtaken.insert(ifindex, now);
        match now {
            Overtaken::Waits => warn!(
                ifindex,
                "another program runs before sentry_ingress; it stays so until the exit gate holds frames back"
            ),
            Overtaken::Moved => {
                warn!(
                    ifindex,
                    "another program got ahead of sentry_ingress: attaching it anew"
                );
                let ingress = TcAttachType::Ingress;
                if let Err(e) = self.attach_anew(ifindex, ingress, "sentry_ingress", "ingress") {
                    warn!(ifindex, error = %format!("{e:#}"), "not attached; the next look tries again");
                    self.attached.remove(&ifindex);
                }
            }
            Overtaken::Left => warn!(
                ifindex,
                "another program got ahead of sentry_ingress again: left to `sentryctl doctor`"
            ),
        }
    }
}

/// A TAP on which another program got ahead of sentry_ingress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overtaken {
    /// The exit gate does not hold frames back, so sentry_ingress must not go for a moment.
    Waits,
    /// It was attached anew, once.
    Moved,
    /// The other one got ahead again: sentryd does not race it.
    Left,
}

impl Overtaken {
    fn after(before: Option<Self>, gate: bool) -> Self {
        match before {
            Some(Self::Moved | Self::Left) => Self::Left,
            _ if gate => Self::Moved,
            _ => Self::Waits,
        }
    }
}

/// Brings links and maps in line with the TAPs that exist, then the exit gate: it drops what no program
/// on a TAP has stamped, so those come first.
pub fn look_at(machines: &mut Machines, bpf: &mut SentryBpf, store: &mut Store) -> Result<()> {
    let devices = tap_devices().context("list the TAPs")?;
    let scoped = read_scoped_taps(&bpf.virtax_pin_dir)?.into_keys().collect();
    bpf.attach_all(&devices, &scoped)?;
    // Without the map the entries that are there stay.
    let listed = read_virtax_taps(&bpf.virtax_pin_dir).unwrap_or_else(|e| {
        warn!(error = %format!("{e:#}"), "cannot read upstream's TAPs");
        vec![]
    });
    let input = Input::Taps { listed, devices };
    report(change(machines, bpf, store, input));
    let no_gate = bpf.reconcile_gate().err().map(|e| format!("{e:#}"));
    if no_gate != bpf.no_gate {
        match &no_gate {
            Some(error) => warn!(error, "the exit gate is not in place; trying again"),
            None => info!("the exit gate is in place"),
        }
        bpf.no_gate = no_gate;
    }
    Ok(())
}

pub async fn look(state: &DaemonState) -> Result<()> {
    let mut machines = state.machines.write().await;
    let mut bpf = state.bpf.lock().await;
    let mut store = state.store.lock().await;
    look_at(&mut machines, &mut bpf, &mut store)
}

/// policies.toml, as it was read last.
pub struct PolicyFile {
    path: PathBuf,
    seen: Option<String>,
}

impl PolicyFile {
    pub fn new(path: PathBuf) -> Self {
        Self { path, seen: None }
    }

    /// Has the next `read` give the policies again, for they could not be taken in.
    fn again(&mut self) {
        self.seen = None;
    }

    /// The policies, if the file changed and is good. One that is gone or broken changes nothing.
    pub fn read(&mut self, store: &mut Store) -> Option<Policies> {
        let path = self.path.display();
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) => {
                let why = e.to_string();
                if self.seen.as_ref() != Some(&why) {
                    match store.policies() {
                        "" => {
                            warn!(%path, error = %why, "no policies: who is not armed is only watched")
                        }
                        _ => warn!(%path, error = %why, "keeping the policies from before"),
                    }
                }
                self.seen = Some(why);
                return None;
            }
        };
        if self.seen.as_ref() == Some(&text) {
            return None;
        }
        let read = Policies::parse(&text);
        if read.is_ok()
            && let Err(e) = store.keep_policies(&text)
        {
            warn!(%path, error = %format!("{e:#}"), "the policies cannot be saved; trying again");
            return None;
        }
        self.seen = Some(text);
        match read {
            Ok(policies) => {
                info!(%path, "took in the policies");
                Some(policies)
            }
            Err(e) => {
                warn!(%path, error = %format!("{e:#}"), "keeping the policies from before");
                None
            }
        }
    }
}

/// Loads the programs again, over the same pinned maps, once upstream made one of its maps anew. It takes
/// seconds and holds no lock: until the new ones are there the old ones serve new TAPs too.
async fn follow_upstream(state: &DaemonState) -> Result<()> {
    let (object, pins, upstream) = {
        let mut bpf = state.bpf.lock().await;
        if !bpf.upstream_moved()? {
            return bpf.keep_node();
        }
        let dirs = (bpf.pin_dir.clone(), bpf.virtax_pin_dir.clone());
        (bpf.ebpf_obj.clone(), dirs.0, dirs.1)
    };
    let load = move || Loaded::new(&object, &pins, &upstream);
    let loaded = tokio::task::spawn_blocking(load).await??;
    let mut machines = state.machines.write().await;
    let mut bpf = state.bpf.lock().await;
    let mut store = state.store.lock().await;
    bpf.swap(loaded)?;
    look_at(&mut machines, &mut bpf, &mut store)
}

/// Every second.
pub async fn tidy(state: &DaemonState, file: &mut PolicyFile, round: u64) -> Result<()> {
    if let Err(e) = follow_upstream(state).await {
        warn!(error = %format!("{e:#}"), "cannot follow upstream's maps; trying again");
    }
    let policies = file.read(&mut *state.store.lock().await);
    if let Some(policies) = policies {
        let done = apply(state, Input::Policies(policies)).await;
        if done.is_err() {
            file.again();
        }
        report(done);
    }
    let mut machines = state.machines.write().await;
    let mut bpf = state.bpf.lock().await;
    if round.is_multiple_of(5) {
        for (vid, budget) in machines.kernel.budget.clone() {
            bpf.untrip(vid, &budget)?;
        }
        let spent = bpf.spent_of(&machines.limited());
        let mut store = state.store.lock().await;
        report(change(
            &mut machines,
            &mut bpf,
            &mut store,
            Input::Spent(spent),
        ));
        // Not before a first list: until then only the old maps say who was armed.
        let old = Path::new(SENTRY_PIN_DIR);
        if bpf.pin_dir == Path::new(SENTRY_PIN_DIR_V2)
            && machines.kept.record.installed()
            && bpf.refused.is_empty()
            && old.exists()
        {
            remove_old_pins(old).context("remove the old pins")?;
            info!(
                dir = SENTRY_PIN_DIR,
                "removed links and maps of the version before"
            );
        }
        bpf.recheck_links();
    }
    Ok(())
}

/// What a sweep did and found.
pub struct Swept {
    pub ended: usize,
    /// vid and peer of the guests' flows that are left. A peer's call stands on no grant.
    pub peers: HashSet<(u32, u32)>,
}

/// The next value of FLOWS_GONE. While the sweep listed the flows, others came and went, so MADE less those
/// that were there is not exact; `before` and `after` are MADE around it. The old value stays when it lies
/// between the two answers, so it does not go up and down with the traffic, and a wrong one is put right.
fn gone(before: u64, after: u64, there: u64, old: Option<u64>) -> u64 {
    let [a, b] = [before, after].map(|made| made.saturating_sub(there));
    old.unwrap_or(a).clamp(a.min(b), a.max(b))
}

/// The sweep's clock and a program's may differ by some microseconds: a flow is over once it was a second ago.
const SURE_NS: u64 = 1_000_000_000;

unsafe extern "C" {
    fn syscall(number: i64, ...) -> i64;
}

/// Returns once every program that ran at the call has ended: one RCU grace period, some 15 ms.
fn programs_end() {
    const GLOBAL: i32 = 1;
    membarrier(GLOBAL);
}

/// If the kernel refuses `command`, it says so once and waits `SURE_NS`.
fn membarrier(command: i32) {
    const NUMBER: i64 = if cfg!(target_arch = "aarch64") {
        283
    } else {
        324
    };
    static SAID: std::sync::Once = std::sync::Once::new();
    // SAFETY: it takes numbers only.
    if unsafe { syscall(NUMBER, command, 0, 0) } != 0 {
        let error = std::io::Error::last_os_error();
        SAID.call_once(
            || warn!(%error, "no membarrier (nohz_full?): the flow sweep waits a second instead"),
        );
        std::thread::sleep(Duration::from_nanos(SURE_NS));
    }
    #[cfg(test)]
    tests::WAITS.set(tests::WAITS.get() + 1);
}

/// Whether the entry still is what the first look saw. Read twice: one copy can hold `last_ns` from before a
/// SYN and the rest from after it.
fn unchanged(before: &FlowVal, mut read: impl FnMut() -> Option<FlowVal>) -> bool {
    [read(), read()] == [Some(*before); 2]
}

/// Removes flows and calls that are over and hello slots whose time is up, and tells the kernel how many are
/// gone. `known` are the vids of machines that exist, `last` is the last vid given out at that time.
///
/// The memory of a removed flow goes to the next one at once, so no program may still write to it. None
/// writes to a flow of SENTRY_FLOWS whose time is up; a call may go at any time, see `sentry_common::flow`.
/// So: a first look, `programs_end`, and what is unchanged then goes.
///
/// GONE is worked out anew each time, never added to, so a sweep that died half-way costs nothing. vid 0
/// stands for all machines together. Hold no lock: it can take more than a second.
pub fn sweep_flows(pin_dir: &Path, known: &BTreeSet<u32>, last: u32) -> Result<Swept> {
    sweep_after(pin_dir, known, last, programs_end)
}

fn sweep_after(
    pin_dir: &Path,
    known: &BTreeSet<u32>,
    last: u32,
    wait: impl FnOnce(),
) -> Result<Swept> {
    const BY_GUEST: usize = 0;
    let mut tables = [
        open::<FlowKey, FlowVal>(pin_dir, v2::maps::FLOWS)?,
        open::<FlowKey, FlowVal>(pin_dir, v2::maps::CALLS)?,
    ];
    let all_made = open::<u32, u64>(pin_dir, v2::maps::FLOWS_MADE)?;
    let made: BTreeMap<u32, u64> = all_made.iter().collect::<Result<_, _>>()?;
    // All that are listed and that this sweep does not remove. A call that the kernel removes later counts
    // too: the kernel takes it off MADE itself. One that is replaced during the walk can count twice, more so
    // when the walk starts over: GONE is then too low until the next sweep.
    let mut there: BTreeMap<u32, u64> = BTreeMap::new();
    let mut keys = vec![];
    // Calls first: one that becomes a guest's flow meanwhile is then seen once or twice, never not at all.
    for (at, table) in tables.iter().enumerate().rev() {
        // All keys before the first removal: the kernel starts over when the key it stood at is gone.
        let listed: HashSet<FlowKey> = table.keys().collect::<Result<_, _>>()?;
        for key in listed {
            for vid in [key.vid, 0] {
                *there.entry(vid).or_default() += 1;
            }
            keys.push((at, key));
        }
    }
    // MADE again before the wait: what comes and goes from here on is in neither of the two.
    let made = made.into_iter().map(|(vid, before)| {
        let after = all_made.get(&vid, 0).unwrap_or(before);
        (vid, before, after)
    });
    let made: Vec<_> = made.collect();
    let now = monotonic_ns();
    // Without a TAP no program runs for a machine any more.
    let taps = || -> Result<BTreeSet<u32>> {
        let taps = open::<u32, TapMeta>(pin_dir, v2::maps::TAPS)?;
        taps.iter().map(|tap| Ok(tap?.1.vid)).collect()
    };
    let over = |key: &FlowKey, val: &FlowVal, taps: &BTreeSet<u32>| {
        let exists = known.contains(&key.vid) || key.vid > last || taps.contains(&key.vid);
        !exists || flow::expired(key, val, now.saturating_sub(SURE_NS))
    };
    let with_tap = taps()?;
    let mut peers = HashSet::new();
    let mut dead = vec![];
    for (at, key) in keys {
        match tables[at].get(&key, 0) {
            Ok(val) if over(&key, &val, &with_tap) => dead.push((at, key, val)),
            Ok(_) if at == BY_GUEST => _ = peers.insert((key.vid, key.peer_ip)),
            _ => {}
        }
    }
    if !dead.is_empty() {
        wait();
    }
    // A machine that is listed again from here on can still write to a flow that goes; it needs the return
    // within this loop.
    let with_tap = taps()?;
    let mut ended = 0;
    for (at, key, before) in dead {
        let same = unchanged(&before, || tables[at].get(&key, 0).ok());
        if same && over(&key, &before, &with_tap) && tables[at].remove(&key).is_ok() {
            ended += 1;
            for vid in [key.vid, 0] {
                *there.entry(vid).or_default() -= 1;
            }
        } else if at == BY_GUEST {
            // A program that had seen it alive has written since: it still needs its grant.
            peers.insert((key.vid, key.peer_ip));
        }
    }
    let mut all_gone = open::<u32, u64>(pin_dir, v2::maps::FLOWS_GONE)?;
    for (vid, before, after) in made {
        let old = all_gone.get(&vid, 0).ok();
        let now_gone = gone(before, after, there.get(&vid).copied().unwrap_or(0), old);
        if old != Some(now_gone) {
            // Only while it is there: one that was just forgotten must not come back.
            let _ = all_gone.insert(&vid, &now_gone, if vid == 0 { 0 } else { IF_THERE });
        }
    }
    let mut hellos = open::<HelloKey, HelloBuf>(pin_dir, v2::maps::HELLO)?;
    for key in hellos.keys().collect::<Result<Vec<_>, _>>()? {
        // By age alone: the programs no longer touch such a slot, so it cannot have changed hands since it
        // was read. 0 is one that is just being taken.
        if let Ok(slot) = hellos.get(&key, 0)
            && slot.since_ns != 0
            && now.saturating_sub(slot.since_ns) > HELLO_GONE_NS
        {
            let _ = hellos.remove(&key);
        }
    }
    Ok(Swept { ended, peers })
}

/// The flows first, then the grants that no flow stands on.
async fn sweep(state: &DaemonState) -> Result<()> {
    let (known, last) = {
        let machines = state.machines.read().await;
        (machines.present(), machines.kept.last_vid)
    };
    let pin_dir = state.bpf.lock().await.pin_dir.clone();
    let began = monotonic_ns();
    // Up to 262,144 flows: not under a lock and not on a thread that others wait for.
    let swept = tokio::task::spawn_blocking(move || sweep_flows(&pin_dir, &known, last)).await??;
    if swept.ended > 0 {
        debug!(ended = swept.ended, "flows that are over");
    }
    let mut machines = state.machines.write().await;
    let mut bpf = state.bpf.lock().await;
    for write in machines.stale(began, &swept.peers) {
        bpf.write(&write)?;
        machines.kernel.did(&write);
    }
    Ok(())
}

/// How long the flow sweep rests after one that `took` so long. The ports of a flow whose time is up are blocked
/// until it is removed, so the sweep comes often; a walk of up to half a second gets a twentieth of the
/// time, a longer one still rests 10 s.
fn rest(took: Duration) -> Duration {
    (took * 20).clamp(Duration::from_secs(1), Duration::from_secs(10))
}

/// TAPs every 250 ms and at once when one comes or goes; the rest every second, the flows see `rest`.
pub fn spawn(state: &Arc<DaemonState>, mut changes: mpsc::Receiver<LinkChange>, file: PolicyFile) {
    let taps = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        // Upstream's entry follows a new TAP 5 to 28 ms later.
        let mut soon = 0;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                Some(_) = changes.recv() => {
                    soon = 4;
                    sources::wake();
                }
            }
            if soon > 0 {
                soon -= 1;
                tick.reset_after(Duration::from_millis(10));
            }
            if let Err(e) = look(&taps).await {
                warn!(error = %format!("{e:#}"), "TAP reconciliation error");
            }
        }
    });
    let tidied = state.clone();
    tokio::spawn(async move {
        let mut file = file;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut round = 0u64;
        loop {
            tick.tick().await;
            round += 1;
            if let Err(e) = tidy(&tidied, &mut file, round).await {
                warn!(error = %format!("{e:#}"), "could not tidy up");
            }
        }
    });
    let flows = state.clone();
    tokio::spawn(async move {
        loop {
            let began = Instant::now();
            if let Err(e) = sweep(&flows).await {
                warn!(error = %format!("{e:#}"), "flow sweep failed");
            }
            tokio::time::sleep(rest(began.elapsed())).await;
        }
    });
}

/// The ignored ones run on real maps, without programs, as root:
/// `sudo target/debug/deps/sentryd-* --ignored --nocapture sweep::tests`
#[cfg(test)]
mod tests {
    use super::*;
    use aya::Pod;
    use aya::maps::{HashMap, MapData};
    use std::fs;
    use std::io::{Read, Seek};

    const WEB: &str = "[policy.web]\nallow = [\"a.com\"]\n";
    const SECOND: u64 = 1_000_000_000;

    thread_local! {
        /// How often `membarrier` was called, or its second waited for.
        pub static WAITS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn a_long_walk_over_the_flows_is_rare_and_a_short_one_is_not() {
        let rests = [0, 15, 50, 200, 500, 3_000].map(|ms| rest(Duration::from_millis(ms)));
        assert_eq!(rests.map(|rest| rest.as_secs()), [1, 1, 1, 4, 10, 10]);
    }

    #[test]
    fn policies_that_are_gone_broken_or_not_saved_take_nothing_away() {
        let dir = crate::store::tests::dir("policies");
        let mut store = Store::open(&dir).unwrap();
        let path = dir.join("policies.toml");
        let mut file = PolicyFile::new(path.clone());
        assert!(file.read(&mut store).is_none(), "no file");
        // The state cannot be written: nothing is taken in, and it is tried again.
        let blocked = dir.join("state.json.new");
        fs::create_dir(&blocked).unwrap();
        fs::write(&path, WEB).unwrap();
        assert!(file.read(&mut store).is_none() && store.policies().is_empty());
        fs::remove_dir(&blocked).unwrap();
        let read = file.read(&mut store).expect("tried again");
        assert!(read.named("web").is_some());
        assert!(file.read(&mut store).is_none(), "read once");
        file.again();
        assert!(file.read(&mut store).is_some());
        for text in ["[policy.web", "[policy.web]\nalow = []", "default = \"db\""] {
            fs::write(&path, text).unwrap();
            assert!(file.read(&mut store).is_none(), "{text}");
            assert_eq!(store.policies(), WEB);
        }
        fs::remove_file(&path).unwrap();
        assert!(file.read(&mut store).is_none());
        assert_eq!(Store::open(&dir).unwrap().policies(), WEB);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sentry_goes_first_again_once_and_only_behind_the_exit_gate() {
        use Overtaken::{Left, Moved, Waits};
        for (before, gate, now) in [
            (None, false, Waits),
            (Some(Waits), false, Waits),
            (Some(Waits), true, Moved),
            (None, true, Moved),
            (Some(Moved), true, Left),
            (Some(Moved), false, Left),
            (Some(Left), true, Left),
        ] {
            assert_eq!(Overtaken::after(before, gate), now, "{before:?} {gate}");
        }
    }

    #[test]
    fn flows_that_come_and_go_during_a_sweep_do_not_move_gone_back() {
        // At rest it is what was made less what is there.
        assert_eq!(gone(20, 20, 3, None), 17);
        assert_eq!(gone(20, 20, 3, Some(7)), 17);
        // 17 gone; five were made after MADE was read and seen among those there.
        assert_eq!(gone(20, 25, 8, Some(17)), 17);
        // Five were forgotten by the kernel meanwhile.
        assert_eq!(gone(25, 20, 3, Some(17)), 17);
        // One that is too high does not stay: it would let a machine have more.
        assert_eq!(gone(20, 25, 8, Some(30)), 17);
        assert_eq!(gone(2, 2, 5, Some(0)), 0);
    }

    /// What `f` writes to the log, and how long it takes.
    fn told(f: impl FnOnce()) -> (String, Duration) {
        let name = format!("sentry-told-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let mut file = std::fs::File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        let log = tracing_subscriber::fmt().with_ansi(false);
        let log = log.with_writer(file.try_clone().unwrap()).finish();
        let started = Instant::now();
        tracing::subscriber::with_default(log, f);
        let took = started.elapsed();
        let mut said = String::new();
        file.rewind().unwrap();
        file.read_to_string(&mut said).unwrap();
        (said, took)
    }

    #[test]
    fn without_membarrier_the_sweep_waits_a_second_and_says_so_once() {
        let (said, took) = told(programs_end);
        println!("a grace period: {took:?}");
        assert_eq!(said, "");
        // No kernel knows this command: EINVAL, as with nohz_full.
        let (said, took) = told(|| membarrier(1 << 30));
        assert!(said.contains("no membarrier"), "{said}");
        assert!(took >= Duration::from_nanos(SURE_NS), "{took:?}");
        let (said, took) = told(|| membarrier(1 << 30));
        assert_eq!(said, "");
        assert!(took >= Duration::from_nanos(SURE_NS), "{took:?}");
    }

    #[test]
    fn an_entry_goes_only_if_two_copies_are_what_the_first_look_saw() {
        let (dead, alive) = (val(5), val(9));
        for (copies, same) in [
            ([Some(dead), Some(dead)], true),
            ([Some(dead), Some(alive)], false),
            ([Some(alive), Some(dead)], false),
            ([Some(dead), None], false),
            ([None, None], false),
        ] {
            let mut left = copies.into_iter();
            assert_eq!(
                unchanged(&dead, || left.next().flatten()),
                same,
                "{copies:?}"
            );
        }
    }

    struct Rig {
        dir: PathBuf,
        flows: HashMap<MapData, FlowKey, FlowVal>,
        calls: HashMap<MapData, FlowKey, FlowVal>,
        taps: HashMap<MapData, u32, TapMeta>,
        made: HashMap<MapData, u32, u64>,
        gone: HashMap<MapData, u32, u64>,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn key(vid: u32, vm_port: u16) -> FlowKey {
        FlowKey {
            vid,
            vm_port,
            proto: 6,
            ..FlowKey::default()
        }
    }

    /// Without an answer yet, so its time is `keep::SHORT`.
    fn val(last_ns: u64) -> FlowVal {
        FlowVal {
            last_ns,
            ..FlowVal::default()
        }
    }

    /// Machine 1 and 2 are known, 3 is gone but its TAP is not, 4 is gone. In both tables each has a flow at
    /// port 1 that lives; machine 1 has more, which are over.
    fn rig(name: &str) -> Rig {
        let dir = Path::new("/sys/fs/bpf").join(format!("sentry-sweep-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        fn new<K: Pod, V: Pod>(dir: &Path, name: &str) -> HashMap<MapData, K, V> {
            let map = HashMap::<MapData, K, V>::create(64, 0).unwrap();
            map.pin(dir.join(name)).unwrap();
            open(dir, name).unwrap()
        }
        new::<HelloKey, HelloBuf>(&dir, v2::maps::HELLO);
        let mut rig = Rig {
            flows: new(&dir, v2::maps::FLOWS),
            calls: new(&dir, v2::maps::CALLS),
            taps: new(&dir, v2::maps::TAPS),
            made: new(&dir, v2::maps::FLOWS_MADE),
            gone: new(&dir, v2::maps::FLOWS_GONE),
            dir,
        };
        // Right after boot nothing can be old yet.
        while monotonic_ns() < 140 * SECOND {
            std::thread::sleep(Duration::from_secs(1));
        }
        let now = monotonic_ns();
        let old = val(now - 140 * SECOND);
        for table in [&mut rig.flows, &mut rig.calls] {
            for vid in 1..=4 {
                table.insert(&key(vid, 1), &val(now), 0).unwrap();
            }
            for port in 2..=4 {
                table.insert(&key(1, port), &old, 0).unwrap();
            }
        }
        // Over, but only just.
        let just = now - flow::keep::SHORT * SECOND - SURE_NS / 10;
        rig.flows.insert(&key(1, 5), &val(just), 0).unwrap();
        for vid in 1..=3 {
            let tap = TapMeta {
                vid,
                ..TapMeta::default()
            };
            rig.taps.insert(&(vid + 100), &tap, 0).unwrap();
        }
        for (vid, n) in [(0, 100), (1, 50), (2, 20)] {
            rig.made.insert(&vid, &n, 0).unwrap();
            rig.gone.insert(&vid, &0, 0).unwrap();
        }
        rig
    }

    fn left(table: &HashMap<MapData, FlowKey, FlowVal>) -> Vec<(u32, u16)> {
        let keys = table.keys().map(|key| key.unwrap());
        let mut left: Vec<_> = keys.map(|key| (key.vid, key.vm_port)).collect();
        left.sort();
        left
    }

    #[test]
    #[ignore = "needs root and bpffs"]
    fn what_is_over_goes_from_both_tables_and_is_counted() {
        let rig = rig("counts");
        let (started, waits) = (Instant::now(), WAITS.get());
        let done = sweep_flows(&rig.dir, &[1, 2].into(), 4).unwrap();
        println!("one sweep, with its wait: {:?}", started.elapsed());
        assert_eq!(left(&rig.flows), [(1, 1), (1, 5), (2, 1), (3, 1)]);
        assert_eq!(left(&rig.calls), [(1, 1), (2, 1), (3, 1)]);
        assert_eq!(done.ended, 8);
        assert_eq!(done.peers, HashSet::from([(1, 0), (2, 0), (3, 0)]));
        // 100, 50 and 20 were made; 7, 3 and 2 are left.
        let gone = [0, 1, 2].map(|vid| rig.gone.get(&vid, 0).unwrap());
        assert_eq!(gone, [93, 47, 18]);
        let again = sweep_flows(&rig.dir, &[1, 2].into(), 4).unwrap();
        assert_eq!(again.ended, 0);
        assert_eq!(
            WAITS.get() - waits,
            1,
            "one wait, and none with nothing to remove"
        );
    }

    /// What programs that saw it alive may still do while sentryd waits, or stands still.
    #[test]
    #[ignore = "needs root and bpffs"]
    fn a_flow_that_is_written_to_between_the_looks_stays() {
        let rig = &mut rig("between");
        let (dir, now) = (rig.dir.clone(), monotonic_ns());
        let ended = FlowVal {
            guest_done: 1,
            ..val(now - 140 * SECOND)
        };
        let known = [1, 2].into();
        let done = sweep_after(&dir, &known, 4, || {
            for table in [&mut rig.flows, &mut rig.calls] {
                table.insert(&key(1, 2), &val(now), 0).unwrap();
                table.insert(&key(1, 3), &ended, 0).unwrap();
                table.insert(&key(1, 6), &val(now), 0).unwrap();
            }
            // Its TAP was only missing.
            let tap = TapMeta {
                vid: 4,
                ..TapMeta::default()
            };
            rig.taps.insert(&104, &tap, 0).unwrap();
        });
        assert_eq!(done.unwrap().ended, 2, "port 4 of each table");
        let stay = [
            (1, 1),
            (1, 2),
            (1, 3),
            (1, 5),
            (1, 6),
            (2, 1),
            (3, 1),
            (4, 1),
        ];
        assert_eq!(left(&rig.flows), stay);
        // Of the 100, 13 are left: those made in the wait are not in MADE here.
        assert_eq!(rig.gone.get(&0, 0).unwrap(), 87);
        let again = sweep_flows(&dir, &known, 4).unwrap();
        assert_eq!(again.ended, 2, "port 3");
        assert_eq!(rig.gone.get(&0, 0).unwrap(), 87);
    }

    /// A call never asks for a grant, and a flow that lives again still does.
    #[test]
    #[ignore = "needs root and bpffs"]
    fn only_a_guests_flow_that_stays_holds_its_grant() {
        let rig = &mut rig("peers");
        let (dir, now) = (rig.dir.clone(), monotonic_ns());
        let to = |peer_ip: u32, vm_port: u16| FlowKey {
            peer_ip,
            ..key(1, vm_port)
        };
        let old = val(now - 140 * SECOND);
        rig.flows.insert(&to(7, 7), &val(now), 0).unwrap();
        rig.flows.insert(&to(8, 8), &old, 0).unwrap();
        rig.flows.insert(&to(9, 9), &old, 0).unwrap();
        rig.calls.insert(&to(10, 10), &val(now), 0).unwrap();
        rig.calls.insert(&to(11, 11), &old, 0).unwrap();
        let done = sweep_after(&dir, &[1, 2].into(), 4, || {
            rig.flows.insert(&to(9, 9), &val(now), 0).unwrap();
            rig.calls.insert(&to(11, 11), &val(now), 0).unwrap();
        });
        let want = HashSet::from([(1, 0), (2, 0), (3, 0), (1, 7), (1, 9)]);
        assert_eq!(done.unwrap().peers, want);
    }

    /// The kernel replaces a dead call and new flows come, all while sentryd waits.
    #[test]
    #[ignore = "needs root and bpffs"]
    fn what_comes_and_goes_in_the_wait_does_not_move_gone() {
        let rig = &mut rig("wait");
        let (dir, now) = (rig.dir.clone(), monotonic_ns());
        // Too high, but MADE read after the wait, 105 less the 8 counted, would let it stay.
        rig.gone.insert(&0, &96, 0).unwrap();
        let done = sweep_after(&dir, &[1, 2].into(), 4, || {
            // `forget` and `call` in the datapath: one off MADE, one on.
            rig.calls.remove(&key(1, 2)).unwrap();
            rig.calls.insert(&key(1, 7), &val(now), 0).unwrap();
            for port in 10..15 {
                rig.flows.insert(&key(1, port), &val(now), 0).unwrap();
            }
            for vid in [0, 1] {
                let made = rig.made.get(&vid, 0).unwrap();
                rig.made.insert(&vid, &(made + 5), 0).unwrap();
            }
        });
        assert_eq!(done.unwrap().ended, 7);
        let there = [&rig.flows, &rig.calls].map(|table| left(table).len() as u64);
        assert_eq!(there, [9, 4]);
        // 105 made less 13 there, 55 less 9.
        let gone = [0, 1].map(|vid| rig.gone.get(&vid, 0).unwrap());
        assert_eq!(gone, [92, 46]);
    }

    #[test]
    #[ignore = "needs root and bpffs"]
    fn sentryd_killed_between_the_looks_has_changed_nothing() {
        let rig = rig("killed");
        let all = |rig: &Rig| {
            let flows = rig.flows.iter().map(|flow| flow.unwrap());
            let calls = rig.calls.iter().map(|call| call.unwrap());
            let mut all: Vec<_> = flows.chain(calls).collect();
            all.sort_by_key(|(key, _)| (key.vid, key.vm_port));
            (all, [0, 1, 2].map(|vid| rig.gone.get(&vid, 0).unwrap()))
        };
        let before = all(&rig);
        let dies = std::panic::AssertUnwindSafe(|| {
            sweep_after(&rig.dir, &[1, 2].into(), 4, || panic!("killed"))
        });
        assert!(std::panic::catch_unwind(dies).is_err());
        assert_eq!(all(&rig), before);
        let done = sweep_flows(&rig.dir, &[1, 2].into(), 4).unwrap();
        assert_eq!(done.ended, 8);
    }
}
