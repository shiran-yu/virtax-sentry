//! What tells whose fork a machine is: the worker's list of memory layers and the control node's list of
//! disk layers. `lineage.rs` says what they mean, `identity.rs` keeps the answers.
//!
//! Read in a task of its own: a reading can take long, and a new TAP must not wait for its programs.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tokio::process::Command;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};
use tracing::warn;

use crate::DaemonState;
use crate::identity::{Input, apply, report};
use crate::maps_io::monotonic_ns;

/// A new machine is looked for this often, for as long as sentry-gw repeats a question, and then less.
const SOON: (Duration, Duration) = (Duration::from_millis(10), Duration::from_millis(1500));
const OFTEN: Duration = Duration::from_millis(250);
/// Also if nobody waits: a disk that somebody copies has to be known as its machine's.
const ALWAYS: Duration = Duration::from_secs(5);
/// `virtax-control layers` takes no longer.
const MOST: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, clap::Args)]
pub struct Paths {
    /// Where virtax's worker keeps what each machine's memory stands on.
    #[arg(long, default_value = "/var/lib/virtax/worker/held.json")]
    worker_held: PathBuf,
    /// The config that `virtax-control layers` is asked with.
    #[arg(long, default_value = "/etc/virtax/control.toml")]
    control_config: PathBuf,
}

/// Memory that a machine stands on, as in held.json.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Region {
    /// Lowest first.
    pub under: Vec<String>,
    pub own: String,
    /// Left out if false.
    #[serde(default)]
    pub unsure: bool,
}

/// By machine.
pub type Held = BTreeMap<String, Vec<Region>>;
/// Layers by disk, lowest first.
pub type Disks = BTreeMap<String, Vec<String>>;

/// `None` is what could not be read. That is never the same as empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sources {
    /// `monotonic_ns` when the reading began. The disks were read last.
    pub at: u64,
    pub held: Option<Held>,
    pub disks: Option<Disks>,
}

fn held(text: &[u8]) -> Result<Held> {
    #[derive(Deserialize)]
    struct Machine {
        regions: Vec<Region>,
    }
    let all: BTreeMap<String, Machine> = serde_json::from_slice(text)?;
    let all = all.into_iter().map(|(id, machine)| (id, machine.regions));
    Ok(all.collect())
}

fn disks(text: &str) -> Result<Disks> {
    let mut disks = Disks::new();
    let mut disk = None;
    let mut live = false;
    for line in text.lines() {
        let cells: Vec<&str> = line.split('\t').collect();
        match cells[..] {
            ["DISK", id] => {
                disk = Some(disks.entry(id.to_string()).or_default());
                live = false;
            }
            ["OPEN" | "HELD", _] | ["LAYER", "IS", "WHOLE", "SEGMENTS"] | [""] => {}
            [layer, is @ ("frozen" | "live"), _, _] => {
                ensure!(!live, "a layer above the live one: {line:?}");
                live = is == "live";
                let disk = disk.as_mut().context("a layer of no disk")?;
                disk.push(layer.to_string());
            }
            _ => bail!("not as expected: {line:?}"),
        }
    }
    Ok(disks)
}

static WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);
static LOOK: AtomicBool = AtomicBool::new(false);

/// After an order: it names no layers of the machine's disk, and it can be what others wait for.
pub fn look() {
    LOOK.store(true, Ordering::Relaxed);
    wake();
}

/// A machine or a TAP is new.
pub fn wake() {
    WAKE.notify_one();
}

static TROUBLE: Mutex<[Option<String>; 2]> = Mutex::new([None, None]);

/// What cannot be read now.
pub fn trouble() -> Vec<String> {
    let trouble = TROUBLE.lock().unwrap_or_else(PoisonError::into_inner);
    trouble.iter().flatten().cloned().collect()
}

/// Notes how a reading ended, `nr` 0 for the memory and 1 for the disks; a new trouble is said once.
fn noted<T>(nr: usize, read: Result<T>) -> Option<T> {
    let why = read.as_ref().err().map(|e| format!("{e:#}"));
    let mut trouble = TROUBLE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(why) = &why
        && trouble[nr].is_none()
    {
        warn!(
            error = why,
            "cannot tell whose fork a new machine is: it is dropped until armed with a byte limit"
        );
    }
    trouble[nr] = why;
    read.ok()
}

/// The worker writes held.json with its first machine: while there is no TAP, a missing file is no fault.
fn unless_early(read: Result<()>, no_tap: bool) -> Result<()> {
    let missing = |e: &anyhow::Error| {
        let e = e.downcast_ref::<std::io::Error>();
        e.is_some_and(|e| e.kind() == ErrorKind::NotFound)
    };
    read.or_else(|e| match no_tap && missing(&e) {
        true => Ok(()),
        false => Err(e),
    })
}

/// Of a file: another one takes its place with each change.
type Stamp = (u64, i64, i64);

struct Reader {
    paths: Paths,
    /// held.json as it was read last.
    held: Option<(Stamp, Held)>,
    /// The one that the last look had.
    seen: Option<Stamp>,
    looked: Option<Instant>,
    /// When the disks could not be read. `virtax-control` is not started again at once.
    failed: Option<Instant>,
}

impl Reader {
    fn held(&mut self) -> Result<()> {
        let path = &self.paths.worker_held;
        let read = || {
            let meta = std::fs::metadata(path)?;
            let stamp = (meta.ino(), meta.mtime(), meta.mtime_nsec());
            if self.held.as_ref().is_some_and(|(of, _)| *of == stamp) {
                return Ok(None);
            }
            anyhow::Ok(Some((stamp, held(&std::fs::read(path)?)?)))
        };
        let new = read().with_context(|| format!("read {}", path.display()));
        match new {
            Ok(None) => {}
            Ok(new) => self.held = new,
            Err(e) => {
                self.held = None;
                return Err(e);
            }
        }
        Ok(())
    }

    async fn disks(&self) -> Result<Disks> {
        let mut command = Command::new("virtax-control");
        let command = command
            .arg("--config")
            .arg(&self.paths.control_config)
            .arg("layers")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let done = timeout(MOST, command.output()).await;
        let done = done
            .context("virtax-control layers: no answer in time")?
            .context("run virtax-control")?;
        let said = String::from_utf8_lossy(&done.stderr);
        let status = done.status;
        ensure!(
            status.success(),
            "virtax-control layers: {status}: {}",
            said.trim()
        );
        let text = String::from_utf8(done.stdout).context("virtax-control layers")?;
        disks(&text).context("virtax-control layers")
    }

    /// Reads what somebody waits for, or all if it is time. The list of machines is older than what is
    /// read, and the memory older than the disks: a stop in between then shows in the disks.
    async fn turn(&mut self, state: &DaemonState) {
        if self.failed.is_some_and(|at| at.elapsed() < OFTEN) {
            return;
        }
        let at = monotonic_ns();
        let (waiting, no_tap): (Vec<(String, bool)>, bool) = {
            let machines = state.machines.read().await;
            let waiting = machines.waiting(at).into_iter();
            let waiting = waiting.map(|(id, again)| (id.into(), again));
            (waiting.collect(), machines.kernel.taps.is_empty())
        };
        let asked = LOOK.swap(false, Ordering::Relaxed);
        let time = asked || self.looked.is_none_or(|last| last.elapsed() >= ALWAYS);
        if waiting.is_empty() && !time {
            return;
        }
        let read = self.held();
        noted(0, unless_early(read, no_tap));
        let stamp = self.held.as_ref().map(|(stamp, _)| *stamp);
        let news = stamp != self.seen;
        let held = self.held.as_ref().map(|(_, held)| held);
        let hope = held.is_some_and(|held| {
            let mut waiting = waiting.iter();
            waiting.any(|(id, again)| (*again || news) && held.contains_key(id))
        });
        if !hope && !time {
            return;
        }
        self.seen = stamp;
        self.looked = Some(Instant::now());
        let held = held.cloned();
        let disks = noted(1, self.disks().await);
        self.failed = disks.is_none().then(Instant::now);
        report(apply(state, Input::Sources(Sources { at, held, disks })).await);
    }
}

pub fn spawn(state: &Arc<DaemonState>, paths: Paths) {
    // Without a control API no machine is known.
    if state.virtax_api.is_none() {
        return;
    }
    let state = state.clone();
    let mut reader = Reader {
        paths,
        held: None,
        seen: None,
        looked: None,
        failed: None,
    };
    tokio::spawn(async move {
        let mut woken = Instant::now();
        loop {
            let pause = match woken.elapsed() < SOON.1 {
                true => SOON.0,
                false => OFTEN,
            };
            tokio::select! {
                () = sleep(pause) => {}
                () = WAKE.notified() => woken = Instant::now(),
            }
            reader.turn(&state).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One machine as a node had it: run 51022888595, `held-at-the-end.json`, some layers left out.
    const REAL: &str = r#"{
      "mch_39026f5fd934d4ce2baf": {
        "regions": [
          {
            "name": "region-53",
            "at": 0,
            "size": 536870912,
            "under": [
              "mch_39026f5fd934d4ce2baf.18f389cbb64b898f",
              "mch_39026f5fd934d4ce2baf.18f389cbb1b00c42"
            ],
            "own": "mch_39026f5fd934d4ce2baf.18f389cd1ecaeff5"
          }
        ],
        "taps": ["virtax-x51c51e3"],
        "volumes": ["dsk_eef90e4db66b931a7fa3"],
        "left": [],
        "served": ["dsk_eef90e4db66b931a7fa3"],
        "let_go": []
      }
    }"#;

    #[test]
    fn a_node_that_never_had_a_machine_is_no_fault() {
        let read = |path: &str| {
            let paths = Paths {
                worker_held: path.into(),
                control_config: "".into(),
            };
            let (held, seen, looked, failed) = (None, None, None, None);
            let mut reader = Reader {
                paths,
                held,
                seen,
                looked,
                failed,
            };
            reader.held()
        };
        assert!(unless_early(read("/no/such/file"), true).is_ok());
        assert!(unless_early(read("/no/such/file"), false).is_err());
        // It is there and is no list.
        assert!(unless_early(read("/dev/null"), true).is_err());
    }

    #[test]
    fn the_workers_list_is_read_as_it_is_and_not_guessed() {
        let all = held(REAL.as_bytes()).unwrap();
        let of = &all["mch_39026f5fd934d4ce2baf"][..];
        let [region] = of else { panic!("{of:?}") };
        assert_eq!((region.under.len(), region.unsure), (2, false));
        assert_eq!(region.own, "mch_39026f5fd934d4ce2baf.18f389cd1ecaeff5");
        let unsure =
            br#"{"mch_1": {"regions": [{"under": [], "own": "mch_1.1", "unsure": true}]}}"#;
        assert!(held(unsure).unwrap()["mch_1"][0].unsure);
        for other in [
            &br#"{"mch_1": {}}"#[..],
            br#"{"mch_1": {"regions": [{"own": "mch_1.1"}]}}"#,
            br#"{"mch_1": {"regions": [{"under": "mch_1.0", "own": "mch_1.1"}]}}"#,
            b"[]",
            b"",
        ] {
            let text = String::from_utf8_lossy(other);
            assert!(held(other).is_err(), "{text}");
        }
    }

    /// The first two disks as upstream's own test has them (`control/bin/src/operator.rs`).
    #[test]
    fn layers_are_read_as_virtax_prints_them() {
        const HEAD: &str = "LAYER\tIS\tWHOLE\tSEGMENTS\n";
        let text = format!(
            "DISK\tdsk_1\nOPEN\t-\nHELD\tworker-0\n{HEAD}lyr_1\tfrozen\tno\t0\nlyr_2\tlive\t-\t3\n\n\
             DISK\tdsk_2\nOPEN\t-\nHELD\t-\n{HEAD}lyr_1\tfrozen\tyes\t9\n\n\
             DISK\tdsk_3\nOPEN\t-\nHELD\t-\n{HEAD}"
        );
        let all = disks(&text).unwrap();
        assert_eq!(all["dsk_1"], ["lyr_1", "lyr_2"]);
        assert_eq!(all["dsk_2"], ["lyr_1"]);
        assert!(all["dsk_3"].is_empty() && disks("").unwrap().is_empty());
        for (from, to) in [
            ("lyr_1\tfrozen\tno\t0", "lyr_1\tfrozen\tno"),
            ("frozen\tno", "thawed\tno"),
            ("OPEN\t-\nHELD\tworker-0", "ON\t-"),
            (
                "lyr_2\tlive\t-\t3\n",
                "lyr_2\tlive\t-\t3\nlyr_3\tfrozen\tno\t0\n",
            ),
            ("DISK\tdsk_1\n", ""),
        ] {
            let other = text.replacen(from, to, 1);
            assert_ne!(other, text);
            assert!(disks(&other).is_err(), "{other}");
        }
    }
}
