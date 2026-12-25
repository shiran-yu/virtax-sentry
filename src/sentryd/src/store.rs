//! State that outlives a sentryd process: `state.json`, written whole to a new file that then takes the
//! place of the old one. A method that changes something returns once it is on disk.

use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use prost::Message as _;
use sentry_common::lineage::Record;
use sentry_proto::virtax::machine::Egress;
use serde::{Deserialize, Serialize};

use crate::failpoint;
use crate::identity::Kept;

/// What virtax still has to be told after a breach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAction {
    pub machine: String,
    pub net: String,
    /// `quota_action::*`
    pub action: u8,
    /// `SentryEvent::reset`: older than `Spent::reset` means the budget was reset since.
    pub reset: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    identity: Kept,
    /// The last policies.toml that was good.
    policies: String,
    pending: Vec<PendingAction>,
    egress: Vec<Before>,
}

/// The egress of a net from before a breach.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Before {
    machine: String,
    net: String,
    #[serde(with = "encoded")]
    egress: Egress,
}

/// virtax's messages know no serde: they are kept in their own encoding.
mod encoded {
    use super::*;

    pub fn serialize<S: serde::Serializer>(egress: &Egress, to: S) -> Result<S::Ok, S::Error> {
        egress.encode_to_vec().serialize(to)
    }

    pub fn deserialize<'a, D: serde::Deserializer<'a>>(from: D) -> Result<Egress, D::Error> {
        let bytes = Vec::<u8>::deserialize(from)?;
        Egress::decode(bytes.as_slice()).map_err(serde::de::Error::custom)
    }
}

/// Never held while waiting for `machines` or `bpf`.
#[derive(Default)]
pub struct Store {
    /// `None` only in tests.
    path: Option<PathBuf>,
    saved: Saved,
}

impl Store {
    /// sentryd starts in every case, for after a boot nothing else guards the node. A file that cannot be
    /// read is set aside, and then every machine is dropped until it is armed again: nobody knows who was.
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("state.json");
        fs::create_dir_all(dir).with_context(|| format!("make {}", dir.display()))?;
        let read = match fs::read(&path) {
            Ok(text) => serde_json::from_slice(&text).map_err(anyhow::Error::from),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Saved::default()),
            Err(e) => Err(e.into()),
        };
        let saved = read.or_else(|e| {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            let aside = now.unwrap_or_default().as_secs();
            let aside = path.with_extension(format!("json.damaged-{aside}"));
            // Then no machine counts as one that was here before sentry.
            let mut record = Record::default();
            record.install(&Default::default(), true);
            let identity = Kept {
                record,
                ..Kept::default()
            };
            let saved = Saved {
                identity,
                ..Saved::default()
            };
            // The next start has to know it too, if this one ends before it saves anything. Until that is
            // written the damaged file stays where it is.
            let text = serde_json::to_vec(&saved)?;
            let written = match fs::hard_link(&path, &aside) {
                // By the start before this one, in the same second.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                linked => linked.map_err(anyhow::Error::from),
            };
            let written = written.and_then(|()| write_whole(&path, &text));
            tracing::error!(
                file = %path.display(), aside = %aside.display(), error = %format!("{e:#}"), ?written,
                "THE STATE CANNOT BE READ. EVERY MACHINE IS DROPPED UNTIL IT IS ARMED AGAIN. `sentryctl doctor` NAMES THEM"
            );
            anyhow::Ok(saved)
        })?;
        Ok(Self {
            path: Some(path),
            saved,
        })
    }

    /// On an error everything stays as it was, in memory and on disk.
    fn update(&mut self, change: impl FnOnce(&mut Saved)) -> Result<()> {
        let mut next = self.saved.clone();
        change(&mut next);
        if next != self.saved {
            if let Some(path) = &self.path {
                write_whole(path, &serde_json::to_vec(&next)?)
                    .with_context(|| format!("write {}", path.display()))?;
            }
            self.saved = next;
        }
        Ok(())
    }

    pub fn kept(&self) -> &Kept {
        &self.saved.identity
    }

    pub fn keep(&mut self, kept: &Kept) -> Result<()> {
        self.update(|saved| saved.identity = kept.clone())
    }

    pub fn policies(&self) -> &str {
        &self.saved.policies
    }

    pub fn keep_policies(&mut self, text: &str) -> Result<()> {
        self.update(|saved| saved.policies = text.into())
    }

    pub fn pending(&self) -> &[PendingAction] {
        &self.saved.pending
    }

    /// Each takes the place of an older action for the same net. One write to the disk for a whole tree.
    pub fn add_all_pending(&mut self, actions: Vec<PendingAction>) -> Result<()> {
        self.update(|saved| {
            for action in actions {
                let net = |a: &PendingAction| (a.machine.clone(), a.net.clone());
                saved.pending.retain(|a| net(a) != net(&action));
                saved.pending.push(action);
            }
        })
    }

    /// Call it once virtax shows the action done. A newer one for the same net stays.
    pub fn finish(&mut self, action: &PendingAction) -> Result<()> {
        self.update(|saved| saved.pending.retain(|p| p != action))
    }

    /// Keeps the first one until `forget_egress`: after a breach virtax only knows "nothing".
    pub fn save_egress(&mut self, machine: &str, net: &str, before: Egress) -> Result<()> {
        if self.saved_egress(machine, net).is_some() {
            return Ok(());
        }
        self.update(|saved| {
            saved.egress.push(Before {
                machine: machine.into(),
                net: net.into(),
                egress: before,
            });
        })
    }

    pub fn saved_egress(&self, machine: &str, net: &str) -> Option<&Egress> {
        let mut all = self.saved.egress.iter();
        let before = all.find(|b| b.machine == machine && b.net == net)?;
        Some(&before.egress)
    }

    /// A removed machine does not come back, so nobody will ask for its egress.
    pub fn forget_machine(&mut self, machine: &str) -> Result<()> {
        self.update(|saved| saved.egress.retain(|b| b.machine != machine))
    }

    /// Call it once virtax shows the saved egress again.
    pub fn forget_egress(&mut self, machine: &str, net: &str) -> Result<()> {
        self.update(|saved| {
            saved
                .egress
                .retain(|b| b.machine != machine || b.net != net)
        })
    }
}

fn write_whole(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let next = path.with_extension("json.new");
    failpoint::pass();
    let mut options = File::options();
    let options = options.write(true).create(true).truncate(true).mode(0o600);
    let mut file = options.open(&next)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    failpoint::pass();
    fs::rename(&next, path)?;
    let dir = path.parent().context("no directory")?;
    File::open(dir)?.sync_all()?;
    failpoint::pass();
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use sentry_proto::virtax::machine::egress;

    pub fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sentryd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn action(net: &str, action: u8, reset: u32) -> PendingAction {
        PendingAction {
            machine: "a".into(),
            net: net.into(),
            action,
            reset,
        }
    }

    #[test]
    fn a_newer_action_outlives_the_end_of_an_older_one_and_the_first_egress_stays() {
        let action = |reset| action("eth0", 2, reset);
        let dir = dir("store");
        let mut store = Store::open(&dir).unwrap();
        store.add_all_pending(vec![action(1)]).unwrap();
        store.add_all_pending(vec![action(2)]).unwrap();
        assert_eq!(store.pending(), [action(2)]);
        store.finish(&action(1)).unwrap();
        assert_eq!(store.pending(), [action(2)]);

        let everything = |yes| Egress {
            egress: Some(egress::Egress::Everything(yes)),
        };
        store.save_egress("a", "eth0", everything(true)).unwrap();
        store.save_egress("a", "eth0", everything(false)).unwrap();
        // All of it is there for the next process.
        let mut store = Store::open(&dir).unwrap();
        assert_eq!(store.pending(), [action(2)]);
        assert_eq!(store.saved_egress("a", "eth0"), Some(&everything(true)));
        assert_eq!(store.saved_egress("a", "eth1"), None);
        store.finish(&action(2)).unwrap();
        store.save_egress("b", "eth0", everything(true)).unwrap();
        store.forget_machine("b").unwrap();
        assert_eq!(store.saved_egress("b", "eth0"), None);
        assert!(store.saved_egress("a", "eth0").is_some());
        store.forget_egress("a", "eth0").unwrap();
        let store = Store::open(&dir).unwrap();
        assert!(store.pending().is_empty());
        assert_eq!(store.saved_egress("a", "eth0"), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_damaged_file_is_not_taken_for_an_empty_one_and_a_failed_write_changes_nothing() {
        let dir = dir("damaged");
        let mut store = Store::open(&dir).unwrap();
        store.add_all_pending(vec![action("eth0", 2, 0)]).unwrap();
        fs::write(dir.join("state.json.new"), "{\"identity\":").unwrap(); // killed while writing
        let mut store = Store::open(&dir).unwrap();
        assert_eq!(store.pending().len(), 1);
        fs::remove_file(dir.join("state.json.new")).unwrap();
        fs::create_dir(dir.join("state.json.new")).unwrap();
        assert!(store.add_all_pending(vec![action("eth0", 2, 1)]).is_err());
        assert_eq!(store.pending(), [action("eth0", 2, 0)]);
        assert!(!store.kept().record.installed());
        // Killed before it saves anything, on a full disk and on another: the next start knows it too.
        fs::write(dir.join("state.json"), "{").unwrap();
        for full in [true, false] {
            Store::open(&dir).unwrap();
            assert_eq!(fs::read(dir.join("state.json")).unwrap() == b"{", full);
            let _ = fs::remove_dir(dir.join("state.json.new"));
        }
        let mut store = Store::open(&dir).unwrap();
        assert!(store.kept().record.installed() && store.pending().is_empty());
        let names = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name());
        let aside: Vec<_> = names
            .filter(|name| name.to_string_lossy().contains("damaged"))
            .collect();
        assert_eq!(fs::read(dir.join(&aside[0])).unwrap(), b"{");
        // It works on from here.
        store.add_all_pending(vec![action("eth0", 2, 3)]).unwrap();
        assert_eq!(Store::open(&dir).unwrap().pending().len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }
}
