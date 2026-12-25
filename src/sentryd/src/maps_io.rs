//! Loads the programs and reads and writes the pinned maps.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io::Read as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use aya::maps::{
    Array, HashMap, Map, MapData, MapError, MapInfo, PerCpuHashMap, PerCpuValues, ProgramArray,
};
use aya::programs::SchedClassifier;
use aya::{Ebpf, EbpfLoader, Pod, util::nr_cpus};
use sentry_common::ctrl::{BudgetRow, ROUTED, VmStatusRow};
use sentry_common::policy::Cidr;
use sentry_common::v2::{
    self, Budget, Counters, GrantKey, GrantVal, NodeCfg, PortKey, Rate, Spent, TapMeta, Traffic,
    node_mode, tap_state,
};
use sentry_common::{SipHashKey, VirtaxConfig, VirtaxTap, drop_reason, maps};
use tracing::{info, warn};

use crate::identity::{Kernel, Machines, MapWrite, Ours, Outside, state_name};
use crate::links::query_chains;
use crate::policy::action_name;
use crate::sweep::Overtaken;
use crate::{DaemonState, btf, failpoint};

/// `BPF_NOEXIST`
const IF_NEW: u64 = 1;
const ENOENT: i32 = 2;
const ENOMEM: i32 = 12;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
/// The upper half, which nothing on a virtax node uses.
const MARK_MASK: u32 = 0xffff_0000;
/// Upstream's maps that the programs read.
const UPSTREAM: [&str; 3] = [
    v2::maps::VIRTAX_NETS,
    v2::maps::VIRTAX_SERVICES,
    "VIRTAX_TAPS",
];

/// Monotonic kernel timestamp in nanoseconds matching `bpf_ktime_get_ns()`.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc_timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid pointer to stack timespec; CLOCK_MONOTONIC = 1 on Linux.
    let rc = unsafe { clock_gettime(1, &mut ts) };
    if rc == 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

#[repr(C)]
struct libc_timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

unsafe extern "C" {
    fn clock_gettime(clk_id: i32, tp: *mut libc_timespec) -> i32;
}

/// A pinned hash map, through a handle of its own.
pub fn open<K: Pod, V: Pod>(dir: &Path, name: &str) -> Result<HashMap<MapData, K, V>> {
    let path = dir.join(name);
    let data = MapData::from_pin(&path).with_context(|| format!("open {}", path.display()))?;
    Ok(HashMap::try_from(Map::HashMap(data))?)
}

pub fn read_virtax_config(virtax_pin_dir: &Path) -> Result<VirtaxConfig> {
    let path = virtax_pin_dir.join("VIRTAX_CONFIG");
    let data = MapData::from_pin(&path).with_context(|| format!("open {}", path.display()))?;
    let map: Array<MapData, VirtaxConfig> = Array::try_from(Map::Array(data))?;
    Ok(map.get(&0, 0)?)
}

pub fn read_virtax_taps(virtax_pin_dir: &Path) -> Result<Vec<(u32, Ipv4Addr)>> {
    let map = open::<u32, VirtaxTap>(virtax_pin_dir, "VIRTAX_TAPS")?;
    let taps = map.iter().map(|entry| {
        let (ifindex, tap) = entry?;
        Ok((ifindex, Ipv4Addr::from(tap.address)))
    });
    taps.collect()
}

/// TAPs of routed networks, with their vni. Upstream routes them by other maps, which sentry does not
/// read: they are reported, not guarded.
pub fn read_scoped_taps(virtax_pin_dir: &Path) -> Result<BTreeMap<u32, (u32, Ipv4Addr)>> {
    if !virtax_pin_dir.join("VIRTAX_STAPS").exists() {
        return Ok(BTreeMap::new());
    }
    // `Scoped { vni: u32, address: [u8; 4] }`
    let map = open::<u32, [u32; 2]>(virtax_pin_dir, "VIRTAX_STAPS")?;
    let taps = map.iter().map(|entry| {
        let (ifindex, [vni, address]) = entry?;
        Ok((ifindex, (vni, Ipv4Addr::from(address.to_ne_bytes()))))
    });
    taps.collect()
}

/// Every `virtax-x*` device by its index.
pub fn tap_devices() -> Result<BTreeMap<u32, String>> {
    taps_in(Path::new("/sys/class/net"))
}

/// Only a device that is gone is left out, or on its way: then sysfs says EINVAL. Any other error ends it:
/// whoever is missing here loses its programs.
fn taps_in(dir: &Path) -> Result<BTreeMap<u32, String>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        if !name.starts_with("virtax-x") {
            continue;
        }
        match std::fs::read_to_string(entry.path().join("ifindex")) {
            Ok(ifindex) => _ = out.insert(ifindex.trim().parse()?, name),
            Err(e) if matches!(e.raw_os_error(), Some(ENOENT | EINVAL)) => {}
            Err(e) => return Err(e).with_context(|| format!("read the index of {name}")),
        }
    }
    Ok(out)
}

/// Every address of the node itself, from the kernel's table of local routes.
fn node_addresses() -> Result<Vec<Ipv4Addr>> {
    let table = "/proc/net/fib_trie";
    let table = std::fs::read_to_string(table).with_context(|| format!("read {table}"))?;
    Ok(local_addresses(&table))
}

fn local_addresses(fib_trie: &str) -> Vec<Ipv4Addr> {
    let mut found = BTreeSet::new();
    let mut last: Option<Ipv4Addr> = None;
    for line in fib_trie.lines().map(str::trim) {
        if let Some(address) = line.strip_prefix("|-- ") {
            last = address.parse().ok();
        } else if line.starts_with("/32 host LOCAL") {
            found.extend(last);
        }
    }
    found.into_iter().collect()
}

/// One row per TAP.
pub async fn status(state: &DaemonState) -> Result<Vec<VmStatusRow>> {
    let machines = state.machines.read().await;
    state.bpf.lock().await.collect_status(&machines)
}

/// What is there already, or no longer there, is as good.
fn unless(errno: i32, done: Result<(), MapError>) -> Result<(), MapError> {
    match done {
        Err(MapError::SyscallError(e)) if e.io_error.raw_os_error() == Some(errno) => Ok(()),
        done => done,
    }
}

/// The id of an opened map. aya has no way that serves every kind; these are the ones an object may have.
fn id_of(map: &Map) -> Result<u32> {
    let (Map::Array(data)
    | Map::HashMap(data)
    | Map::LpmTrie(data)
    | Map::LruHashMap(data)
    | Map::PerCpuArray(data)
    | Map::PerCpuHashMap(data)
    | Map::PerCpuLruHashMap(data)
    | Map::ProgramArray(data)
    | Map::RingBuf(data)) = map
    else {
        bail!("a map of an unexpected kind");
    };
    Ok(data.info()?.id())
}

/// The maps opened and the programs in the kernel. Nothing that runs changes by this, so it needs no lock.
pub struct Loaded {
    ebpf: Ebpf,
    programs: BTreeMap<String, SchedClassifier>,
}

impl Loaded {
    /// The verifier takes seconds, so the programs stay pinned under a key of the object and of the maps
    /// they are bound to, and whoever finds them there takes them.
    pub fn new(ebpf_obj: &Path, pin_dir: &Path, virtax_pin_dir: &Path) -> Result<Self> {
        let bytes =
            std::fs::read(ebpf_obj).with_context(|| format!("read {}", ebpf_obj.display()))?;
        let mut loader = EbpfLoader::new();
        loader.default_map_pin_directory(pin_dir);
        // Read upstream's maps at upstream's pins; aya refuses one whose type or sizes differ.
        // One that is not there becomes an empty map of our own, never a new one among upstream's.
        for name in UPSTREAM {
            let path = virtax_pin_dir.join(name);
            if path.exists() {
                loader.map_pin_path(name, path);
            }
        }
        let mut ebpf = loader.load(&bytes)?;
        let mut maps = BTreeMap::new();
        // Constants (".rodata") are in no pin, but in the bytes.
        for (name, map) in ebpf.maps().filter(|(name, _)| !name.starts_with('.')) {
            maps.insert(name, id_of(map).with_context(|| name.to_string())?);
        }
        let mut key = DefaultHasher::new();
        (&bytes, maps).hash(&mut key);
        let all = pin_dir.join("programs");
        let dir = all.join(format!("{:016x}", key.finish()));
        std::fs::create_dir_all(&dir)?;
        let mut programs = BTreeMap::new();
        for (name, program) in ebpf.programs_mut() {
            let pin = dir.join(name);
            let there = match SchedClassifier::from_pin(&pin) {
                Ok(there) => there,
                Err(_) => {
                    let _ = std::fs::remove_file(&pin);
                    let program: &mut SchedClassifier = program.try_into()?;
                    program.load().with_context(|| format!("load {name}"))?;
                    failpoint::pass();
                    program.pin(&pin).with_context(|| format!("pin {name}"))?;
                    SchedClassifier::from_pin(&pin)?
                }
            };
            programs.insert(name.to_string(), there);
        }
        // Those of another object or of other maps. What is attached stays without its pin.
        for entry in std::fs::read_dir(&all)? {
            let path = entry?.path();
            if path != dir {
                std::fs::remove_dir_all(path)?;
            }
        }
        Ok(Self { ebpf, programs })
    }
}

pub struct SentryBpf {
    pub ebpf: Ebpf,
    /// By name; those in `ebpf` itself are not used.
    pub programs: BTreeMap<String, SchedClassifier>,
    pub ebpf_obj: PathBuf,
    pub pin_dir: PathBuf,
    pub virtax_pin_dir: PathBuf,
    pub cpus: usize,
    pub gateway_ip: Ipv4Addr,
    pub sentry_gw_ip: Option<Ipv4Addr>,
    pub hash_key: SipHashKey,
    skb: v2::SkbAt,
    /// TAPs by index and name whose two links are there and run the programs loaded now.
    pub attached: BTreeMap<u32, String>,
    /// TAPs that could not be attached, and why.
    pub refused: BTreeMap<u32, String>,
    /// TAPs on which another program got ahead of sentry_ingress, also those that were repaired.
    pub overtaken: BTreeMap<u32, Overtaken>,
    /// Why the exit gate is not in place.
    pub no_gate: Option<String>,
}

impl SentryBpf {
    /// Loads the programs and writes what they need before the first one is attached.
    pub fn load(
        ebpf_obj: &Path,
        pin_dir: &Path,
        virtax_pin_dir: &Path,
        sentry_gw_ip: Option<Ipv4Addr>,
    ) -> Result<Self> {
        std::fs::create_dir_all(pin_dir.join("ingress"))?;
        std::fs::create_dir_all(pin_dir.join("egress"))?;
        let Loaded { ebpf, programs } = Loaded::new(ebpf_obj, pin_dir, virtax_pin_dir)?;
        let mut bpf = Self {
            ebpf,
            programs,
            ebpf_obj: ebpf_obj.into(),
            pin_dir: pin_dir.into(),
            virtax_pin_dir: virtax_pin_dir.into(),
            cpus: nr_cpus().map_err(|(_, e)| e)?.get() as usize,
            gateway_ip: Ipv4Addr::UNSPECIFIED,
            sentry_gw_ip,
            hash_key: SipHashKey::default(),
            skb: btf::skb_offsets().unwrap_or_else(|e| {
                warn!(error = %format!("{e:#}"), "no offsets of sk_buff: every IPv4 frame of an enforced machine is dropped");
                v2::SkbAt::default()
            }),
            attached: BTreeMap::new(),
            refused: BTreeMap::new(),
            overtaken: BTreeMap::new(),
            no_gate: None,
        };
        bpf.set_hash_key()?;
        bpf.keep_node()?;
        bpf.set_jump()?;
        Ok(bpf)
    }

    /// Takes the key that is pinned, so that the grants stay good, or makes one.
    fn set_hash_key(&mut self) -> Result<()> {
        let mut keys: Array<_, SipHashKey> = self.array(maps::HASH_KEY)?;
        let mut key = keys.get(&0, 0)?;
        if key == SipHashKey::default() {
            let mut raw = [0u8; 16];
            random(&mut raw)?;
            let [a, b] = [&raw[..8], &raw[8..]].map(|half| half.try_into().map(u64::from_le_bytes));
            key = SipHashKey { k0: a? | 1, k1: b? };
            keys.set(0, &key, 0)?;
        }
        self.hash_key = key;
        Ok(())
    }

    /// Fills SENTRY_NODE. Mark, mode and gate stay as they are pinned.
    pub fn keep_node(&mut self) -> Result<()> {
        let virtax = read_virtax_config(&self.virtax_pin_dir)?;
        let nodes: Array<_, NodeCfg> = self.array(v2::maps::NODE)?;
        let before = nodes.get(&0, 0)?;
        let mut node = before;
        if node.mark_value == 0 || node.mark_mask != MARK_MASK {
            let mut raw = [0u8; 2];
            random(&mut raw)?;
            node.mark_value = u32::from(u16::from_ne_bytes(raw).max(1)) << 16;
            node.mark_mask = MARK_MASK;
        }
        let gateway = Ipv4Addr::from(virtax.gateway);
        node.gateway_ip = gateway.into();
        node.mask = u32::from_be_bytes(virtax.mask);
        node.skb = self.skb;
        let pinned = (node.sentry_gw_ip != 0).then(|| Ipv4Addr::from(node.sentry_gw_ip));
        let sentry_gw_ip = self.sentry_gw_ip.or(pinned);
        node.sentry_gw_ip = sentry_gw_ip.map_or(0, u32::from);
        if node != before {
            failpoint::pass();
            self.array(v2::maps::NODE)?.set(0, &node, 0)?;
        }
        (self.gateway_ip, self.sentry_gw_ip) = (gateway, sentry_gw_ip);
        Ok(())
    }

    pub fn node(&self) -> Result<NodeCfg> {
        let map = self
            .ebpf
            .map(v2::maps::NODE)
            .context("SENTRY_NODE missing")?;
        Ok(Array::<_, NodeCfg>::try_from(map)?.get(&0, 0)?)
    }

    /// Puts the second half of the datapath behind its tail call.
    fn set_jump(&mut self) -> Result<()> {
        let Some(program) = self.programs.get(v2::jump::HELLO_PROGRAM) else {
            warn!("the object has no {}", v2::jump::HELLO_PROGRAM);
            return Ok(());
        };
        let fd = program.fd()?.try_clone()?;
        let map = self
            .ebpf
            .map_mut(v2::maps::JUMP)
            .context("SENTRY_JUMP missing")?;
        failpoint::pass();
        ProgramArray::try_from(map)?.set(v2::jump::HELLO, &fd, 0)?;
        Ok(())
    }

    /// Puts what was loaded in the place of what runs. The links follow with the next look. If it fails,
    /// everything stays as it was.
    pub fn swap(&mut self, mut new: Loaded) -> Result<()> {
        let mut exchange = |bpf: &mut Self| {
            std::mem::swap(&mut bpf.ebpf, &mut new.ebpf);
            std::mem::swap(&mut bpf.programs, &mut new.programs);
        };
        exchange(self);
        let done = self.keep_node().and_then(|()| self.set_jump());
        match done {
            Ok(()) => self.attached.clear(),
            Err(_) => exchange(self),
        }
        done
    }

    /// Whether the worker made one of its maps anew: the programs go on reading the old one then.
    pub fn upstream_moved(&self) -> Result<bool> {
        for name in UPSTREAM {
            let pin = self.virtax_pin_dir.join(name);
            if let Some(ours) = self.ebpf.map(name)
                && pin.exists()
                && MapInfo::from_pin(&pin)?.id() != id_of(ours)?
            {
                info!(map = name, "upstream made its map anew");
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn array<V: Pod>(&mut self, name: &str) -> Result<Array<&mut MapData, V>> {
        let map = self.ebpf.map_mut(name);
        Ok(Array::try_from(
            map.with_context(|| format!("{name} missing"))?,
        )?)
    }

    fn hash<K: Pod, V: Pod>(&mut self, name: &str) -> Result<HashMap<&mut MapData, K, V>> {
        let map = self.ebpf.map_mut(name);
        Ok(HashMap::try_from(
            map.with_context(|| format!("{name} missing"))?,
        )?)
    }

    fn read<K: Pod, V: Pod>(&self, name: &str) -> Result<Vec<(K, V)>> {
        let map = self
            .ebpf
            .map(name)
            .with_context(|| format!("{name} missing"))?;
        let map: HashMap<_, K, V> = HashMap::try_from(map)?;
        Ok(map.iter().collect::<Result<_, _>>()?)
    }

    /// What the pinned maps hold.
    pub fn kernel(&self) -> Result<Kernel> {
        let by_vid = |(key, val): (GrantKey, GrantVal)| ((key.vid, key.dst_ip), val);
        let port = |(key, _): (PortKey, u8)| (key.vid, key.port, key.proto);
        let rate = |(vid, rate): (u32, Rate)| (vid, (rate.bytes_per_sec, rate.burst));
        let spent = |(vid, spent): (u32, Spent)| (vid, spent.reset);
        let counters = self.ebpf.map(v2::maps::COUNTERS);
        let counters: PerCpuHashMap<_, u32, Counters> =
            PerCpuHashMap::try_from(counters.context("SENTRY_COUNTERS missing")?)?;
        Ok(Kernel {
            taps: self.read(v2::maps::TAPS)?.into_iter().collect(),
            grants: self
                .read(v2::maps::GRANTS)?
                .into_iter()
                .map(by_vid)
                .collect(),
            ports: self.read(v2::maps::PORTS)?.into_iter().map(port).collect(),
            budget: self.read(v2::maps::BUDGET)?.into_iter().collect(),
            rate: self.read(v2::maps::RATE)?.into_iter().map(rate).collect(),
            spent: self.read(v2::maps::SPENT)?.into_iter().map(spent).collect(),
            counters: counters.keys().collect::<Result<_, _>>()?,
        })
    }

    /// The entry of the TAP of `vid`, read from the kernel.
    pub fn kernel_tap(&self, vid: u32) -> Result<Option<TapMeta>> {
        let taps = self.read::<u32, TapMeta>(v2::maps::TAPS)?;
        Ok(taps
            .into_iter()
            .map(|(_, meta)| meta)
            .find(|meta| meta.vid == vid))
    }

    pub fn write(&mut self, write: &MapWrite) -> Result<()> {
        use v2::maps::*;
        failpoint::pass();
        match write {
            MapWrite::NewSpent(vid, spent) => {
                unless(EEXIST, self.hash(SPENT)?.insert(vid, spent, IF_NEW))?;
            }
            MapWrite::ResetSpent(vid, spent) => self.hash(SPENT)?.insert(vid, spent, 0)?,
            MapWrite::Rate(vid, (bytes_per_sec, burst)) => {
                let rate = Rate {
                    bytes_per_sec: *bytes_per_sec,
                    burst: *burst,
                    tokens: *burst,
                    last_ns: monotonic_ns(),
                };
                self.hash(RATE)?.insert(vid, &rate, 0)?;
            }
            MapWrite::NewCounters(vid) => {
                unless(EEXIST, self.hash(FLOWS_MADE)?.insert(vid, &0u64, IF_NEW))?;
                unless(EEXIST, self.hash(FLOWS_GONE)?.insert(vid, &0u64, IF_NEW))?;
                self.new_counters(*vid)?;
            }
            MapWrite::Budget(vid, budget) => {
                self.hash(BUDGET)?.insert(vid, budget, 0)?;
                // After the limit: a frame that still met the old one would trip it again. A kill in
                // between is made good at the next start.
                failpoint::pass();
                self.untrip(*vid, budget)?;
            }
            MapWrite::DropGrant(key) => {
                unless(ENOENT, self.hash::<_, GrantVal>(GRANTS)?.remove(key))?;
            }
            MapWrite::Grant(key, val) => self.hash(GRANTS)?.insert(key, val, 0)?,
            MapWrite::DropPort(key) => unless(ENOENT, self.hash::<_, u8>(PORTS)?.remove(key))?,
            MapWrite::Port(key) => self.hash(PORTS)?.insert(key, &1u8, 0)?,
            MapWrite::Tap(ifindex, meta) => self.hash(TAPS)?.insert(ifindex, meta, 0)?,
            MapWrite::DropTap(ifindex) => {
                unless(ENOENT, self.hash::<_, TapMeta>(TAPS)?.remove(ifindex))?;
            }
            MapWrite::Forget(vid) => {
                unless(ENOENT, self.hash::<_, Rate>(RATE)?.remove(vid))?;
                unless(ENOENT, self.hash::<_, Budget>(BUDGET)?.remove(vid))?;
                unless(ENOENT, self.hash::<_, u64>(FLOWS_MADE)?.remove(vid))?;
                unless(ENOENT, self.hash::<_, u64>(FLOWS_GONE)?.remove(vid))?;
                unless(ENOENT, self.counters()?.remove(vid))?;
            }
            MapWrite::ForgetSpent(vid) => {
                unless(ENOENT, self.hash::<_, Spent>(SPENT)?.remove(vid))?;
            }
        }
        Ok(())
    }

    /// Takes `tripped` back when nothing is past `budget`. What the kernel counts within these few
    /// microseconds is lost, so it is done only then.
    pub fn untrip(&mut self, vid: u32, budget: &Budget) -> Result<bool> {
        let mut all = self.hash::<u32, Spent>(v2::maps::SPENT)?;
        match all.get(&vid, 0) {
            Ok(mut spent) if spent.tripped != 0 && !passed(budget, &spent) => {
                spent.tripped = 0;
                all.insert(&vid, &spent, 0)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn counters(&mut self) -> Result<PerCpuHashMap<&mut MapData, u32, Counters>> {
        let map = self.ebpf.map_mut(v2::maps::COUNTERS);
        Ok(PerCpuHashMap::try_from(
            map.context("SENTRY_COUNTERS missing")?,
        )?)
    }

    /// The map is not preallocated: the kernel can be short of per-CPU memory for a moment.
    fn new_counters(&mut self, vid: u32) -> Result<()> {
        let cpus = self.cpus;
        let mut map = self.counters()?;
        for _ in 0..20 {
            let zeros = PerCpuValues::try_from(vec![NO_COUNTERS; cpus])?;
            match unless(EEXIST, map.insert(&vid, zeros, IF_NEW)) {
                Err(MapError::SyscallError(e)) if e.io_error.raw_os_error() == Some(ENOMEM) => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                done => return Ok(done?),
            }
        }
        bail!("no memory for the counters of vid {vid}")
    }

    /// What the machines of `root` have spent, from the kernel.
    pub fn spent(&self, root: u32) -> Result<Spent> {
        let map = self.ebpf.map(v2::maps::SPENT);
        let map: HashMap<_, u32, Spent> = HashMap::try_from(map.context("SENTRY_SPENT missing")?)?;
        Ok(map.get(&root, 0)?)
    }

    /// The same for several; one that has no entry yet is left out.
    pub fn spent_of(&self, roots: &[u32]) -> BTreeMap<u32, Spent> {
        let mut out = BTreeMap::new();
        for &root in roots {
            match self.spent(root) {
                Ok(spent) => _ = out.insert(root, spent),
                Err(e) if matches!(e.downcast_ref(), Some(MapError::KeyNotFound)) => {}
                Err(e) => {
                    warn!(root, error = %format!("{e:#}"), "cannot read what it has spent");
                }
            }
        }
        out
    }

    /// What virtax's own program lets out from this address: "everything", "rules" or "nothing".
    pub fn egress(&self, ip: Ipv4Addr) -> Result<&'static str> {
        // `Egress { verdict: u8, .. }`, 516 bytes. virtax writes it a moment after the TAP's entry.
        let map = open::<[u8; 4], [u8; 516]>(&self.virtax_pin_dir, "VIRTAX_EGRESS")?;
        match map.get(&ip.octets(), 0) {
            Ok([1, ..]) => Ok("everything"),
            Ok([3, ..]) => Ok("rules"),
            Ok(_) => Ok("nothing"),
            Err(e) => Err(e).context("its egress cannot be read"),
        }
    }

    /// Whether questions about outside names may leave the node. virtax itself answers none for a net that
    /// lets nothing out; sentry-gw gets the question instead and has to do the same.
    pub fn outside(&self, root: u32, ip: Ipv4Addr) -> Result<Outside> {
        let observing = self.node()?.mode == node_mode::OBSERVE;
        let budget = || -> Result<Budget> {
            let map = self.ebpf.map(v2::maps::BUDGET);
            let map = HashMap::<_, u32, Budget>::try_from(map.context("SENTRY_BUDGET missing")?)?;
            Ok(map.get(&root, 0)?)
        };
        let shut = match self.egress(ip)? {
            "nothing" => Some("its egress is nothing"),
            _ if observing => None,
            _ => {
                let limits = budget().context("its budget cannot be read")?;
                passed(&limits, &self.spent(root)?).then_some("its budget is spent")
            }
        };
        Ok(Outside { shut, observing })
    }

    /// What was, or while only watching would be, dropped for no machine in particular: frames of unknown
    /// TAPs and those that no program on a TAP has stamped.
    pub fn node_drops(&self) -> Result<VmStatusRow> {
        let counters = self.ebpf.map(v2::maps::COUNTERS);
        let counters: PerCpuHashMap<_, u32, Counters> =
            PerCpuHashMap::try_from(counters.context("SENTRY_COUNTERS missing")?)?;
        let mut row = VmStatusRow::default();
        if let Ok(values) = counters.get(&0, 0) {
            count(&mut row, &values);
        }
        Ok(row)
    }

    /// The addresses of the cluster itself.
    pub fn own(&self) -> Result<Ours> {
        let node = self.node()?;
        let services: Vec<Ipv4Addr> = {
            let map = open::<[u8; 4], u8>(&self.virtax_pin_dir, v2::maps::VIRTAX_SERVICES)?;
            map.keys()
                .map(|key| Ok(key?.into()))
                .collect::<Result<_>>()?
        };
        let mut addresses = node_addresses()?;
        let virtax = read_virtax_config(&self.virtax_pin_dir)?;
        addresses.extend([virtax.this, virtax.underlay].map(Ipv4Addr::from));
        let first = Ipv4Addr::from(node.gateway_ip & node.mask);
        Ok(Ours {
            gateway: node.gateway_ip.into(),
            machines: Cidr::new(first, node.mask.leading_ones() as u8),
            services,
            node: addresses,
        })
    }

    pub fn collect_status(&self, machines: &Machines) -> Result<Vec<VmStatusRow>> {
        // Report what the kernel has, not what sentryd remembers.
        let taps: BTreeMap<u32, TapMeta> = self.read(v2::maps::TAPS)?.into_iter().collect();
        let budgets: BTreeMap<u32, Budget> = self.read(v2::maps::BUDGET)?.into_iter().collect();
        let counters = self.ebpf.map(v2::maps::COUNTERS);
        let counters: PerCpuHashMap<_, u32, Counters> =
            PerCpuHashMap::try_from(counters.context("SENTRY_COUNTERS missing")?)?;
        let mut rows = Vec::new();
        for (&ifindex, tap) in &machines.live {
            let meta = taps.get(&ifindex).copied().unwrap_or_default();
            let wanted = machines.wanted(ifindex);
            let vid = wanted.map_or(meta.vid, |wanted| wanted.vid);
            let net = machines.kept.nets.get(&vid);
            let owner = net.map(|net| net.owner.clone());
            let (ingress_chain, egress_chain) = query_chains(ifindex);
            let runs = |chain: &[String], name| chain.iter().any(|p| p.starts_with(name));
            let guarded =
                runs(&ingress_chain, "sentry_ingress") && runs(&egress_chain, "sentry_egress");
            let head = machines.kept.nets.get(&meta.root);
            let head =
                head.filter(|head| net.is_some_and(|net| net.owner.machine != head.owner.machine));
            let mut row = VmStatusRow {
                ifindex,
                vm_ip: tap.ip.to_string(),
                head: head.map(|head| head.owner.machine.clone()),
                head_gone: head.is_some_and(|head| {
                    let of = &head.owner.machine;
                    let mut nets = machines.kept.nets.values();
                    !nets.any(|net| net.owner.machine == *of && !net.gone)
                }),
                sharers: machines.sharers(meta.root),
                why: net.and_then(|net| machines.shut(net)),
                machine_id: owner.as_ref().map(|owner| owner.machine.clone()),
                // The CLI compares these two pairs.
                policy_id: (meta.state == tap_state::ENFORCE).into(),
                flags: meta.flags,
                applied_policy_id: wanted.map(|w| (w.state == tap_state::ENFORCE).into()),
                applied_flags: wanted.map(|w| w.flags),
                ingress_chain,
                egress_chain,
                net: owner.map(|owner| owner.net),
                vid,
                epoch: meta.epoch,
                root: meta.root,
                state: if guarded {
                    state_name(meta.state)
                } else {
                    "unprotected"
                }
                .into(),
                policy: net.and_then(|net| {
                    let gone = match machines.policy_gone(net) {
                        true => " (no longer in policies.toml)",
                        false => "",
                    };
                    Some(format!("{}{gone}", net.policy()?))
                }),
                ..VmStatusRow::default()
            };
            // Under 0 is what the programs dropped without knowing the machine.
            if vid != 0
                && let Ok(values) = counters.get(&vid, 0)
            {
                count(&mut row, &values);
            }
            if let (Some(budget), Ok(spent)) = (budgets.get(&meta.root), self.spent(meta.root))
                && *budget != Budget::default()
            {
                row.budget = Some(BudgetRow {
                    limit_tx: budget.limit_tx,
                    limit_rx: budget.limit_rx,
                    spent_tx: spent.tx,
                    spent_rx: spent.rx,
                    action: action_name(budget.action).into(),
                    tripped: spent.tripped != 0 && passed(budget, &spent),
                });
            }
            rows.push(row);
        }
        for (ifindex, (_, ip)) in read_scoped_taps(&self.virtax_pin_dir)? {
            rows.push(VmStatusRow {
                ifindex,
                vm_ip: ip.to_string(),
                net: Some(ROUTED.into()),
                state: "unprotected".into(),
                ..VmStatusRow::default()
            });
        }
        Ok(rows)
    }
}

const NO_COUNTERS: Counters = {
    const NONE: Traffic = Traffic {
        skb_bytes: 0,
        wire_bytes: 0,
        segs: 0,
    };
    Counters {
        tx: NONE,
        rx: NONE,
        drops: [0; v2::REASONS],
        events_lost: 0,
        dns_redirects: 0,
        hellos_passed: 0,
        observed: [0; v2::REASONS],
    }
};

/// As the kernel compares. `Spent::tripped` alone can be wrong: a program that read the old limit just
/// before it was raised, or a limit whose memory went to another tree, marks one that is within its own.
pub fn passed(budget: &Budget, spent: &Spent) -> bool {
    (budget.limit_tx != 0 && spent.tx > budget.limit_tx)
        || (budget.limit_rx != 0 && spent.rx > budget.limit_rx)
}

/// Whether the reason ends a hello which was read; the others of the gate are single segments.
fn ends_a_hello(code: u8) -> bool {
    use drop_reason::*;
    matches!(
        code,
        SNI_NOT_ALLOWED
            | SNI_MALFORMED
            | HELLO_TOO_BIG
            | HELLO_EARLY_DATA..=NO_SNI
            | HELLO_TWO_NAMES..=HELLO_THIRD
    )
}

fn count(row: &mut VmStatusRow, cpus: &[Counters]) {
    use drop_reason::*;
    for c in cpus {
        row.tx_packets += c.tx.segs;
        row.tx_bytes += c.tx.skb_bytes;
        row.tx_wire_bytes += c.tx.wire_bytes;
        row.rx_packets += c.rx.segs;
        row.rx_bytes += c.rx.skb_bytes;
        row.rx_wire_bytes += c.rx.wire_bytes;
        row.dns_redirects += c.dns_redirects;
        row.sni_allowed += c.hellos_passed;
        row.events_lost += c.events_lost;
        let name = |code: u8| NAMES.get(usize::from(code)).copied().unwrap_or("unknown");
        for (code, n) in (0u8..).zip(c.observed).filter(|(_, n)| *n != 0) {
            *row.would_drop.entry(name(code).into()).or_default() += n;
            row.sni_checked += if ends_a_hello(code) { n } else { 0 };
        }
        for (code, n) in (0u8..).zip(c.drops).filter(|(_, n)| *n != 0) {
            *row.drops.entry(name(code).into()).or_default() += n;
            row.sni_checked += if ends_a_hello(code) { n } else { 0 };
            *match code {
                TX_BYTE_QUOTA | RX_BYTE_QUOTA | RATE_LIMIT | BUDGET => &mut row.drops_quota,
                DIRECT_DNS_BYPASS | DNS_RATE => &mut row.drops_dns,
                SNI_NOT_ALLOWED..=SNI_MALFORMED
                | HELLO_TOO_BIG..=NO_SNI
                | HELLO_MULTIPATH..=HELLO_BUSY => &mut row.drops_sni,
                _ => &mut row.drops_policy,
            } += n;
        }
    }
    row.sni_checked += row.sni_allowed;
}

fn random(into: &mut [u8]) -> Result<()> {
    let mut file = std::fs::File::open("/dev/urandom").context("open /dev/urandom")?;
    file.read_exact(into).context("read /dev/urandom")
}

/// Removes the pins of the version before this one: its links first, then its maps.
pub fn remove_old_pins(dir: &Path) -> Result<()> {
    ensure!(
        dir.file_name() == Some(OsStr::new("virtax-sentry")),
        "not the old directory"
    );
    crate::links::detach_all(dir)?;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    std::fs::remove_dir(dir)?;
    Ok(())
}

/// Addresses of the machines that the version before this one had armed.
pub fn armed_before(dir: &Path) -> Result<Vec<Ipv4Addr>> {
    if !dir.join(maps::TAPS).try_exists()? {
        return Ok(vec![]);
    }
    let map = open::<u32, sentry_common::TapMeta>(dir, maps::TAPS)?;
    let all: Vec<_> = map.iter().collect::<Result<_, _>>()?;
    let armed = all.into_iter().filter(|(_, meta)| meta.flags != 0);
    Ok(armed.map(|(_, meta)| meta.vm_ip.into()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_address_of_the_node_is_found_once() {
        let table = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.1.0.0/22 2 0 2
        |-- 10.1.0.0
           /22 link UNICAST
        |-- 10.1.1.233
           /32 host LOCAL
        |-- 10.1.3.255
           /32 link BROADCAST
Local:
        |-- 10.1.1.233
           /32 host LOCAL
        |-- 127.0.0.1
           /32 host LOCAL
";
        let found = local_addresses(table);
        assert_eq!(found, [[10, 1, 1, 233], [127, 0, 0, 1]].map(Ipv4Addr::from));
        println!("{:?}", node_addresses().unwrap());
    }

    /// Without descriptors left no index can be read; that must not look like "no TAPs".
    #[test]
    fn a_tap_that_cannot_be_read_is_not_taken_for_gone() {
        let dir = crate::store::tests::dir("taps");
        for (name, index) in [("virtax-x1", "7\n"), ("virtax-x2", "8\n"), ("eth0", "2\n")] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("ifindex"), index).unwrap();
        }
        // Gone since the directory was read.
        std::fs::create_dir(dir.join("virtax-x3")).unwrap();
        // Going: sysfs says EINVAL, as it does for the speed of `lo`.
        std::fs::create_dir(dir.join("virtax-x4")).unwrap();
        let going = dir.join("virtax-x4/ifindex");
        std::os::unix::fs::symlink("/sys/class/net/lo/speed", going).unwrap();
        let want = [(7, "virtax-x1".to_string()), (8, "virtax-x2".to_string())];
        assert_eq!(taps_in(&dir).unwrap(), want.into());
        std::fs::create_dir(dir.join("virtax-x3/ifindex")).unwrap();
        assert!(taps_in(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_row_sums_every_cpu_and_names_every_drop() {
        let mut one = NO_COUNTERS;
        one.tx.segs = 2;
        one.drops[usize::from(drop_reason::NO_SNI)] = 3;
        one.drops[usize::from(drop_reason::SPOOFED)] = 1;
        one.drops[60] = 1;
        one.drops[usize::from(drop_reason::HELLO_BUSY)] = 5;
        one.drops[usize::from(drop_reason::DNS_RATE)] = 4;
        one.observed[usize::from(drop_reason::NO_SNI)] = 5;
        one.hellos_passed = 2;
        let mut row = VmStatusRow::default();
        count(&mut row, &[one, one]);
        assert_eq!((row.tx_packets, row.drops_policy), (4, 4));
        assert_eq!((row.drops_sni, row.drops_dns), (16, 8));
        // Two passed, three dropped, five would have been: on each CPU.
        assert_eq!(row.sni_checked, 20);
        assert_eq!(row.drops["no_sni"], 6);
        assert_eq!(row.drops["unknown"], 2);
        assert_eq!(row.would_drop, [("no_sni".to_string(), 10)].into());
    }
}
