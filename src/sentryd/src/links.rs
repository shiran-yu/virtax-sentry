//! tcx links: attach, replace, pin, detach, and the program chain of a device.

use std::collections::BTreeSet;
use std::ffi::{CStr, c_char};
use std::os::fd::AsRawFd;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail, ensure};
use aya::maps::{Array, HashMap, Map, MapData, MapInfo, PerCpuHashMap, PerCpuValues};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::tc::SchedClassifierLink;
use aya::programs::{LinkOrder, ProgramError, SchedClassifier, TcAttach, TcAttachType};
use sentry_common::v2::{self, NodeCfg};
use tracing::{info, warn};

use crate::maps_io::SentryBpf;

const EEXIST: i32 = 17;
const ENODEV: i32 = 19;
const ENOLINK: i32 = 67;

/// Upstream's names.
const DEVICE: &str = "virtax-net0";
const TUNNEL: &str = "virtax-net-tun";
/// How the TAP of a machine begins.
const TAP: &str = "virtax-x";
/// On a single node the ingress node has a namespace of its own, behind this pair.
const INGRESS_NETNS: &str = "/run/netns/vx-ingress";
const INGRESS_HOST_END: &str = "vx-ing";
const INGRESS_CARD: &str = "vx-ing0";

/// Pins of the exit gate. An index names a device only within its namespace, hence two for "in".
const GATE_IN: &str = "gate-in";
const GATE_INGRESS: &str = "gate-ingress";
const GATE_OUT: &str = "gate-out";
const GATE_CARD: &str = "gate-card";
const GATE_TUNNEL: &str = "gate-tunnel";

pub fn query_chains(ifindex: u32) -> (Vec<String>, Vec<String>) {
    let ingress = SchedClassifier::query_tcx(ifindex, TcAttachType::Ingress)
        .map(|(_, progs)| {
            progs
                .iter()
                .map(|p| format!("{}#{}", p.name_as_str().unwrap_or("?"), p.id()))
                .collect()
        })
        .unwrap_or_default();
    let egress = SchedClassifier::query_tcx(ifindex, TcAttachType::Egress)
        .map(|(_, progs)| {
            progs
                .iter()
                .map(|p| format!("{}#{}", p.name_as_str().unwrap_or("?"), p.id()))
                .collect()
        })
        .unwrap_or_default();
    (ingress, egress)
}

/// Stop sentryd first: its sweep attaches the gate again.
pub fn detach_all(pin_dir: &Path) -> Result<()> {
    // The gate goes first: without the programs on the TAPs it would drop everything.
    let gate = [GATE_IN, GATE_INGRESS, GATE_OUT, GATE_CARD, GATE_TUNNEL];
    for sub in gate.into_iter().chain(["egress", "ingress"]) {
        let dir = pin_dir.join(sub);
        if dir.exists() {
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                if let Ok(link) = PinnedLink::from_pin(&path) {
                    let _ = link.unpin();
                }
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    Ok(())
}

impl SentryBpf {
    /// Unpins both links of a TAP that is gone.
    pub fn detach_one(&self, idx: u32) {
        for sub in ["ingress", "egress"] {
            let pin = self.pin_dir.join(sub).join(format!("if_{idx}"));
            if pin.exists() {
                if let Ok(link) = PinnedLink::from_pin(&pin) {
                    let _ = link.unpin();
                }
                let _ = std::fs::remove_file(&pin);
            }
        }
    }

    /// Attaches and repairs the exit gate. Runs before the first TAP is served and in every sweep.
    /// One part that fails does not keep the others from being repaired.
    pub fn reconcile_gate(&mut self) -> Result<()> {
        use TcAttachType::{Egress, Ingress};
        self.gate_can_judge()?;
        let devices = devices()?;
        let index_of = |name| index_of(&devices, name);
        let (net, tunnel) = (index_of(DEVICE), index_of(TUNNEL));
        // The checks behind the tunnel's stamp and the list of devices come after these two.
        let parts = [
            self.know_devices(&devices),
            tunnel.and_then(|it| self.hold(GATE_TUNNEL, Ingress, "sentry_gate_tun", &[it])),
            net.and_then(|it| self.hold(GATE_IN, Ingress, "sentry_gate_in", &[it])),
            self.hold_ingress_netns(index_of(INGRESS_HOST_END).is_ok()),
            index_of(TUNNEL).and_then(|it| self.hold(GATE_OUT, Egress, "sentry_gate_out", &[it])),
            self.answers_leave_here().and_then(|here| {
                let cards = if here { cards(&devices) } else { vec![] };
                self.hold(GATE_CARD, Egress, "sentry_gate_nic", &cards)
            }),
            self.reads_upstreams_taps(),
        ];
        all(parts)
    }

    /// Tells the programs which devices are no TAPs, so that they need not trust upstream's map alone.
    fn know_devices(&mut self, devices: &[(u32, String)]) -> Result<()> {
        let mut wanted: BTreeSet<u32> = not_taps(devices).collect();
        // Machines of connected nets are not guarded; their addresses may be like ours.
        let pin = self.virtax_pin_dir.join("VIRTAX_STAPS");
        if pin.exists() {
            let scoped: HashMap<_, u32, [u8; 8]> =
                HashMap::try_from(Map::HashMap(MapData::from_pin(&pin)?))?;
            wanted.extend(scoped.keys().collect::<Result<Vec<_>, _>>()?);
        }
        let map = self.ebpf.map_mut("SENTRY_DEVICES");
        let mut map: HashMap<_, u32, u8> =
            HashMap::try_from(map.context("SENTRY_DEVICES missing")?)?;
        let known: BTreeSet<u32> = map.keys().collect::<Result<_, _>>()?;
        for gone in known.difference(&wanted) {
            map.remove(gone)?;
        }
        for new in wanted.difference(&known) {
            map.insert(new, &1, 0)?;
        }
        Ok(())
    }

    /// The operator's switches; `None` leaves one as it is. They are in the pinned map, so they
    /// hold without sentryd and after its restart.
    pub fn set_node(&mut self, observe: Option<bool>, gate: Option<bool>) -> Result<NodeCfg> {
        let map = self.ebpf.map_mut(v2::maps::NODE);
        let mut map: Array<_, NodeCfg> = Array::try_from(map.context("SENTRY_NODE missing")?)?;
        let mut node = map.get(&0, 0)?;
        if let Some(observe) = observe {
            node.mode = if observe {
                v2::node_mode::OBSERVE
            } else {
                v2::node_mode::ENFORCE
            };
        }
        if let Some(gate) = gate {
            node.gate_off = u32::from(!gate);
        }
        map.set(0, &node, 0)?;
        Ok(node)
    }

    /// Refuses to attach a gate that would drop everything.
    fn gate_can_judge(&mut self) -> Result<()> {
        let node = self.ebpf.map(v2::maps::NODE);
        let node: Array<_, NodeCfg> = Array::try_from(node.context("SENTRY_NODE missing")?)?;
        let node = node.get(&0, 0)?;
        ensure!(
            node.stamped(node.mark_value),
            "exit gate: SENTRY_NODE holds no mark yet, every frame would be dropped"
        );
        // The worker makes its maps before it fills them.
        ensure!(
            node.mask != 0 && node.gateway_ip != 0,
            "exit gate: SENTRY_NODE holds no range of the machines yet, every address would be one"
        );
        // vid 0 counts the frames of no known machine; without the entry a drop goes uncounted.
        let zero = v2::Counters {
            tx: v2::Traffic::default(),
            rx: v2::Traffic::default(),
            drops: [0; v2::REASONS],
            events_lost: 0,
            dns_redirects: 0,
            hellos_passed: 0,
            observed: [0; v2::REASONS],
        };
        let zeros = PerCpuValues::try_from(vec![zero; self.cpus])?;
        let map = self.ebpf.map_mut(v2::maps::COUNTERS);
        let mut map: PerCpuHashMap<_, u32, v2::Counters> =
            PerCpuHashMap::try_from(map.context("SENTRY_COUNTERS missing")?)?;
        if map.get(&0, 0).is_err() {
            map.insert(&0, zeros, 0)?;
        }
        Ok(())
    }

    /// Said, and no reason to stop: the gate goes by SENTRY_DEVICES then.
    fn reads_upstreams_taps(&self) -> Result<()> {
        let pin = self.virtax_pin_dir.join("VIRTAX_TAPS");
        let theirs = MapInfo::from_pin(&pin).with_context(|| format!("open {}", pin.display()))?;
        let Some(Map::HashMap(ours)) = self.ebpf.map("VIRTAX_TAPS") else {
            bail!("exit gate: VIRTAX_TAPS missing in the object");
        };
        ensure!(
            ours.info()?.id() == theirs.id(),
            "exit gate: the programs do not read upstream's VIRTAX_TAPS"
        );
        Ok(())
    }

    /// Upstream's `handed_across` puts a machine's frame straight into the ingress node's namespace.
    fn hold_ingress_netns(&mut self, wanted: bool) -> Result<()> {
        if !Path::new(INGRESS_NETNS).exists() {
            ensure!(
                !wanted,
                "exit gate: {INGRESS_HOST_END} is there, but not {INGRESS_NETNS}"
            );
            return self.hold(GATE_INGRESS, TcAttachType::Ingress, "sentry_gate_in", &[]);
        }
        in_netns(INGRESS_NETNS, || {
            let card = index_of(&devices()?, INGRESS_CARD)?;
            self.hold(
                GATE_INGRESS,
                TcAttachType::Ingress,
                "sentry_gate_in",
                &[card],
            )
        })
    }

    /// Whether the worker sends answers of published ports out by the card itself. Tells the programs
    /// from which addresses.
    fn answers_leave_here(&mut self) -> Result<bool> {
        let pin = self.virtax_pin_dir.join("VIRTAX_ANSWERED_FROM");
        if !pin.exists() {
            return Ok(false);
        }
        // upstream's `Blocks`: a count, 3 bytes of padding, 16 times an address and a mask.
        let theirs: Array<_, [u32; 33]> = Array::try_from(Map::Array(MapData::from_pin(&pin)?))?;
        let theirs = theirs.get(&0, 0)?;
        let count = usize::from(theirs[0].to_ne_bytes()[0]);
        let mut blocks = [[0u32; 2]; 16];
        for (at, block) in blocks.iter_mut().enumerate().take(count) {
            *block = [theirs[1 + 2 * at], theirs[2 + 2 * at]];
        }
        let map = self.ebpf.map_mut("SENTRY_ANSWERED");
        let mut map: Array<_, [[u32; 2]; 16]> =
            Array::try_from(map.context("SENTRY_ANSWERED missing")?)?;
        if map.get(&0, 0)? != blocks {
            map.set(0, &blocks, 0)?;
        }
        Ok(count != 0)
    }

    /// The place of the loaded `prog_name` in the chain of the device, 0 being the first to run. An
    /// index counts in the caller's namespace.
    pub fn place(
        &self,
        ifindex: u32,
        attach_type: TcAttachType,
        prog_name: &str,
    ) -> Result<Option<usize>> {
        let prog = self.programs.get(prog_name);
        let prog = prog.with_context(|| format!("{prog_name} missing"))?;
        let id = prog.info()?.id();
        let (_, chain) = SchedClassifier::query_tcx(ifindex, attach_type)?;
        Ok(chain.iter().position(|p| p.id() == id))
    }

    /// Has `prog_name` first on exactly these devices, pinned under `sub`.
    fn hold(
        &mut self,
        sub: &str,
        attach_type: TcAttachType,
        prog_name: &str,
        devices: &[u32],
    ) -> Result<()> {
        let dir = self.pin_dir.join(sub);
        std::fs::create_dir_all(&dir)?;
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if !devices
                .iter()
                .any(|idx| name.to_str() == Some(&format!("if_{idx}")))
            {
                // The pin is the last thing that holds the link.
                std::fs::remove_file(entry.path())?;
            }
        }
        all(devices.iter().map(|&ifindex| {
            match self.hold_one(ifindex, attach_type, prog_name, sub) {
                // Gone since the devices were listed.
                Err(e) if is_errno(&e, ENODEV) => Ok(()),
                done => done.with_context(|| format!("{prog_name} on device {ifindex} ({sub})")),
            }
        }))
    }

    fn hold_one(
        &mut self,
        ifindex: u32,
        attach_type: TcAttachType,
        prog_name: &str,
        sub: &str,
    ) -> Result<()> {
        match self.place(ifindex, attach_type, prog_name)? {
            Some(0) => return Ok(()),
            // One that ends the chain would keep the frame from the gate.
            Some(_) => {
                warn!(ifindex, program = prog_name, at = sub, "not first any more");
                return self.attach_anew(ifindex, attach_type, prog_name, sub);
            }
            None => {}
        }
        self.attach_one(ifindex, attach_type, prog_name, sub)?;
        info!(ifindex, program = prog_name, at = sub, "exit gate attached");
        Ok(())
    }

    /// Has `prog_name` first again. A link cannot move, and the kernel takes no program twice in one chain:
    /// so the old link goes first, and for some ms the program does not run there.
    pub fn attach_anew(
        &mut self,
        ifindex: u32,
        attach_type: TcAttachType,
        prog_name: &str,
        sub: &str,
    ) -> Result<()> {
        std::fs::remove_file(self.pin_dir.join(sub).join(format!("if_{ifindex}")))?;
        // The kernel lets go of the link some ms later, and until then has no room for another.
        for _ in 0..200 {
            match self.attach_one(ifindex, attach_type, prog_name, sub) {
                Err(e) if is_errno(&e, EEXIST) => {
                    std::thread::sleep(std::time::Duration::from_micros(500));
                }
                done => return done,
            }
        }
        bail!("the kernel holds on to the old link");
    }

    pub fn attach_one(
        &mut self,
        ifindex: u32,
        attach_type: TcAttachType,
        prog_name: &str,
        sub: &str,
    ) -> Result<()> {
        let pin = self.pin_dir.join(sub).join(format!("if_{ifindex}"));
        let prog = self.programs.get_mut(prog_name);
        let prog = prog.with_context(|| format!("{prog_name} missing"))?;
        if pin.exists() {
            // BPF_LINK_UPDATE swaps the program in place, so the chain never lacks sentry.
            let old: SchedClassifierLink = FdLink::from(PinnedLink::from_pin(&pin)?).try_into()?;
            match prog.attach_to_link(old) {
                Ok(link_id) => {
                    // The pin keeps the link attached after this fd closes.
                    drop(prog.take_link(link_id)?);
                    return Ok(());
                }
                // ENOLINK: the link's interface is gone, so nothing is attached any more.
                Err(ProgramError::SyscallError(e))
                    if e.io_error.raw_os_error() == Some(ENOLINK) =>
                {
                    std::fs::remove_file(&pin)?;
                }
                // Any other failure leaves the old program enforcing.
                Err(e) => return Err(e.into()),
            }
        }
        let link_id = prog.attach(
            ifindex,
            TcAttach::Tcx {
                attach_type,
                order: LinkOrder::first(),
            },
        )?;
        let owned = prog.take_link(link_id)?;
        let fd_link: FdLink = owned.try_into()?;
        fd_link.pin(&pin)?;
        Ok(())
    }
}

/// Does every part, then says what failed.
fn all(parts: impl IntoIterator<Item = Result<()>>) -> Result<()> {
    let failed: Vec<String> = parts
        .into_iter()
        .filter_map(|part| Some(format!("{:#}", part.err()?)))
        .collect();
    ensure!(failed.is_empty(), "{}", failed.join("; "));
    Ok(())
}

fn is_errno(error: &anyhow::Error, errno: i32) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.raw_os_error() == Some(errno))
    })
}

/// The devices of the caller's network namespace.
pub fn devices() -> Result<Vec<(u32, String)>> {
    // SAFETY: the list ends with an entry of index 0, its names are C strings, and it is freed once.
    unsafe {
        let list = if_nameindex();
        if list.is_null() {
            return Err(std::io::Error::last_os_error()).context("list the devices");
        }
        let mut out = Vec::new();
        let mut at = list;
        while (*at).index != 0 {
            let name = CStr::from_ptr((*at).name).to_string_lossy().into_owned();
            out.push(((*at).index, name));
            at = at.add(1);
        }
        if_freenameindex(list);
        Ok(out)
    }
}

fn index_of(devices: &[(u32, String)], name: &str) -> Result<u32> {
    let found = devices.iter().find(|(_, device)| device == name);
    Ok(found.with_context(|| format!("no device {name}"))?.0)
}

fn not_taps(devices: &[(u32, String)]) -> impl Iterator<Item = u32> {
    let others = devices.iter().filter(|(_, name)| !name.starts_with(TAP));
    others.map(|(index, _)| *index)
}

/// Every device an answer could leave by, without the loopback and what upstream made: upstream asks
/// the kernel's routes for each answer anew.
fn cards(devices: &[(u32, String)]) -> Vec<u32> {
    let upstreams = |name: &str| name == INGRESS_HOST_END || name.starts_with("virtax-");
    let cards = devices
        .iter()
        .filter(|(_, name)| name != "lo" && !upstreams(name));
    cards.map(|(index, _)| *index).collect()
}

/// Runs `f` on a thread of its own inside the network namespace at `path`.
fn in_netns<T: Send>(path: &str, f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    const CLONE_NEWNET: i32 = 0x4000_0000;
    let namespace = std::fs::File::open(path).with_context(|| format!("open {path}"))?;
    std::thread::scope(|scope| {
        let inside = scope.spawn(|| {
            // SAFETY: moves only this thread, which ends with the closure.
            if unsafe { setns(namespace.as_raw_fd(), CLONE_NEWNET) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("enter {path}"));
            }
            f()
        });
        inside
            .join()
            .map_err(|_| anyhow!("the thread in {path} panicked"))?
    })
}

#[repr(C)]
struct IfNameIndex {
    index: u32,
    name: *const c_char,
}

unsafe extern "C" {
    fn if_nameindex() -> *mut IfNameIndex;
    fn if_freenameindex(list: *mut IfNameIndex);
    fn setns(fd: i32, kind: i32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cards_are_all_devices_but_upstreams_own() {
        let names = [
            "lo",
            "ens3",
            "vx-ing",
            "virtax-net0",
            "virtax-net-tun",
            "virtax-xabc123",
            "bond0.42",
        ];
        let devices: Vec<_> = (1..).zip(names.map(String::from)).collect();
        assert_eq!(cards(&devices), [2, 7]);
        // The tunnel brings machines' frames too, and may be neither a card nor a TAP.
        assert_eq!(not_taps(&devices).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 7]);
        assert_eq!(index_of(&devices, "virtax-net0").unwrap(), 4);
        assert!(index_of(&devices, "virtax-net").is_err());
    }

    #[test]
    fn devices_of_this_namespace_hold_the_loopback() {
        assert!(devices().unwrap().contains(&(1, "lo".into())));
    }

    #[test]
    fn every_part_is_done_and_every_failure_said() {
        let mut done = 0;
        let parts = [Err("one"), Ok(()), Err("two")].map(|part| part.map_err(anyhow::Error::msg));
        let said = all(parts.into_iter().inspect(|_| done += 1));
        assert_eq!(
            (said.unwrap_err().to_string().as_str(), done),
            ("one; two", 3)
        );
        assert!(all([Ok(())]).is_ok());
    }
}
