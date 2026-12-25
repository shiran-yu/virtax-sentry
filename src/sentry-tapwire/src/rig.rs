//! A TAP and a wire in network namespaces of their own, with the real program on the TAP.
//!
//! guest frame -> write(tap) -> tcx: sentry_ingress -> clsact: counting stand-in, redirects -> tw-up ~ tw-out
//! server frame -> tw-out ~ tw-up -> clsact redirect -> tcx egress of the TAP: sentry_egress -> read(tap)
use crate::model::{SipHashKey, name_hash};
use anyhow::{Context, Result, bail, ensure};
use aya::maps::{MapData, ProgramArray, RingBuf};

use aya::programs::tc::TcAttach;
use aya::programs::{LinkOrder, SchedClassifier, TcAttachType};
use aya::util::nr_cpus;
use aya::{Ebpf, EbpfLoader};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const KEY: SipHashKey = SipHashKey {
    k0: 0x7461_7077_6972_6531,
    k1: 0x7461_7077_6972_6532,
};

/// Everything about the build under test that is not the packet path: programs, policy and map layout,
/// read from setup/*.json so that a new layout needs no new binary.
#[derive(Deserialize)]
pub struct Setup {
    ingress: String,
    egress: String,
    /// (program array, index, program)
    tail_calls: Vec<(String, u32, String)>,
    /// Which rules in userspace the kernel is compared with; only "v1" exists.
    pub userspace_rules: Option<String>,
    vm: Ipv4Addr,
    gateway: Ipv4Addr,
    sentry_gw: Ipv4Addr,
    grants: BTreeMap<Ipv4Addr, Vec<String>>,
    /// In this order; the entry that switches enforcement on comes last.
    writes: Vec<Entry>,
    /// Hash maps with per-flow state, emptied before every case.
    flush: Vec<String>,
    /// Where the filter keeps the second of the guest's last segment, as a u16, if it does.
    since: Option<Since>,
    /// Written before every case, after the flush.
    reset: Vec<Entry>,
    /// Without these two, losses are not checked against counters and no reasons are written.
    drops: Option<Drops>,
    events: Option<Events>,
}

#[derive(Deserialize)]
struct Since {
    map: String,
    at: usize,
}

/// One map entry. Fields are "7u32", "vm", "gateway", "sentry_gw", "ifindex", "hash_key", and per grant
/// "address", "hash" and "hash0".."hash3". "skb_at" is ABI v2's `SkbAt` of the running kernel. "..."
/// at the end stands for zeros; without it the length must fit, so that a changed layout is noticed.
#[derive(Deserialize)]
struct Entry {
    map: String,
    /// "address" or "name": repeat for each granted one
    each: Option<String>,
    key: Vec<String>,
    value: Vec<String>,
}

/// Where the program counts its drops: this byte range of the per-CPU value holds one u64 per reason.
#[derive(Deserialize)]
struct Drops {
    map: String,
    key: Vec<String>,
    from: usize,
    to: usize,
}

#[derive(Deserialize)]
struct Events {
    map: String,
    reason_at: usize,
}

impl Setup {
    fn bytes(
        &self,
        fields: &[String],
        index: u32,
        grant: Option<(Ipv4Addr, &[u64], u64)>,
    ) -> Result<Vec<u8>> {
        let mut out = vec![];
        for f in fields {
            let ip = |a: Ipv4Addr| u32::from(a).to_ne_bytes().to_vec();
            out.extend(match (f.as_str(), grant) {
                ("vm", _) => ip(self.vm),
                ("gateway", _) => ip(self.gateway),
                ("sentry_gw", _) => ip(self.sentry_gw),
                ("ifindex", _) => index.to_ne_bytes().to_vec(),
                ("hash_key", _) => [KEY.k0.to_ne_bytes(), KEY.k1.to_ne_bytes()].concat(),
                ("skb_at", _) => skb_at()?,
                ("address", Some((a, _, _))) => ip(a),
                ("hash", Some((_, _, h))) => h.to_ne_bytes().to_vec(),
                (h, Some((_, all, _))) if h.starts_with("hash") => all
                    .get(h[4..].parse::<usize>()?)
                    .unwrap_or(&0)
                    .to_ne_bytes()
                    .to_vec(),
                (n, _) => {
                    let (v, width) = n.split_once('u').with_context(|| format!("field {n}"))?;
                    v.parse::<u64>()?.to_le_bytes()[..width.parse::<usize>()? / 8].to_vec()
                }
            });
        }
        Ok(out)
    }

    fn write(&self, entries: &[Entry], pins: &Path, index: u32) -> Result<()> {
        for e in entries {
            let map = Raw::open(pins, &e.map)?;
            let (fields, fill) = match e.value.split_last() {
                Some((l, rest)) if l == "..." => (rest, true),
                _ => (&e.value[..], false),
            };
            let put = |g: Option<(Ipv4Addr, &[u64], u64)>| {
                let (key, value) = (self.bytes(&e.key, index, g)?, self.bytes(fields, index, g)?);
                map.put(&key, value, fill).with_context(|| e.map.clone())
            };
            if e.each.is_none() {
                put(None)?;
                continue;
            }
            for (ip, names) in &self.grants {
                let all: Vec<u64> = names.iter().map(|n| name_hash(KEY, n)).collect();
                for h in &all {
                    put(Some((*ip, &all, *h)))?;
                }
            }
        }
        Ok(())
    }
}

/// Structs and unions of the BTF by id: name, then members (name, type, bit offset).
type Types<'a> = std::collections::HashMap<&'a str, (&'a str, Vec<(&'a str, &'a str, u32)>)>;

/// Offsets in `struct sk_buff` from the kernel's BTF: head, data, csum_start, csum_offset, the byte of
/// ip_summed (u16 each), its shift (u8) and a zero byte.
fn skb_at() -> Result<Vec<u8>> {
    let text = sh("bpftool btf dump file /sys/kernel/btf/vmlinux format raw")?;
    let mut types: Types = Default::default();
    let mut id = "";
    for l in text.lines() {
        let mut w = l.split_whitespace();
        let first = w.next().unwrap_or("");
        let name = |s: &'_ str| s.trim_matches('\'').len();
        if let Some(n) = first.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
            id = "";
            if let (Some("STRUCT" | "UNION"), Some(n2)) = (w.next(), w.next()) {
                id = n;
                types.insert(id, (&n2[1..1 + name(n2)], vec![]));
            }
        } else if let (Some(t), false) = (types.get_mut(id), id.is_empty()) {
            let field = |k: &str| l.split(k).nth(1).and_then(|v| v.split_whitespace().next());
            if let (Some(ty), Some(at)) = (field("type_id="), field("bits_offset=")) {
                t.1.push((&first[1..1 + name(first)], ty, at.parse()?));
            }
        }
    }
    fn find(types: &Types, id: &str, want: &str) -> Option<u32> {
        types
            .get(id)?
            .1
            .iter()
            .find_map(|(name, ty, at)| match *name {
                n if n == want => Some(*at),
                "(anon)" | "headers" => Some(at + find(types, ty, want)?),
                _ => None,
            })
    }
    let (skb, _) = types
        .iter()
        .find(|(_, t)| t.0 == "sk_buff" && t.1.len() > 10)
        .context("no sk_buff in BTF")?;
    let bit = |f: &str| find(&types, skb, f).with_context(|| format!("sk_buff has no {f}"));
    let mut out = vec![];
    for f in ["head", "data", "csum_start", "csum_offset", "ip_summed"] {
        out.extend(((bit(f)? / 8) as u16).to_ne_bytes());
    }
    out.extend([(bit("ip_summed")? % 8) as u8, 0]);
    Ok(out)
}

/// A pinned map of any layout.
struct Raw {
    map: MapData,
    key: usize,
    /// Bytes the kernel moves per entry: all CPUs for a per-CPU map.
    value: usize,
    cpus: usize,
}

impl Raw {
    fn open(pins: &Path, name: &str) -> Result<Raw> {
        let map = MapData::from_pin(pins.join(name)).with_context(|| format!("no map {name}"))?;
        let i = map.info()?;
        let per_cpu = matches!(
            i.map_type()?,
            aya::maps::MapType::PerCpuHash
                | aya::maps::MapType::PerCpuArray
                | aya::maps::MapType::LruPerCpuHash
        );
        let cpus = if per_cpu {
            nr_cpus().map_err(|(_, e)| e)?.get() as usize
        } else {
            1
        };
        let one = i.value_size() as usize;
        let value = if per_cpu {
            one.next_multiple_of(8) * cpus
        } else {
            one
        };
        Ok(Raw {
            key: i.key_size() as usize,
            value,
            cpus,
            map,
        })
    }

    /// BPF_MAP_LOOKUP_ELEM 1, UPDATE 2, DELETE 3, GET_NEXT_KEY 4
    fn call(&self, cmd: i32, key: *const u8, value: *mut u8) -> std::io::Result<()> {
        let mut a = [0u64; 16];
        a[0] = self.map.fd().as_fd().as_raw_fd() as u64;
        a[1] = key as u64;
        a[2] = value as u64;
        match unsafe { libc::syscall(libc::SYS_bpf, cmd, a.as_mut_ptr(), size_of_val(&a)) } {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    }

    fn put(&self, key: &[u8], value: Vec<u8>, fill: bool) -> Result<()> {
        let one = self.value / self.cpus;
        ensure!(
            key.len() == self.key && (value.len() == one || fill && value.len() < one),
            "key {} of {}, value {} of {one}",
            key.len(),
            self.key,
            value.len()
        );
        let mut v = value;
        v.resize(one, 0);
        let mut v = v.repeat(self.cpus);
        Ok(self.call(2, key.as_ptr(), v.as_mut_ptr())?)
    }

    fn get(&self, key: &[u8]) -> Result<Vec<Vec<u8>>> {
        ensure!(key.len() == self.key);
        let mut v = vec![0; self.value];
        self.call(1, key.as_ptr(), v.as_mut_ptr())?;
        Ok(v.chunks(self.value / self.cpus)
            .map(<[u8]>::to_vec)
            .collect())
    }

    fn clear(&self) -> Result<()> {
        let mut k = vec![0u8; self.key];
        while self.call(4, std::ptr::null(), k.as_mut_ptr()).is_ok() {
            self.call(3, k.as_ptr(), std::ptr::null_mut())?;
        }
        Ok(())
    }
}

pub fn sh(cmd: &str) -> Result<String> {
    let o = Command::new("sh").args(["-ec", cmd]).output()?;
    ensure!(
        o.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    Ok(String::from_utf8(o.stdout)?)
}

pub fn enter(ns: &str) -> Result<()> {
    let f = File::open(format!("/run/netns/{ns}"))?;
    ensure!(
        unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) } == 0,
        "setns {ns}"
    );
    Ok(())
}

fn ioctl<T>(fd: &File, op: u64, arg: &T) -> Result<()> {
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), op as _, arg as *const T) };
    ensure!(r >= 0, "ioctl {op:#x}: {}", std::io::Error::last_os_error());
    Ok(())
}

/// Opens a TAP as upstream does: IFF_TAP | IFF_NO_PI | IFF_VNET_HDR with a 12-byte header.
pub fn tap(name: &str, offload: u32) -> Result<File> {
    let f = File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let mut req = [0u8; 40];
    req[..name.len()].copy_from_slice(name.as_bytes());
    req[16..18].copy_from_slice(&(0x0002u16 | 0x1000 | 0x4000).to_ne_bytes());
    ioctl(&f, 0x4004_54ca, &req)?;
    ioctl(&f, 0x4004_54d8, &12i32)?;
    // TUNSETOFFLOAD takes its argument by value
    ensure!(
        unsafe { libc::ioctl(f.as_raw_fd(), 0x4004_54d0, offload as libc::c_ulong) } == 0,
        "TUNSETOFFLOAD"
    );
    unsafe {
        libc::fcntl(
            f.as_raw_fd(),
            libc::F_SETFL,
            libc::O_RDWR | libc::O_NONBLOCK,
        )
    };
    Ok(f)
}

/// Packet socket on the far end of the wire.
pub fn sniff(dev: &str) -> Result<File> {
    unsafe {
        let all = (libc::ETH_P_ALL as u16).to_be();
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_NONBLOCK, 0);
        ensure!(
            fd >= 0,
            "packet socket: {}",
            std::io::Error::last_os_error()
        );
        let s = File::from(OwnedFd::from_raw_fd(fd));
        let set = |level, name, v: libc::c_int| {
            libc::setsockopt(fd, level, name, (&raw const v).cast(), 4)
        };
        set(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 1 << 24);
        ensure!(
            set(libc::SOL_PACKET, libc::PACKET_IGNORE_OUTGOING, 1) == 0,
            "PACKET_IGNORE_OUTGOING"
        );
        let mut a: libc::sockaddr_ll = std::mem::zeroed();
        a.sll_family = libc::AF_PACKET as u16;
        a.sll_protocol = all;
        a.sll_ifindex = libc::if_nametoindex(std::ffi::CString::new(dev)?.as_ptr()) as i32;
        ensure!(
            libc::bind(fd, (&raw const a).cast(), size_of_val(&a) as u32) == 0,
            "bind {dev}"
        );
        Ok(s)
    }
}

pub struct Rig {
    pub tap: File,
    wire: File,
    ebpf: Option<Ebpf>,
    flush: Vec<Raw>,
    counters: Option<(Raw, Vec<u8>)>,
    setup: Setup,
    pins: PathBuf,
    /// Namespace of the chain, and of the far end of the wire.
    pub ns: String,
    pub out: String,
    mark: u32,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.ebpf = None;
        let _ = std::fs::remove_dir_all(&self.pins);
        let _ = sh(&format!(
            "ip netns del {} || true; ip netns del {}",
            self.ns, self.out
        ));
    }
}

impl Rig {
    /// Without an object the chain has no sentry in it: the control. Moves the calling thread into the
    /// namespace of the chain.
    pub fn up(object: Option<&Path>, setup: Setup, worker: usize) -> Result<Rig> {
        Self::build(object, setup, worker).inspect_err(|_| Self::remove(worker))
    }

    fn remove(worker: usize) {
        let _ = sh(&format!(
            "ip netns del tapwire-{worker} || true; ip netns del tapwire-{worker}-out"
        ));
    }

    fn build(object: Option<&Path>, setup: Setup, worker: usize) -> Result<Rig> {
        let (ns, out) = (format!("tapwire-{worker}"), format!("tapwire-{worker}-out"));
        // what an interrupted run left behind
        Self::remove(worker);
        sh(&format!("ip netns add {ns}; ip netns add {out}"))?;
        for ns in [&ns, &out] {
            sh(&format!(
                "ip netns exec {ns} sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1"
            ))?;
        }
        enter(&ns)?;
        // one CPU, so the frames of one case cannot overtake each other
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(worker % std::thread::available_parallelism()?, &mut set);
            libc::sched_setaffinity(0, size_of_val(&set), &set);
        }
        let tap = tap("tw-tap", 0x1 | 0x2)?; // checksum and TSO4
        sh(&format!(
            "ip link set tw-tap mtu 1450 arp off up
             ip link add tw-up type veth peer name tw-out netns {out}
             ethtool -K tw-up tx off sg off tso off gso off gro off >/dev/null
             ip link set tw-up arp off up
             nsenter --net=/run/netns/{out} ip link set tw-out arp off up
             tc qdisc add dev tw-tap clsact; tc qdisc add dev tw-up clsact
             tc filter add dev tw-tap ingress matchall action mirred egress redirect dev tw-up
             tc filter add dev tw-up ingress matchall action mirred egress redirect dev tw-tap"
        ))?;
        let pins = PathBuf::from(format!(
            "/sys/fs/bpf/tapwire-{}-{worker}",
            std::process::id()
        ));
        let ebpf = match object {
            Some(o) => Some(
                Self::load(o, &setup, &pins)
                    .inspect_err(|_| drop(std::fs::remove_dir_all(&pins)))?,
            ),
            None => None,
        };
        enter(&out)?;
        let wire = sniff("tw-out")?;
        enter(&ns)?;
        let (mut flush, mut counters) = (vec![], None);
        if ebpf.is_some() {
            flush = setup
                .flush
                .iter()
                .map(|m| Raw::open(&pins, m))
                .collect::<Result<_>>()?;
            if let Some(d) = &setup.drops {
                counters = Some((Raw::open(&pins, &d.map)?, setup.bytes(&d.key, 0, None)?));
            }
        }
        let mut rig = Rig {
            tap,
            wire,
            ebpf,
            flush,
            counters,
            setup,
            pins,
            ns,
            out,
            mark: 0,
        };
        // the device needs a moment before the first frame goes through
        for _ in 0..50 {
            if rig.settle(100).is_ok() {
                return Ok(rig);
            }
        }
        bail!("no frame gets through the rig")
    }

    fn load(object: &Path, s: &Setup, pins: &Path) -> Result<Ebpf> {
        std::fs::create_dir(pins)?;
        let mut b = EbpfLoader::new()
            .default_map_pin_directory(pins)
            .load_file(object)
            .context("load object")?;
        let names: Vec<String> = b.programs().map(|(n, _)| n.to_string()).collect();
        for n in &names {
            let p: &mut SchedClassifier = b.program_mut(n).unwrap().try_into()?;
            p.load().with_context(|| format!("verifier: {n}"))?;
        }
        for (map, at, prog) in &s.tail_calls {
            let fd = <&SchedClassifier>::try_from(b.program(prog).context("tail call")?)?
                .fd()?
                .try_clone()?;
            ProgramArray::try_from(b.map_mut(map).context("program array")?)?.set(*at, &fd, 0)?;
        }
        let index = unsafe { libc::if_nametoindex(c"tw-tap".as_ptr()) };
        s.write(&s.writes, pins, index)?;
        for (name, at) in [
            (&s.ingress, TcAttachType::Ingress),
            (&s.egress, TcAttachType::Egress),
        ] {
            let p: &mut SchedClassifier = b.program_mut(name).context("program")?.try_into()?;
            p.attach(
                c"tw-tap",
                TcAttach::Tcx {
                    attach_type: at,
                    order: LinkOrder::first(),
                },
            )?;
        }
        Ok(b)
    }

    /// Programs on the TAP, for the log.
    pub fn chain(&self) -> Result<String> {
        sh("bpftool net show dev tw-tap; tc -s filter show dev tw-tap ingress")
    }

    fn drain(f: &mut File, buf: &mut [u8]) -> Result<Option<usize>> {
        match f.read(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Frames that came out behind the chain. An ARP frame sent last marks the end, so a missing frame
    /// was dropped and is not merely late.
    pub fn settle(&mut self, ms: u64) -> Result<Vec<Vec<u8>>> {
        self.mark += 1;
        let mut m = vec![0u8; 12 + 60];
        m[12..18].fill(0xff);
        m[18..24].copy_from_slice(&crate::frame::VM_MAC);
        m[24..34].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        m[50..54].copy_from_slice(&self.mark.to_be_bytes());
        self.tap.write_all(&m)?;
        let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
        let (mut out, mut buf) = (vec![], vec![0u8; 70000]);
        loop {
            match Self::drain(&mut self.wire, &mut buf)? {
                Some(n) if n >= 42 && buf[12..14] == [8, 6] => {
                    if buf[38..42] == self.mark.to_be_bytes() {
                        break;
                    }
                }
                Some(n) => out.push(buf[..n].to_vec()),
                None if std::time::Instant::now() > end => bail!("the end marker did not arrive"),
                None => std::hint::spin_loop(),
            }
        }
        Ok(out)
    }

    /// One guest frame; what the wire carried of it.
    pub fn send(&mut self, frame: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.tap.write_all(frame).context("write to the TAP")?;
        self.settle(2000)
    }

    /// One frame of the server, through sentry_egress to the TAP; true if the guest got it.
    pub fn answer(&mut self, frame: &[u8]) -> Result<bool> {
        let mut buf = vec![0u8; 70000];
        while Self::drain(&mut self.tap, &mut buf)?.is_some() {}
        self.wire.write_all(frame)?;
        for _ in 0..2000 {
            match Self::drain(&mut self.tap, &mut buf)? {
                Some(n) if n == 12 + frame.len() => return Ok(true),
                Some(_) => {}
                None => std::hint::spin_loop(),
            }
        }
        Ok(false)
    }

    /// Sum of sentry's drop counters over all CPUs.
    pub fn drops(&self) -> Result<u64> {
        let (Some((map, key)), Some(d)) = (&self.counters, &self.setup.drops) else {
            return Ok(0);
        };
        let sum = |v: &Vec<u8>| {
            v[d.from..d.to]
                .chunks(8)
                .map(|c| u64::from_ne_bytes(c.try_into().unwrap()))
                .sum::<u64>()
        };
        Ok(map.get(key)?.iter().map(sum).sum())
    }

    /// Reasons in the event ring since the last call.
    pub fn reasons(&mut self) -> Result<Vec<u8>> {
        let (Some(b), Some(e)) = (&mut self.ebpf, &self.setup.events) else {
            return Ok(vec![]);
        };
        let mut ring = RingBuf::try_from(b.map_mut(&e.map).context("events")?)?;
        let mut out = vec![];
        while let Some(i) = ring.next() {
            out.push(i[e.reason_at]);
        }
        Ok(out)
    }

    /// The guest has sent nothing for 61 s.
    pub fn quiet(&self) -> Result<()> {
        let Some(since) = &self.setup.since else {
            return Ok(());
        };
        let map = Raw::open(&self.pins, &since.map)?;
        let mut k = vec![0u8; map.key];
        // One flow a case.
        if map.call(4, std::ptr::null(), k.as_mut_ptr()).is_ok() {
            let mut v = map.get(&k)?.remove(0);
            let at = since.at..since.at + 2;
            let old = u16::from_ne_bytes(v[at.clone()].try_into()?);
            v[at].copy_from_slice(&old.wrapping_sub(61).to_ne_bytes());
            map.put(&k, v, false)?;
        }
        Ok(())
    }

    /// Forget the flows of earlier cases.
    pub fn flush(&self) -> Result<()> {
        self.flush.iter().try_for_each(Raw::clear)?;
        if self.ebpf.is_some() {
            self.setup.write(&self.setup.reset, &self.pins, 0)?;
        }
        Ok(())
    }

    pub fn granted(&self, dst: Ipv4Addr) -> &[String] {
        self.setup.grants.get(&dst).map_or(&[], |v| v)
    }
    pub fn vm(&self) -> Ipv4Addr {
        self.setup.vm
    }
    /// Whether the kernel's verdicts can be compared with the v1 rules in userspace.
    pub fn has_counters(&self) -> bool {
        self.counters.is_some()
    }

    pub fn has_rules(&self) -> bool {
        self.ebpf.is_some() && self.setup.userspace_rules.as_deref() == Some("v1")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setups_parse() {
        for s in [
            include_str!("../setup/v1.json"),
            include_str!("../setup/v2.json"),
            include_str!("../setup/gate-check.json"),
        ] {
            let s: Setup = serde_json::from_str(s).unwrap();
            let all = [9u64, 0, 0, 0];
            for e in s.writes.iter().chain(&s.reset) {
                let fields: Vec<String> = e
                    .key
                    .iter()
                    .chain(&e.value)
                    .filter(|f| *f != "skb_at" && *f != "...")
                    .cloned()
                    .collect();
                s.bytes(&fields, 7, Some((s.vm, &all, 9))).unwrap();
            }
        }
    }
}
