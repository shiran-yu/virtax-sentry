//! From a connection to the processes that hold its socket, over the guest's own kernel structures.

use std::collections::HashSet;
use std::net::SocketAddrV4;
use std::time::Instant;

use crate::abi::PAGE;
use crate::memory::{ADDRESS, Known, MOST_TIME, Root, Source, Unknown, View};
use crate::table::{BANNER, BUILD_ID, at, of};

const HUGE: u64 = 2 << 20;
const MOST_TASKS: usize = 65_536;
const MOST_FILES: u32 = 1 << 18;
const MOST_NAMES: usize = 64;
/// As Linux's own PATH_MAX.
const MOST_PATH: usize = 4096;
const MOST_BUCKETS: u64 = 1 << 20;
const LOOKS: usize = 24;
const TIME_WAIT: u8 = 6;
const NEW_SYN: u8 = 12;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// In the guest's first pid namespace, then in each one below it, as the process sees itself last.
    pub pids: Vec<u32>,
    pub parent: u32,
    pub name: String,
    /// The real user, in the numbers of the guest's first user namespace.
    pub uid: u32,
    /// None for a kernel thread, or where the path could not be read. The process chooses it, as it does its name.
    pub exe: Option<String>,
    /// It or its program is in a user namespace of its own, where any user can put any file at any path.
    pub apart: bool,
    pub started_ns: u64,
    pub kernel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp = 6,
    Udp = 17,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connection {
    pub protocol: Protocol,
    pub local: SocketAddrV4,
    pub peer: SocketAddrV4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Everyone who holds a socket that fits, never one picked out of several.
    Held {
        /// 0 where several sockets fit and differ.
        state: u8,
        /// Always so for UDP: they hold the port now. Any of them can have sent, or another that has closed since.
        port_only: bool,
        sockets: usize,
        /// Of `sockets`, those without a holder below: the sender may be hidden behind one.
        unheld: usize,
        by: Vec<Process>,
    },
    /// The kernel has the socket, but no process on the task list has a descriptor for it.
    /// `open`: it is in use all the same, by way of io_uring, a message under way or a hidden process. Else it is closed.
    Unheld { state: u8, open: bool },
    /// No socket of the first network namespace has these ends, for UDP this port: closed and forgotten, or the packet
    /// came through the guest's own NAT.
    Absent,
}

/// Where this boot of the guest put its kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placed {
    pub physical: u64,
    pub slide: u64,
    pub root: Root,
}

pub struct Guest<'a> {
    source: &'a dyn Source,
    pub placed: Placed,
}

impl<'a> Guest<'a> {
    /// Finds the kernel by its own banner and build id; any other kernel is refused.
    pub fn find(source: &'a dyn Source) -> Known<Self> {
        let view = View::new(source, None);
        let mut why = Unknown::Kernel("this kernel is not the one the table is for");
        let mut fitting = Vec::new();
        for physical in (HUGE..view.top()).step_by(HUGE as usize) {
            if !Self::known(&view, physical) {
                continue;
            }
            // Any process can fill its memory with these bytes. Page tables that lead back here take a guess of where it
            // lies, and even then the real kernel fits as well: two that fit are refused below.
            match Self::place(&view, physical) {
                Ok(placed) => fitting.push(placed),
                Err(e) => why = e,
            }
        }
        match fitting[..] {
            [placed] => Ok(Self { source, placed }),
            [] => Err(why),
            _ => Err(Unknown::Kernel("more than one kernel in memory")),
        }
    }

    /// The kernel `find` found before, for as long as it lies there: another start of the machine is an error.
    pub fn again(source: &'a dyn Source, placed: Placed) -> Known<Self> {
        let view = View::new(source, None);
        if Self::known(&view, placed.physical) && Self::place(&view, placed.physical)? == placed {
            Ok(Self { source, placed })
        } else {
            Err(Unknown::Kernel("the kernel is no longer where it was"))
        }
    }

    /// Whether the banner and the build id of the table's kernel are here.
    fn known(view: &View, physical: u64) -> bool {
        let mut banner = [0; BANNER.len()];
        let mut id = [0; BUILD_ID.len()];
        let here = |symbol: u64| physical + (symbol - at::TEXT);
        view.physical(here(at::LINUX_BANNER), &mut banner).is_ok()
            && banner == *BANNER.as_bytes()
            && view.physical(here(at::BUILD_ID), &mut id).is_ok()
            && id == BUILD_ID
    }

    fn place(view: &View, physical: u64) -> Known<Placed> {
        let here = |symbol: u64| physical + (symbol - at::TEXT);
        let top = view.physical_u64(here(at::INIT_TOP_PGT) + 511 * 8)? & ADDRESS;
        let levels = match top {
            t if t == here(at::LEVEL4_KERNEL_PGT) => 5,
            t if t == here(at::LEVEL3_KERNEL_PGT) => 4,
            _ => return Err(Unknown::Kernel("the page tables do not fit")),
        };
        let root = Root {
            table: here(at::INIT_TOP_PGT),
            levels,
        };
        view.root.set(Some(root));
        let slides: Vec<u64> = (0..512)
            .map(|n| n * HUGE)
            .filter(|slide| {
                [at::TEXT, at::LINUX_BANNER]
                    .iter()
                    .all(|s| view.translate(s + slide) == Ok(here(*s)))
            })
            .collect();
        let [slide] = slides[..] else {
            return Err(Unknown::Kernel("the kernel is not mapped once"));
        };
        // The offsets must fit the one task every kernel has.
        let first = at::INIT_TASK + slide;
        let mut name = [0; 8];
        view.read(first, of::TASK_COMM, &mut name)?;
        if &name != b"swapper/" && &name != b"swapper\0"
            || view.u32(first, of::TASK_PID)? != 0
            || view.u64(first, of::TASK_GROUP_LEADER)? != first
        {
            return Err(Unknown::Kernel("the first task does not fit the table"));
        }
        Ok(Placed {
            physical,
            slide,
            root,
        })
    }

    fn symbol(&self, link: u64) -> u64 {
        link + self.placed.slide
    }

    fn view(&self) -> View<'a> {
        View::new(self.source, Some(self.placed.root))
    }

    /// Looks again until two looks in a row agree, each from fresh reads: a task that exits, a pid used
    /// again or a pointer read half way through a change does not get through both.
    fn twice<T: PartialEq>(&self, look: impl Fn(&View<'a>) -> Known<T>) -> Known<T> {
        let mut before: Option<T> = None;
        let mut why = Unknown::Torn("the guest never held still");
        let until = Instant::now() + MOST_TIME;
        for _ in 0..LOOKS {
            let view = self.view();
            view.until.set(until);
            match look(&view) {
                Ok(now) if before.as_ref() == Some(&now) => return Ok(now),
                Ok(now) => before = Some(now),
                Err(torn @ Unknown::Torn(_)) => (before, why) = (None, torn),
                Err(other) => return Err(other),
            }
        }
        Err(why)
    }

    /// The members of a kernel list, by the address of what holds each node.
    fn list(&self, view: &View, head: u64, node: u64, most: usize) -> Known<Vec<u64>> {
        let (mut all, mut at) = (Vec::new(), head);
        loop {
            let next = view.u64(at, 0)?;
            if view.u64(next, 8)? != at {
                return Err(Unknown::Torn("a list that does not lead back"));
            }
            if next == head {
                return Ok(all);
            }
            if all.len() == most {
                return Err(Unknown::TooMuch("tasks"));
            }
            all.push(next.wrapping_sub(node));
            at = next;
        }
    }

    /// Every process: the leaders on the task list, the first (idle) task left out.
    fn leaders(&self, view: &View) -> Known<Vec<u64>> {
        self.list(
            view,
            self.symbol(at::INIT_TASK) + of::TASK_TASKS,
            of::TASK_TASKS,
            MOST_TASKS,
        )
    }

    fn process(&self, view: &View, task: u64) -> Known<Process> {
        let pid = view.u32(task, of::TASK_PID)?;
        if view.u32(task, of::TASK_TGID)? != pid || view.u64(task, of::TASK_GROUP_LEADER)? != task {
            return Err(Unknown::Torn("a task that does not lead its group"));
        }
        let mut name = [0; 16];
        view.read(task, of::TASK_COMM, &mut name)?;
        let end = name
            .iter()
            .position(|b| *b == 0)
            .ok_or(Unknown::Torn("a name without an end"))?;
        let numbers = view.u64(task, of::TASK_THREAD_PID)?;
        // An exiting task has already given its pid back.
        let mut pids = Vec::new();
        if numbers != 0 {
            let level = view.u32(numbers, of::PID_LEVEL)?;
            if level > 32 {
                return Err(Unknown::Torn("a pid too deep"));
            }
            for l in 0..=u64::from(level) {
                pids.push(view.u32(numbers, of::PID_NUMBERS + l * of::UPID_SIZE + of::UPID_NR)?);
            }
        }
        if pids.first() != Some(&pid) {
            return Err(Unknown::Torn("a pid that is not its task's"));
        }
        let kernel = u64::from(view.u32(task, of::TASK_FLAGS)?) & of::FLAG_KTHREAD != 0;
        let user = view.u64(task, of::TASK_CRED)?;
        let apart = view.u64(user, of::CRED_USER_NS)? != self.symbol(at::INIT_USER_NS);
        let exe = if kernel {
            None
        } else {
            self.exe(view, task).ok()
        };
        Ok(Process {
            pids,
            parent: view.u32(view.u64(task, of::TASK_REAL_PARENT)?, of::TASK_TGID)?,
            name: String::from_utf8_lossy(&name[..end]).into_owned(),
            uid: view.u32(user, of::CRED_UID)?,
            apart: apart || exe.as_ref().is_some_and(|(_, apart)| *apart),
            exe: exe.map(|(path, _)| path),
            started_ns: view.u64(task, of::TASK_START)?,
            kernel,
        })
    }

    fn threads(&self, view: &View, leader: u64) -> Known<Vec<u64>> {
        let head = view
            .u64(leader, of::TASK_SIGNAL)?
            .wrapping_add(of::SIGNAL_THREADS);
        self.list(view, head, of::TASK_THREAD_NODE, MOST_TASKS)
    }

    /// The program's path, and whether its mount belongs to another user namespace than the first.
    fn exe(&self, view: &View, task: u64) -> Known<(String, bool)> {
        // The first thread can end before the others and has no memory then.
        let mut memory = view.u64(task, of::TASK_MM)?;
        if memory == 0 {
            for thread in self.threads(view, task)? {
                memory = memory.max(view.u64(thread, of::TASK_MM)?);
            }
        }
        let file = view.u64(memory, of::MM_EXE_FILE)?;
        let mut mount = view.u64(file, of::FILE_MNT)?.wrapping_sub(of::MOUNT_MNT);
        // Null for a mount taken off the tree, an error number for one that never was on it, as a memfd's.
        let space = view.u64(mount, of::MOUNT_NS)?;
        let apart = space == 0
            || space > u64::MAX - 4096
            || view.u64(space, of::MOUNT_NS_USER_NS)? != self.symbol(at::INIT_USER_NS);
        let mut entry = view.u64(file, of::FILE_DENTRY)?;
        let mut names: Vec<String> = Vec::new();
        for _ in 0..MOST_NAMES {
            let up = view.u64(entry, of::DENTRY_PARENT)?;
            if entry == view.u64(mount, of::MOUNT_MNT + of::VFSMOUNT_ROOT)? {
                let below = view.u64(mount, of::MOUNT_PARENT)?;
                if below == mount {
                    names.reverse();
                    return Ok((format!("/{}", names.join("/")), apart));
                }
                entry = view.u64(mount, of::MOUNT_MOUNTPOINT)?;
                mount = below;
                continue;
            }
            if up == entry {
                return Err(Unknown::Torn("a path that ends below its mount"));
            }
            let mut name = vec![0; view.u32(entry, of::DENTRY_NAME_LEN)?.min(255) as usize];
            view.read(view.u64(entry, of::DENTRY_NAME)?, 0, &mut name)?;
            names.push(String::from_utf8_lossy(&name).into_owned());
            if names.iter().map(String::len).sum::<usize>() > MOST_PATH {
                return Err(Unknown::TooMuch("a path"));
            }
            entry = up;
        }
        Err(Unknown::TooMuch("names in a path"))
    }

    pub fn processes(&self) -> Known<Vec<Process>> {
        self.twice(|view| {
            let leaders = self.leaders(view)?;
            leaders
                .iter()
                .map(|task| self.process(view, *task))
                .collect()
        })
    }

    /// Whether the socket at `sk` can have sent what the host sees as `wanted`.
    fn fits(&self, view: &View, sk: u64, wanted: &Connection) -> Known<bool> {
        let family = view.u16(sk, of::SK_FAMILY)?;
        if !matches!(family, AF_INET | AF_INET6) || view.u16(sk, of::SK_NUM)? != wanted.local.port()
        {
            return Ok(false);
        }
        // Any process can make a network namespace and the same addresses in it; the machine's interface is in the first.
        if view.u64(sk, of::SK_NET)? != self.symbol(at::INIT_NET) {
            return Ok(false);
        }
        Ok(match wanted.protocol {
            // Whatever interface it is bound to: that can be changed after the packet has left.
            Protocol::Tcp => {
                view.four(sk, of::SK_DADDR)? == wanted.peer.ip().octets()
                    && u16::from_be(view.u16(sk, of::SK_DPORT)?) == wanted.peer.port()
                    && view.four(sk, of::SK_RCV_SADDR)? == wanted.local.ip().octets()
            }
            // Its own addresses and peer say nothing: with each datagram any process can choose another source address
            // of the machine and another destination. An IPv6-only socket is the one kind that cannot send this.
            Protocol::Udp => {
                family == AF_INET || u64::from(view.u8(sk, of::SK_BITS)?) & of::BIT_V6ONLY == 0
            }
        })
    }

    /// Which of the files in `open` one table has.
    fn files(&self, view: &View, files: u64, open: &HashSet<u64>) -> Known<HashSet<u64>> {
        let table = view.u64(files, of::FILES_FDT)?;
        let most = view.u32(table, of::FDT_MAX)?;
        if most > MOST_FILES {
            return Err(Unknown::TooMuch("open files"));
        }
        let (slots, size) = (view.u64(table, of::FDT_FD)?, u64::from(most) * 8);
        let mut its = HashSet::new();
        for at in (0..size).step_by(PAGE) {
            let mut part = [0; PAGE];
            let part = &mut part[..PAGE.min((size - at) as usize)];
            view.pass(slots, at, part)?;
            let files = part.as_chunks().0.iter().map(|s| u64::from_le_bytes(*s));
            its.extend(files.filter(|file| *file != 0 && open.contains(file)));
        }
        Ok(its)
    }

    /// The socket's structure behind a file, None for any other file.
    fn socket(&self, view: &View, file: u64) -> Known<Option<u64>> {
        if view.u64(file, of::FILE_OP)? != self.symbol(at::SOCKET_FILE_OPS) {
            return Ok(None);
        }
        let socket = view.u64(file, of::FILE_PRIVATE)?;
        if view.u64(socket, of::SOCKET_FILE)? != file {
            return Err(Unknown::Torn("a socket that is not its file's"));
        }
        Ok(Some(socket))
    }

    pub fn who(&self, wanted: &Connection) -> Known<Answer> {
        self.twice(|view| self.look(view, wanted))
    }

    fn look(&self, view: &View, wanted: &Connection) -> Known<Answer> {
        let sockets = self.sockets(view, wanted)?;
        let (mut states, mut files) = (HashSet::new(), Vec::new());
        for sk in &sockets {
            let state = view.u8(*sk, of::SK_STATE)?;
            states.insert(state);
            // These two states are smaller structures, without a socket.
            if wanted.protocol == Protocol::Tcp && matches!(state, TIME_WAIT | NEW_SYN) {
                continue;
            }
            let socket = view.u64(*sk, of::SK_SOCKET)?;
            if socket == 0 {
                continue;
            }
            let file = view.u64(socket, of::SOCKET_FILE)?;
            if file == 0 {
                continue;
            }
            if view.u64(socket, of::SOCKET_SK)? != *sk || self.socket(view, file)? != Some(socket) {
                return Err(Unknown::Torn("a socket that is not its file's"));
            }
            files.push(file);
        }
        let state = match states.len() {
            0 => return Ok(Answer::Absent),
            1 => states.into_iter().next().expect("one state"),
            _ => 0,
        };
        let open: HashSet<u64> = files.into_iter().collect();
        let (mut held, mut by) = (HashSet::new(), Vec::new());
        let leaders = match open.is_empty() {
            true => Vec::new(),
            false => self.leaders(view)?,
        };
        for leader in leaders {
            if u64::from(view.u32(leader, of::TASK_FLAGS)?) & of::FLAG_KTHREAD != 0 {
                continue;
            }
            // Threads share one table of files unless one asked for its own.
            let mut tables = HashSet::new();
            for thread in self.threads(view, leader)? {
                tables.insert(view.u64(thread, of::TASK_FILES)?);
            }
            // An exiting thread has no files left.
            tables.remove(&0);
            let mut files = HashSet::new();
            for table in tables {
                files.extend(self.files(view, table, &open)?);
            }
            if !files.is_empty() {
                held.extend(files);
                by.push(self.process(view, leader)?);
            }
        }
        Ok(if by.is_empty() {
            Answer::Unheld {
                state,
                open: !open.is_empty(),
            }
        } else {
            Answer::Held {
                state,
                port_only: wanted.protocol == Protocol::Udp,
                sockets: sockets.len(),
                unheld: sockets.len() - held.len(),
                by,
            }
        })
    }

    /// The sockets that fit, out of the kernel's own tables, which need no process to hold them.
    fn sockets(&self, view: &View, wanted: &Connection) -> Known<Vec<u64>> {
        let (table, mask, size, node) = match wanted.protocol {
            Protocol::Tcp => {
                let info = self.symbol(at::TCP_HASHINFO);
                (
                    view.u64(info, of::HASHINFO_EHASH)?,
                    view.u32(info, of::HASHINFO_EHASH_MASK)?,
                    of::EHASH_BUCKET_SIZE,
                    of::SK_NULLS_NODE,
                )
            }
            Protocol::Udp => {
                let info = self.symbol(at::UDP_TABLE);
                (
                    view.u64(info, of::UDP_HASH)?
                        .wrapping_add(of::UDP_BUCKET_HEAD),
                    view.u32(info, of::UDP_MASK)?,
                    of::UDP_BUCKET_SIZE,
                    of::SK_NODE,
                )
            }
        };
        let count = u64::from(mask) + 1;
        if count > MOST_BUCKETS {
            return Err(Unknown::TooMuch("connections"));
        }
        let mut all = Vec::new();
        let mut heads = [0; PAGE];
        for bucket in 0..count {
            let within = (bucket * size) as usize % PAGE;
            if within == 0 {
                let part = PAGE.min(((count - bucket) * size) as usize);
                view.pass(table, bucket * size, &mut heads[..part])?;
            }
            let head = heads[within..].first_chunk();
            let mut at = u64::from_le_bytes(*head.expect("a bucket is a pointer or more"));
            let mut length = 0;
            // A list of TCP's ends with an odd number, one of UDP's with a null pointer.
            while match wanted.protocol {
                Protocol::Tcp => at & 1 == 0,
                Protocol::Udp => at != 0,
            } {
                let sk = at.wrapping_sub(node);
                if self.fits(view, sk, wanted)? {
                    all.push(sk);
                }
                at = view.u64(at, 0)?;
                length += 1;
                if length > MOST_TASKS {
                    return Err(Unknown::TooMuch("connections"));
                }
            }
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{Page, Raw};
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::time::Duration;

    /// A kept memory with some 8-byte words replaced, as a hostile guest's root could.
    struct Forged<'a> {
        under: &'a dyn Source,
        words: HashMap<u64, u64>,
        touched: RefCell<HashSet<u64>>,
    }

    impl Source for Forged<'_> {
        fn size(&self) -> u64 {
            self.under.size()
        }

        fn page(&self, offset: u64, into: &mut Page) -> Known<()> {
            self.touched.borrow_mut().insert(offset);
            self.under.page(offset, into)?;
            for word in (0..PAGE).step_by(8) {
                if let Some(value) = self.words.get(&(offset + word as u64)) {
                    into[word..word + 8].copy_from_slice(&value.to_le_bytes());
                }
            }
            Ok(())
        }
    }

    fn raw_word(raw: &Raw, at: u64) -> u64 {
        let mut page = [0; PAGE];
        raw.page(at & !(PAGE as u64 - 1), &mut page).unwrap();
        u64::from_le_bytes(page[at as usize % PAGE..][..8].try_into().unwrap())
    }

    fn next(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    /// PEEK_MEMORY=memory.raw PEEK_CONNECTION="127.0.0.1:59840 127.0.0.1:9000" PEEK_PID=80 cargo test --release -- --ignored
    /// tests/qemu.sh leaves such a memory and names its connections.
    #[test]
    #[ignore = "needs a guest's memory"]
    fn a_forged_memory_ends_in_an_answer_and_soon() {
        let file = std::fs::File::open(std::env::var("PEEK_MEMORY").unwrap()).unwrap();
        let raw = Raw {
            size: file.metadata().unwrap().len(),
            file,
        };
        let ends = std::env::var("PEEK_CONNECTION").unwrap();
        let (local, peer) = ends.split_once(' ').unwrap();
        let wanted = Connection {
            protocol: Protocol::Tcp,
            local: local.parse().unwrap(),
            peer: peer.parse().unwrap(),
        };
        let pid: u32 = std::env::var("PEEK_PID").unwrap().parse().unwrap();
        let rounds: u64 = std::env::var("PEEK_ROUNDS").map_or(5_000, |r| r.parse().unwrap());

        let honest = Forged {
            under: &raw,
            words: HashMap::new(),
            touched: RefCell::default(),
        };
        let guest = Guest::find(&honest).unwrap();
        let truth = guest.who(&wanted);
        assert!(
            matches!(&truth, Ok(Answer::Held { by, .. }) if by.len() == 1 && by[0].pids == [pid]),
            "{truth:?}"
        );
        let pages: Vec<u64> = {
            let mut p: Vec<u64> = honest.touched.borrow().iter().copied().collect();
            p.sort();
            p
        };
        // Every pointer the walk could have met, to be swapped for one another.
        let mut pointers = Vec::new();
        for page in &pages {
            let mut bytes = [0; PAGE];
            raw.page(*page, &mut bytes).unwrap();
            for word in 0..PAGE / 8 {
                let value = u64::from_le_bytes(bytes[word * 8..][..8].try_into().unwrap());
                if value != 0 {
                    pointers.push((page + word as u64 * 8, value));
                }
            }
        }
        assert_eq!(
            Guest::again(&honest, guest.placed).unwrap().who(&wanted),
            truth
        );
        // One byte of the build id off, and the kernel is another one.
        let id = guest.placed.physical + (at::BUILD_ID - at::TEXT);
        let turned = raw_word(&raw, id & !7) ^ 1 << ((id & 7) * 8);
        let forged = Forged {
            under: &raw,
            words: HashMap::from([(id & !7, turned)]),
            touched: RefCell::default(),
        };
        assert!(matches!(Guest::find(&forged), Err(Unknown::Kernel(_))));
        assert!(Guest::again(&forged, guest.placed).is_err());

        // The same bytes sprayed at every other place a kernel could be: the real one is still found.
        let spray = |at: u64, text: &[u8]| {
            let bytes = text
                .iter()
                .enumerate()
                .map(move |(n, b)| (at + n as u64, *b));
            bytes.fold(HashMap::new(), |mut words, (at, byte)| {
                let word = words
                    .entry(at & !7)
                    .or_insert_with(|| raw_word(&raw, at & !7));
                *word = *word & !(0xff << ((at & 7) * 8)) | u64::from(byte) << ((at & 7) * 8);
                words
            })
        };
        let mut words = HashMap::new();
        for base in
            (HUGE..raw.size - (at::BUILD_ID - at::TEXT) - PAGE as u64).step_by(HUGE as usize)
        {
            let apart = base.abs_diff(guest.placed.physical);
            if apart > 64 << 20 {
                words.extend(spray(
                    base + (at::LINUX_BANNER - at::TEXT),
                    BANNER.as_bytes(),
                ));
                words.extend(spray(base + (at::BUILD_ID - at::TEXT), &BUILD_ID));
            }
        }
        let count = words.len();
        let forged = Forged {
            under: &raw,
            words,
            touched: RefCell::default(),
        };
        assert_eq!(
            Guest::find(&forged).map(|g| g.placed),
            Ok(guest.placed),
            "{count} words sprayed"
        );
        println!("banner and build id sprayed ({count} words): found all the same");

        // A second kernel with page tables that lead back to it, as a process could make that guesses where its memory
        // lies: never taken for the real one, but both fit, and that ends in unknown.
        {
            let base = (HUGE..raw.size - (64 << 20))
                .step_by(HUGE as usize)
                .find(|b| b.abs_diff(guest.placed.physical) > 64 << 20)
                .unwrap();
            let there = |symbol: u64| base + (symbol - at::TEXT);
            let mut words = spray(there(at::LINUX_BANNER), BANNER.as_bytes());
            words.extend(spray(there(at::BUILD_ID), &BUILD_ID));
            words.extend(spray(there(at::INIT_TASK) + of::TASK_COMM, b"swapper\0"));
            words.extend(spray(there(at::INIT_TASK) + of::TASK_PID, &[0; 4]));
            words.insert(there(at::INIT_TASK) + of::TASK_GROUP_LEADER, at::INIT_TASK);
            let mut above = there(at::INIT_TOP_PGT);
            if guest.placed.root.levels == 5 {
                words.insert(above + 511 * 8, there(at::LEVEL4_KERNEL_PGT) | 3);
                above = there(at::LEVEL4_KERNEL_PGT);
            }
            words.insert(above + 511 * 8, there(at::LEVEL3_KERNEL_PGT) | 3);
            let middle = there(at::LEVEL3_KERNEL_PGT) + PAGE as u64;
            words.insert(there(at::LEVEL3_KERNEL_PGT) + 510 * 8, middle | 3);
            for n in 0..512 {
                // Mapped once: at the link address, and nowhere else.
                let to = if (8..40).contains(&n) {
                    (base + (n - 8) * HUGE) | 0x83
                } else {
                    0
                };
                words.insert(middle + n * 8, to);
            }
            let alone = Guest::place(
                &View::new(
                    &Forged {
                        under: &raw,
                        words: words.clone(),
                        touched: RefCell::default(),
                    },
                    None,
                ),
                base,
            );
            assert!(
                alone.is_ok(),
                "the second kernel must fit by itself: {alone:?}"
            );
            let forged = Forged {
                under: &raw,
                words,
                touched: RefCell::default(),
            };
            assert_eq!(
                Guest::find(&forged).err(),
                Some(Unknown::Kernel("more than one kernel in memory"))
            );
            println!("a second kernel that fits: unknown");
        }

        // What the guest's root can do on purpose: the holder's file moved to a process of its choice.
        {
            let view = guest.view();
            let file = view
                .u64(
                    view.u64(guest.sockets(&view, &wanted).unwrap()[0], of::SK_SOCKET)
                        .unwrap(),
                    of::SOCKET_FILE,
                )
                .unwrap();
            let slots = |task: u64| {
                let table = view
                    .u64(view.u64(task, of::TASK_FILES).unwrap(), of::FILES_FDT)
                    .unwrap();
                let most = u64::from(view.u32(table, of::FDT_MAX).unwrap());
                let first = view.u64(table, of::FDT_FD).unwrap();
                (0..most).map(move |n| first + n * 8)
            };
            let user =
                |t: &u64| u64::from(view.u32(*t, of::TASK_FLAGS).unwrap()) & of::FLAG_KTHREAD == 0;
            let all: Vec<u64> = guest
                .leaders(&view)
                .unwrap()
                .into_iter()
                .filter(user)
                .collect();
            let holder = *all
                .iter()
                .find(|t| view.u32(**t, of::TASK_PID) == Ok(pid))
                .unwrap();
            let chosen = *all
                .iter()
                .find(|t| view.u32(**t, of::TASK_PID) == Ok(1))
                .unwrap();
            let from = slots(holder).find(|s| view.u64(*s, 0) == Ok(file)).unwrap();
            let to = slots(chosen).find(|s| view.u64(*s, 0) == Ok(0)).unwrap();
            let forged = Forged {
                under: &raw,
                words: HashMap::from([
                    (view.translate(from).unwrap(), 0),
                    (view.translate(to).unwrap(), file),
                ]),
                touched: RefCell::default(),
            };
            let said = Guest::find(&forged).unwrap().who(&wanted);
            assert!(
                matches!(&said, Ok(Answer::Held { by, .. }) if by.len() == 1 && by[0].pids == [1]),
                "{said:?}"
            );
            println!(
                "two words written by the guest's root: another process is named, with nothing amiss"
            );
        }

        // The holder taken off the task list, as a rootkit does it: the connection stays, no one else is named.
        let view = guest.view();
        let holder = guest
            .leaders(&view)
            .unwrap()
            .into_iter()
            .find(|t| view.u32(*t, of::TASK_PID) == Ok(pid))
            .unwrap()
            + of::TASK_TASKS;
        let (after, before) = (view.u64(holder, 0).unwrap(), view.u64(holder, 8).unwrap());
        let words = HashMap::from([
            (view.translate(before).unwrap(), after),
            (view.translate(after + 8).unwrap(), before),
        ]);
        let forged = Forged {
            under: &raw,
            words,
            touched: RefCell::default(),
        };
        assert_eq!(
            Guest::find(&forged).unwrap().who(&wanted),
            Ok(Answer::Unheld {
                state: 1,
                open: true
            })
        );
        println!("holder taken off the task list: unheld");

        let mut seed = 0x9e37_79b9_7f4a_7c15;
        let (mut same, mut unknown, mut other, mut longest) = (0, 0, 0, std::time::Duration::ZERO);
        for round in 0..rounds {
            let mut words = HashMap::new();
            for _ in 0..=next(&mut seed) % 32 {
                let (at, value) = pointers[next(&mut seed) as usize % pointers.len()];
                let new = match next(&mut seed) % 4 {
                    0 => pointers[next(&mut seed) as usize % pointers.len()].1,
                    1 => value ^ 1 << (next(&mut seed) % 64),
                    2 => next(&mut seed),
                    _ => value.wrapping_add(8 * (next(&mut seed) % 512)),
                };
                words.insert(at, new);
            }
            let forged = Forged {
                under: &raw,
                words,
                touched: RefCell::default(),
            };
            let began = std::time::Instant::now();
            // Half of the time the kernel is looked for in the forged memory too.
            let answer = if round % 2 == 0 {
                Guest {
                    source: &forged,
                    placed: guest.placed,
                }
                .who(&wanted)
            } else {
                Guest::find(&forged).and_then(|g| g.who(&wanted))
            };
            longest = longest.max(began.elapsed());
            match answer {
                a if a == truth => same += 1,
                Err(_) => unknown += 1,
                Ok(_) => other += 1,
            }
        }
        // `other` is what a forger can do; it is counted so that no one takes this reader for more than it is.
        println!(
            "{rounds} forged memories: {same} same answer, {unknown} unknown, {other} another answer, longest {longest:?}"
        );
        assert!(longest.as_secs() < 10, "{longest:?}");
    }

    /// The two ways to keep a reader busy for ever: a list that never ends and tables that lead into themselves.
    #[test]
    fn a_walk_that_leads_round_is_given_up() {
        struct Looped;
        impl Source for Looped {
            fn size(&self) -> u64 {
                1 << 30
            }
            fn page(&self, offset: u64, into: &mut Page) -> Known<()> {
                // One page is every level of the tables and maps itself.
                let word = if offset == 0x1000 {
                    0x1003u64
                } else {
                    0xffff_8000_0000_1000
                };
                into.as_chunks_mut().0.fill(word.to_le_bytes());
                Ok(())
            }
        }
        let guest = Guest {
            source: &Looped,
            placed: Placed {
                physical: 0,
                slide: 0,
                root: Root {
                    table: 0x1000,
                    levels: 4,
                },
            },
        };
        let wanted = Connection {
            protocol: Protocol::Tcp,
            local: "1.1.1.1:1".parse().unwrap(),
            peer: "1.1.1.1:1".parse().unwrap(),
        };
        assert!(guest.who(&wanted).is_err());
        let view = guest.view();
        assert!(
            (0..MOST_TASKS * 100)
                .any(|_| matches!(view.u64(0xffff_8000_0000_1000, 0), Err(Unknown::TooMuch(_)))),
            "work on one page is bounded"
        );
    }

    #[test]
    fn a_guest_that_never_holds_still_is_given_up_in_time() {
        struct Slow;
        impl Source for Slow {
            fn size(&self) -> u64 {
                1 << 30
            }
            fn page(&self, _: u64, into: &mut Page) -> Known<()> {
                std::thread::sleep(Duration::from_millis(100));
                into.fill(0);
                Ok(())
            }
        }
        let guest = Guest {
            source: &Slow,
            placed: Placed {
                physical: 0,
                slide: 0,
                root: Root {
                    table: 0x1000,
                    levels: 4,
                },
            },
        };
        let (began, looks) = (Instant::now(), std::cell::Cell::new(0));
        let said = guest.twice(|view| {
            view.physical_u64(0)?;
            looks.set(looks.get() + 1);
            Ok(looks.get())
        });
        assert_eq!(said, Err(Unknown::TooMuch("time")));
        let took = began.elapsed();
        assert!(took < MOST_TIME + Duration::from_millis(500), "{took:?}");
    }

    #[test]
    fn another_kernel_is_refused() {
        struct Empty;
        impl Source for Empty {
            fn size(&self) -> u64 {
                64 << 20
            }
            fn page(&self, _: u64, into: &mut Page) -> Known<()> {
                into.fill(0);
                Ok(())
            }
        }
        assert!(matches!(Guest::find(&Empty), Err(Unknown::Kernel(_))));
    }
}
