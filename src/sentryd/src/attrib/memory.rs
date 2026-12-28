//! What the guest's own kernel says, read from the host by sentry-peek. Shown as it is, "unknown"
//! included. The guest's root can write that memory, so it decides nothing.

use std::cell::Cell;
use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use sentry_common::ctrl::{AttribBridgeRequest, MemoryAnswer, MemoryProcess};
use sentry_peek::abi::Control;
use sentry_peek::memory::{Known, Machine, Page, Source, Unknown};
use sentry_peek::walk::{Answer, Connection, Guest, Placed, Process, Protocol};
use tracing::{info, warn};

use super::plain;
use crate::DaemonState;
use crate::events::{RowId, Shares};

const MOST_WAITING: usize = 64;
const PER_SEC: u32 = 5;
const AT_ONCE: u32 = 10;
/// A lookup takes 2 to 4 ms; one that takes this long is made to.
const LOOKUP: Duration = Duration::from_millis(100);
/// The first one of a machine has to find the kernel.
const FIRST: Duration = Duration::from_millis(400);
/// One thread serves all machines, so one that keeps it this long has to wait.
const LONG: Duration = Duration::from_millis(50);
/// 64 MiB.
const MOST_PAGES: u32 = 16_384;
/// For this long.
const BARRED: Duration = Duration::from_secs(10);
const MOST_PROCESSES: usize = 16;
/// sentryd reads guest memory only with this set to 1 in its environment.
const SWITCH: &str = "VIRTAX_SENTRY_READ_GUEST_MEMORY";

/// Any process can send from another's port, connected or not, or keep its socket out of the answer.
const UDP: &str = "UDP: this is about the port, and another process can have sent it";

struct Job {
    state: Arc<DaemonState>,
    row: RowId,
    machine: String,
    wanted: Connection,
}

/// What waits for the one thread that reads.
struct Line<J> {
    /// Off unless the operator asks for it: it reads a tenant's memory.
    on: bool,
    jobs: SyncSender<J>,
    shares: Mutex<Shares<String>>,
}

static LINE: LazyLock<Line<Job>> = LazyLock::new(|| {
    let (jobs, taken) = sync_channel(MOST_WAITING);
    // Its own thread: a lookup is all reading, and a hostile guest can stretch it to its limit.
    if let Err(e) = std::thread::Builder::new()
        .name("peek".into())
        .spawn(move || work(&taken))
    {
        warn!(error = %e, "no attribution from guest memory");
    }
    // One switch for the whole node; a policy has no say in it.
    let on = std::env::var(SWITCH).is_ok_and(|value| value == "1");
    Line::new(jobs, on)
});

impl<J> Line<J> {
    fn new(jobs: SyncSender<J>, on: bool) -> Self {
        let shares = Mutex::new(Shares::new(PER_SEC, AT_ONCE));
        Self { on, jobs, shares }
    }

    fn off(&self) -> Option<MemoryAnswer> {
        (!self.on).then(|| MemoryAnswer {
            state: "off".into(),
            why: None,
            processes: Vec::new(),
        })
    }

    /// `Some`: there will be no lookup, and this is what to show.
    fn take_in(&self, machine: &str, job: J, now: Instant) -> Option<MemoryAnswer> {
        if !self.on {
            return self.off();
        }
        // Before the line, or one machine's flood would fill it for all.
        let share = self.shares.lock().unwrap().take(machine.to_string(), now);
        if share.is_none() {
            return Some(unknown("too many lookups for this machine"));
        }
        let full = self.jobs.try_send(job).is_err();
        full.then(|| unknown("too many lookups are waiting"))
    }
}

/// What to show if guest memory is not to be read at all.
pub fn off() -> Option<MemoryAnswer> {
    LINE.off()
}

pub fn unknown(why: impl Into<String>) -> MemoryAnswer {
    MemoryAnswer {
        state: "unknown".into(),
        why: Some(why.into()),
        processes: Vec::new(),
    }
}

/// Puts the lookup in line. `Some`: there will be none, and this is what to show.
pub fn ask(
    state: &Arc<DaemonState>,
    row: RowId,
    machine: &str,
    flow: &AttribBridgeRequest,
) -> Option<MemoryAnswer> {
    let Some(wanted) = connection(flow) else {
        return Some(unknown("neither TCP nor UDP"));
    };
    let job = Job {
        state: state.clone(),
        row,
        machine: machine.to_string(),
        wanted,
    };
    LINE.take_in(machine, job, Instant::now())
}

fn connection(flow: &AttribBridgeRequest) -> Option<Connection> {
    Some(Connection {
        protocol: match flow.proto {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            _ => return None,
        },
        local: SocketAddrV4::new(flow.vm_ip.parse().ok()?, flow.src_port),
        peer: SocketAddrV4::new(flow.dst_ip.parse().ok()?, flow.dst_port),
    })
}

fn work(jobs: &Receiver<Job>) {
    let mut reader = Reader::default();
    while let Ok(job) = jobs.recv() {
        let answer = reader.look_up(&job.machine, &job.wanted);
        let mut history = job.state.events.blocking_lock();
        job.row
            .amend(&mut history, |row| row.guest_kernel_memory = Some(answer));
    }
}

/// What is kept of a machine between lookups.
#[derive(Default)]
struct Seen {
    /// Each start of the machine has a region of its own, and its kernel lies elsewhere in it.
    region: String,
    placed: Option<Placed>,
    barred_until: Option<Instant>,
}

#[derive(Default)]
struct Reader {
    told: bool,
    seen: HashMap<String, Seen>,
}

impl Reader {
    fn look_up(&mut self, machine: &str, wanted: &Connection) -> MemoryAnswer {
        // Opened anew each time: a device left open would keep virtax from changing its module.
        let control = match Control::open() {
            Ok(control) => control,
            Err(e) => {
                if !std::mem::replace(&mut self.told, true) {
                    info!(error = %e, "guest memory cannot be read: no attribution from it");
                }
                return unknown(format!("the host module: {e}"));
            }
        };
        let regions = match control.regions() {
            Ok(regions) => regions,
            Err(e) => return unknown(format!("the regions: {e}")),
        };
        let memory = |machine: &str| format!("virtax-{machine}");
        if self.seen.len() > 1024 {
            self.seen
                .retain(|its, _| regions.iter().any(|r| r.memory == memory(its)));
        }
        let its: Vec<_> = regions
            .iter()
            .filter(|r| r.memory == memory(machine))
            .collect();
        // The module does not say where in the memory a region lies, so only a memory of one is read.
        let [region] = its[..] else {
            return unknown(format!(
                "the machine has {} memory regions, not 1",
                its.len()
            ));
        };
        if !region.taken {
            return unknown("no vmm runs the machine");
        }
        let source = Machine {
            control: &control,
            region: region.name.clone(),
            size: region.size,
        };
        let seen = self.seen.entry(machine.to_string()).or_default();
        if seen.region != region.name {
            seen.region.clone_from(&region.name);
            seen.placed = None;
        }
        seen.look(&source, wanted, Instant::now())
    }
}

impl Seen {
    fn look(&mut self, source: &dyn Source, wanted: &Connection, now: Instant) -> MemoryAnswer {
        if self.barred_until.is_some_and(|until| now < until) {
            return unknown("the lookup before this one took too long");
        }
        let first = self.placed.is_none();
        let began = Instant::now();
        let bounded = Bounded {
            under: source,
            until: began + if first { FIRST } else { LOOKUP },
            pages: Cell::new(MOST_PAGES),
            over: Cell::new(false),
        };
        let kept = self.placed.take();
        let guest = match kept.map(|placed| Guest::again(&bounded, placed)) {
            Some(Ok(guest)) => Ok(guest),
            _ => Guest::find(&bounded),
        };
        let answer = guest.and_then(|guest| {
            self.placed = Some(guest.placed);
            guest.who(wanted)
        });
        let found = first && answer.is_ok();
        if bounded.over.get() || began.elapsed() > LONG && !found {
            self.barred_until = Some(now + BARRED);
        }
        if bounded.over.get() {
            return unknown("the lookup took too long");
        }
        shown(wanted.protocol, answer)
    }
}

/// Ends a lookup by refusing it more pages and more steps.
struct Bounded<'a> {
    under: &'a dyn Source,
    until: Instant,
    pages: Cell<u32>,
    over: Cell<bool>,
}

impl Source for Bounded<'_> {
    fn size(&self) -> u64 {
        self.under.size()
    }

    fn page(&self, offset: u64, into: &mut Page) -> Known<()> {
        if self.pages.get() == 0 {
            self.over.set(true);
        }
        self.in_time()?;
        self.pages.set(self.pages.get() - 1);
        self.under.page(offset, into)
    }

    fn in_time(&self) -> Known<()> {
        if self.over.get() || Instant::now() >= self.until {
            self.over.set(true);
            return Err(Unknown::TooMuch("time"));
        }
        Ok(())
    }
}

/// In the guest's first pid namespace.
fn pid(process: &Process) -> u32 {
    process.pids.first().copied().unwrap_or(0)
}

fn shown(protocol: Protocol, answer: Known<Answer>) -> MemoryAnswer {
    let (state, by, hidden) = match answer {
        Err(why) => return unknown(plain(&format!("{why:?}"))),
        Ok(Answer::Absent) => ("absent", Vec::new(), None),
        Ok(Answer::Unheld { open, .. }) => {
            let hidden = "it is in use, but no process shows it";
            ("unheld", Vec::new(), open.then(|| hidden.to_string()))
        }
        Ok(Answer::Held { by, unheld, .. }) => {
            let hidden = format!("{unheld} more socket(s) fit and nobody shows them");
            ("held", by, (unheld > 0).then_some(hidden))
        }
    };
    let udp = (protocol == Protocol::Udp).then(|| UDP.to_string());
    let apart: Vec<_> = by.iter().take(MOST_PROCESSES).filter(|p| p.apart).collect();
    let apart: Vec<_> = apart.iter().map(|p| pid(p).to_string()).collect();
    let apart =
        (!apart.is_empty()).then(|| format!("any path can be made up by {}", apart.join(", ")));
    let more = by.len().saturating_sub(MOST_PROCESSES);
    let more = (more > 0).then(|| format!("{more} more hold it"));
    let why: Vec<_> = [udp, hidden, apart, more].into_iter().flatten().collect();
    let why = (!why.is_empty()).then(|| why.join("; "));
    let processes = by.into_iter().take(MOST_PROCESSES);
    MemoryAnswer {
        state: state.into(),
        why,
        processes: processes
            .map(|p| MemoryProcess {
                pid: pid(&p),
                comm: plain(&p.name),
                exe: p.exe.as_deref().map(plain),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry_peek::abi::PAGE;
    use sentry_peek::table::{BANNER, BUILD_ID, at, of};

    /// A memory of `size` whose every page takes `slow` to come and holds nothing.
    struct Empty {
        size: u64,
        slow: Duration,
        read: Cell<u32>,
    }

    impl Source for Empty {
        fn size(&self) -> u64 {
            self.size
        }

        fn page(&self, _: u64, into: &mut Page) -> Known<()> {
            self.read.set(self.read.get() + 1);
            std::thread::sleep(self.slow);
            into.fill(0);
            Ok(())
        }
    }

    fn wanted() -> Connection {
        Connection {
            protocol: Protocol::Tcp,
            local: "10.64.0.2:40000".parse().unwrap(),
            peer: "1.1.1.1:443".parse().unwrap(),
        }
    }

    #[test]
    fn a_lookup_ends_in_time_and_its_machine_has_to_wait() {
        let slow = Empty {
            size: 1 << 40,
            slow: Duration::from_millis(1),
            read: Cell::new(0),
        };
        let mut seen = Seen::default();
        let began = Instant::now();
        let answer = seen.look(&slow, &wanted(), began);
        // Every page would take 3 days; the rest is room for a busy machine.
        assert!(began.elapsed() < FIRST * 10, "{:?}", began.elapsed());
        assert_eq!(answer, unknown("the lookup took too long"));
        let read = slow.read.get();
        assert!(read > 0);
        let answer = seen.look(&slow, &wanted(), began + BARRED / 2);
        assert_eq!((answer.state.as_str(), slow.read.get()), ("unknown", read));
        seen.look(&slow, &wanted(), began + BARRED * 2);
        assert!(slow.read.get() > read);
    }

    /// A kernel as the guest's root can write it.
    struct Forged(HashMap<u64, Page>);

    const HUGE: u64 = 2 << 20;
    const LEFT: u64 = 0xffff_ffff_8000_0000;

    impl Forged {
        /// The first task and nothing else.
        fn kernel() -> Self {
            let here = |symbol: u64| HUGE + (symbol - at::TEXT);
            let mut kernel = Self(HashMap::new());
            kernel.put(here(at::LINUX_BANNER), BANNER.as_bytes());
            kernel.put(here(at::BUILD_ID), &BUILD_ID);
            let middle = here(at::LEVEL3_KERNEL_PGT) + PAGE as u64;
            let mut word = |at: u64, value: u64| kernel.put(at, &value.to_le_bytes());
            word(
                here(at::INIT_TOP_PGT) + 511 * 8,
                here(at::LEVEL3_KERNEL_PGT) | 3,
            );
            word(here(at::LEVEL3_KERNEL_PGT) + 510 * 8, middle | 3);
            for n in 8..72 {
                word(middle + n * 8, ((n - 7) * HUGE) | 0x83);
            }
            let name = u64::from_le_bytes(*b"swapper/");
            kernel.word(at::INIT_TASK + of::TASK_COMM, name);
            kernel.word(at::INIT_TASK + of::TASK_GROUP_LEADER, at::INIT_TASK);
            kernel
        }

        /// By the kernel's own address.
        fn word(&mut self, at: u64, value: u64) {
            self.put(HUGE + (at - at::TEXT), &value.to_le_bytes());
        }

        /// Every node leads to the next and back.
        fn round(&mut self, nodes: &[u64]) {
            for (n, node) in nodes.iter().enumerate() {
                let next = nodes[(n + 1) % nodes.len()];
                self.word(*node, next);
                self.word(next + 8, *node);
            }
        }

        /// 100 processes that share one ring of 60,000 threads.
        fn ring() -> Self {
            let mut ring = Self::kernel();
            let (tasks, threads) = (LEFT + 40 * HUGE, LEFT + 50 * HUGE);
            let signal = threads - of::SIGNAL_THREADS;
            let task = |n: u64| tasks + n * PAGE as u64;
            let first = std::iter::once(at::INIT_TASK);
            let all = first.chain((0..100).map(task));
            let all: Vec<_> = all.map(|task| task + of::TASK_TASKS).collect();
            ring.round(&all);
            // 32 bytes each, so that what would be a thread's files reads as none.
            let all: Vec<_> = (0..60_000).map(|n| threads + n * 32).collect();
            ring.round(&all);
            for n in 0..100 {
                ring.word(task(n) + of::TASK_SIGNAL, signal);
            }
            ring.connection();
            ring
        }

        /// The socket of `wanted`, held by nobody yet; its file.
        fn connection(&mut self) -> u64 {
            let bucket = LEFT + 60 * HUGE;
            let (sk, socket, file) = (bucket + 0x1000, bucket + 0x2000, bucket + 0x3000);
            let wanted = wanted();
            let four = |ip: &std::net::Ipv4Addr| u64::from(u32::from_le_bytes(ip.octets()));
            self.word(at::TCP_HASHINFO + of::HASHINFO_EHASH, bucket);
            self.word(at::TCP_HASHINFO + of::HASHINFO_EHASH_MASK, 0);
            self.word(bucket, sk + of::SK_NULLS_NODE);
            self.word(sk + of::SK_NULLS_NODE, 1);
            let mut field = |at: u64, bytes: &[u8]| self.put(HUGE + (sk + at - at::TEXT), bytes);
            field(of::SK_FAMILY, &2u16.to_le_bytes());
            field(of::SK_STATE, &[2]);
            field(of::SK_NUM, &wanted.local.port().to_le_bytes());
            field(of::SK_DPORT, &wanted.peer.port().to_be_bytes());
            field(of::SK_DADDR, &four(wanted.peer.ip()).to_le_bytes()[..4]);
            field(
                of::SK_RCV_SADDR,
                &four(wanted.local.ip()).to_le_bytes()[..4],
            );
            field(of::SK_NET, &at::INIT_NET.to_le_bytes());
            field(of::SK_SOCKET, &socket.to_le_bytes());
            self.word(socket + of::SOCKET_FILE, file);
            self.word(socket + of::SOCKET_SK, sk);
            self.word(file + of::FILE_OP, at::SOCKET_FILE_OPS);
            self.word(file + of::FILE_PRIVATE, socket);
            file
        }

        /// `count` processes, each with a table of `slots` open files that no one else is asked about;
        /// the last one has `wanted` in its last slot.
        fn files(count: u64, slots: u64) -> Self {
            let mut guest = Self::kernel();
            let file = guest.connection();
            let (tasks, tables) = (LEFT + 40 * HUGE, LEFT + 50 * HUGE);
            let (pages, page) = (LEFT + 52 * HUGE, PAGE as u64);
            let task = |n: u64| tasks + n * 2 * page;
            let all = std::iter::once(at::INIT_TASK).chain((0..count).map(task));
            let all: Vec<_> = all.map(|task| task + of::TASK_TASKS).collect();
            guest.round(&all);
            for n in 0..count {
                let (its, own) = (task(n), tables + n * 2 * page);
                let (files, table, signal) = (own, own + 0x400, own + 0x800);
                let (numbers, cred) = (own + 0xa00, own + 0xc00);
                guest.round(&[signal + of::SIGNAL_THREADS, its + of::TASK_THREAD_NODE]);
                guest.word(its + of::TASK_SIGNAL, signal);
                guest.word(its + of::TASK_PID, (n + 1) | (n + 1) << 32);
                guest.word(its + of::TASK_GROUP_LEADER, its);
                guest.word(its + of::TASK_REAL_PARENT, at::INIT_TASK);
                guest.word(its + of::TASK_THREAD_PID, numbers);
                guest.word(numbers + of::PID_NUMBERS + of::UPID_NR, n + 1);
                guest.word(its + of::TASK_CRED, cred);
                guest.word(cred + of::CRED_USER_NS, at::INIT_USER_NS);
                guest.word(its + of::TASK_FILES, files);
                guest.word(files + of::FILES_FDT, table);
                // The long table is one for all: only the last one's end differs.
                let last = n + 1 == count;
                let first = if last { pages + slots * 8 } else { pages };
                guest.word(table + of::FDT_FD, first);
                guest.put(
                    HUGE + (table + of::FDT_MAX - at::TEXT),
                    &(slots as u32).to_le_bytes(),
                );
            }
            for n in 0..2 * slots {
                guest.word(pages + n * 8, LEFT + 40 * HUGE + n * 8);
            }
            guest.word(pages + (2 * slots - 1) * 8, file);
            guest
        }

        fn put(&mut self, at: u64, bytes: &[u8]) {
            for (at, byte) in (at..).zip(bytes) {
                let within = at % PAGE as u64;
                let page = self.0.entry(at - within).or_insert([0; PAGE]);
                page[within as usize] = *byte;
            }
        }
    }

    /// What this thread has allocated: now, and at most.
    struct Counting;

    thread_local! {
        static LIVE: Cell<usize> = const { Cell::new(0) };
        static MOST: Cell<usize> = const { Cell::new(0) };
    }

    // SAFETY: the system's allocator does it all; two numbers are kept beside it.
    unsafe impl std::alloc::GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            let live = LIVE.get().wrapping_add(layout.size());
            LIVE.set(live);
            // Freed here and allocated elsewhere, it can be less than nothing.
            if live < usize::MAX / 2 {
                MOST.set(MOST.get().max(live));
            }
            unsafe { std::alloc::System.alloc(layout) }
        }

        unsafe fn dealloc(&self, at: *mut u8, layout: std::alloc::Layout) {
            LIVE.set(LIVE.get().wrapping_sub(layout.size()));
            unsafe { std::alloc::System.dealloc(at, layout) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    /// F6: 2 MiB of open files each, which any user of the guest can have.
    #[test]
    fn very_many_open_files_cost_little_memory() {
        let guest = Forged::files(100, 1 << 18);
        let before = LIVE.get();
        MOST.set(before);
        let answer = Seen::default().look(&guest, &wanted(), Instant::now());
        let most = MOST.get() - before;
        println!("{} KiB, {answer:?}", most >> 10);
        assert!(most < 4 << 20, "{} KiB", most >> 10);
    }

    #[test]
    fn the_holder_is_found_at_the_end_of_a_long_table() {
        let guest = Forged::files(3, 4096);
        let answer = Seen::default().look(&guest, &wanted(), Instant::now());
        assert_eq!((answer.state.as_str(), answer.why), ("held", None));
        let pids: Vec<_> = answer.processes.iter().map(|p| p.pid).collect();
        assert_eq!(pids, [3]);
    }

    impl Source for Forged {
        fn size(&self) -> u64 {
            512 << 20
        }

        fn page(&self, offset: u64, into: &mut Page) -> Known<()> {
            *into = self.0.get(&offset).copied().unwrap_or([0; PAGE]);
            Ok(())
        }
    }

    #[test]
    fn work_on_pages_that_are_read_already_ends_in_time_too() {
        let ring = Forged::ring();
        let mut seen = Seen::default();
        let mut now = Instant::now();
        for limit in [FIRST, LOOKUP, LOOKUP] {
            let began = Instant::now();
            let answer = seen.look(&ring, &wanted(), now);
            let took = began.elapsed();
            println!("{took:?} {answer:?}");
            assert!(took < limit + LOOKUP, "{took:?}");
            // On a fast processor the limit on steps is there before the one on time.
            let ends = ["the lookup took too long", "TooMuch(\"steps\")"];
            assert!(ends.map(unknown).contains(&answer), "{answer:?}");
            assert!(seen.placed.is_some(), "the kernel must be found");
            now += BARRED / 2;
            assert!(
                seen.look(&ring, &wanted(), now)
                    .why
                    .unwrap()
                    .contains("before this one")
            );
            now += BARRED;
        }
    }

    #[test]
    fn a_machine_whose_lookups_are_long_but_in_time_waits_too() {
        // One place where a kernel could be across three tables: 2 distinct banner pages read (120 ms,
        // at most 3 reads / 180 ms if banner pages diverge; > LONG 50 ms, < FIRST 400 ms).
        let slow = Empty {
            size: 26 << 20,
            slow: Duration::from_millis(60),
            read: Cell::new(0),
        };
        let mut seen = Seen::default();
        let answer = seen.look(&slow, &wanted(), Instant::now());
        assert!(answer.why.unwrap().starts_with("Kernel("));
        assert!(seen.barred_until.is_some());
    }

    #[test]
    fn nothing_is_read_unless_it_is_switched_on() {
        let (jobs, taken) = sync_channel(MOST_WAITING);
        let line = Line::new(jobs, false);
        let said = line.take_in("a", (), Instant::now()).unwrap();
        assert_eq!((said.state.as_str(), said.why), ("off", None));
        assert!(taken.try_recv().is_err());
        // Nobody sets it for the tests, nor for a sentryd that is just installed.
        assert_eq!(off().unwrap().state, "off");
    }

    #[test]
    fn a_lookup_reads_no_more_than_its_share() {
        let big = Empty {
            size: 1 << 40,
            slow: Duration::ZERO,
            read: Cell::new(0),
        };
        Seen::default().look(&big, &wanted(), Instant::now());
        assert!(big.read.get() <= MOST_PAGES);
    }

    #[test]
    fn another_kernel_is_unknown_and_no_reason_to_wait() {
        let other = Empty {
            size: 64 << 20,
            slow: Duration::ZERO,
            read: Cell::new(0),
        };
        let mut seen = Seen::default();
        let answer = seen.look(&other, &wanted(), Instant::now());
        assert_eq!(answer.state, "unknown");
        assert!(answer.why.unwrap().starts_with("Kernel("));
        assert!(seen.barred_until.is_none() && seen.placed.is_none());
    }

    #[test]
    fn every_answer_is_shown_as_what_it_is() {
        let process = |pid, name: &str| Process {
            pids: vec![pid, 3],
            parent: 1,
            name: name.into(),
            uid: 0,
            apart: false,
            exe: Some("/bin/a\u{1b}[2J".into()),
            started_ns: 1,
            kernel: false,
        };
        let held = |by| {
            Ok(Answer::Held {
                state: 2,
                port_only: false,
                sockets: 1,
                unheld: 0,
                by,
            })
        };
        let udp = |answer| shown(Protocol::Udp, answer).why.unwrap();
        let shown = |answer| shown(Protocol::Tcp, answer);
        let one = shown(held(vec![process(80, "curl\n")]));
        assert_eq!((one.state.as_str(), one.why), ("held", None));
        assert_eq!(one.processes[0].pid, 80);
        assert_eq!(one.processes[0].comm, "curl\\n");
        assert_eq!(one.processes[0].exe.as_deref(), Some("/bin/a\\u{1b}[2J"));
        // A connected UDP socket too is only a match by port.
        assert!(udp(held(vec![process(80, "dig")])).contains("another process"));
        assert!(udp(Ok(Answer::Absent)).contains("another process"));
        let crowd = || vec![process(1, "x"); MOST_PROCESSES + 5];
        assert!(udp(held(crowd())).contains("; 5 more hold it"));
        let many = shown(held(crowd()));
        assert_eq!(many.processes.len(), MOST_PROCESSES);
        assert_eq!(many.why.as_deref(), Some("5 more hold it"));

        let unheld = |open| shown(Ok(Answer::Unheld { state: 1, open }));
        assert_eq!(
            (unheld(false).state.as_str(), unheld(false).why),
            ("unheld", None)
        );
        assert!(unheld(true).why.unwrap().contains("no process shows it"));
        let mut own = process(80, "x");
        own.apart = true;
        let own = shown(Ok(Answer::Held {
            state: 2,
            port_only: false,
            sockets: 2,
            unheld: 1,
            by: vec![own],
        }));
        assert_eq!(
            own.why.as_deref(),
            Some("1 more socket(s) fit and nobody shows them; any path can be made up by 80")
        );
        assert_eq!(shown(Ok(Answer::Absent)).state, "absent");
        let torn = shown(Err(Unknown::Torn("a list that does not lead back")));
        assert_eq!(torn.state, "unknown");
        assert!(torn.why.unwrap().contains("does not lead back"));
    }

    #[test]
    fn a_machine_that_floods_leaves_the_line_open_for_others() {
        let (jobs, _taken) = sync_channel(MOST_WAITING);
        let (line, now) = (Line::new(jobs, true), Instant::now());
        let refused = (0..1000).filter(|_| line.take_in("flood", (), now).is_some());
        assert_eq!(refused.count(), 1000 - AT_ONCE as usize);
        assert_eq!(line.take_in("other", (), now), None);
    }

    #[test]
    fn only_tcp_and_udp_have_a_socket_to_look_for() {
        let flow = |proto| AttribBridgeRequest {
            vm_ip: "10.64.0.2".into(),
            src_port: 40_000,
            dst_ip: "1.1.1.1".into(),
            dst_port: 443,
            proto,
        };
        assert_eq!(connection(&flow(6)), Some(wanted()));
        assert_eq!(connection(&flow(17)).unwrap().protocol, Protocol::Udp);
        assert_eq!(connection(&flow(1)), None);
    }
}
