//! How much of the gateway one machine may take, and all together.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

/// Questions a second, and at once after a pause.
const RATE: f64 = 50.0;
const BURST: f64 = 200.0;
/// Questions being answered; each holds one file descriptor at most.
const AT_ONCE: usize = 32;
const AT_ONCE_ALL: usize = 512;
/// The last places are only for machines that hold fewer than this: sixteen could else take them all.
const LAST: usize = AT_ONCE_ALL / 2;
const AT_ONCE_LAST: usize = 2;
const CONNECTIONS: usize = 8;
const CONNECTIONS_ALL: usize = 128;
/// Log lines a guest can cause: the worker never rotates a host service's log.
const LINES_RATE: f64 = 0.1;
const LINES_BURST: f64 = 20.0;
const MACHINES: usize = 4096;
const FORGET: Duration = Duration::from_secs(300);

struct Bucket {
    left: f64,
    at: Instant,
}

impl Bucket {
    fn take(&mut self, rate: f64, burst: f64, now: Instant) -> bool {
        let gone = now.saturating_duration_since(self.at).as_secs_f64();
        self.left = (self.left + gone * rate).min(burst);
        self.at = now;
        let ok = self.left >= 1.0;
        if ok {
            self.left -= 1.0;
        }
        ok
    }
}

struct Machine {
    questions: Bucket,
    lines: Bucket,
    left_out: u64,
    at_once: Arc<Semaphore>,
    seen: Instant,
}

/// Room for one question until it is dropped.
pub type Place = (OwnedSemaphorePermit, OwnedSemaphorePermit);

struct Connection {
    ip: IpAddr,
    /// Dropped with the entry, which tells the connection to end.
    open: oneshot::Sender<()>,
}

/// Room for one connection until it is dropped.
pub struct ConnectionPlace {
    all: Arc<Mutex<Vec<Connection>>>,
    /// Ends when the place goes to another machine.
    pub taken: oneshot::Receiver<()>,
}

impl Drop for ConnectionPlace {
    fn drop(&mut self) {
        self.taken.close();
        let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|c| !c.open.is_closed());
    }
}

pub struct Limits {
    at_once: Arc<Semaphore>,
    /// Oldest first.
    connections: Arc<Mutex<Vec<Connection>>>,
    machines: Mutex<HashMap<IpAddr, Machine>>,
}

impl Limits {
    pub fn new() -> Self {
        Self {
            at_once: Arc::new(Semaphore::new(AT_ONCE_ALL)),
            connections: Arc::default(),
            machines: Mutex::default(),
        }
    }

    /// None if there is no room to remember one more address.
    fn of<T>(&self, ip: IpAddr, now: Instant, then: impl FnOnce(&mut Machine) -> T) -> Option<T> {
        let mut machines = self.machines.lock().unwrap_or_else(PoisonError::into_inner);
        if machines.len() >= MACHINES && !machines.contains_key(&ip) {
            // What is still held keeps its semaphore, so forgetting would lift the limit.
            machines.retain(|_, m| {
                now.saturating_duration_since(m.seen) < FORGET
                    || m.at_once.available_permits() < AT_ONCE
            });
            if machines.len() >= MACHINES {
                return None;
            }
        }
        let machine = machines.entry(ip).or_insert_with(|| Machine {
            questions: Bucket {
                left: BURST,
                at: now,
            },
            lines: Bucket {
                left: LINES_BURST,
                at: now,
            },
            left_out: 0,
            at_once: Arc::new(Semaphore::new(AT_ONCE)),
            seen: now,
        });
        machine.seen = now;
        Some(then(machine))
    }

    pub fn question(&self, ip: IpAddr, now: Instant) -> Option<Place> {
        self.of(ip, now, |m| {
            let held = AT_ONCE - m.at_once.available_permits();
            if held >= AT_ONCE_LAST && self.at_once.available_permits() <= LAST {
                return None;
            }
            // The machine's own limit first, so that it never holds a place of the others.
            let own = m.at_once.clone().try_acquire_owned().ok()?;
            let all = self.at_once.clone().try_acquire_owned().ok()?;
            m.questions.take(RATE, BURST, now).then_some((own, all))
        })?
    }

    /// If all places are taken, the machine that holds most gives up its oldest connection, provided
    /// it holds more than `ip` does.
    pub fn connection(&self, ip: IpAddr) -> Option<ConnectionPlace> {
        let mut all = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut held: HashMap<IpAddr, usize> = HashMap::new();
        for connection in &*all {
            *held.entry(connection.ip).or_default() += 1;
        }
        let own = held.get(&ip).copied().unwrap_or(0);
        if own >= CONNECTIONS {
            return None;
        }
        if all.len() >= CONNECTIONS_ALL {
            let most = held.values().copied().max().filter(|most| *most > own)?;
            let oldest = all.iter().position(|c| held[&c.ip] == most)?;
            all.remove(oldest);
        }
        let (open, taken) = oneshot::channel();
        all.push(Connection { ip, open });
        let all = self.connections.clone();
        Some(ConnectionPlace { all, taken })
    }

    /// Whether a line about this machine may be logged; if so, how many were left out before it.
    pub fn line(&self, ip: IpAddr, now: Instant) -> Option<u64> {
        self.of(ip, now, |m| {
            if m.lines.take(LINES_RATE, LINES_BURST, now) {
                return Some(std::mem::take(&mut m.left_out));
            }
            m.left_out += 1;
            None
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 64, 0, 2));
    const B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 64, 0, 3));

    #[test]
    fn a_machine_has_a_rate_of_its_own() {
        let (limits, now) = (Limits::new(), Instant::now());
        let passed = (0..1000)
            .filter(|_| limits.question(A, now).is_some())
            .count();
        assert_eq!(passed, BURST as usize);
        assert!(limits.question(B, now).is_some());
        let later = now + Duration::from_secs(1);
        let passed = (0..1000)
            .filter(|_| limits.question(A, later).is_some())
            .count();
        assert_eq!(passed, RATE as usize);
    }

    #[test]
    fn what_is_held_counts_for_the_machine_and_for_all() {
        let (limits, now) = (Limits::new(), Instant::now());
        let held: Vec<_> = (0..100).filter_map(|_| limits.question(A, now)).collect();
        assert_eq!(held.len(), AT_ONCE);
        let ip = |i: u32| IpAddr::V4((0x0a40_0100 + i).into());
        let others: Vec<_> = (0..300)
            .flat_map(|i| (0..AT_ONCE).map(move |_| ip(i)))
            .filter_map(|ip| limits.question(ip, now))
            .collect();
        assert_eq!(held.len() + others.len(), AT_ONCE_ALL);
        drop(held);
        assert!(limits.question(B, now).is_some());
    }

    #[test]
    fn the_last_places_are_for_machines_that_hold_little() {
        let (limits, now) = (Limits::new(), Instant::now());
        let ip = |i: u32| IpAddr::V4((0x0a40_0100 + i).into());
        let held: Vec<_> = (0..40)
            .flat_map(|i| (0..100).map(move |_| ip(i)))
            .filter_map(|ip| limits.question(ip, now))
            .collect();
        // Eight machines take half, the other 32 two each.
        assert_eq!(held.len(), LAST + 32 * AT_ONCE_LAST);
        assert!(limits.question(B, now).is_some());
    }

    #[test]
    fn a_connection_ends_for_a_machine_that_holds_fewer() {
        let limits = Limits::new();
        let ip = |i: u32| IpAddr::V4((0x0a40_0100 + i).into());
        let mut first = limits.connection(B).unwrap();
        let mut held: Vec<_> = (0..20)
            .flat_map(|i| (0..100).map(move |_| ip(i)))
            .filter_map(|ip| limits.connection(ip))
            .collect();
        let ended = |place: &mut ConnectionPlace| {
            place.taken.try_recv() == Err(oneshot::error::TryRecvError::Closed)
        };
        let open = held.iter_mut().filter_map(|p| (!ended(p)).then_some(()));
        assert_eq!(open.count() + 1, CONNECTIONS_ALL);
        assert!(!ended(&mut first));
        assert!(limits.connection(A).is_some());
        assert!(!ended(&mut first));
        drop((first, held));
        assert!(limits.connections.lock().unwrap().is_empty());

        let one_each: Vec<_> = (0..128).filter_map(|i| limits.connection(ip(i))).collect();
        assert_eq!(one_each.len(), CONNECTIONS_ALL);
        assert!(
            limits.connection(ip(0)).is_none(),
            "it holds as many as the others"
        );
        assert!(limits.connection(A).is_some());
        drop(one_each);
        let own = (0..100).map(|_| limits.connection(A)).collect::<Vec<_>>();
        assert_eq!(own.iter().flatten().count(), CONNECTIONS);
    }

    #[test]
    fn left_out_lines_are_counted() {
        let (limits, now) = (Limits::new(), Instant::now());
        let lines = (0..50).filter(|_| limits.line(A, now).is_some()).count();
        assert_eq!(lines, LINES_BURST as usize);
        assert_eq!(limits.line(A, now + Duration::from_secs(10)), Some(30));
    }

    #[test]
    fn the_table_of_machines_is_bounded() {
        let (limits, now) = (Limits::new(), Instant::now());
        let ip = |i: u32| IpAddr::V4((0x0a40_0000 + i).into());
        let known = (0..5000)
            .filter(|i| limits.question(ip(*i), now).is_some())
            .count();
        assert_eq!(known, MACHINES);
        assert!(limits.question(ip(9999), now + FORGET).is_some());
    }
}
