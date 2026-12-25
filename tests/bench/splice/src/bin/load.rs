//! Load for the bench, both ends. Each connection opens with a real ClientHello and an answer shaped like a
//! ServerHello, then one command in a TLS record; what follows has the framing of TLS records and is not
//! encrypted, so the cost of ciphers hides nothing.
//!
//!   bench-load serve ADDRESS                  the server outside the node, port 443
//!   bench-load dns ADDRESS NAME=ADDRESS...    its name server
//!   bench-load KIND CONNECTIONS SECONDS RESOLVER NAME HELLO     in the machine; KIND is one of
//!     up down    bulk, as fast as it goes        ask   small requests, one after the other on each connection
//!     hold       a small request every 100 ms on each connection, and new connections every 100 ms beside them
//!     names      lookups one after the other
//! A client prints one line of JSON.

#[path = "../dns.rs"]
mod dns;

use std::io::{Error, ErrorKind, Read, Result, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RECORD: usize = 5 + 16384;
const BLOCK: usize = RECORD * 16;
const ASK: usize = 128;
const REPLY: usize = 512;
const SAID: usize = 48;
const PAUSE: Duration = Duration::from_millis(100);

fn record(length: usize) -> Vec<u8> {
    let mut bytes = vec![b'x'; length];
    bytes[..5].copy_from_slice(&[23, 3, 3, ((length - 5) >> 8) as u8, (length - 5) as u8]);
    bytes
}

fn block() -> Vec<u8> {
    record(RECORD).repeat(BLOCK / RECORD)
}

fn main() -> Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let argument = |at: usize| arguments.get(at).map(String::as_str).unwrap_or_default();
    match argument(0) {
        "serve" => serve(argument(1)),
        "dns" => names(argument(1), &arguments[2..]),
        kind => {
            let count = argument(1).parse().expect("connections");
            let client = Arc::new(Client {
                time: Duration::from_secs_f64(argument(2).parse().expect("seconds")),
                resolver: (argument(3).parse::<Ipv4Addr>().expect("resolver"), 53).into(),
                name: argument(4).to_owned(),
                hello: std::fs::read(argument(5))?,
            });
            println!("{}", client.run(kind, count)?);
            Ok(())
        }
    }
}

fn names(address: &str, known: &[String]) -> Result<()> {
    let socket = UdpSocket::bind((address, 53))?;
    let mut message = [0; 1500];
    loop {
        let (length, from) = socket.recv_from(&mut message)?;
        let asked = &message[..length];
        let Some((name, kind, end)) = dns::question(asked) else {
            continue;
        };
        let found = known
            .iter()
            .find_map(|pair| pair.strip_prefix(&name)?.strip_prefix('=')?.parse().ok());
        let code = if found.is_some() { 0 } else { 3 };
        socket.send_to(
            &dns::answer(asked, end, code, found.filter(|_| kind == dns::A), 300),
            from,
        )?;
    }
}

fn serve(address: &str) -> Result<()> {
    for connection in TcpListener::bind((address, 443))?.incoming().flatten() {
        std::thread::spawn(move || served(connection));
    }
    Ok(())
}

fn served(mut c: TcpStream) -> Result<()> {
    c.set_nodelay(true)?;
    let mut head = [0; 5];
    c.read_exact(&mut head)?;
    let mut hello = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
    c.read_exact(&mut hello)?;
    // As a ServerHello: sentry lets nothing follow a hello before the server has answered in TLS.
    let mut said = record(SAID);
    (said[0], said[5]) = (22, 2);
    c.write_all(&said)?;
    let mut command = [0; 10];
    c.read_exact(&mut command)?;
    let time = Duration::from_millis(u32::from_be_bytes(command[6..].try_into().unwrap()).into());
    let (began, mut bytes, mut block) = (Instant::now(), 0_u64, block());
    match command[5] {
        b'u' => {
            loop {
                match c.read(&mut block)? {
                    0 => break,
                    read => bytes += read as u64,
                }
            }
            c.write_all(&bytes.to_be_bytes())?;
        }
        b'd' => {
            while began.elapsed() < time {
                c.write_all(&block)?;
            }
            c.shutdown(Shutdown::Write)?;
            let _ = c.read(&mut block);
        }
        _ => {
            let (mut asked, reply) = ([0; ASK], record(REPLY));
            while c.read_exact(&mut asked).is_ok() {
                c.write_all(&reply)?;
            }
        }
    }
    Ok(())
}

struct Client {
    time: Duration,
    resolver: SocketAddr,
    name: String,
    hello: Vec<u8>,
}

impl Client {
    fn resolve(&self) -> Result<Ipv4Addr> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.connect(self.resolver)?;
        socket.set_read_timeout(Some(Duration::from_secs(1)))?;
        let mut message = [0; 1500];
        socket.send(&dns::ask(77, &self.name))?;
        let length = socket.recv(&mut message)?;
        let (found, _) =
            dns::addresses(&message[..length], 77).ok_or(Error::from(ErrorKind::NotFound))?;
        Ok(found[0])
    }

    fn open(&self, address: Ipv4Addr, command: u8) -> Result<TcpStream> {
        let mut c = TcpStream::connect_timeout(&(address, 443).into(), Duration::from_secs(1))?;
        c.set_nodelay(true)?;
        c.write_all(&self.hello)?;
        c.set_read_timeout(Some(Duration::from_secs(1)))?;
        c.read_exact(&mut [0; SAID])?;
        c.set_read_timeout(None)?;
        let mut first = vec![23, 3, 3, 0, 5, command];
        first.extend((self.time.as_millis() as u32).to_be_bytes());
        c.write_all(&first)?;
        Ok(c)
    }

    fn run(self: Arc<Self>, kind: &str, count: usize) -> Result<String> {
        if kind == "names" {
            let mut took = Vec::new();
            for _ in 0..count {
                let asked = Instant::now();
                self.resolve()?;
                took.push(asked.elapsed().as_micros() as u64);
            }
            return Ok(format!("{{\"us\":{took:?}}}"));
        }
        let address = self.resolve()?;
        let command = match kind {
            "up" => b'u',
            "down" => b'd',
            _ => b'e',
        };
        let mut open = Vec::new();
        for _ in 0..count {
            open.push(self.open(address, command)?);
        }
        let began = Instant::now();
        if kind == "hold" {
            return self.hold(open, began);
        }
        let threads: Vec<_> = open
            .into_iter()
            .map(|c| {
                let client = Arc::clone(&self);
                std::thread::spawn(move || match command {
                    b'u' => client.up(c, began).map(|bytes| (bytes, Vec::new())),
                    b'd' => down(c).map(|bytes| (bytes, Vec::new())),
                    _ => client.ask(c, began),
                })
            })
            .collect();
        let (mut total, mut took) = (0, Vec::new());
        for thread in threads {
            let (one, times) = thread.join().unwrap()?;
            total += one;
            took.extend(times);
        }
        let seconds = began.elapsed().as_secs_f64();
        took.sort_unstable();
        let at = |part: f64| {
            took.get((took.len() as f64 * part) as usize)
                .copied()
                .unwrap_or(0)
        };
        Ok(format!(
            "{{\"total\":{total},\"seconds\":{seconds:.4},\"p50_us\":{},\"p99_us\":{}}}",
            at(0.5),
            at(0.99)
        ))
    }

    /// The bytes the server says it read.
    fn up(&self, mut c: TcpStream, began: Instant) -> Result<u64> {
        let block = block();
        while began.elapsed() < self.time {
            c.write_all(&block)?;
        }
        c.shutdown(Shutdown::Write)?;
        let mut told = [0; 8];
        c.read_exact(&mut told)?;
        Ok(u64::from_be_bytes(told))
    }

    fn ask(&self, mut c: TcpStream, began: Instant) -> Result<(u64, Vec<u64>)> {
        let (asks, mut reply, mut took) = (record(ASK), [0; REPLY], Vec::new());
        while began.elapsed() < self.time {
            let asked = Instant::now();
            c.write_all(&asks)?;
            c.read_exact(&mut reply)?;
            took.push(asked.elapsed().as_micros() as u64);
        }
        Ok((took.len() as u64, took))
    }

    fn hold(self: Arc<Self>, open: Vec<TcpStream>, began: Instant) -> Result<String> {
        let held: Vec<_> = open
            .into_iter()
            .map(|mut c| {
                let time = self.time;
                std::thread::spawn(move || {
                    let (asks, mut reply, mut slowest) = (record(ASK), [0; REPLY], Duration::ZERO);
                    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    while began.elapsed() < time {
                        let asked = Instant::now();
                        if let Err(error) =
                            c.write_all(&asks).and_then(|()| c.read_exact(&mut reply))
                        {
                            return format!(
                                "\"cut after {} ms: {:?}\"",
                                began.elapsed().as_millis(),
                                error.kind()
                            );
                        }
                        slowest = slowest.max(asked.elapsed());
                        std::thread::sleep(PAUSE);
                    }
                    format!("\"open, slowest reply {} ms\"", slowest.as_millis())
                })
            })
            .collect();
        let known = self.resolve()?;
        let beside = Arc::clone(&self);
        let beside = std::thread::spawn(move || beside.new_ones(Some(known), began));
        let asking = self.new_ones(None, began);
        let known = beside.join().unwrap();
        let held: Vec<String> = held
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        Ok(format!(
            "{{\"open\":[{}],\"new\":{asking},\"new_address_known\":{known}}}",
            held.join(",")
        ))
    }

    /// New connections until the time is over, with a lookup each or to an address looked up before.
    fn new_ones(&self, known: Option<Ipv4Addr>, began: Instant) -> String {
        let (mut good, mut failed, mut last, mut gap) = (0, 0, began, Duration::ZERO);
        while began.elapsed() < self.time {
            match self.new_one(known) {
                Ok(()) => {
                    good += 1;
                    gap = gap.max(last.elapsed());
                    last = Instant::now();
                }
                Err(_) => failed += 1,
            }
            std::thread::sleep(PAUSE);
        }
        let gap = gap.max(last.elapsed()).as_millis();
        format!("{{\"good\":{good},\"failed\":{failed},\"longest_without_ms\":{gap}}}")
    }

    fn new_one(&self, known: Option<Ipv4Addr>) -> Result<()> {
        let address = known.map_or_else(|| self.resolve(), Ok)?;
        let mut c = self.open(address, b'e')?;
        c.set_read_timeout(Some(Duration::from_secs(1)))?;
        c.write_all(&record(ASK))?;
        c.read_exact(&mut [0; REPLY])
    }
}

fn down(mut c: TcpStream) -> Result<u64> {
    let (mut block, mut bytes) = (block(), 0);
    loop {
        match c.read(&mut block)? {
            0 => return Ok(bytes),
            read => bytes += read as u64,
        }
    }
}
