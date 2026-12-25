//! The simple way to hold machines to a list of names, as the reference for the bench: a virtax host
//! service that is their only way out. The machine runs with egress none and uses this service as its
//! name server. An allowed name is answered with the service's own address. On port 443 the service
//! reads the ClientHello (rustls), checks the name, dials that name itself and relays.
//!
//! Left out, each a cost it is spared here: a list for each machine (Hosted/WhoIs), counting, a log of
//! what was refused, DNS over TCP, ports other than 443.

#[path = "dns.rs"]
mod dns;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest, copy_bidirectional_with_sizes};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const HELLO_WITHIN: Duration = Duration::from_secs(10);
const DIAL_WITHIN: Duration = Duration::from_secs(5);
const LARGEST_HELLO: usize = 64 << 10;
const TTL: u32 = 60;
const COPY: usize = 128 << 10;
const PIPE: usize = 1 << 20;

#[derive(Deserialize)]
struct Config {
    allow: HashSet<String>,
    upstream_dns: SocketAddr,
    /// "splice" moves pages through a pipe with splice(2), "copy" copies them through this process.
    relay: Relay,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Relay {
    Splice,
    Copy,
}

struct Service {
    config: Config,
    known: Mutex<HashMap<String, (Vec<Ipv4Addr>, Instant)>>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let argument =
        |name: &str| std::env::args().find_map(|given| given.strip_prefix(name).map(str::to_owned));
    let listen: Ipv4Addr = argument("--listen=").context("no --listen=")?.parse()?;
    let config = std::fs::read(argument("--config=").context("no --config=")?)?;
    let service = Arc::new(Service {
        config: serde_json::from_slice(&config)?,
        known: Mutex::default(),
    });
    let names = UdpSocket::bind((listen, 53)).await.context("port 53")?;
    let connections = TcpListener::bind((listen, 443)).await.context("port 443")?;
    println!("listening on {listen}");
    let answering = Arc::clone(&service);
    tokio::spawn(async move { answering.names(names, listen).await });
    loop {
        match connections.accept().await {
            Ok((machine, from)) => {
                let service = Arc::clone(&service);
                tokio::spawn(async move {
                    if let Err(error) = service.connection(machine).await {
                        println!("{from}: {error:#}");
                    }
                });
            }
            Err(error) => {
                println!("accept: {error}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

impl Service {
    async fn names(&self, socket: UdpSocket, own: Ipv4Addr) {
        let mut message = [0; 1500];
        loop {
            let Ok((length, from)) = socket.recv_from(&mut message).await else {
                continue;
            };
            let asked = &message[..length];
            let Some((name, kind, end)) = dns::question(asked) else {
                continue;
            };
            let reply = match self.config.allow.contains(&name) {
                true => dns::answer(asked, end, 0, (kind == dns::A).then_some(own), TTL),
                false => dns::answer(asked, end, 3, None, 0),
            };
            let _ = socket.send_to(&reply, from).await;
        }
    }

    async fn connection(&self, mut machine: TcpStream) -> anyhow::Result<()> {
        machine.set_nodelay(true)?;
        let (name, hello) = timeout(HELLO_WITHIN, read_hello(&mut machine))
            .await
            .context("no hello in time")??;
        if !self.config.allow.contains(&name) {
            bail!("{name} is not allowed");
        }
        let mut server = self.dial(&name).await?;
        server.set_nodelay(true)?;
        server.write_all(&hello).await?;
        // How a connection ends is the two ends' matter.
        let _ = match self.config.relay {
            Relay::Copy => copy_bidirectional_with_sizes(&mut machine, &mut server, COPY, COPY)
                .await
                .map(|_| ()),
            Relay::Splice => {
                tokio::try_join!(pump(&machine, &server), pump(&server, &machine)).map(|_| ())
            }
        };
        Ok(())
    }

    async fn dial(&self, name: &str) -> anyhow::Result<TcpStream> {
        for address in self.resolve(name).await? {
            if let Ok(Ok(server)) = timeout(DIAL_WITHIN, TcpStream::connect((address, 443))).await {
                return Ok(server);
            }
        }
        bail!("{name} cannot be reached")
    }

    async fn resolve(&self, name: &str) -> anyhow::Result<Vec<Ipv4Addr>> {
        if let Some((addresses, until)) = self.known.lock().unwrap().get(name)
            && *until > Instant::now()
        {
            return Ok(addresses.clone());
        }
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(self.config.upstream_dns).await?;
        let mut message = [0; 1500];
        for id in 1..4_u16 {
            socket.send(&dns::ask(id, name)).await?;
            if let Ok(Ok(length)) = timeout(Duration::from_secs(1), socket.recv(&mut message)).await
                && let Some((addresses, ttl)) = dns::addresses(&message[..length], id)
            {
                let until = Instant::now() + Duration::from_secs(ttl.into());
                self.known
                    .lock()
                    .unwrap()
                    .insert(name.to_owned(), (addresses.clone(), until));
                return Ok(addresses);
            }
        }
        bail!("{name} has no address")
    }
}

/// The name in the ClientHello, and every byte read so far, to be passed on as they came.
async fn read_hello(machine: &mut TcpStream) -> anyhow::Result<(String, Vec<u8>)> {
    let mut parser = rustls::server::Acceptor::default();
    let mut read = Vec::with_capacity(4096);
    loop {
        let before = read.len();
        if machine.read_buf(&mut read).await? == 0 {
            bail!("closed before its hello was whole");
        }
        let mut fresh = &read[before..];
        while !fresh.is_empty() {
            parser.read_tls(&mut fresh)?;
            match parser.accept() {
                Ok(Some(hello)) => {
                    let name = hello
                        .client_hello()
                        .server_name()
                        .context("a hello without a name")?
                        .to_ascii_lowercase();
                    return Ok((name, read));
                }
                Ok(None) => {}
                Err((error, _)) => bail!("not a hello: {error}"),
            }
        }
        if read.len() > LARGEST_HELLO {
            bail!("a hello over {LARGEST_HELLO} bytes");
        }
    }
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [0; 2];
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Refused once a user holds many large pipes; the pipe then keeps its first size.
    unsafe { libc::fcntl(ends[1], libc::F_SETPIPE_SZ, PIPE) };
    Ok(unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) })
}

fn splice(from: i32, to: i32, most: usize) -> io::Result<usize> {
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    match unsafe {
        libc::splice(
            from,
            std::ptr::null_mut(),
            to,
            std::ptr::null_mut(),
            most,
            flags,
        )
    } {
        -1 => Err(io::Error::last_os_error()),
        moved => Ok(moved as usize),
    }
}

async fn pump(from: &TcpStream, to: &TcpStream) -> io::Result<()> {
    let (out, into) = pipe()?;
    loop {
        let mut held = from
            .async_io(Interest::READABLE, || {
                splice(from.as_raw_fd(), into.as_raw_fd(), PIPE)
            })
            .await?;
        if held == 0 {
            unsafe { libc::shutdown(to.as_raw_fd(), libc::SHUT_WR) };
            return Ok(());
        }
        while held > 0 {
            held -= to
                .async_io(Interest::WRITABLE, || {
                    splice(out.as_raw_fd(), to.as_raw_fd(), held)
                })
                .await?;
        }
    }
}
