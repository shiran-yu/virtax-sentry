//! The shipped binary between stand-ins for the worker, sentryd and a resolver. Machines are loopback
//! addresses: 127.0.0.1 is mch_here, 127.0.0.2 mch_a, 127.0.0.3 mch_b, 127.0.1.N mch_N; the worker fails
//! for 127.0.0.9, says nothing for 127.0.0.8, names no machine for 127.0.0.7 and knows no other.
//! `GATEWAY=PATH` puts another build of sentry-gw to the tests, to see them fail.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sentry_common::ctrl::{CtrlRequest, CtrlResponse, RefusedIp};
use sentry_proto::virtax::cluster::hosted_server::{Hosted, HostedServer};
use sentry_proto::virtax::cluster::{Placed, WhoIsRequest};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket, UnixListener};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

const A: u16 = 1;
const CNAME: u16 = 5;
const TXT: u16 = 16;
const AAAA: u16 = 28;
const OPT: u16 = 41;
const NOERROR: u8 = 0;
const FORMERR: u8 = 1;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const REFUSED: u8 = 5;
const MCH_A: &str = "127.0.0.2";
const MCH_B: &str = "127.0.0.3";
const PUBLIC: [u8; 4] = [93, 184, 216, 34];

// ---- DNS, written apart from the gateway's own code

fn name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn question(id: u16, asked: &str, qtype: u16, udp_size: Option<u16>) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(udp_size.is_some())]);
    out.extend_from_slice(&name(asked));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    if let Some(size) = udp_size {
        out.extend_from_slice(&[0, 0, 41]);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&[0; 6]);
    }
    out
}

fn read_name(packet: &[u8], mut at: usize) -> (String, usize) {
    let (mut labels, mut end) = (Vec::new(), None);
    loop {
        let len = packet[at] as usize;
        if len >= 0xC0 {
            end.get_or_insert(at + 2);
            at = (len & 0x3F) << 8 | packet[at + 1] as usize;
        } else if len == 0 {
            return (labels.join("."), end.unwrap_or(at + 1));
        } else {
            labels.push(String::from_utf8_lossy(&packet[at + 1..at + 1 + len]).into_owned());
            at += 1 + len;
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Rr {
    owner: String,
    rtype: u16,
    /// For OPT the size.
    class: u16,
    ttl: u32,
    data: Vec<u8>,
}

#[derive(Debug)]
struct Seen {
    id: u16,
    rcode: u8,
    truncated: bool,
    asked: String,
    qtype: u16,
    answers: Vec<Rr>,
    additional: Vec<Rr>,
    len: usize,
}

impl Seen {
    fn ips(&self) -> Vec<Ipv4Addr> {
        let a = self.answers.iter().filter(|r| r.rtype == A);
        a.map(|r| Ipv4Addr::new(r.data[0], r.data[1], r.data[2], r.data[3]))
            .collect()
    }
}

fn read(packet: &[u8]) -> Seen {
    let word = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
    let (mut asked, mut qtype, mut at) = (String::new(), 0, 12);
    if word(4) == 1 {
        (asked, at) = read_name(packet, 12);
        qtype = word(at);
        at += 4;
    }
    let mut section = |count: u16| {
        let mut out = Vec::new();
        for _ in 0..count {
            let (owner, next) = read_name(packet, at);
            let len = word(next + 8) as usize;
            out.push(Rr {
                owner,
                rtype: word(next),
                class: word(next + 2),
                ttl: u32::from(word(next + 4)) << 16 | u32::from(word(next + 6)),
                data: packet[next + 10..next + 10 + len].to_vec(),
            });
            at = next + 10 + len;
        }
        out
    };
    let (answers, _, additional) = (section(word(6)), section(word(8)), section(word(10)));
    assert_eq!(at, packet.len(), "bytes behind the last record");
    Seen {
        id: word(0),
        rcode: packet[3] & 0xF,
        truncated: packet[2] & 2 != 0,
        asked,
        qtype,
        answers,
        additional,
        len: packet.len(),
    }
}

/// The resolver's answer to `query`: owner, type, TTL, data. An empty owner is the asked name.
fn answer(query: &[u8], records: &[(&str, u16, u32, &[u8])]) -> Vec<u8> {
    let (_, end) = read_name(query, 12);
    let mut out = query[..2].to_vec();
    out.extend_from_slice(&[0x81, 0x80, 0, 1]);
    out.extend_from_slice(&(records.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&query[12..end + 4]);
    for (owner, rtype, ttl, data) in records {
        match *owner {
            "" => out.extend_from_slice(&[0xC0, 12]),
            owner => out.extend_from_slice(&name(owner)),
        }
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

// ---- stand-ins

struct Worker;

#[tonic::async_trait]
impl Hosted for Worker {
    async fn who_is(&self, request: Request<WhoIsRequest>) -> Result<Response<Placed>, Status> {
        let address = request.into_inner().address;
        let id = match address.as_str() {
            "127.0.0.1" => "mch_here".to_owned(),
            MCH_A => "mch_a".to_owned(),
            MCH_B => "mch_b".to_owned(),
            other if other.starts_with("127.0.1.") => other.replace("127.0.1.", "mch_"),
            "127.0.0.7" => String::new(),
            "127.0.0.8" => std::future::pending().await,
            "127.0.0.9" => return Err(Status::unavailable("the worker restarts")),
            _ => {
                return Err(Status::not_found(
                    "no machine on this worker has this address",
                ));
            }
        };
        Ok(Response::new(Placed {
            id,
            ..Default::default()
        }))
    }
}

type Sentryd = dyn Fn(&CtrlRequest) -> CtrlResponse + Send + Sync;
type Resolver = dyn Fn(&[u8], bool) -> Vec<Vec<u8>> + Send + Sync;

fn sentryd(request: &CtrlRequest) -> CtrlResponse {
    match request {
        CtrlRequest::MayResolve { name, qtype, .. } => {
            let allow = name != "denied.example" && !name.ends_with(".internal");
            let local = match (name.as_str(), *qtype) {
                ("db", A) => Some(vec!["10.64.0.3".to_owned()]),
                ("db", _) => Some(vec![]),
                _ => None,
            };
            if name == "broken.example" {
                return CtrlResponse::Error {
                    error: "not ready".into(),
                };
            }
            let max_ttl = if local.is_some() { 5 } else { 300 };
            CtrlResponse::Decision {
                allow,
                policy: "web".into(),
                reason: "a test".into(),
                max_ttl,
                local,
            }
        }
        CtrlRequest::GrantFqdn { fqdn, .. } if fqdn == "unwritten.example" => CtrlResponse::Error {
            error: "map full".into(),
        },
        // What sentryd said before U1, whatever it was given.
        CtrlRequest::GrantFqdn { fqdn, .. } if fqdn == "blind.example" => CtrlResponse::Ok {
            message: "granted".into(),
        },
        CtrlRequest::GrantFqdn { ips, ttl_secs, .. } => {
            let (refused, accepted) = ips.iter().cloned().partition(|ip| ip.starts_with("10."));
            let refused: Vec<String> = refused;
            let refused = refused.into_iter().map(|ip| RefusedIp {
                ip,
                reason: "private".into(),
            });
            CtrlResponse::Granted {
                ttl_secs: (*ttl_secs).min(60) as u32,
                accepted,
                refused: refused.collect(),
            }
        }
        _ => CtrlResponse::Ok {
            message: "ok".into(),
        },
    }
}

/// Knows nobody who asks for a name that starts with "new", for so long after the first question for it.
fn knows_after(unknown: Duration) -> Arc<Sentryd> {
    let first = Mutex::new(HashMap::new());
    Arc::new(move |request: &CtrlRequest| {
        if let CtrlRequest::MayResolve { name, .. } = request
            && name.starts_with("new")
        {
            let mut first = first.lock().unwrap();
            let first = first.entry(name.clone()).or_insert_with(Instant::now);
            if first.elapsed() < unknown {
                return CtrlResponse::Error {
                    error: "unknown machine".into(),
                };
            }
        }
        sentryd(request)
    })
}

fn resolver(query: &[u8], _tcp: bool) -> Vec<Vec<u8>> {
    vec![answer(query, &[("", A, 3600, &PUBLIC)])]
}

/// As resolvers do with an answer too big for a datagram.
fn cut(query: &[u8]) -> Vec<Vec<u8>> {
    let mut reply = answer(query, &[]);
    reply[2] |= 2;
    vec![reply]
}

struct Setup {
    sentryd: Arc<Sentryd>,
    resolver: Arc<Resolver>,
    /// How long the resolver takes.
    slow: Duration,
    /// How long sentryd takes for a grant.
    grant: Duration,
    /// Asked instead of the stand-in.
    real_resolver: Option<&'static str>,
    port: Option<u16>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            sentryd: Arc::new(sentryd),
            resolver: Arc::new(resolver),
            slow: Duration::ZERO,
            grant: Duration::ZERO,
            real_resolver: None,
            port: None,
        }
    }
}

/// A question that reached the resolver; true is TCP.
type Asked = (Vec<u8>, bool);

struct Rig {
    dir: PathBuf,
    gateway: Child,
    dns: SocketAddr,
    /// What sentryd was asked, with the time its answer went out.
    ctrl: Arc<Mutex<Vec<(CtrlRequest, Instant)>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
    /// Where the questions over UDP came from.
    ports: Arc<Mutex<Vec<u16>>>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.gateway.kill();
        let _ = self.gateway.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A port no other test uses, below the range the kernel gives out by itself. Not tried out first: a
/// gateway started by another test at that moment would inherit the socket and keep the port.
fn next_port() -> u16 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let next = u64::from(std::process::id()) * 64 + NEXT.fetch_add(1, Ordering::Relaxed);
    20_000 + (next % 12_000) as u16
}

async fn start(setup: Setup) -> Rig {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("sentry-gw-{}-{count}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let worker = UnixListener::bind(dir.join("worker.sock")).unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(HostedServer::new(Worker))
            .serve_with_incoming(UnixListenerStream::new(worker)),
    );

    let ctrl = Arc::new(Mutex::new(Vec::new()));
    let listener = UnixListener::bind(dir.join("ctrl.sock")).unwrap();
    let (seen, decide, grant) = (ctrl.clone(), setup.sentryd.clone(), setup.grant);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (seen, decide) = (seen.clone(), decide.clone());
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let request: CtrlRequest = serde_json::from_str(&line).unwrap();
                // Ends without an answer to the first grant for this name.
                if matches!(&request, CtrlRequest::GrantFqdn { fqdn, .. } if fqdn == "crash.example")
                    && !seen.lock().unwrap().iter().any(|(r, _)| *r == request)
                {
                    seen.lock().unwrap().push((request, Instant::now()));
                    return;
                }
                let response = decide(&request);
                if matches!(request, CtrlRequest::GrantFqdn { .. }) {
                    tokio::time::sleep(grant).await;
                }
                seen.lock().unwrap().push((request, Instant::now()));
                let mut line = serde_json::to_string(&response).unwrap();
                line.push('\n');
                let _ = stream.write_all(line.as_bytes()).await;
            });
        }
    });

    let asked = Arc::new(Mutex::new(Vec::new()));
    // Another program may have the port.
    let (upstream, udp, tcp) = loop {
        let at = format!("127.0.0.1:{}", next_port());
        if let (Ok(udp), Ok(tcp)) = (UdpSocket::bind(&at).await, TcpListener::bind(&at).await) {
            break (at, Arc::new(udp), tcp);
        }
    };
    let ports = Arc::new(Mutex::new(Vec::new()));
    let (seen, resolve, slow) = (asked.clone(), setup.resolver.clone(), setup.slow);
    let seen_ports = ports.clone();
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        while let Ok((n, from)) = udp.recv_from(&mut buf).await {
            let (query, udp, resolve) = (buf[..n].to_vec(), udp.clone(), resolve.clone());
            seen.lock().unwrap().push((query.clone(), false));
            seen_ports.lock().unwrap().push(from.port());
            tokio::spawn(async move {
                tokio::time::sleep(slow).await;
                for reply in resolve(&query, false) {
                    let _ = udp.send_to(&reply, from).await;
                }
            });
        }
    });
    let (seen, resolve) = (asked.clone(), setup.resolver.clone());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let mut query = vec![0; stream.read_u16().await.unwrap() as usize];
            stream.read_exact(&mut query).await.unwrap();
            seen.lock().unwrap().push((query.clone(), true));
            for reply in resolve(&query, true) {
                stream.write_u16(reply.len() as u16).await.unwrap();
                stream.write_all(&reply).await.unwrap();
            }
        }
    });

    // The last three keys are of earlier builds.
    let config = serde_json::json!({
        "upstream_dns": setup.real_resolver.unwrap_or(&upstream),
        "ctrl_sock": dir.join("ctrl.sock"),
        "default_allow": ["*"],
        "policies": {},
        "guest_service": "sentry-guest",
    });
    std::fs::write(dir.join("config.json"), config.to_string()).unwrap();
    let log = std::fs::File::create(dir.join("log")).unwrap();
    let port = setup.port.unwrap_or_else(next_port);
    let gateway = std::env::var("GATEWAY");
    let gateway = gateway.unwrap_or_else(|_| env!("CARGO_BIN_EXE_sentry-gw").into());
    let mut gateway = Command::new(gateway)
        .arg("--listen=127.0.0.1")
        .arg(format!("--config={}", dir.join("config.json").display()))
        .arg(format!("--worker={}", dir.join("worker.sock").display()))
        .arg(format!("--dns-port={port}"))
        .env_remove("RUST_LOG")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let since = Instant::now();
    while !std::fs::read_to_string(dir.join("log"))
        .unwrap()
        .contains("sentry-gw started")
    {
        assert!(
            gateway.try_wait().unwrap().is_none(),
            "sentry-gw ended at its start"
        );
        assert!(
            since.elapsed() < Duration::from_secs(10),
            "sentry-gw does not start"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Rig {
        dir,
        gateway,
        dns: ([127, 0, 0, 1], port).into(),
        ctrl,
        asked,
        ports,
    }
}

impl Rig {
    async fn raw(&self, from: &str, packet: &[u8], wait: Duration) -> Option<Vec<u8>> {
        let socket = UdpSocket::bind((from, 0)).await.unwrap();
        socket.send_to(packet, self.dns).await.unwrap();
        let mut buf = vec![0; 65_535];
        let (n, _) = tokio::time::timeout(wait, socket.recv_from(&mut buf))
            .await
            .ok()?
            .unwrap();
        Some(buf[..n].to_vec())
    }

    async fn ask(&self, from: &str, asked: &str, qtype: u16) -> Seen {
        let packet = question(0xBEEF, asked, qtype, None);
        let reply = self.raw(from, &packet, Duration::from_secs(5)).await;
        let seen = read(&reply.unwrap_or_else(|| panic!("no answer for {asked} type {qtype}")));
        assert_eq!(
            (seen.id, seen.asked.as_str(), seen.qtype),
            (0xBEEF, asked, qtype)
        );
        seen
    }

    async fn ask_tcp(&self, from: &str, packets: &[Vec<u8>]) -> std::io::Result<Vec<Seen>> {
        let socket = TcpSocket::new_v4()?;
        socket.bind(format!("{from}:0").parse().unwrap())?;
        let mut stream = socket.connect(self.dns).await?;
        let mut out = Vec::new();
        for packet in packets {
            stream.write_u16(packet.len() as u16).await?;
            stream.write_all(packet).await?;
            let mut reply = vec![0; stream.read_u16().await? as usize];
            stream.read_exact(&mut reply).await?;
            out.push(read(&reply));
        }
        Ok(out)
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// What sentryd was asked.
    fn ctrl(&self) -> Vec<CtrlRequest> {
        let seen = self.ctrl.lock().unwrap();
        seen.iter().map(|(request, _)| request.clone()).collect()
    }

    /// Machine and name of every question to sentryd whether a name may be looked up.
    fn may_resolve(&self) -> Vec<(String, String)> {
        let asked = self.ctrl().into_iter().filter_map(|request| match request {
            CtrlRequest::MayResolve {
                machine_id, name, ..
            } => Some((machine_id, name)),
            _ => None,
        });
        asked.collect()
    }

    fn grants(&self) -> Vec<Vec<String>> {
        let grants = self.ctrl().into_iter().filter_map(|request| match request {
            CtrlRequest::GrantFqdn { ips, .. } => Some(ips),
            _ => None,
        });
        grants.collect()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap()
    }
}

// ---- tests

#[tokio::test]
async fn sentryd_alone_decides_which_names_resolve() {
    let rig = start(Setup::default()).await;
    // The old allowlist in the config allows everything.
    let denied = rig.ask(MCH_A, "denied.example", A).await;
    assert_eq!((denied.rcode, denied.answers.len()), (NXDOMAIN, 0));
    assert!(rig.asked().is_empty(), "a denied name reached the resolver");

    assert_eq!(
        rig.ask(MCH_A, "ok.example", A).await.ips(),
        [Ipv4Addr::from(PUBLIC)]
    );
    let wanted = CtrlRequest::MayResolve {
        vm_ip: MCH_A.into(),
        machine_id: "mch_a".into(),
        name: "ok.example".into(),
        qtype: A,
    };
    assert!(rig.ctrl().contains(&wanted), "{:?}", rig.ctrl());
}

#[tokio::test]
async fn nobody_gets_a_default_when_the_worker_or_sentryd_fails() {
    let rig = start(Setup::default()).await;
    assert_eq!(
        rig.ask("127.0.0.9", "ok.example", A).await.rcode,
        SERVFAIL,
        "worker fails"
    );
    for (from, why) in [
        ("127.0.0.8", "worker silent"),
        ("127.0.0.7", "no machine named"),
    ] {
        let since = Instant::now();
        assert_eq!(
            rig.ask(from, "ok.example", A).await.rcode,
            SERVFAIL,
            "{why}"
        );
        // Long before the deadline of the whole, which would hide that nothing bounds the worker.
        let took = since.elapsed();
        assert!(took < Duration::from_secs(1), "{why}: {took:?}");
    }
    assert_eq!(
        rig.ask("127.0.0.77", "ok.example", A).await.rcode,
        REFUSED,
        "not a machine"
    );
    assert_eq!(
        rig.ask(MCH_A, "broken.example", A).await.rcode,
        SERVFAIL,
        "sentryd fails"
    );
    std::fs::remove_file(rig.dir.join("ctrl.sock")).unwrap();
    assert_eq!(
        rig.ask(MCH_A, "ok.example", A).await.rcode,
        SERVFAIL,
        "sentryd is gone"
    );
    let log = rig.log();
    let mut lines = log.lines().filter(|l| l.contains("name not answered"));
    assert!(lines.any(|l| l.contains("cannot reach")), "{log}");
    assert!(
        rig.asked().is_empty(),
        "the resolver was asked: {:?}",
        rig.asked()
    );
    assert!(rig.grants().is_empty());
}

/// A fork may ask before sentryd has heard of it, and its libc takes an error for final.
#[tokio::test]
async fn a_machine_sentryd_learns_of_late_gets_its_answer() {
    let rig = start(Setup {
        sentryd: knows_after(Duration::from_millis(300)),
        ..Default::default()
    })
    .await;
    let since = Instant::now();
    let seen = rig.ask(MCH_A, "new.example", A).await;
    let took = since.elapsed();
    assert_eq!((seen.rcode, seen.ips()), (NOERROR, vec![PUBLIC.into()]));
    assert!(took < Duration::from_secs(1), "{took:?}");
    let asked = rig.may_resolve().len();
    assert!((2..=5).contains(&asked), "sentryd was asked {asked} times");
}

#[tokio::test]
async fn a_machine_sentryd_never_knows_gets_an_error() {
    let rig = start(Setup {
        sentryd: knows_after(Duration::MAX),
        ..Default::default()
    })
    .await;
    let since = Instant::now();
    assert_eq!(rig.ask(MCH_A, "new.example", A).await.rcode, SERVFAIL);
    let took = since.elapsed();
    let allowed = Duration::from_millis(1300)..Duration::from_secs(2);
    assert!(allowed.contains(&took), "{took:?}");
    assert!(rig.log().contains("unknown machine"), "{}", rig.log());
    assert!(rig.asked().is_empty() && rig.grants().is_empty());
    // A policy's refusal is not asked for twice.
    let before = rig.may_resolve().len();
    assert_eq!(rig.ask(MCH_A, "denied.example", A).await.rcode, NXDOMAIN);
    assert_eq!(rig.may_resolve().len(), before + 1);
}

/// While they wait, machines sentryd does not know hold as many places as others at most.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_machines_leave_questions_for_another() {
    let rig = start(Setup {
        sentryd: knows_after(Duration::MAX),
        ..Default::default()
    })
    .await;
    for machine in 0..40 {
        let flood = UdpSocket::bind((format!("127.0.1.{machine}"), 0))
            .await
            .unwrap();
        for id in 0..100 {
            let packet = question(id, &format!("new-{id}.example"), A, None);
            flood.send_to(&packet, rig.dns).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for _ in 0..5 {
        let packet = question(1, "ok.example", A, None);
        let reply = rig.raw(MCH_B, &packet, Duration::from_millis(300)).await;
        assert_eq!(read(&reply.expect("an answer")).rcode, NOERROR);
    }
    let mut held: HashMap<String, HashSet<String>> = HashMap::new();
    for (machine, name) in rig.may_resolve() {
        held.entry(machine).or_default().insert(name);
    }
    held.remove("mch_b");
    let most = held.values().map(HashSet::len).max();
    let all: usize = held.values().map(HashSet::len).sum();
    assert_eq!(most, Some(32), "questions of one machine");
    assert!((250..=512).contains(&all), "{all} questions of all");
}

/// Everything takes long, but less than it may; a guest's resolver would ask again after 5 s.
#[tokio::test]
async fn all_delays_together_have_a_deadline() {
    let rig = start(Setup {
        sentryd: knows_after(Duration::from_millis(1300)),
        slow: Duration::from_millis(1800),
        grant: Duration::from_millis(1800),
        ..Default::default()
    })
    .await;
    let since = Instant::now();
    let packet = question(1, "new.example", A, None);
    let reply = rig.raw(MCH_A, &packet, Duration::from_secs(8)).await;
    let took = since.elapsed();
    assert_eq!(read(&reply.expect("an answer")).rcode, SERVFAIL);
    let allowed = Duration::from_secs(4)..Duration::from_secs(5);
    assert!(allowed.contains(&took), "{took:?}");
    assert_eq!(rig.grants().len(), 0, "the grant was not slow enough");
}

#[tokio::test]
async fn the_answer_comes_after_the_grant() {
    let grant = Duration::from_millis(150);
    let rig = start(Setup {
        grant,
        ..Default::default()
    })
    .await;
    assert_eq!(rig.ask(MCH_A, "ok.example", A).await.rcode, NOERROR);
    let now = Instant::now();
    let ctrl = rig.ctrl.lock().unwrap();
    let granted = ctrl
        .iter()
        .find(|(r, _)| matches!(r, CtrlRequest::GrantFqdn { .. }));
    assert!(granted.expect("a grant").1 <= now);
}

#[tokio::test]
async fn only_granted_addresses_reach_the_guest() {
    let resolver = |query: &[u8], _| {
        let (asked, _) = read_name(query, 12);
        vec![match asked.as_str() {
            "mixed.example" => answer(
                query,
                &[
                    ("", A, 60, &[10, 64, 0, 9]),
                    ("", A, 60, &[127, 0, 0, 1]),
                    ("", A, 60, &[169, 254, 169, 254]),
                    ("", A, 60, &[0, 0, 0, 0]),
                    ("", A, 60, &[224, 0, 0, 1]),
                    ("", A, 60, &[255, 255, 255, 255]),
                    ("", A, 60, &PUBLIC),
                ],
            ),
            _ => answer(query, &[("", A, 60, &[10, 64, 0, 9])]),
        }]
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    assert_eq!(
        rig.ask(MCH_A, "mixed.example", A).await.ips(),
        [Ipv4Addr::from(PUBLIC)]
    );
    assert_eq!(
        rig.grants(),
        [["10.64.0.9", "93.184.216.34"]],
        "asked to be granted"
    );
    let rebound = rig.ask(MCH_A, "rebound.example", A).await;
    assert_eq!((rebound.rcode, rebound.answers.len()), (NOERROR, 0));
    let line = "none of [10.64.0.9] may be reached";
    assert!(rig.log().contains(line), "{}", rig.log());
}

#[tokio::test]
async fn addresses_that_are_no_server_are_not_even_asked_for() {
    let resolver = |query: &[u8], _| vec![answer(query, &[("", A, 60, &[169, 254, 169, 254])])];
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    let seen = rig.ask(MCH_A, "ok.example", A).await;
    assert_eq!((seen.rcode, seen.answers.len()), (NOERROR, 0));
    assert!(rig.grants().is_empty());
    let line = "none of [169.254.169.254] may be reached";
    assert!(rig.log().contains(line), "{}", rig.log());
}

#[tokio::test]
async fn without_a_grant_the_guest_learns_no_address() {
    let rig = start(Setup::default()).await;
    for asked in ["blind.example", "unwritten.example"] {
        let seen = rig.ask(MCH_A, asked, A).await;
        assert_eq!((seen.rcode, seen.answers.len()), (SERVFAIL, 0), "{asked}");
    }
    let slow = start(Setup {
        grant: Duration::from_secs(3),
        ..Default::default()
    })
    .await;
    assert_eq!(slow.ask(MCH_A, "ok.example", A).await.rcode, SERVFAIL);
}

#[tokio::test]
async fn the_guest_sees_the_ttl_that_was_granted() {
    let resolver = |query: &[u8], _| {
        let (asked, _) = read_name(query, 12);
        vec![match asked.as_str() {
            "short.example" => answer(query, &[("", A, 1, &PUBLIC)]),
            // The alias lives shorter than the address.
            "alias.example" => answer(
                query,
                &[
                    ("", CNAME, 20, &name("real.example")),
                    ("real.example", A, 3600, &PUBLIC),
                ],
            ),
            _ => answer(query, &[("", A, 3600, &PUBLIC)]),
        }]
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    for (asked, ttl) in [
        ("long.example", 60),
        ("short.example", 5),
        ("alias.example", 20),
    ] {
        let seen = rig.ask(MCH_A, asked, A).await;
        assert_eq!(seen.ips(), [Ipv4Addr::from(PUBLIC)], "{asked}");
        assert!(
            seen.answers.iter().all(|r| r.ttl == ttl),
            "{asked}: {:?}",
            seen.answers
        );
    }
}

#[tokio::test]
async fn names_of_the_own_network_stay_inside() {
    let rig = start(Setup::default()).await;
    let seen = rig.ask(MCH_A, "db", A).await;
    assert_eq!(
        (seen.rcode, seen.ips()),
        (NOERROR, vec![Ipv4Addr::new(10, 64, 0, 3)])
    );
    assert_eq!(seen.answers[0].ttl, 5);
    let seen = rig.ask(MCH_A, "db", AAAA).await;
    assert_eq!((seen.rcode, seen.answers.len()), (NOERROR, 0));
    let seen = rig.ask(MCH_A, "db", TXT).await;
    assert_eq!((seen.rcode, seen.answers.len()), (NOERROR, 0));
    assert!(
        rig.asked().is_empty(),
        "a machine's name reached the resolver"
    );
    assert!(rig.grants().is_empty());
}

/// NULL, TXT and private types would be a channel, others may carry addresses or keys. A zone that
/// answers with them, also for other owners, gets nothing through.
#[tokio::test]
async fn only_addresses_come_from_outside() {
    let resolver = |query: &[u8]| {
        let qtype = read(query).qtype;
        vec![match read_name(query, 12).0.as_str() {
            "missing.example" => {
                let mut reply = answer(query, &[]);
                reply[3] |= NXDOMAIN;
                reply
            }
            _ => answer(
                query,
                &[
                    ("", qtype, 60, &PUBLIC),
                    ("", TXT, 60, b"\x02hi"),
                    ("other.example", TXT, 60, b"\x02hi"),
                ],
            ),
        }]
    };
    for over_tcp in [false, true] {
        let resolver = move |query: &[u8], tcp: bool| match over_tcp && !tcp {
            true => cut(query),
            false => resolver(query),
        };
        let rig = start(Setup {
            resolver: Arc::new(resolver),
            ..Default::default()
        })
        .await;
        for qtype in [
            0, 2, 5, 6, 10, 12, 15, TXT, AAAA, 33, 39, 41, 64, 65, 99, 252, 255, 257, 65_399,
        ] {
            let mut rcodes = Vec::new();
            for asked in ["ok.example", "missing.example", "denied.example"] {
                let seen = rig.ask(MCH_A, asked, qtype).await;
                assert_eq!(seen.answers.len(), 0, "{asked} type {qtype}");
                rcodes.push(seen.rcode);
            }
            // What exists does so for every type, or some clients stop searching.
            assert_eq!(rcodes, [NOERROR, NXDOMAIN, NXDOMAIN], "type {qtype}");
        }
        let asked = rig.asked();
        assert_eq!(asked.iter().any(|(_, tcp)| *tcp), over_tcp);
        assert!(asked.iter().all(|(query, _)| read(query).qtype == A));
        assert!(rig.grants().is_empty());
    }
}

#[tokio::test]
async fn a_name_that_does_not_exist_is_said_so() {
    let resolver = |query: &[u8], _| {
        let mut reply = answer(query, &[]);
        reply[3] |= NXDOMAIN;
        vec![reply]
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    assert_eq!(rig.ask(MCH_A, "nowhere.example", A).await.rcode, NXDOMAIN);
}

#[tokio::test]
async fn answers_too_big_for_a_datagram_come_over_tcp() {
    let resolver = |query: &[u8], tcp| {
        if tcp {
            let ips: Vec<[u8; 4]> = (1..=16).map(|i| [9, 9, 9, i]).collect();
            let records: Vec<_> = ips.iter().map(|ip| ("", A, 60, &ip[..])).collect();
            return vec![answer(query, &records)];
        }
        cut(query)
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    // The question takes half of the 512 bytes.
    let long = ["x"; 4].map(|x| x.repeat(60)).join(".");
    let seen = rig.ask(MCH_A, &long, A).await;
    assert!(seen.truncated && seen.len <= 512, "{seen:?}");
    let packets = [
        question(7, &long, A, None),
        question(8, "denied.example", A, None),
    ];
    let seen = rig.ask_tcp(MCH_A, &packets).await.expect("DNS over TCP");
    assert_eq!(
        (seen[0].id, seen[0].ips().len(), seen[0].truncated),
        (7, 16, false)
    );
    assert_eq!((seen[1].id, seen[1].rcode), (8, NXDOMAIN));
    assert!(
        rig.asked().iter().any(|(_, tcp)| *tcp),
        "the resolver was not asked over TCP"
    );
}

#[tokio::test]
async fn a_resolver_may_send_more_than_it_was_told_to() {
    let resolver = |query: &[u8], _| {
        let ips: Vec<[u8; 4]> = (0..500u16)
            .map(|i| [9, 9, (i >> 8) as u8, i as u8])
            .collect();
        let records: Vec<_> = ips.iter().map(|ip| ("", A, 60, &ip[..])).collect();
        vec![answer(query, &records)]
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    let packet = question(9, "big.example", A, Some(4096));
    let reply = rig.raw(MCH_A, &packet, Duration::from_secs(5)).await;
    let seen = read(&reply.expect("an answer"));
    assert_eq!((seen.rcode, seen.ips().len()), (NOERROR, 16));
    let query = read(&rig.asked()[0].0);
    for told in [&seen.additional[..], &query.additional] {
        assert!(
            matches!(
                told,
                [Rr {
                    rtype: OPT,
                    class: 1232,
                    ttl: 0,
                    ..
                }]
            ),
            "{told:?}"
        );
    }
}

#[tokio::test]
async fn a_newer_edns_is_told_our_version() {
    let rig = start(Setup::default()).await;
    let mut packet = question(9, "ok.example", A, Some(1232));
    let version = packet.len() - 5;
    packet[version] = 1;
    let reply = rig.raw(MCH_A, &packet, Duration::from_secs(5)).await;
    let seen = read(&reply.expect("an answer"));
    // BADVERS is 16: 1 in the first byte of the OPT record's TTL, 0 in the header.
    assert_eq!((seen.rcode, seen.answers.len()), (0, 0));
    assert_eq!(seen.additional[0].ttl, 1 << 24);
    assert!(rig.ctrl().is_empty() && rig.asked().is_empty());
}

#[tokio::test]
async fn forged_answers_are_passed_over() {
    let resolver = |query: &[u8], _| {
        let evil: &[u8] = &[6, 6, 6, 6];
        let mut wrong_id = answer(query, &[("", A, 60, evil)]);
        wrong_id[1] ^= 1;
        let mut other = question(0, "other.example", A, None);
        other[..2].copy_from_slice(&query[..2]);
        let mut no_reply = answer(query, &[("", A, 60, evil)]);
        no_reply[2] &= 0x7F;
        // The last one is real, with an address for a name nobody asked for.
        let real = answer(
            query,
            &[("other.example", A, 60, evil), ("", A, 60, &PUBLIC)],
        );
        // Without a question only an error with the right ID is believed.
        let bare = [&query[..2], &[0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]].concat();
        let mut wrong_error = bare.clone();
        wrong_error[0] ^= 1;
        wrong_error[3] |= REFUSED;
        vec![
            wrong_id,
            bare,
            wrong_error,
            answer(&other, &[("", A, 60, evil)]),
            no_reply,
            real,
        ]
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    let seen = rig.ask(MCH_A, "ok.example", A).await;
    assert_eq!(seen.ips(), [Ipv4Addr::from(PUBLIC)]);
    assert_eq!(rig.grants(), [["93.184.216.34"]]);
}

#[tokio::test]
async fn an_answer_over_tcp_with_another_id_is_not_taken() {
    let resolver = |query: &[u8], tcp: bool| {
        if !tcp {
            return cut(query);
        }
        let mut wrong_id = answer(query, &[("", A, 60, &PUBLIC)]);
        wrong_id[1] ^= 1;
        vec![wrong_id]
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    assert_eq!(rig.ask(MCH_A, "ok.example", A).await.rcode, SERVFAIL);
    assert!(rig.asked().iter().any(|(_, tcp)| *tcp));
    assert!(rig.grants().is_empty());
}

#[tokio::test]
async fn ids_and_ports_on_the_wire_cannot_be_foretold() {
    let rig = start(Setup::default()).await;
    for _ in 0..64 {
        rig.ask(MCH_A, "ok.example", A).await;
    }
    let asked = rig.asked();
    let ids: Vec<u16> = asked.iter().map(|(query, _)| read(query).id).collect();
    let ports = rig.ports.lock().unwrap().clone();
    assert_eq!((ids.len(), ports.len()), (64, 64));
    let different = |of: Vec<u16>| of.into_iter().collect::<HashSet<_>>().len();
    let steps = |of: &[u16]| of.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
    // Of 64 random numbers two are the same now and then, eight never; a counter has equal steps.
    assert!(different(ids.clone()) > 56, "IDs {ids:x?}");
    assert!(different(steps(&ids)) > 55, "steps between IDs {ids:x?}");
    assert!(different(ports.clone()) > 56, "ports {ports:?}");
    assert!(
        different(steps(&ports)) > 55,
        "steps between ports {ports:?}"
    );
    assert!(
        ids.iter().filter(|id| **id == 0xBEEF).count() < 2,
        "the guest's ID"
    );
}

#[tokio::test]
async fn one_machine_cannot_use_up_the_gateway() {
    let slow = Duration::from_millis(1500);
    let rig = start(Setup {
        slow,
        ..Default::default()
    })
    .await;
    let flood = UdpSocket::bind((MCH_A, 0)).await.unwrap();
    for id in 0..400 {
        let packet = question(id, "ok.example", A, None);
        flood.send_to(&packet, rig.dns).await.unwrap();
        if id % 20 == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    assert_eq!(
        rig.ask(MCH_B, "ok.example", A).await.rcode,
        NOERROR,
        "the neighbour"
    );
    // A question sent again is the same packet.
    let asked = rig.asked().into_iter().collect::<HashSet<_>>().len();
    assert!(
        (2..=40).contains(&asked),
        "{asked} questions reached the resolver"
    );
}

#[tokio::test]
async fn idle_connections_of_one_machine_are_bounded() {
    let rig = start(Setup::default()).await;
    let mut held = Vec::new();
    for _ in 0..40 {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(format!("{MCH_A}:0").parse().unwrap()).unwrap();
        held.push(socket.connect(rig.dns).await.expect("DNS over TCP"));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut open = 0;
    for stream in &mut held {
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_millis(5), stream.read(&mut byte)).await;
        open += usize::from(read.is_err());
    }
    assert!((1..=8).contains(&open), "{open} connections stay open");
    let packet = question(7, "ok.example", A, None);
    assert_eq!(
        rig.ask_tcp(MCH_B, &[packet]).await.expect("the neighbour")[0].rcode,
        NOERROR
    );
}

/// Sixteen times the share of one machine is all there is.
#[tokio::test]
async fn many_machines_leave_connections_for_another() {
    let rig = start(Setup::default()).await;
    let connect = async |from: String| {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        socket.connect(rig.dns).await.expect("DNS over TCP")
    };
    let packet = question(7, "ok.example", A, None);
    let mut early = connect(MCH_A.into()).await;
    let mut held = Vec::new();
    for machine in 0..20 {
        for _ in 0..8 {
            held.push(connect(format!("127.0.1.{machine}")).await);
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let late = rig.ask_tcp(MCH_B, std::slice::from_ref(&packet)).await;
    assert_eq!(late.expect("the one that comes last")[0].rcode, NOERROR);
    // Room is made at the cost of those who hold most.
    early.write_u16(packet.len() as u16).await.unwrap();
    early.write_all(&packet).await.unwrap();
    early.read_u16().await.expect("the one that came first");
    let mut open = 0;
    for stream in &mut held {
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_millis(5), stream.read(&mut byte)).await;
        open += usize::from(read.is_err());
    }
    assert!((100..=127).contains(&open), "{open} connections stay open");
}

#[tokio::test]
async fn a_silent_connection_ends() {
    let rig = start(Setup::default()).await;
    let mut stream = TcpStream::connect(rig.dns).await.unwrap();
    // Half a question.
    stream.write_all(&[0, 40, 1]).await.unwrap();
    let since = Instant::now();
    let ended = tokio::time::timeout(Duration::from_secs(14), stream.read_u8()).await;
    assert!(ended.expect("still open").is_err());
    assert!(since.elapsed() > Duration::from_secs(9));
}

#[tokio::test]
async fn many_machines_leave_questions_for_another() {
    let resolver = |query: &[u8], tcp| match read_name(query, 12).0.as_str() {
        "silent.example" => vec![],
        _ => resolver(query, tcp),
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    for machine in 0..40 {
        let flood = UdpSocket::bind((format!("127.0.1.{machine}"), 0))
            .await
            .unwrap();
        for id in 0..32 {
            let packet = question(id, "silent.example", A, None);
            flood.send_to(&packet, rig.dns).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for _ in 0..5 {
        let packet = question(1, "ok.example", A, None);
        let reply = rig.raw(MCH_B, &packet, Duration::from_millis(300)).await;
        assert_eq!(read(&reply.expect("an answer")).rcode, NOERROR);
    }
    let silent = rig.asked().into_iter().collect::<HashSet<_>>().len() - 5;
    assert!(silent > 250, "only {silent} questions were held");
}

#[tokio::test]
async fn a_restart_of_sentryd_only_delays_an_answer() {
    let rig = start(Setup::default()).await;
    let (sock, away) = (rig.dir.join("ctrl.sock"), rig.dir.join("away.sock"));
    std::fs::rename(&sock, &away).unwrap();
    let back = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        std::fs::rename(&away, &sock).unwrap();
    };
    let (seen, ()) = tokio::join!(rig.ask(MCH_A, "ok.example", A), back);
    assert_eq!((seen.rcode, seen.ips()), (NOERROR, vec![PUBLIC.into()]));
    let seen = rig.ask(MCH_A, "crash.example", A).await;
    assert_eq!((seen.rcode, seen.ips()), (NOERROR, vec![PUBLIC.into()]));
}

#[tokio::test]
async fn a_lost_datagram_is_asked_again() {
    let count = AtomicU64::new(0);
    let resolver = move |query: &[u8], tcp| match count.fetch_add(1, Ordering::Relaxed) {
        0 => vec![],
        _ => resolver(query, tcp),
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    assert_eq!(rig.ask(MCH_A, "ok.example", A).await.rcode, NOERROR);
}

#[tokio::test]
async fn a_slow_answer_to_the_first_try_still_counts() {
    let rig = start(Setup {
        slow: Duration::from_millis(1200),
        ..Default::default()
    })
    .await;
    let since = Instant::now();
    assert_eq!(rig.ask(MCH_A, "ok.example", A).await.rcode, NOERROR);
    assert!(since.elapsed() < Duration::from_millis(1700));
}

/// virtax's own DNS server leaves the question out of its errors.
#[tokio::test]
async fn an_error_without_the_question_is_believed_at_once() {
    let resolver = |query: &[u8], _| {
        vec![[&query[..2], &[0x81, 0x80 | REFUSED, 0, 0, 0, 0, 0, 0, 0, 0]].concat()]
    };
    let rig = start(Setup {
        resolver: Arc::new(resolver),
        ..Default::default()
    })
    .await;
    let since = Instant::now();
    assert_eq!(rig.ask(MCH_A, "ok.example", A).await.rcode, SERVFAIL);
    assert!(
        since.elapsed() < Duration::from_millis(600),
        "{:?}",
        since.elapsed()
    );
}

#[tokio::test]
async fn a_guest_cannot_write_into_the_log() {
    let rig = start(Setup::default()).await;
    let forged = "a\n2026 info sentry_gw: dns allowed\u{1b}[2j.example";
    let reply = rig
        .raw(MCH_A, &question(1, forged, A, None), Duration::from_secs(5))
        .await;
    assert_eq!(read(&reply.unwrap()).rcode, FORMERR);
    // One label "ok.example" is another name than the two labels ok and example.
    let mut dotted = question(2, "ok-example", A, None);
    dotted[15] = b'.';
    let reply = rig.raw(MCH_A, &dotted, Duration::from_secs(5)).await;
    assert_eq!(read(&reply.unwrap()).rcode, FORMERR);
    assert!(rig.ctrl().is_empty(), "{:?}", rig.ctrl());
    let log = rig.log();
    assert!(!log.contains("2026 info"), "{log}");
}

#[tokio::test]
async fn a_guest_cannot_fill_the_log() {
    let rig = start(Setup::default()).await;
    for _ in 0..90 {
        rig.raw(
            MCH_A,
            &question(3, "denied.example", A, None),
            Duration::from_millis(500),
        )
        .await;
    }
    let log = rig.log();
    let denials = log
        .lines()
        .filter(|line| line.contains("denied.example"))
        .count();
    assert!((1..=30).contains(&denials), "{denials} lines");
}

#[tokio::test]
async fn junk_does_not_stop_the_gateway() {
    let rig = start(Setup::default()).await;
    let ok = question(1, "ok.example", A, None);
    let mut is_reply = ok.clone();
    is_reply[2] |= 0x80;
    let mut two = ok.clone();
    two[5] = 2;
    let mut pointer = ok[..12].to_vec();
    pointer.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
    let short = Duration::from_millis(300);
    assert_eq!(
        rig.raw(MCH_A, &is_reply, short).await,
        None,
        "answered an answer"
    );
    assert_eq!(rig.raw(MCH_A, &ok[..7], short).await, None);
    for bad in [&two[..], &pointer, &ok[..20]] {
        let reply = rig
            .raw(MCH_A, bad, Duration::from_secs(5))
            .await
            .expect("an answer");
        assert_eq!(read(&reply).rcode, FORMERR);
    }
    assert_eq!(rig.ask(MCH_A, "ok.example", A).await.rcode, NOERROR);
}

/// dig on one side, a public resolver on the other. Needs both, so it runs only when asked for:
/// `cargo test -p sentry-gw --test gateway -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs dig and the internet"]
async fn dig_understands_answers_of_a_real_resolver() {
    let rig = start(Setup {
        real_resolver: Some("1.1.1.1:53"),
        ..Default::default()
    })
    .await;
    let dig = |args: &[&str]| {
        let out = Command::new("dig")
            .args([
                "-b",
                MCH_A,
                "@127.0.0.1",
                "-p",
                &rig.dns.port().to_string(),
                "+tries=2",
            ])
            .args(args)
            .output()
            .expect("dig");
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        println!("$ dig {}\n{out}", args.join(" "));
        assert!(
            !out.contains("WARNING") && !out.contains("malformed"),
            "{args:?}"
        );
        out
    };
    let ttls = |out: &str| -> Vec<u32> {
        let records = out.lines().filter(|l| !l.starts_with(';') && !l.is_empty());
        records
            .map(|l| l.split_whitespace().nth(1).unwrap().parse().unwrap())
            .collect()
    };
    let plain = dig(&["example.com", "A"]);
    assert!(plain.contains("NOERROR") && !ttls(&plain).is_empty());
    assert!(ttls(&plain).iter().all(|ttl| *ttl <= 60));
    // An alias on the way.
    let alias = dig(&["www.github.com", "A"]);
    assert!(alias.contains("NOERROR") && !ttls(&alias).is_empty());
    // Neither has an address of its own type to give away.
    for other in [["gmail.com", "MX"], ["google.com", "TXT"]] {
        let other = dig(&other);
        assert!(other.contains("NOERROR") && ttls(&other).is_empty());
    }
    assert!(dig(&["+tcp", "example.com", "A"]).contains("NOERROR"));
    let service = dig(&["cloudflare.com", "HTTPS"]);
    assert!(service.contains("NOERROR") && ttls(&service).is_empty());
    // Some zones say "no data" for a name they do not have, so the resolver itself is the measure.
    let status = |out: &str| {
        let line = out
            .lines()
            .find(|l| l.contains("status: "))
            .expect("a status");
        line.split("status: ")
            .nth(1)
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .to_owned()
    };
    for missing in ["no-such-name.example.com", "no-such-name.invalid"] {
        let direct = Command::new("dig")
            .args(["@1.1.1.1", missing, "A"])
            .output()
            .expect("dig");
        let direct = String::from_utf8_lossy(&direct.stdout).into_owned();
        println!("$ dig @1.1.1.1 {missing} A\n{direct}");
        assert_eq!(status(&dig(&[missing, "A"])), status(&direct), "{missing}");
    }
    assert!(dig(&["no-such-name.invalid", "A"]).contains("NXDOMAIN"));
    assert!(dig(&["denied.example", "A"]).contains("NXDOMAIN"));
    println!("{}", rig.log());
}

/// musl, glibc and Go themselves, where port 53 and /etc/resolv.conf are ours: `clients/run.sh`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs clients/run.sh"]
async fn clients_get_through_their_search_domains() {
    let resolver = |query: &[u8], tcp| {
        let mut replies = resolver(query, tcp);
        if read_name(query, 12).0.ends_with(".zone.example") {
            replies = vec![answer(query, &[])];
            replies[0][3] |= NXDOMAIN;
        }
        replies
    };
    let _rig = start(Setup {
        resolver: Arc::new(resolver),
        sentryd: knows_after(Duration::from_millis(300)),
        port: Some(53),
        ..Default::default()
    })
    .await;
    let clients = PathBuf::from(std::env::var("CLIENTS").unwrap());
    let mut wrong = 0;
    // The policy has nothing below corp.internal and all of zone.example, where no name exists.
    for (options, asked, wanted) in [
        // A name for each client, or only the first one meets a sentryd that does not know it.
        ("", "new-CLIENT.example", "93.184.216.34"),
        ("", "ok.example", "93.184.216.34"),
        ("", "denied.example", "none"),
        ("search corp.internal", "db", "10.64.0.3"),
        (
            "search corp.internal\noptions ndots:2",
            "ok.example",
            "93.184.216.34",
        ),
        ("search zone.example corp.internal", "db", "10.64.0.3"),
    ] {
        let conf = format!("nameserver 127.0.0.1\n{options}\n");
        std::fs::write("/etc/resolv.conf", conf).unwrap();
        for client in ["musl", "glibc", "go"] {
            // Go is not everywhere.
            if !clients.join(client).exists() {
                println!("not run: {client}");
                continue;
            }
            let asked = asked.replace("CLIENT", client);
            let since = Instant::now();
            let out = Command::new(clients.join(client)).arg(&asked).output();
            let out = out.unwrap();
            let (out, took) = (String::from_utf8_lossy(&out.stdout), since.elapsed());
            let ok = out.trim() == wanted && took < Duration::from_secs(1);
            wrong += u32::from(!ok);
            println!(
                "{} {client:5} {asked:17} [{}] -> {} in {} ms",
                if ok { "ok   " } else { "WRONG" },
                options.replace('\n', ", "),
                out.trim(),
                took.as_millis()
            );
        }
    }
    assert_eq!(wrong, 0);
}

/// Prints what floods cost another machine: all share one socket, whose queue the kernel fills in the
/// order of arrival.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn what_a_flood_costs_a_neighbour() {
    let rig = start(Setup::default()).await;
    for floods in [0, 1, 2, 4] {
        let stop = Arc::new(AtomicBool::new(false));
        let flooding: Vec<_> = (0..floods)
            .map(|machine| {
                let (dns, stop) = (rig.dns, stop.clone());
                std::thread::spawn(move || {
                    let socket =
                        std::net::UdpSocket::bind((format!("127.0.1.{machine}"), 0)).unwrap();
                    let (packet, mut sent) = (question(1, "ok.example", A, None), 0u64);
                    while !stop.load(Ordering::Relaxed) {
                        sent += u64::from(socket.send_to(&packet, dns).is_ok());
                    }
                    sent
                })
            })
            .collect();
        let since = Instant::now();
        let mut lost = 0;
        for id in 0..100 {
            let packet = question(id, "ok.example", A, None);
            let reply = rig.raw(MCH_B, &packet, Duration::from_millis(100)).await;
            lost += u32::from(reply.is_none());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let took = since.elapsed();
        stop.store(true, Ordering::Relaxed);
        let sent: u64 = flooding.into_iter().map(|f| f.join().unwrap()).sum();
        let rate = sent as f64 / took.as_secs_f64();
        println!("{floods} floods, {rate:.0}/s together: {lost} of 100 questions unanswered");
    }
}
