//! The DNS proxy: sentryd decides which names a machine may look up and which addresses it may reach.

use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::ctrl_client::{CtrlClient, Decision};
use crate::hosted::{Caller, WorkerClient};
use crate::limits::Limits;
use crate::wire::{self, Question};

const TRIES: usize = 3;
const RETRY: Duration = Duration::from_millis(700);
const TCP_TIMEOUT: Duration = Duration::from_secs(2);
/// Below the 5 s after which a guest's resolver asks again.
const DEADLINE: Duration = Duration::from_millis(4500);
const TCP_IDLE: Duration = Duration::from_secs(10);
const MIN_TTL: u32 = 5;

#[derive(Clone)]
pub struct DnsProxy {
    pub resolver: SocketAddr,
    pub worker: WorkerClient,
    pub ctrl: CtrlClient,
    pub limits: Arc<Limits>,
    /// `/dev/urandom`
    pub random: Arc<File>,
}

/// What the guest is told, unless something fails: then SERVFAIL.
enum Answer {
    /// The code for the guest, the reason for the log.
    Refused(u8, String),
    NoSuchName,
    /// Number and bytes of the records; none is "no data".
    Records((u16, Vec<u8>)),
}

const NO_DATA: Answer = Answer::Records((0, Vec::new()));

impl DnsProxy {
    fn fresh_id(&self) -> Result<u16> {
        let mut id = [0; 2];
        (&*self.random)
            .read_exact(&mut id)
            .context("no random bytes")?;
        Ok(u16::from_be_bytes(id))
    }

    async fn over_udp(&self, question: &Question) -> Result<Vec<u8>> {
        let query = wire::ask(self.fresh_id()?, &question.name, wire::TYPE_A);
        let any: IpAddr = match self.resolver {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        let socket = UdpSocket::bind((any, 0)).await?;
        socket.connect(self.resolver).await?;
        // Some send more than they were told to, and the kernel cuts without a word.
        let mut buf = vec![0; 65_535];
        let mut error = anyhow!("the resolver took too long");
        // The same packet from the same port: a late answer to an earlier try still counts.
        for _ in 0..TRIES {
            let next = tokio::time::Instant::now() + RETRY;
            let received = tokio::time::timeout_at(next, async {
                socket.send(&query).await?;
                loop {
                    let n = socket.recv(&mut buf).await?;
                    // Anything else may be forged: the real answer can still come.
                    if wire::answers(&buf[..n], &query, question)
                        || wire::is_bare_error(&buf[..n], &query)
                    {
                        return std::io::Result::Ok(n);
                    }
                }
            });
            match received.await {
                Ok(Ok(n)) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                // "Port unreachable": the resolver may be starting.
                Ok(Err(failed)) => {
                    error = anyhow!(failed).context("cannot ask the resolver");
                    tokio::time::sleep_until(next).await;
                }
                Err(_) => {}
            }
        }
        Err(error)
    }

    async fn over_tcp(&self, question: &Question) -> Result<Vec<u8>> {
        let query = wire::ask(self.fresh_id()?, &question.name, wire::TYPE_A);
        let mut stream = TcpStream::connect(self.resolver).await?;
        stream.write_all(&framed(&query)?).await?;
        let mut reply = vec![0; usize::from(stream.read_u16().await?)];
        stream.read_exact(&mut reply).await?;
        ensure!(
            wire::answers(&reply, &query, question) || wire::is_bare_error(&reply, &query),
            "an answer to something else"
        );
        Ok(reply)
    }

    /// Asks for type A whatever the guest asked for: nothing else of a zone reaches a guest, and the type
    /// would be 16 free bits on the way out.
    async fn resolve(&self, question: &Question) -> Result<Vec<u8>> {
        let reply = self.over_udp(question).await?;
        if !wire::is_cut(&reply) {
            return Ok(reply);
        }
        tokio::time::timeout(TCP_TIMEOUT, self.over_tcp(question))
            .await
            .context("the resolver took too long over TCP")?
    }

    async fn decide(&self, ip: IpAddr, question: &Question) -> Result<Answer> {
        let Question {
            name,
            qtype,
            qclass,
            ..
        } = question;
        if *qclass != wire::CLASS_IN || name.is_empty() {
            let why = "not a name of the internet".into();
            return Ok(Answer::Refused(wire::REFUSED, why));
        }
        let machine = match self.worker.who_is(ip).await {
            Caller::Known(id) => id,
            Caller::NotAMachine => {
                return Ok(Answer::Refused(wire::REFUSED, "not a machine".into()));
            }
            Caller::Unavailable(why) => bail!("the worker does not say who asks: {why}"),
        };
        let max_ttl = match self
            .ctrl
            .may_resolve(ip.to_string(), machine.clone(), name.clone(), *qtype)
            .await?
        {
            // As virtax answers a machine that is shut. After REFUSED musl waits out its timeout and never
            // gets to the next search domain or the bare name.
            Decision::Refused { policy, reason } => {
                return Ok(Answer::Refused(
                    wire::NXDOMAIN,
                    format!("{machine}, policy {policy:?}: {reason:?}"),
                ));
            }
            Decision::Local { ips, ttl } if *qtype == wire::TYPE_A => {
                return Ok(Answer::Records(wire::address_records(&ips, ttl)));
            }
            Decision::Local { .. } => return Ok(NO_DATA),
            Decision::Allowed { max_ttl } => max_ttl,
        };
        let reply = self.resolve(question).await?;
        match wire::rcode(&reply) {
            0 => {}
            wire::NXDOMAIN => return Ok(Answer::NoSuchName),
            code => bail!("the resolver answered with code {code}"),
        }
        // Only now, because a name that does not exist has no type at all: "no data" for one type and "no
        // such name" for another ends the search of some clients. Other types would bring plain bytes, keys
        // for an encrypted name or addresses nobody granted; IPv6 does not leave a machine.
        if *qtype != wire::TYPE_A {
            return Ok(NO_DATA);
        }
        let (found, ttl) = wire::addresses(&reply, question)?;
        if found.is_empty() {
            return Ok(NO_DATA);
        }
        let (mut ips, mut ttl) = (found.clone(), ttl.max(MIN_TTL).min(max_ttl));
        ips.retain(wire::usable);
        if !ips.is_empty() {
            // The kernel must know the addresses before the guest does.
            (ips, ttl) = self
                .ctrl
                .grant_fqdn(ip.to_string(), machine.clone(), name.clone(), &ips, ttl)
                .await?;
        }
        if ips.is_empty() {
            // The name exists, for the other types too.
            let why = format!("{machine}: none of {found:?} may be reached");
            return Ok(Answer::Refused(wire::NOERROR, why));
        }
        tracing::debug!(vm_ip = %ip, %machine, %name, ?ips, ttl, "granted");
        Ok(Answer::Records(wire::address_records(&ips, ttl)))
    }

    /// The answer to one packet; None if it deserves none.
    async fn answer(&self, ip: IpAddr, packet: &[u8], tcp: bool) -> Option<Vec<u8>> {
        if !wire::is_query(packet) {
            return None;
        }
        let bare = |code| Some(wire::reply(packet, None, code, (0, &[]), tcp));
        if wire::opcode(packet) != 0 {
            return bare(wire::NOTIMP);
        }
        let question = match wire::read_question(packet) {
            Ok(question) => question,
            Err(error) => {
                if let Some(left_out) = self.limits.line(ip, Instant::now()) {
                    tracing::info!(vm_ip = %ip, left_out, %error, "malformed DNS question");
                }
                return bare(wire::FORMERR);
            }
        };
        if question.edns > 0 {
            let none = (0, &[][..]);
            return Some(wire::reply(
                packet,
                Some(&question),
                wire::BADVERS,
                none,
                tcp,
            ));
        }
        let decided = tokio::time::timeout(DEADLINE, self.decide(ip, &question)).await;
        let (code, records) = match decided.unwrap_or_else(|_| Err(anyhow!("took too long"))) {
            Ok(Answer::Records(records)) => (0, records),
            Ok(Answer::NoSuchName) => (wire::NXDOMAIN, (0, vec![])),
            Ok(Answer::Refused(code, why)) => {
                if let Some(left_out) = self.limits.line(ip, Instant::now()) {
                    let (name, qtype) = (&question.name, question.qtype);
                    tracing::info!(vm_ip = %ip, %name, qtype, left_out, why, "name refused");
                }
                (code, (0, vec![]))
            }
            Err(error) => {
                if let Some(left_out) = self.limits.line(ip, Instant::now()) {
                    let (name, qtype, error) =
                        (&question.name, question.qtype, format!("{error:#}"));
                    tracing::warn!(vm_ip = %ip, %name, qtype, left_out, ?error, "name not answered");
                }
                (wire::SERVFAIL, (0, vec![]))
            }
        };
        Some(wire::reply(
            packet,
            Some(&question),
            code,
            (records.0, &records.1),
            tcp,
        ))
    }

    /// Without room a question is dropped: the guest asks again, while an error would be final.
    fn note_dropped(&self, ip: IpAddr, what: &str) {
        if let Some(left_out) = self.limits.line(ip, Instant::now()) {
            tracing::warn!(vm_ip = %ip, left_out, "over the limit: {what} dropped");
        }
    }

    async fn conversation(&self, mut stream: TcpStream, ip: IpAddr) -> Result<()> {
        loop {
            let length = tokio::time::timeout(TCP_IDLE, stream.read_u16()).await??;
            let mut packet = vec![0; usize::from(length)];
            tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut packet)).await??;
            let Some(place) = self.limits.question(ip, Instant::now()) else {
                self.note_dropped(ip, "connection");
                return Ok(());
            };
            let reply = self.answer(ip, &packet, true).await;
            drop(place);
            let Some(reply) = reply else { return Ok(()) };
            tokio::time::timeout(TCP_IDLE, stream.write_all(&framed(&reply)?)).await??;
        }
    }
}

fn framed(packet: &[u8]) -> Result<Vec<u8>> {
    let mut out = u16::try_from(packet.len())?.to_be_bytes().to_vec();
    out.extend_from_slice(packet);
    Ok(out)
}

pub async fn serve_udp(proxy: DnsProxy, socket: UdpSocket) {
    let socket = Arc::new(socket);
    let mut buf = vec![0; 4096];
    loop {
        let (length, from) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(error) => {
                tracing::warn!(%error, "cannot receive a DNS question");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let ip = from.ip().to_canonical();
        let Some(place) = proxy.limits.question(ip, Instant::now()) else {
            proxy.note_dropped(ip, "question");
            continue;
        };
        let (proxy, socket, packet) = (proxy.clone(), socket.clone(), buf[..length].to_vec());
        tokio::spawn(async move {
            if let Some(reply) = proxy.answer(ip, &packet, false).await
                && let Err(error) = socket.send_to(&reply, from).await
            {
                tracing::debug!(%from, %error, "cannot send a DNS answer");
            }
            drop(place);
        });
    }
}

pub async fn serve_tcp(proxy: DnsProxy, listener: TcpListener) {
    loop {
        let (stream, from) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                // Out of file descriptors, the next try would fail at once too.
                tracing::warn!(%error, "cannot accept a DNS connection");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let ip = from.ip().to_canonical();
        let Some(mut place) = proxy.limits.connection(ip) else {
            proxy.note_dropped(ip, "connection");
            continue;
        };
        let proxy = proxy.clone();
        tokio::spawn(async move {
            tokio::select! {
                ended = proxy.conversation(stream, ip) => if let Err(error) = ended {
                    tracing::debug!(%from, %error, "DNS connection ended");
                },
                _ = &mut place.taken => proxy.note_dropped(ip, "oldest connection"),
            }
            drop(place);
        });
    }
}
