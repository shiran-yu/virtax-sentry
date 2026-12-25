use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sentry_common::ctrl::{CtrlRequest, CtrlResponse};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const RPC_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a sentryd that restarts is waited for. Below the deadline of a DNS question, so that the
/// log names the reason.
const PATIENCE: Duration = Duration::from_secs(4);
/// How long sentryd may not know a machine: a fork can ask before sentryd has heard of it.
const UNKNOWN: Duration = Duration::from_millis(1500);
const PAUSE: Duration = Duration::from_millis(100);

/// An error that sentryd itself reports.
#[derive(Debug)]
struct Reported(String);

impl std::fmt::Display for Reported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sentryd: {}", self.0)
    }
}

impl std::error::Error for Reported {}

/// What sentryd says to a machine's question for a name.
#[derive(Debug)]
pub enum Decision {
    Refused {
        policy: String,
        reason: String,
    },
    /// Machines on the asker's own network carry the name.
    Local {
        ips: Vec<Ipv4Addr>,
        ttl: u32,
    },
    Allowed {
        max_ttl: u32,
    },
}

/// Newline-delimited JSON RPC client for `sentryd`'s control socket (`ctrl.sock`).
#[derive(Clone, Debug)]
pub struct CtrlClient {
    sock_path: PathBuf,
}

fn parsed(ips: &[String]) -> Result<Vec<Ipv4Addr>> {
    ips.iter()
        .map(|ip| {
            ip.parse()
                .with_context(|| format!("address {ip:?} from sentryd"))
        })
        .collect()
}

impl CtrlClient {
    pub fn new(sock_path: PathBuf) -> Self {
        Self { sock_path }
    }

    /// Every request may be sent twice. An error that sentryd itself reports is final.
    async fn send(&self, req: &CtrlRequest, wait: Duration) -> Result<CtrlResponse> {
        let since = Instant::now();
        loop {
            match self.send_once(req, wait).await {
                Err(error) if error.is::<io::Error>() && since.elapsed() < PATIENCE => {
                    tokio::time::sleep(PAUSE).await;
                }
                result => return result,
            }
        }
    }

    async fn send_once(&self, req: &CtrlRequest, wait: Duration) -> Result<CtrlResponse> {
        let rpc = async {
            let stream = UnixStream::connect(&self.sock_path).await;
            let mut stream = BufReader::new(
                stream.with_context(|| format!("cannot reach {}", self.sock_path.display()))?,
            );
            let mut line = serde_json::to_string(req)?;
            line.push('\n');
            stream.write_all(line.as_bytes()).await?;
            line.clear();
            if stream.read_line(&mut line).await? == 0 {
                let error = io::Error::from(io::ErrorKind::UnexpectedEof);
                return Err(error).context("sentryd closed the connection without an answer");
            }
            match serde_json::from_str(&line).context("cannot read sentryd's answer")? {
                CtrlResponse::Error { error } => Err(Reported(error).into()),
                response => Ok(response),
            }
        };
        tokio::time::timeout(wait, rpc)
            .await
            .context("sentryd took too long")?
    }

    /// Asks again while sentryd reports an error; a refusal is final.
    pub async fn may_resolve(
        &self,
        vm_ip: String,
        machine_id: String,
        name: String,
        qtype: u16,
    ) -> Result<Decision> {
        let req = CtrlRequest::MayResolve {
            vm_ip,
            machine_id,
            name,
            qtype,
        };
        let mut first = None;
        let response = loop {
            match self.send(&req, RPC_TIMEOUT).await {
                Err(error)
                    if error.is::<Reported>()
                        && first.get_or_insert_with(Instant::now).elapsed() + PAUSE < UNKNOWN =>
                {
                    tokio::time::sleep(PAUSE).await;
                }
                result => break result?,
            }
        };
        match response {
            CtrlResponse::Decision {
                allow: false,
                policy,
                reason,
                ..
            } => Ok(Decision::Refused { policy, reason }),
            CtrlResponse::Decision {
                local: Some(ips),
                max_ttl,
                ..
            } => Ok(Decision::Local {
                ips: parsed(&ips)?,
                ttl: max_ttl,
            }),
            CtrlResponse::Decision { max_ttl, .. } => Ok(Decision::Allowed { max_ttl }),
            other => bail!("sentryd answered MayResolve with {other:?}"),
        }
    }

    /// Lets the machine reach `ips` under `fqdn`. Gives back what sentryd took and for how many seconds;
    /// the guest may learn of nothing else, and only after this has returned. Only `Granted` counts: a bare
    /// `Ok` does not say which addresses were looked at.
    pub async fn grant_fqdn(
        &self,
        vm_ip: String,
        machine_id: String,
        fqdn: String,
        ips: &[Ipv4Addr],
        ttl: u32,
    ) -> Result<(Vec<Ipv4Addr>, u32)> {
        let req = CtrlRequest::GrantFqdn {
            vm_ip,
            machine_id,
            fqdn,
            ips: ips.iter().map(ToString::to_string).collect(),
            ttl_secs: ttl.into(),
        };
        match self.send(&req, RPC_TIMEOUT).await? {
            CtrlResponse::Granted {
                ttl_secs, accepted, ..
            } => Ok((parsed(&accepted)?, ttl_secs.min(ttl))),
            other => bail!("sentryd answered GrantFqdn with {other:?}"),
        }
    }
}
