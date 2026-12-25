use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use hyper_util::rt::TokioIo;
use sentry_proto::virtax::cluster::WhoIsRequest;
use sentry_proto::virtax::cluster::hosted_client::HostedClient;
use tokio::net::UnixStream;
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Uri};

const WHOIS_TIMEOUT: Duration = Duration::from_millis(500);

/// Who has an address. A worker that fails says nothing about the asker, so it is not `NotAMachine`.
#[derive(Debug)]
pub enum Caller {
    Known(String),
    NotAMachine,
    Unavailable(String),
}

/// Client for the Virtax worker `virtax.cluster.Hosted` gRPC service over Unix domain socket.
#[derive(Clone)]
pub struct WorkerClient {
    client: HostedClient<Channel>,
}

impl WorkerClient {
    pub fn connect(worker_sock: PathBuf) -> Result<Self> {
        let endpoint = Endpoint::try_from("http://[::]:50051")
            .context("failed to build tonic UDS endpoint")?;
        let channel = endpoint.connect_with_connector_lazy(tower::service_fn(move |_: Uri| {
            let path = worker_sock.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }));
        Ok(Self {
            client: HostedClient::new(channel),
        })
    }

    /// Asked for every question: an address goes to the next machine at once, a cache would not notice.
    pub async fn who_is(&self, ip: IpAddr) -> Caller {
        let mut client = self.client.clone();
        let asked = client.who_is(WhoIsRequest {
            address: ip.to_string(),
        });
        match tokio::time::timeout(WHOIS_TIMEOUT, asked).await {
            Ok(Ok(placed)) => match placed.into_inner().id {
                id if id.is_empty() => Caller::Unavailable("a machine without an id".into()),
                id => Caller::Known(id),
            },
            Ok(Err(status)) if status.code() == Code::NotFound => Caller::NotAMachine,
            Ok(Err(status)) => {
                Caller::Unavailable(format!("{:?}: {:?}", status.code(), status.message()))
            }
            Err(_) => Caller::Unavailable("no answer in time".into()),
        }
    }
}
