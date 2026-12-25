mod config;
mod ctrl_client;
mod dns;
mod hosted;
mod limits;
mod wire;

use std::fs::File;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::net::{TcpListener, UdpSocket};

use crate::config::{Cli, GwConfig};
use crate::ctrl_client::CtrlClient;
use crate::dns::{DnsProxy, serve_tcp, serve_udp};
use crate::hosted::WorkerClient;
use crate::limits::Limits;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg = GwConfig::load(&cli.config)?;
    for key in cfg.unknown.keys() {
        // default_allow and policies were the gateway's own allowlist.
        tracing::warn!(
            key,
            "config key without effect; names are allowed in sentryd's policies"
        );
    }

    let worker = WorkerClient::connect(cli.worker.clone())?;
    let ctrl = CtrlClient::new(cfg.ctrl_sock.clone());
    let at = SocketAddr::new(cli.listen, cli.dns_port);
    let udp = UdpSocket::bind(at)
        .await
        .with_context(|| format!("failed to bind DNS UDP socket on {at}"))?;
    let tcp = TcpListener::bind(at)
        .await
        .with_context(|| format!("failed to bind DNS TCP socket on {at}"))?;
    let proxy = DnsProxy {
        resolver: cfg.upstream_dns,
        worker,
        ctrl,
        limits: Arc::new(Limits::new()),
        random: Arc::new(File::open("/dev/urandom").context("cannot open /dev/urandom")?),
    };

    tracing::info!(
        dns_listen = %at,
        upstream_dns = %cfg.upstream_dns,
        worker_sock = %cli.worker.display(),
        ctrl_sock = %cfg.ctrl_sock.display(),
        "sentry-gw started"
    );

    tokio::select! {
        () = serve_udp(proxy.clone(), udp) => {}
        () = serve_tcp(proxy, tcp) => {}
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received Ctrl-C, shutting down sentry-gw");
        }
    }
    Ok(())
}
