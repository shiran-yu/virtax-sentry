use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use serde::Deserialize;

pub const DEFAULT_UPSTREAM_DNS: SocketAddr =
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53);
pub const DEFAULT_CTRL_SOCK: &str = "/run/virtax-sentry/ctrl.sock";

/// Virtax Host Service CLI matching the Virtax worker contract (`--listen`, `--config`, `--worker`)
/// with an optional `--dns-port` override for unprivileged testing.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "sentry-gw",
    about = "Virtax Sentry Host Service: the DNS server of the machines"
)]
pub struct Cli {
    /// IP address assigned by the Virtax worker for this host service.
    #[arg(long)]
    pub listen: IpAddr,

    /// Path to the JSON configuration file passed by the Virtax worker.
    #[arg(long)]
    pub config: PathBuf,

    /// Path to the Virtax worker Unix domain socket serving `virtax.cluster.Hosted/WhoIs`.
    #[arg(long)]
    pub worker: PathBuf,

    /// UDP and TCP port to bind the authoritative DNS proxy on (defaults to 53).
    #[arg(long, default_value_t = 53)]
    pub dns_port: u16,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GwConfig {
    /// Address and port: a name would have to be looked up for every question.
    #[serde(default = "default_upstream_dns")]
    pub upstream_dns: SocketAddr,

    #[serde(default = "default_ctrl_sock")]
    pub ctrl_sock: PathBuf,

    #[serde(flatten)]
    pub unknown: BTreeMap<String, serde_json::Value>,
}

fn default_upstream_dns() -> SocketAddr {
    DEFAULT_UPSTREAM_DNS
}

fn default_ctrl_sock() -> PathBuf {
    PathBuf::from(DEFAULT_CTRL_SOCK)
}

impl GwConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let trimmed = raw.trim();
        let cfg: Self = serde_json::from_str(if trimmed.is_empty() { "{}" } else { trimmed })
            .with_context(|| format!("failed to parse JSON config {}", path.display()))?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_virtax_equals_flags_and_dns_port_override() {
        let cli = Cli::try_parse_from([
            "sentry-gw",
            "--listen=10.64.255.253",
            "--config=/etc/sentry-gw.json",
            "--worker=/run/virtax/worker.sock",
        ])
        .expect("parse Virtax host-service flags");
        assert_eq!(cli.listen.to_string(), "10.64.255.253");
        assert_eq!(cli.config, PathBuf::from("/etc/sentry-gw.json"));
        assert_eq!(cli.worker, PathBuf::from("/run/virtax/worker.sock"));
        assert_eq!(cli.dns_port, 53);

        let cli_override = Cli::try_parse_from([
            "sentry-gw",
            "--listen=127.0.0.1",
            "--config=/tmp/c.json",
            "--worker=/tmp/w.sock",
            "--dns-port=1053",
        ])
        .expect("parse with --dns-port override");
        assert_eq!(cli_override.dns_port, 1053);
    }

    #[test]
    fn config_defaults_and_keys_without_effect() {
        let cfg: GwConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.upstream_dns, DEFAULT_UPSTREAM_DNS);
        assert_eq!(cfg.ctrl_sock, PathBuf::from(DEFAULT_CTRL_SOCK));
        assert!(cfg.unknown.is_empty());
        let old =
            r#"{"upstream_dns": "9.9.9.9:53", "default_allow": ["example.com"], "policies": {}}"#;
        let cfg: GwConfig = serde_json::from_str(old).unwrap();
        assert_eq!(cfg.upstream_dns.to_string(), "9.9.9.9:53");
        let named = r#"{"upstream_dns": "dns.example:53"}"#;
        assert!(serde_json::from_str::<GwConfig>(named).is_err());
        assert!(cfg.unknown.keys().eq(["default_allow", "policies"]));
    }
}
