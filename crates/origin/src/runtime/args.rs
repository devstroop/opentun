use clap::Parser;
use opentun_core::config::{load_toml, OriginConfig};
use std::path::PathBuf;

#[derive(Parser, Debug)]
pub struct Args {
    #[arg(short, long, default_value = "127.0.0.1:7844")]
    pub(super) edge: String,
    #[arg(short, long)]
    pub(super) config: Option<PathBuf>,
    // multi-ha / config mode
    #[arg(long)]
    pub(super) tunnel_id: Option<String>,
    #[arg(long, default_value = "dev")]
    pub(super) account_tag: String,
    #[arg(long, default_value = "secret")]
    pub(super) tunnel_secret: String,
    #[arg(long, default_value_t = 4)]
    pub(super) ha_connections: u8,
    // client-access mode
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    pub(super) target: String,
    #[arg(long)]
    pub(super) url: Option<String>,
    #[arg(long, aliases = ["host"])]
    pub(super) hostname: Vec<String>,
    #[arg(short, long, default_value = "default")]
    pub(super) account: String,
    #[arg(long)]
    pub(super) service_token: Option<String>,
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    pub(super) dev_mode: bool,
    // TLS
    #[arg(long, aliases = ["ca", "ca-cert", "ca-bundle"])]
    pub(super) ca_path: Option<PathBuf>,
    #[arg(long, aliases = ["pinned-cert"])]
    pub(super) pinned_cert: Option<PathBuf>,
    #[arg(long, aliases = ["tls-min", "min-tls-version"])]
    pub(super) tls_min_version: Option<String>,
    // management / observability
    #[arg(long, default_value = "127.0.0.1:20241", aliases = ["management-address", "management-addr", "management", "metrics"])]
    pub(super) management_listen: String,
    #[arg(long, default_value = "", aliases = ["label", "hostname-label"])]
    pub(super) management_label: String,
    #[arg(long, default_value = "1.1.1.1:80")]
    pub(super) management_service_ip: String,
    #[arg(long, default_value = "true", action = clap::ArgAction::Set, value_parser = clap::value_parser!(bool))]
    pub(super) management_diagnostics: bool,
    #[arg(long)]
    pub(super) management_token: Option<String>,
    // observability / logging
    #[arg(long, default_value = "", aliases = ["log-format"])]
    pub(super) log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    pub(super) log_json: bool,
    #[arg(long)]
    pub(super) log_sample_rate: Option<f64>,
    #[arg(long)]
    pub(super) otlp_endpoint: Option<String>,
}

pub(super) fn build_origin_config_from_args(args: &Args) -> (OriginConfig, Option<PathBuf>) {
    let (mut cfg, watch_path) = if let Some(path) = &args.config {
        match load_toml::<OriginConfig>(path) {
            Ok(c) => (c, Some(path.clone())),
            Err(e) => {
                tracing::error!(error = %e, path = %path.display(), "failed to parse config file; falling back to CLI defaults (hot-reload disabled)");
                (
                    OriginConfig {
                        edge_url: args.edge.clone(),
                        account_tag: args.account_tag.clone(),
                        tunnel_secret: args.tunnel_secret.clone(),
                        ha_connections: args.ha_connections,
                        ..Default::default()
                    },
                    None,
                )
            }
        }
    } else {
        (
            OriginConfig {
                edge_url: args.edge.clone(),
                account_tag: args.account_tag.clone(),
                tunnel_secret: args.tunnel_secret.clone(),
                ha_connections: args.ha_connections,
                ..Default::default()
            },
            None,
        )
    };
    if let Some(tid) = args
        .tunnel_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.tunnel_id = tid.to_string();
    }
    if let Some(ca) = &args.ca_path {
        cfg.ca_path = Some(ca.to_string_lossy().into_owned());
    }
    if let Some(pin) = &args.pinned_cert {
        cfg.pinned_cert = Some(pin.to_string_lossy().into_owned());
    }
    if let Some(min) = &args.tls_min_version {
        cfg.tls_min_version = Some(min.clone());
    }
    (cfg, watch_path)
}
