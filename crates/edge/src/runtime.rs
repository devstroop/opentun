use clap::Parser;
use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::control_sync::ControlSyncClient;
use crate::health;
use crate::registry::EdgeState;
use opentun_control::admin::{self as admin, ConnectionInfo, Registry as AdminRegistry};
use opentun_core::config::EdgeConfig;
#[cfg(feature = "dev-tls")]
use opentun_core::tls::dev_server_config;
use opentun_core::transport::http2::Http2Transport;
use opentun_core::transport::quic::QuinnBiStream;
use opentun_core::transport::yamux::YamuxTransport;
use opentun_core::TunnelTransport;
use opentun_proto::{
    self, ClientOpen, ClientOpenAck, Envelope, MessageKind, RegisterConnection,
    RegisterConnectionResponse, SendLocalConfiguration,
};
use quinn::crypto::rustls::QuicServerConfig;
use uuid::Uuid;

#[derive(Parser, Debug)]
pub struct Args {
    #[arg(short, long, default_value = "127.0.0.1:7844")]
    listen: String,
    #[arg(long, aliases = ["eyeball-https-listen", "https-listen"])]
    eyeball_listen: Option<String>,
    #[arg(long, aliases = ["http-listen", "eyeball-http"])]
    eyeball_http_listen: Option<String>,
    #[arg(short, long)]
    config: Option<String>,
    #[arg(long)]
    service_token: Option<String>,
    #[arg(long)]
    service_token_hash: Option<String>,
    #[arg(long)]
    max_connections: Option<usize>,
    #[arg(long)]
    access_token: Option<String>,
    #[arg(long)]
    access_token_hash: Option<String>,
    /// Allow running without a configured service token (development only).
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    dev_mode: bool,
    // admin / management / observability
    #[arg(long, default_value = "127.0.0.1:17842", aliases = ["admin-address", "admin-addr", "admin", "metrics"])]
    admin_listen: String,
    /// Redirect HTTP eyeball traffic to HTTPS with a 301 when enabled.
    #[arg(long, default_value_t = false, aliases = ["always-use-https"])]
    always_use_https: bool,
    #[arg(long, default_value = "", aliases = ["admin-token", "token"])]
    admin_token: String,
    // Control-sync (outbound to opentun-control)
    #[arg(long, aliases = ["control-sync-endpoint", "control-sync-addr", "control-endpoint", "control-url", "sync-endpoint"])]
    control_sync_endpoint: Option<String>,
    #[arg(long, aliases = ["control-sync-signing-key", "signing-key", "sync-signing-key"])]
    control_sync_signing_key: Option<String>,
    #[arg(long, aliases = ["control-sync-ca", "sync-ca", "control-ca"])]
    control_sync_ca: Option<String>,
    #[arg(long, aliases = ["control-sync-cert", "sync-cert", "control-cert"])]
    control_sync_cert: Option<String>,
    #[arg(long, aliases = ["control-sync-key", "sync-key", "control-key"])]
    control_sync_key: Option<String>,
    #[arg(long, alias = "allow-unsigned", alias = "allow-unsigned-snapshots")]
    allow_unsigned_snapshots: bool,
    // TLS (production)
    #[arg(long, aliases = ["cert", "tls_cert", "certificate"])]
    cert_path: Option<String>,
    #[arg(long, aliases = ["key", "tls_key", "private_key"])]
    key_path: Option<String>,
    #[arg(long, aliases = ["certs_dir", "cert_dir"])]
    certs_dir: Option<String>,
    #[arg(long, aliases = ["origin-cert"])]
    origin_cert_path: Option<String>,
    #[arg(long, aliases = ["origin-key"])]
    origin_key_path: Option<String>,
    #[arg(long, aliases = ["ca", "ca_cert", "ca_bundle"])]
    ca_path: Option<String>,
    #[arg(long, aliases = ["tls_min", "min_tls_version"])]
    tls_min_version: Option<String>,
    // observability / logging
    #[arg(long, default_value = "", aliases = ["log-format"])]
    log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    log_json: bool,
    #[arg(long)]
    log_sample_rate: Option<f64>,
    #[arg(long)]
    otlp_endpoint: Option<String>,
    #[arg(long, aliases = ["public-port-range", "public_port_pool", "public-port-pool"], num_args = 0..=1, default_missing_value = "22000-22999")]
    public_port_range: Option<String>,
}

struct Registry {
    by_key: DashMap<String, Vec<quinn::Connection>>,
    registered: Mutex<std::collections::HashSet<usize>>,
}

impl Registry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            by_key: DashMap::new(),
            registered: Mutex::new(std::collections::HashSet::new()),
        })
    }
    async fn register(self: Arc<Self>, keys: Vec<String>, conn: quinn::Connection) {
        for k in keys {
            let mut entry = self.by_key.entry(k).or_default();
            if !entry.iter().any(|c| c.stable_id() == conn.stable_id()) {
                entry.push(conn.clone());
            }
        }

        // Spawn a pruning watcher only once per connection.
        let mut registered = self.registered.lock().await;
        let is_new = registered.insert(conn.stable_id());
        drop(registered);
        if is_new {
            let reg = self.clone();
            let conn2 = conn.clone();
            tokio::spawn(async move {
                conn2.closed().await;
                reg.remove_connection(&conn2).await;
            });
        }
    }
    async fn remove_connection(&self, conn: &quinn::Connection) {
        let id = conn.stable_id();
        for mut entry in self.by_key.iter_mut() {
            entry.value_mut().retain(|c| c.stable_id() != id);
        }
        self.by_key.retain(|_, v| !v.is_empty());
        let mut registered = self.registered.lock().await;
        registered.remove(&id);
    }
    fn resolve_candidates(&self, target: &str) -> Vec<quinn::Connection> {
        // Read-only selection; pruning is deferred to the connection-closed
        // watcher and to failure paths in the candidate loop.
        self.by_key
            .get(target)
            .map(|entry| {
                entry
                    .iter()
                    .filter(|c| c.close_reason().is_none())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    run_with_shutdown(args, opentun_core::shutdown::signal_token()).await
}

#[cfg(feature = "acme")]
fn build_acme_dns_provider_from_config(
    acme_cfg: &opentun_core::config::AcmeConfig,
) -> Option<std::sync::Arc<dyn opentun_core::acme::DnsProvider>> {
    let provider_type = acme_cfg
        .dns_provider_type
        .clone()
        .or_else(|| {
            acme_cfg
                .dns01
                .as_ref()
                .and_then(|d| d.provider_type.clone())
        })
        .or(acme_cfg.dns_provider.clone())
        .or_else(|| acme_cfg.dns01.as_ref().and_then(|d| d.provider.clone()))
        .unwrap_or_default();
    let token = acme_cfg.cloudflare_api_token.clone().or_else(|| {
        acme_cfg
            .dns01
            .as_ref()
            .and_then(|d| d.cloudflare_api_token.clone())
    });
    let zone = acme_cfg
        .cloudflare_zone_id
        .clone()
        .or_else(|| acme_cfg.dns_zone.clone())
        .or_else(|| acme_cfg.dns01.as_ref().and_then(|d| d.zone.clone()))
        .or_else(|| {
            acme_cfg
                .dns01
                .as_ref()
                .and_then(|d| d.cloudflare_zone_id.clone())
        });
    let webhook_url = acme_cfg
        .webhook_url
        .clone()
        .or_else(|| acme_cfg.dns01.as_ref().and_then(|d| d.webhook_url.clone()));
    let webhook_method = acme_cfg.webhook_method.clone().or_else(|| {
        acme_cfg
            .dns01
            .as_ref()
            .and_then(|d| d.webhook_method.clone())
    });
    let hook_command = acme_cfg
        .hook_command
        .clone()
        .or_else(|| acme_cfg.dns01.as_ref().and_then(|d| d.hook_command.clone()));
    // Top-level `acme.dns_ttl` takes precedence over `acme.dns01.dns_ttl`; both require > 0.
    let dns_ttl = acme_cfg.dns_ttl.filter(|&t| t > 0).or_else(|| {
        acme_cfg
            .dns01
            .as_ref()
            .and_then(|d| d.dns_ttl)
            .filter(|&t| t > 0)
    });

    if !provider_type.is_empty() {
        return match provider_type.to_ascii_lowercase().as_str() {
            "cloudflare" => {
                if token.is_none() {
                    tracing::warn!(
                        "acme.dns_provider_type='cloudflare' but cloudflare_api_token is missing"
                    );
                }
                token.map(|t| {
                    let mut p = opentun_core::acme::CloudflareDnsProvider::new(t);
                    if let Some(z) = zone {
                        p = p.with_zone_id(z);
                    }
                    if let Some(ttl) = dns_ttl {
                        p = p.with_ttl(ttl);
                    }
                    std::sync::Arc::new(p) as std::sync::Arc<dyn opentun_core::acme::DnsProvider>
                })
            }
            "webhook" => {
                if webhook_url.is_none() {
                    tracing::warn!("acme.dns_provider_type='webhook' but webhook_url is missing");
                }
                webhook_url.map(|u| {
                    let mut p = opentun_core::acme::WebhookDnsProvider::new(u);
                    if let Some(m) = webhook_method {
                        p = p.with_method(m);
                    }
                    if let Some(ttl) = dns_ttl {
                        p = p.with_ttl(ttl);
                    }
                    std::sync::Arc::new(p) as std::sync::Arc<dyn opentun_core::acme::DnsProvider>
                })
            }
            "hook" | "exec" => {
                if hook_command.is_none() {
                    tracing::warn!("acme.dns_provider_type='hook' but hook_command is missing");
                }
                hook_command.map(|c| {
                    std::sync::Arc::new(opentun_core::acme::HookDnsProvider::new(c))
                        as std::sync::Arc<dyn opentun_core::acme::DnsProvider>
                })
            }
            "mock" => Some(
                std::sync::Arc::new(opentun_core::acme::MockDnsProvider::new())
                    as std::sync::Arc<dyn opentun_core::acme::DnsProvider>,
            ),
            other => {
                tracing::warn!(provider = other, "unknown ACME dns_provider_type");
                None
            }
        };
    }

    // When `dns_provider_type` is unset, infer a provider: Cloudflare token
    // only when neither `webhook_url` nor `hook_command` is set; otherwise
    // `webhook_url` takes precedence over `hook_command`.
    if let Some(t) = token.filter(|_| webhook_url.is_none() && hook_command.is_none()) {
        let mut p = opentun_core::acme::CloudflareDnsProvider::new(t);
        if let Some(z) = zone {
            p = p.with_zone_id(z);
        }
        if let Some(ttl) = dns_ttl {
            p = p.with_ttl(ttl);
        }
        Some(std::sync::Arc::new(p) as std::sync::Arc<dyn opentun_core::acme::DnsProvider>)
    } else if let Some(u) = webhook_url {
        let mut p = opentun_core::acme::WebhookDnsProvider::new(u);
        if let Some(m) = webhook_method {
            p = p.with_method(m);
        }
        if let Some(ttl) = dns_ttl {
            p = p.with_ttl(ttl);
        }
        Some(std::sync::Arc::new(p) as std::sync::Arc<dyn opentun_core::acme::DnsProvider>)
    } else {
        hook_command.map(|c| {
            std::sync::Arc::new(opentun_core::acme::HookDnsProvider::new(c))
                as std::sync::Arc<dyn opentun_core::acme::DnsProvider>
        })
    }
}

pub async fn run_with_shutdown(
    args: Args,
    shutdown: opentun_core::CancellationToken,
) -> anyhow::Result<()> {
    let json_logs = args.log_json
        || args.log_format.eq_ignore_ascii_case("json")
        || opentun_core::tracing_init::json_from_env();
    let sample_rate = args
        .log_sample_rate
        .or_else(opentun_core::tracing_init::sample_rate_from_env);
    opentun_core::tracing_init::init_with_otlp(
        json_logs,
        sample_rate,
        None,
        args.otlp_endpoint.as_deref(),
    );
    // Ensure a single, consistent rustls crypto provider is installed before any
    // TLS key parsing or handshake occurs.
    opentun_core::tls::install_crypto();
    let mut cfg: Option<EdgeConfig> = match &args.config {
        Some(p) => Some(opentun_core::config::load_toml(std::path::Path::new(p))?),
        None => None,
    };
    let listen = cfg
        .as_ref()
        .filter(|c| !c.listen.is_empty())
        .map(|c| c.listen.clone())
        .unwrap_or_else(|| args.listen.clone());

    if let Some(r) = &args.public_port_range {
        match &mut cfg {
            Some(c) => c.public_port_range = Some(r.clone()),
            None => {
                let c = opentun_core::config::EdgeConfig {
                    public_port_range: Some(r.clone()),
                    ..Default::default()
                };
                cfg = Some(c);
            }
        }
    }
    let dev_mode = args.dev_mode || cfg.as_ref().map(|c| c.dev_mode).unwrap_or(false);
    if dev_mode {
        tracing::warn!("dev mode enabled: authentication is disabled");
    }
    let addr: SocketAddr = listen.parse()?;
    if dev_mode && !addr.ip().is_loopback() {
        anyhow::bail!("dev mode is not allowed on a non-loopback address");
    }

    // expected hash (Argon2id PHC or legacy SHA-256 hex)
    let expected = if let Some(h) = &args.service_token_hash {
        Some(h.clone())
    } else if let Some(t) = &args.service_token {
        Some(opentun_core::auth::hash_secret_argon2(t.as_bytes())?)
    } else if let Some(c) = &cfg {
        if let Some(h) = &c.service_token_hash {
            Some(h.clone())
        } else if let Some(t) = &c.service_token {
            Some(opentun_core::auth::hash_secret_argon2(t.as_bytes())?)
        } else {
            None
        }
    } else {
        None
    };

    if expected.is_none() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to start without authentication. \
             Pass --service-token/--service-token-hash or run with --dev-mode for development."
        );
    }

    // Resolve Zero Trust access token (if any) using the same precedence as the
    // service token: explicit token (hashed) over a provided hash, CLI over
    // config. (Resolved for consistency; the http-proxy edge reads its own
    // config/env independently to avoid mutating process-global state.)
    let access_expected = if let Some(h) = &args.access_token_hash {
        Some(h.clone())
    } else if let Some(t) = &args.access_token {
        Some(opentun_core::auth::hash_secret_argon2(t.as_bytes())?)
    } else if let Some(c) = &cfg {
        if let Some(h) = &c.access_token_hash {
            Some(h.clone())
        } else if let Some(t) = &c.access_token {
            Some(opentun_core::auth::hash_secret_argon2(t.as_bytes())?)
        } else {
            None
        }
    } else {
        None
    };
    // Consume the resolved hash: when supplied via CLI, fold it into the
    // in-memory config so the override is reflected in `cfg`.
    // Propagate the resolved hash both into the in-memory config (when loaded)
    // and into the environment, so an in-process http-proxy edge (run_edge)
    // honors CLI/config overrides even when no config file is loaded.
    if let Some(h) = &access_expected {
        if let Some(c) = cfg.as_mut() {
            c.access_token = None;
            c.access_token_hash = Some(h.clone());
        }
        std::env::set_var("OPENTUN_ACCESS_TOKEN_HASH", h);
    }
    if access_expected.is_some() {
        tracing::info!("Zero Trust access token configured");
    }

    // metrics
    // `install_prometheus` records build info itself when it newly installs a
    // recorder, so we must not call `record_build_info` again here (that would
    // double-register the build_info metric on the normal startup path).
    if opentun_core::metrics::install_prometheus().await.is_none() {
        tracing::warn!(
            "Prometheus recorder not installed; /metrics will return fallback until a recorder is available"
        );
    }

    let admin_addr: SocketAddr = args.admin_listen.parse()?;
    if args.admin_token.is_empty() {
        tracing::warn!(
            "no admin token configured; admin endpoints on loopback are unauthenticated"
        );
    }
    if args.admin_token.is_empty() && !admin_addr.ip().is_loopback() {
        tracing::warn!(
            "no admin token configured for non-loopback bind; endpoints will deny requests"
        );
    }
    if admin_addr.ip().is_unspecified() {
        tracing::warn!(%admin_addr, "admin server bound to all interfaces; consider 127.0.0.1");
    }

    let registry = Registry::new();
    let admin_registry = AdminRegistry::new();

    // Local edge state (cordon/drain/snapshot flags) used for origin gating.
    if args.always_use_https {
        if let Some(c) = cfg.as_mut() {
            c.always_use_https = true;
        }
    }
    let mut state = if let Some(c) = cfg.as_ref() {
        EdgeState::from_config(c)
    } else {
        EdgeState::new()
    };
    state.admin_registry = admin_registry.clone();
    if args.always_use_https {
        state
            .always_use_https
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let state = std::sync::Arc::new(state);

    // Local health / admin surface (/healthz, /readyz, /metrics, /admin/hostname-mappings).
    let health_state = state.clone();
    let health_token = if args.admin_token.trim().is_empty() {
        None
    } else {
        Some(args.admin_token.clone())
    };
    let shutdown_health = shutdown.clone();
    let health_handle = tokio::spawn(async move {
        let app = health::router_with_token_and_loopback(
            Some(health_state),
            health_token,
            admin_addr.ip().is_loopback(),
        );
        match tokio::net::TcpListener::bind(admin_addr).await {
            Ok(listener) => {
                if let Err(e) = axum::serve(listener, app)
                    .with_graceful_shutdown(async move { shutdown_health.cancelled().await })
                    .await
                {
                    tracing::error!(%e, "health server terminated unexpectedly");
                }
            }
            Err(e) => {
                tracing::error!(%e, %admin_addr, "failed to bind health listener");
            }
        }
    });

    let tls_min_version = args
        .tls_min_version
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.tls_min_version.clone()));
    let cert_path = args
        .cert_path
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.cert_path.clone()));
    let key_path = args
        .key_path
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.key_path.clone()));
    let certs_dir = args
        .certs_dir
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.certs_dir.clone()));
    let origin_cert_path = args
        .origin_cert_path
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.origin_cert_path.clone()));
    let origin_key_path = args
        .origin_key_path
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.origin_key_path.clone()));

    // Eyeball HTTPS uses its own resolver so customer wildcard cert reloads
    // never alter Origin-to-Edge TLS identity/trust.
    let eyeball_resolver = std::sync::Arc::new(opentun_core::tls::SniCertResolver::new());
    // Origin Tunnel TLS keeps a separate, non-hot-reloaded resolver.
    let origin_resolver = std::sync::Arc::new(opentun_core::tls::SniCertResolver::new());
    let mut loaded = false;
    let mut origin_loaded = false;
    if let (Some(oc), Some(ok)) = (&origin_cert_path, &origin_key_path) {
        origin_resolver
            .load_cert(std::path::Path::new(oc), std::path::Path::new(ok), &[])
            .map_err(|e| anyhow::anyhow!("failed to load origin TLS cert/key: {e}"))?;
        origin_loaded = true;
    } else if origin_cert_path.is_some() || origin_key_path.is_some() {
        anyhow::bail!("both --origin-cert and --origin-key must be set together");
    }
    if let Some(dir) = &certs_dir {
        match eyeball_resolver.load_dir(std::path::Path::new(dir)) {
            Ok(n) if n > 0 => {
                loaded = true;
                if !origin_loaded {
                    // Load the initial cert set into the origin resolver once
                    // (no hot-reload) when no explicit origin cert was given.
                    match origin_resolver.load_dir(std::path::Path::new(dir)) {
                        Ok(m) if m > 0 => {
                            origin_loaded = true;
                        }
                        Ok(_) => {
                            tracing::warn!(dir = %dir, "no certificates loaded into origin resolver");
                        }
                        Err(e) => {
                            tracing::error!(%e, dir = %dir, "failed to load certs dir into origin resolver");
                        }
                    }
                }
                let r = eyeball_resolver.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        let _ = r.reload();
                    }
                });
            }
            Ok(_) => {
                tracing::warn!(dir = %dir, "no certificates loaded from certs dir");
            }
            Err(e) => {
                tracing::error!(%e, dir = %dir, "failed to load certs dir");
            }
        }
    }
    if let (Some(c), Some(k)) = (&cert_path, &key_path) {
        // Extract SANs from the certificate instead of hardcoding localhost.
        match eyeball_resolver.load_cert(std::path::Path::new(c), std::path::Path::new(k), &[]) {
            Ok(()) => {
                loaded = true;
                if !origin_loaded {
                    match origin_resolver.load_cert(
                        std::path::Path::new(c),
                        std::path::Path::new(k),
                        &[],
                    ) {
                        Ok(()) => {
                            origin_loaded = true;
                        }
                        Err(e) => {
                            tracing::error!(%e, cert = %c, key = %k, "failed to load cert/key into origin resolver");
                        }
                    }
                }
            }
            Err(e) => {
                tracing::error!(%e, cert = %c, key = %k, "failed to load cert/key");
            }
        }
    }

    // Optional ACME provisioning feeding the CertResolver hot-reload.
    #[cfg(feature = "acme")]
    {
        let acme_enabled = cfg
            .as_ref()
            .map(|c| c.acme_enabled || c.acme.is_some())
            .unwrap_or(false);
        if acme_enabled {
            let acme_cfg = cfg
                .as_ref()
                .and_then(|c| c.acme.clone())
                .unwrap_or_default();
            let provisioner = opentun_core::acme::AcmeProvisioner::from_core_config(
                &acme_cfg,
                eyeball_resolver.clone(),
            );

            // Wire DNS-01 provider from configuration (if any).
            if let Some(p) = build_acme_dns_provider_from_config(&acme_cfg) {
                provisioner.set_dns_provider(p);
            }

            tokio::spawn(async move {
                provisioner.run().await;
            });
            tracing::info!("ACME provisioning enabled");
        }
    }

    let eyeball_tls_server_config = if loaded {
        opentun_core::tls::server_config_with_resolver(
            eyeball_resolver.clone(),
            tls_min_version.as_deref(),
        )
    } else {
        #[cfg(feature = "dev-tls")]
        {
            dev_server_config()
        }
        #[cfg(not(feature = "dev-tls"))]
        {
            anyhow::bail!("no TLS certificate configured and dev-tls feature is disabled");
        }
    };
    let origin_tls_server_config = if origin_loaded {
        opentun_core::tls::server_config_with_resolver(
            origin_resolver.clone(),
            tls_min_version.as_deref(),
        )
    } else if loaded {
        if dev_mode {
            tracing::warn!(
                "origin TLS resolver could not load certificates; falling back to eyeball resolver in dev mode"
            );
            opentun_core::tls::server_config_with_resolver(
                eyeball_resolver.clone(),
                tls_min_version.as_deref(),
            )
        } else {
            anyhow::bail!(
                "origin TLS resolver failed to load configured certificates in non-dev mode; configure --origin-cert and --origin-key or fix certificate loading"
            );
        }
    } else {
        #[cfg(feature = "dev-tls")]
        {
            dev_server_config()
        }
        #[cfg(not(feature = "dev-tls"))]
        {
            anyhow::bail!("no TLS certificate configured and dev-tls feature is disabled");
        }
    };

    let server_config = origin_tls_server_config.clone();
    let quic_server_config = QuicServerConfig::try_from(server_config.as_ref().clone())?;
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let endpoint = quinn::Endpoint::server(server_config, addr)?;
    tracing::info!(%addr, "edge listening (QUIC)");

    let tcp_listener = TcpListener::bind(addr).await.map_err(|e| {
        tracing::error!(%addr, %e, "failed to bind TCP listener");
        e
    })?;
    state.set_public_port_bind_ip(Some(addr.ip()));

    let cfg_eyeball_https = cfg.as_ref().and_then(|c| c.eyeball_listen.as_deref());
    let cfg_eyeball_http = cfg.as_ref().and_then(|c| c.eyeball_http_listen.as_deref());
    let default_https_port = if addr.port() == 0 { 0 } else { 8443 };
    let default_http_port = if addr.port() == 0 { 0 } else { 8080 };
    let eyeball_https_addr = resolve_eyeball_addr(
        args.eyeball_listen.as_deref(),
        cfg_eyeball_https,
        addr.ip(),
        default_https_port,
    )?;
    let eyeball_http_addr = resolve_eyeball_addr(
        args.eyeball_http_listen.as_deref(),
        cfg_eyeball_http,
        addr.ip(),
        default_http_port,
    )?;

    let mut eyeball_https_handle = None;
    if let Some(eye_addr) = eyeball_https_addr {
        let eye_listener = TcpListener::bind(eye_addr).await.map_err(|e| {
            tracing::error!(%eye_addr, %e, "failed to bind eyeball HTTPS listener");
            e
        })?;
        let bound_eye = eye_listener.local_addr().unwrap_or(eye_addr);
        state
            .eyeball_https_port
            .store(bound_eye.port(), std::sync::atomic::Ordering::SeqCst);
        tracing::info!(addr = %bound_eye, "edge eyeball listening (HTTPS)");
        let eye_state = state.clone();
        let eye_tls = eyeball_tls_server_config.clone();
        eyeball_https_handle = Some(tokio::spawn(crate::eyeball::run_eyeball_listener_with_tls(
            eye_listener,
            eye_state,
            eye_tls,
        )));
    }

    let mut eyeball_http_handle = None;
    if let Some(http_addr) = eyeball_http_addr {
        let http_listener = TcpListener::bind(http_addr).await.map_err(|e| {
            tracing::error!(%http_addr, %e, "failed to bind eyeball HTTP listener");
            e
        })?;
        let bound_http = http_listener.local_addr().unwrap_or(http_addr);
        tracing::info!(addr = %bound_http, "edge eyeball listening (HTTP)");
        let http_state = state.clone();
        eyeball_http_handle = Some(tokio::spawn(crate::eyeball::run_eyeball_http_listener(
            http_listener,
            http_state,
        )));
    }

    let max_connections = args
        .max_connections
        .or_else(|| cfg.as_ref().and_then(|c| c.max_connections));
    let conn_semaphore =
        max_connections.map(|n| std::sync::Arc::new(tokio::sync::Semaphore::new(n)));

    // Start control-sync client task (shutdown-aware; never fails the edge).
    let control_sync_endpoint = args
        .control_sync_endpoint
        .clone()
        .or_else(|| std::env::var("OPENTUN_CONTROL_SYNC_ENDPOINT").ok())
        .or_else(|| std::env::var("CONTROL_SYNC_ENDPOINT").ok());
    let mut control_sync_handle: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(endpoint) = control_sync_endpoint {
        let mut signing_key = args
            .control_sync_signing_key
            .clone()
            .or_else(|| std::env::var("OPENTUN_CONTROL_SYNC_SIGNING_KEY").ok())
            .map(|s| s.into_bytes())
            .unwrap_or_default();
        // Also accept hex-encoded keys.
        if signing_key.is_empty() {
            if let Ok(hex) = std::env::var("OPENTUN_CONTROL_SYNC_SIGNING_KEY_HEX") {
                signing_key = (0..hex.len())
                    .step_by(2)
                    .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                    .collect();
            }
        }
        let allow_unsigned = args.allow_unsigned_snapshots
            || dev_mode
            || std::env::var("OPENTUN_DEV_MODE").ok().as_deref() == Some("1")
            || std::env::var("OPENTUN_ALLOW_UNSIGNED_SNAPSHOTS")
                .ok()
                .as_deref()
                == Some("1");
        let mut client = ControlSyncClient::new(endpoint, state.clone());
        // mTLS configuration (paths or inline PEM).
        let ca = args.control_sync_ca.clone();
        let cert = args.control_sync_cert.clone();
        let key = args.control_sync_key.clone();
        if let (Some(ca), Some(cert), Some(key)) = (ca, cert, key) {
            let read = |s: String| -> String {
                if s.contains("-----BEGIN") {
                    s
                } else {
                    std::fs::read_to_string(&s).unwrap_or(s)
                }
            };
            let ca = read(ca);
            let cert = read(cert);
            let key = read(key);
            if let Ok(c) = client.clone().with_mtls_pem(&ca, &cert, &key) {
                client = c;
            } else {
                tracing::warn!("control-sync mTLS configuration failed; continuing without mTLS");
            }
        }
        client = client.with_signing_key(signing_key);
        client = client.with_unsigned(allow_unsigned);
        client = client.with_shutdown(shutdown.clone());
        let handle = crate::control_sync::spawn(client);
        control_sync_handle = Some(handle);
        tracing::info!("control-sync client task started");
    }

    // Spawn QUIC accept loop (rich path).
    let quic_conn_semaphore = conn_semaphore.clone();
    let quic_registry = registry.clone();
    let quic_admin_registry = admin_registry.clone();
    let quic_state = state.clone();
    let quic_expected = expected.clone();
    let quic_dev_mode = dev_mode;
    let shutdown_quic = shutdown.clone();
    let quic_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_quic.cancelled() => break,
                incoming = endpoint.accept() => {
                    match incoming {
                        Some(conn) => {
                            let conn = match conn.await {
                                Ok(c) => c,
                                Err(e) => { tracing::error!(%e, "accept failed"); continue; }
                            };
                            tracing::info!(remote = %conn.remote_address(), "connection accepted");
                            let registry = quic_registry.clone();
                            let admin_registry = quic_admin_registry.clone();
                            let expected = quic_expected.clone();
                            let dev_mode = quic_dev_mode;
                            let permit = if let Some(sem) = &quic_conn_semaphore {
                                match sem.clone().try_acquire_owned() {
                                    Ok(p) => Some(p),
                                    Err(_) => {
                                        tracing::warn!("max connections reached; rejecting");
                                        conn.close(0u32.into(), b"too many connections");
                                        continue;
                                    }
                                }
                            } else {
                                None
                            };
                            let state = quic_state.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_conn(conn, registry, admin_registry, state, expected, dev_mode).await
                            });
                        }
                        None => break,
                    }
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    });

    // Spawn TCP accept loop (yamux fallback path).
    let tcp_conn_semaphore = conn_semaphore.clone();
    let tcp_tls_cfg = origin_tls_server_config.clone();
    let tcp_admin_registry = admin_registry.clone();
    let tcp_state = state.clone();
    let tcp_expected = expected.clone();
    let tcp_dev_mode = dev_mode;
    let shutdown_tcp = shutdown.clone();
    let tcp_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_tcp.cancelled() => break,
                res = tcp_listener.accept() => {
                    match res {
                        Ok((mut stream, peer)) => {
                            let cfg = tcp_tls_cfg.clone();
                            let admin_registry = tcp_admin_registry.clone();
                            let expected = tcp_expected.clone();
                            let dev_mode = tcp_dev_mode;
                            let peer_addr = peer;
                            let permit = if let Some(sem) = &tcp_conn_semaphore {
                                match sem.clone().try_acquire_owned() {
                                    Ok(p) => Some(p),
                                    Err(_) => {
                                        tracing::warn!(%peer, "max connections reached; rejecting TCP fallback");
                                        let _ = stream.shutdown().await;
                                        continue;
                                    }
                                }
                            } else {
                                None
                            };
                            let tcp_state = tcp_state.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let acceptor = tokio_rustls::TlsAcceptor::from(cfg.clone());
                                match acceptor.accept(stream).await {
                                    Ok(tls) => {
                                        let is_h2 = tls
                                            .get_ref()
                                            .1
                                            .alpn_protocol()
                                            .map(|p| p == b"h2")
                                            .unwrap_or(false);
                                        if is_h2 {
                                            let state = tcp_state.clone();
                                            match Http2Transport::server_handshake(tls).await {
                                                Ok(t) => {
                                                    handle_transport(
                                                        Arc::new(t),
                                                        admin_registry,
                                                        state,
                                                        expected,
                                                        dev_mode,
                                                        peer_addr,
                                                    )
                                                    .await
                                                }
                                                Err(e) => {
                                                    tracing::warn!(%peer, %e, "http2 accept error")
                                                }
                                            }
                                        } else {
                                            let state = tcp_state.clone();
                                            let transport = YamuxTransport::new_server_io(tls);
                                            handle_transport(
                                                Arc::new(transport),
                                                admin_registry,
                                                state,
                                                expected,
                                                dev_mode,
                                                peer_addr,
                                            )
                                            .await;
                                        }
                                    }
                                    Err(e) => tracing::warn!(%peer, %e, "tls accept error"),
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!(%e, "tcp accept error");
                        }
                    }
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    });

    // Observe quic + tcp + eyeball listeners without coupling.
    let mut quic_handle = Some(quic_handle);
    let mut tcp_handle = Some(tcp_handle);
    tokio::select! {
        r = async {
            match quic_handle.as_mut() {
                Some(h) => h.await,
                None => std::future::pending().await,
            }
        }, if quic_handle.is_some() => {
            tracing::error!(?r, "QUIC accept loop terminated");
            quic_handle = None;
        }
        r = async {
            match tcp_handle.as_mut() {
                Some(h) => h.await,
                None => std::future::pending().await,
            }
        }, if tcp_handle.is_some() => {
            tracing::error!(?r, "TCP accept loop terminated");
            tcp_handle = None;
        }
        r = async {
            match eyeball_https_handle.as_mut() {
                Some(h) => h.await,
                None => std::future::pending().await,
            }
        }, if eyeball_https_handle.is_some() => {
            tracing::error!(?r, "eyeball HTTPS accept loop terminated");
            eyeball_https_handle = None;
        }
        r = async {
            match eyeball_http_handle.as_mut() {
                Some(h) => h.await,
                None => std::future::pending().await,
            }
        }, if eyeball_http_handle.is_some() => {
            tracing::error!(?r, "eyeball HTTP accept loop terminated");
            eyeball_http_handle = None;
        }
        _ = shutdown.cancelled() => {}
    }
    shutdown.cancel();
    state.shutdown_public_port_listeners();
    if let Some(h) = quic_handle {
        let _ = h.await;
    }
    if let Some(h) = tcp_handle {
        let _ = h.await;
    }
    if let Some(h) = eyeball_https_handle {
        h.abort();
        let _ = h.await;
    }
    if let Some(h) = eyeball_http_handle {
        h.abort();
        let _ = h.await;
    }
    match health_handle.await {
        Ok(()) => {}
        Err(e) => tracing::error!(%e, "health task panicked"),
    }
    if let Some(h) = control_sync_handle {
        match h.await {
            Ok(()) => {}
            Err(e) => tracing::error!(%e, "control-sync task panicked"),
        }
    }
    Ok(())
}

async fn handle_conn(
    conn: quinn::Connection,
    registry: Arc<Registry>,
    admin_registry: AdminRegistry,
    state: Arc<EdgeState>,
    expected: Option<String>,
    dev_mode: bool,
) {
    // Track `(tunnel_id, account_tag)` registered on each connection so that
    // SendLocalConfiguration messages arriving on a separate stream can be
    // keyed and claimed by the real tunnel id and tenant instead of a nil key.
    let tunnel_ids: Arc<DashMap<usize, ([u8; 16], String)>> = Arc::new(DashMap::new());
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let conn = conn.clone();
                let registry = registry.clone();
                let admin_registry = admin_registry.clone();
                let state = state.clone();
                let tunnel_ids = tunnel_ids.clone();
                tokio::spawn(handle_stream(
                    conn,
                    send,
                    recv,
                    registry,
                    admin_registry,
                    state,
                    expected.clone(),
                    dev_mode,
                    tunnel_ids,
                ));
            }
            Err(e) => {
                tracing::debug!(%e, "accept_bi ended");
                break;
            }
        }
    }
}

fn resolve_eyeball_addr(
    cli: Option<&str>,
    cfg: Option<&str>,
    base_ip: std::net::IpAddr,
    default_port: u16,
) -> anyhow::Result<Option<SocketAddr>> {
    let raw = cli.or(cfg);
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Some(SocketAddr::new(base_ip, default_port)));
    };
    if s.eq_ignore_ascii_case("off")
        || s.eq_ignore_ascii_case("none")
        || s.eq_ignore_ascii_case("disabled")
    {
        return Ok(None);
    }
    Ok(Some(s.parse()?))
}

fn register_edge_origin_with_key(
    state: &EdgeState,
    reg: &RegisterConnection,
    transport: Arc<dyn TunnelTransport + Send + Sync>,
    quic_conn: Option<&quinn::Connection>,
    negotiated_caps: u64,
) -> Option<usize> {
    let tenant = if reg.auth.account_tag.trim().is_empty() {
        "default".to_string()
    } else {
        reg.auth.account_tag.clone()
    };
    let mut active =
        crate::registry::ActiveConn::new_with_tenant(reg.tunnel_id, reg.conn_index, tenant.clone())
            .with_capabilities(negotiated_caps);
    if let Some(c) = quic_conn {
        active = active.with_connection(c.clone());
    }
    state.registry.register(active);
    state.connections.insert(reg.tunnel_id, transport.clone());
    if let Some(c) = quic_conn {
        state.conns.insert(reg.tunnel_id, c.clone());
    }
    state
        .conn_capabilities
        .insert(reg.tunnel_id, negotiated_caps);
    if !state.register_connection_tenant(reg.tunnel_id, tenant) {
        state.registry.remove(reg.tunnel_id);
        state
            .connections
            .remove_if(&reg.tunnel_id, |_, v| Arc::ptr_eq(v, &transport));
        if let Some(c) = quic_conn {
            let removed = state
                .conns
                .remove_if(&reg.tunnel_id, |_, cur| cur.stable_id() == c.stable_id());
            if removed.is_some() {
                state.conn_capabilities.remove(&reg.tunnel_id);
            }
        } else {
            state.conn_capabilities.remove(&reg.tunnel_id);
        }
        return None;
    }
    let conn_key = state.next_tunnel_conn_key();
    state.register_tunnel_conn(reg.tunnel_id, conn_key);
    Some(conn_key)
}

#[cfg(test)]
fn register_edge_origin(
    state: &EdgeState,
    reg: &RegisterConnection,
    transport: Arc<dyn TunnelTransport + Send + Sync>,
    quic_conn: Option<&quinn::Connection>,
    negotiated_caps: u64,
) -> bool {
    register_edge_origin_with_key(state, reg, transport, quic_conn, negotiated_caps).is_some()
}

fn unregister_edge_origin(
    state: &EdgeState,
    tunnel_id: [u8; 16],
    transport: &Arc<dyn TunnelTransport + Send + Sync>,
    quic_stable_id: Option<usize>,
    conn_key: Option<usize>,
) {
    // Release dynamically allocated public port once the final connection key for
    // this tunnel disconnects (idempotent per connection key).
    if let Some(conn_key) = conn_key {
        state.release_tunnel_conn_if_unreferenced(tunnel_id, conn_key);
    }
    let is_current = state
        .connections
        .get(&tunnel_id)
        .map(|v| Arc::ptr_eq(v.value(), transport))
        .unwrap_or(false);
    if !is_current {
        return;
    }
    state.unregister_connection_tenant(tunnel_id);
    state.unclaim_hostnames_for_tunnel(tunnel_id);
    state
        .connections
        .remove_if(&tunnel_id, |_, v| Arc::ptr_eq(v, transport));
    if let Some(sid) = quic_stable_id {
        let removed = state
            .conns
            .remove_if(&tunnel_id, |_, c| c.stable_id() == sid);
        if removed.is_some() {
            state.conn_capabilities.remove(&tunnel_id);
        }
    } else {
        state.conn_capabilities.remove(&tunnel_id);
    }
    state.registry.remove(tunnel_id);
}

fn is_origin_authorized(
    expected: Option<&str>,
    dev_mode: bool,
    admin_registry: &AdminRegistry,
    reg: &RegisterConnection,
) -> bool {
    match expected {
        Some(exp) => {
            opentun_core::auth::verify_secret_auto(&reg.auth.tunnel_secret, exp)
                || admin_registry.verify_provisioned_token(
                    reg.tunnel_id,
                    &reg.auth.account_tag,
                    &reg.auth.tunnel_secret,
                )
        }
        None => {
            dev_mode
                || admin_registry.verify_provisioned_token(
                    reg.tunnel_id,
                    &reg.auth.account_tag,
                    &reg.auth.tunnel_secret,
                )
        }
    }
}

fn validate_edge_registration(
    env: &Envelope,
    reg: &RegisterConnection,
    expected: Option<&str>,
    dev_mode: bool,
    admin_registry: &AdminRegistry,
    state: &EdgeState,
) -> Option<(u16, &'static str, bool)> {
    if env.version < opentun_proto::PROTOCOL_VERSION {
        tracing::warn!(
            version = env.version,
            "origin protocol version below edge minimum"
        );
        return Some((400, "origin protocol version below edge minimum", false));
    }
    if opentun_proto::PROTOCOL_VERSION < reg.min_protocol_version {
        tracing::warn!(
            min = reg.min_protocol_version,
            "origin requires newer protocol than edge supports"
        );
        return Some((
            400,
            "origin requires newer protocol than edge supports",
            false,
        ));
    }
    if opentun_proto::validation::Validate::validate(reg).is_err() {
        tracing::warn!("origin registration rejected: invalid registration");
        return Some((400, "invalid registration", false));
    }
    if !is_origin_authorized(expected, dev_mode, admin_registry, reg) {
        tracing::warn!(account = %reg.auth.account_tag, "invalid origin credentials");
        opentun_core::metrics::errors_inc("auth");
        return Some((401, "invalid origin credentials", false));
    }
    if state.is_cordoned() {
        tracing::warn!("origin registration rejected: edge cordoned");
        return Some((503, "edge cordoned", true));
    }
    if state.is_tunnel_draining(reg.tunnel_id) {
        tracing::warn!("origin registration rejected: tunnel draining");
        return Some((503, "tunnel draining", true));
    }
    None
}

async fn send_registration_error<W: AsyncWriteExt + Unpin>(
    send: &mut W,
    code: u16,
    message: &str,
    retryable: bool,
) {
    let Ok(err_payload) = opentun_proto::encode(&opentun_proto::ProtoErrorPayload {
        code,
        message: message.into(),
        retryable,
    }) else {
        return;
    };
    let err_env = Envelope::new(MessageKind::Error, err_payload);
    if let Ok(bytes) = opentun_proto::encode(&err_env) {
        if send
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await
            .is_ok()
            && send.write_all(&bytes).await.is_ok()
        {
            let _ = send.flush().await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream(
    conn: quinn::Connection,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    registry: Arc<Registry>,
    admin_registry: AdminRegistry,
    state: Arc<EdgeState>,
    expected: Option<String>,
    dev_mode: bool,
    tunnel_ids: Arc<DashMap<usize, ([u8; 16], String)>>,
) -> anyhow::Result<()> {
    let request_id = uuid::Uuid::new_v4().to_string();
    tracing::debug!(request_id = %request_id, "handling stream");
    // read first frame
    let mut buf4 = [0u8; 4];
    if let Err(e) = recv.read_exact(&mut buf4).await {
        tracing::debug!(%e, "failed to read first frame");
        return Ok(());
    }
    let len = u32::from_be_bytes(buf4) as usize;
    if len > opentun_proto::MAX_FRAME_SIZE {
        tracing::warn!(len, "frame too large");
        return Ok(());
    }
    let mut payload = vec![0u8; len];
    if let Err(e) = recv.read_exact(&mut payload).await {
        tracing::debug!(%e, "failed to read frame payload");
        return Ok(());
    }
    let env: Envelope = match opentun_proto::decode(&payload) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!(%e, "decode envelope");
            return Ok(());
        }
    };

    match env.kind {
        MessageKind::RegisterConnection => {
            let reg: RegisterConnection = match opentun_proto::decode(&env.payload) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(%e, "decode register");
                    return Ok(());
                }
            };
            if let Some((code, msg, retryable)) = validate_edge_registration(
                &env,
                &reg,
                expected.as_deref(),
                dev_mode,
                &admin_registry,
                &state,
            ) {
                send_registration_error(&mut send, code, msg, retryable).await;
                let _ = send.finish();
                return Ok(());
            }
            let negotiated_caps = opentun_proto::negotiate_capabilities(
                reg.capabilities,
                opentun_proto::EDGE_CAPABILITIES,
            );
            let edge_transport = crate::registry::transport_from_conn(conn.clone());
            let Some(conn_key) = register_edge_origin_with_key(
                &state,
                &reg,
                edge_transport.clone(),
                Some(&conn),
                negotiated_caps,
            ) else {
                tracing::warn!(tenant = %reg.auth.account_tag, "origin registration rejected: tenant connection limit");
                send_registration_error(&mut send, 429, "tenant connection limit reached", true)
                    .await;
                let _ = send.finish();
                return Ok(());
            };
            tracing::info!(conn_index = reg.conn_index, account = %reg.auth.account_tag, "registered origin");
            let mut keys = vec![reg.auth.account_tag.clone()];
            // Only register a tunnel-id key when the origin provides a unique one;
            // a zeroed id is shared by every origin and would create a catch-all bucket.
            if reg.tunnel_id != [0u8; 16] {
                keys.push(opentun_core::auth::hex_encode(&reg.tunnel_id));
            }
            registry.register(keys, conn.clone()).await;
            tunnel_ids.insert(
                conn.stable_id(),
                (reg.tunnel_id, reg.auth.account_tag.clone()),
            );

            // management / observability: register into admin registry
            let conn_uuid_str = Uuid::new_v4().to_string();
            admin_registry.register(
                reg.tunnel_id,
                ConnectionInfo {
                    conn_uuid: conn_uuid_str.clone(),
                    tunnel_id: admin::hex_encode(&reg.tunnel_id),
                    account_tag: reg.auth.account_tag.clone(),
                    tenant_id: reg.auth.account_tag.clone(),
                    tenant: reg.auth.account_tag.clone(),
                    account_id: reg.auth.account_tag.clone(),
                    account: reg.auth.account_tag.clone(),
                    remote: conn.remote_address().to_string(),
                },
            );
            let admin_reg = admin_registry.clone();
            let tid = reg.tunnel_id;
            let cuuid = conn_uuid_str.clone();
            let conn_for_watch = conn.clone();
            let tunnel_ids_for_watch = tunnel_ids.clone();
            let state_for_watch = state.clone();
            let transport_for_watch = edge_transport.clone();
            let stable_id_for_watch = conn.stable_id();
            tokio::spawn(async move {
                conn_for_watch.closed().await;
                admin_reg.unregister_connection(tid, &cuuid);
                admin_reg.remove_local_configuration(tid);
                tunnel_ids_for_watch.remove(&stable_id_for_watch);
                unregister_edge_origin(
                    &state_for_watch,
                    tid,
                    &transport_for_watch,
                    Some(stable_id_for_watch),
                    Some(conn_key),
                );
            });

            let assigned_port = crate::eyeball::allocate_and_bind_public_port(
                &state,
                reg.tunnel_id,
                &reg.auth.account_tag,
                conn_key,
            );
            let resp = RegisterConnectionResponse {
                conn_uuid: [0u8; 16],
                location: "local".into(),
                remotely_managed: false,
                sync_config: true,
                capabilities: negotiated_caps,
                min_protocol_version: opentun_proto::PROTOCOL_VERSION,
                assigned_port,
            };
            let resp_payload = opentun_proto::encode(&resp)?;
            let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
            let bytes = opentun_proto::encode(&resp_env)?;
            send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
            send.write_all(&bytes).await?;
            send.flush().await?;
            // Handle follow-up control messages on the registration stream.
            loop {
                let mut buf4 = [0u8; 4];
                if recv.read_exact(&mut buf4).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes(buf4) as usize;
                if len > opentun_proto::MAX_FRAME_SIZE {
                    break;
                }
                let mut payload = vec![0u8; len];
                if recv.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let env: Envelope = match opentun_proto::decode(&payload) {
                    Ok(e) => e,
                    Err(_) => break,
                };
                match env.kind {
                    MessageKind::SendLocalConfiguration => {
                        match opentun_proto::decode::<SendLocalConfiguration>(&env.payload) {
                            Ok(slc) => {
                                state.apply_local_configuration_routes(
                                    reg.tunnel_id,
                                    &reg.auth.account_tag,
                                    &slc,
                                );
                                admin_registry.store_local_configuration(reg.tunnel_id, slc);
                            }
                            Err(e) => {
                                tracing::warn!(%e, "failed to decode SendLocalConfiguration");
                            }
                        }
                    }
                    MessageKind::Heartbeat => {
                        let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                        if let Ok(bytes) = opentun_proto::encode(&ack) {
                            let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                            let _ = send.write_all(&bytes).await;
                            let _ = send.flush().await;
                        }
                    }
                    _ => {}
                }
            }
        }
        MessageKind::Heartbeat => {
            let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
            if let Ok(bytes) = opentun_proto::encode(&ack) {
                let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                let _ = send.write_all(&bytes).await;
                let _ = send.flush().await;
            }
            let _ = send.finish();
            return Ok(());
        }
        MessageKind::SendLocalConfiguration => {
            match opentun_proto::decode::<SendLocalConfiguration>(&env.payload) {
                Ok(slc) => {
                    if let Some(entry) = tunnel_ids.get(&conn.stable_id()) {
                        let (tid, tenant) = entry.value();
                        state.apply_local_configuration_routes(*tid, tenant, &slc);
                        admin_registry.store_local_configuration(*tid, slc);
                    } else {
                        tracing::warn!(
                            "SendLocalConfiguration arrived before registration; skipping storage"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(%e, "failed to decode SendLocalConfiguration");
                }
            }
            let _ = send.finish();
            return Ok(());
        }
        MessageKind::ClientOpen => {
            tracing::info!("client open received");
            opentun_core::metrics::streams_inc();
            let _stream_start = std::time::Instant::now();
            let co: ClientOpen = match opentun_proto::decode(&env.payload) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(%e, "decode client open");
                    send_ack(&mut send, false, Some("bad frame")).await?;
                    return Ok(());
                }
            };

            // validate token
            let token_ok = match &expected {
                Some(exp) => {
                    opentun_core::auth::verify_secret_auto(co.service_token.as_bytes(), exp)
                }
                None => dev_mode,
            };
            if !token_ok {
                tracing::warn!("invalid service token");
                opentun_core::metrics::errors_inc("auth");
                send_ack(&mut send, false, Some("invalid service token")).await?;
                return Ok(());
            }

            tracing::info!(target=%co.target, "resolving origin");
            let candidates = registry.resolve_candidates(&co.target);
            let fallback_transports: Vec<Arc<dyn TunnelTransport + Send + Sync>> = state
                .fallback_connections
                .get(&co.target)
                .map(|v| v.clone())
                .unwrap_or_default();
            if candidates.is_empty() && fallback_transports.is_empty() {
                send_ack(&mut send, false, Some("no origin tunnel")).await?;
                return Ok(());
            }

            // Fallback (non-QUIC) origin path: proxy over the stored transport.
            if candidates.is_empty() {
                let mut last_err: Option<String> = Some("no healthy origin".to_string());
                let mut selected_stream: Option<
                    Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                > = None;
                for t in fallback_transports {
                    match tokio::time::timeout(std::time::Duration::from_secs(5), t.open_bi()).await
                    {
                        Ok(Ok((s, _))) => {
                            selected_stream = Some(s);
                            break;
                        }
                        Ok(Err(e)) => {
                            last_err = Some(e.to_string());
                        }
                        Err(_) => {
                            last_err = Some("open_bi timed out".to_string());
                        }
                    }
                }
                let mut origin_stream = match selected_stream {
                    Some(s) => s,
                    None => {
                        send_ack(
                            &mut send,
                            false,
                            Some(last_err.as_deref().unwrap_or("no origin tunnel")),
                        )
                        .await?;
                        return Ok(());
                    }
                };
                tracing::info!("sending ack");
                send_ack(&mut send, true, None).await?;

                let mut client_qs = QuinnBiStream { send, recv };
                let _stream_guard = opentun_core::metrics::streams_active_guard();
                let r = tokio::io::copy_bidirectional(&mut client_qs, &mut origin_stream).await;
                opentun_core::metrics::stream_duration_seconds(
                    _stream_start.elapsed().as_secs_f64(),
                );
                if r.is_err() {
                    opentun_core::metrics::errors_inc("proxy");
                }
                match &r {
                    Ok(_) => tracing::info!(?r, "edge proxy ended"),
                    Err(e) => tracing::warn!(%e, "edge proxy failed"),
                }
                return Ok(());
            }

            // Try each candidate until one accepts a stream, pruning failures.
            let mut selected: Option<(quinn::SendStream, quinn::RecvStream)> = None;
            let mut last_err: Option<String> = Some("no healthy origin".to_string());
            for c in candidates {
                // Re-check liveness immediately before use.
                if c.close_reason().is_some() {
                    registry.remove_connection(&c).await;
                    continue;
                }
                tracing::info!("opening bi to origin");
                match tokio::time::timeout(std::time::Duration::from_secs(5), c.open_bi()).await {
                    Ok(Ok((s, r))) => {
                        selected = Some((s, r));
                        break;
                    }
                    Ok(Err(e)) => {
                        registry.remove_connection(&c).await;
                        last_err = Some(e.to_string());
                    }
                    Err(_) => {
                        registry.remove_connection(&c).await;
                        last_err = Some("open_bi timed out".to_string());
                    }
                }
            }
            let (origin_send, origin_recv) = match selected {
                Some(v) => v,
                None => {
                    send_ack(
                        &mut send,
                        false,
                        Some(last_err.as_deref().unwrap_or("no origin tunnel")),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let mut origin_qs = QuinnBiStream {
                send: origin_send,
                recv: origin_recv,
            };

            tracing::info!("sending ack");
            send_ack(&mut send, true, None).await?;

            let mut client_qs = QuinnBiStream { send, recv };
            let _stream_guard = opentun_core::metrics::streams_active_guard();
            let r = tokio::io::copy_bidirectional(&mut client_qs, &mut origin_qs).await;
            opentun_core::metrics::stream_duration_seconds(_stream_start.elapsed().as_secs_f64());
            if r.is_err() {
                opentun_core::metrics::errors_inc("proxy");
            }
            match &r {
                Ok(_) => tracing::info!(?r, "edge proxy ended"),
                Err(e) => tracing::warn!(%e, "edge proxy failed"),
            }
        }
        other => {
            tracing::warn!(?other, "unexpected first message");
        }
    }
    Ok(())
}

async fn send_ack(send: &mut quinn::SendStream, ok: bool, err: Option<&str>) -> anyhow::Result<()> {
    let ack = ClientOpenAck {
        ok,
        error: err.map(|s| s.to_string()),
    };
    let ack_payload = opentun_proto::encode(&ack)?;
    let ack_env = Envelope::new(MessageKind::ClientOpenAck, ack_payload);
    let bytes = opentun_proto::encode(&ack_env)?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;
    Ok(())
}

/// Handles a yamux/TLS fallback origin connection.
///
/// Note: fallback connections are registered in the admin registry for
/// observability only. They are not added to the routing `Registry` (which is
/// keyed on `quinn::Connection`), so they cannot currently serve proxied
/// eyeball traffic; full routing parity for fallback is a follow-up.
/// RAII guard ensuring fallback registrations are cleaned up even if the
/// transport task is aborted or panics.
type FallbackEntries = std::sync::Arc<std::sync::Mutex<Vec<([u8; 16], String, usize)>>>;

struct FallbackRegGuard {
    admin_registry: AdminRegistry,
    state: Arc<EdgeState>,
    entries: FallbackEntries,
    fallback_connections:
        Arc<dashmap::DashMap<String, Vec<Arc<dyn TunnelTransport + Send + Sync>>>>,
    transport: Arc<dyn TunnelTransport + Send + Sync>,
}

impl Drop for FallbackRegGuard {
    fn drop(&mut self) {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entries = std::mem::take(&mut *g);
        for (tid, cuuid, conn_key) in entries {
            self.admin_registry.unregister_connection(tid, &cuuid);
            self.admin_registry.remove_local_configuration(tid);
            unregister_edge_origin(&self.state, tid, &self.transport, None, Some(conn_key));
        }
        // Remove this transport from every routing key it may have been
        // registered under (including any re-registration path), so no stale
        // transports remain routable after the connection ends.
        let transport = self.transport.clone();
        self.fallback_connections.retain(|_k, v| {
            v.retain(|t| !Arc::ptr_eq(t, &transport));
            !v.is_empty()
        });
    }
}

async fn handle_transport(
    transport: Arc<dyn TunnelTransport + Send + Sync>,
    admin_registry: AdminRegistry,
    state: Arc<EdgeState>,
    expected: Option<String>,
    dev_mode: bool,
    peer: std::net::SocketAddr,
) {
    let entries = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let _guard = FallbackRegGuard {
        admin_registry: admin_registry.clone(),
        state: state.clone(),
        entries: entries.clone(),
        fallback_connections: state.fallback_connections.clone(),
        transport: transport.clone(),
    };
    loop {
        match transport.accept_bi().await {
            Ok((stream, _)) => {
                let (mut recv, mut send) = tokio::io::split(stream);
                // read one frame
                let mut buf = vec![0u8; 4];
                if recv.read_exact(&mut buf).await.is_err() {
                    tracing::debug!("stream closed before length prefix");
                    continue;
                }
                let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                if len > opentun_proto::MAX_FRAME_SIZE {
                    tracing::warn!(len, "frame too large");
                    let _ = send.shutdown().await;
                    continue;
                }
                let mut payload = vec![0u8; len];
                if recv.read_exact(&mut payload).await.is_err() {
                    tracing::debug!("stream closed before full payload");
                    continue;
                }
                let env: Envelope = match opentun_proto::decode(&payload) {
                    Ok(e) => e,
                    Err(e) => {
                        tracing::error!(%e, "decode envelope");
                        continue;
                    }
                };
                if env.kind != MessageKind::RegisterConnection {
                    tracing::warn!(?env.kind, "unexpected first message");
                    continue;
                }
                let reg: RegisterConnection = match opentun_proto::decode(&env.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::error!(%e, "decode register");
                        continue;
                    }
                };
                if let Some((code, msg, retryable)) = validate_edge_registration(
                    &env,
                    &reg,
                    expected.as_deref(),
                    dev_mode,
                    &admin_registry,
                    &state,
                ) {
                    send_registration_error(&mut send, code, msg, retryable).await;
                    let _ = send.shutdown().await;
                    continue;
                }
                let negotiated_caps = opentun_proto::negotiate_capabilities(
                    reg.capabilities,
                    opentun_proto::EDGE_CAPABILITIES,
                );
                let Some(conn_key) = register_edge_origin_with_key(
                    &state,
                    &reg,
                    transport.clone(),
                    None,
                    negotiated_caps,
                ) else {
                    tracing::warn!(tenant = %reg.auth.account_tag, "origin registration rejected: tenant connection limit");
                    send_registration_error(
                        &mut send,
                        429,
                        "tenant connection limit reached",
                        true,
                    )
                    .await;
                    let _ = send.shutdown().await;
                    continue;
                };
                tracing::info!(conn_index = reg.conn_index, account = %reg.auth.account_tag, "registered origin");

                // Admin registry registration (parity with QUIC path).
                let conn_uuid_str = uuid::Uuid::new_v4().to_string();
                admin_registry.register(
                    reg.tunnel_id,
                    admin::ConnectionInfo {
                        conn_uuid: conn_uuid_str.clone(),
                        tunnel_id: admin::hex_encode(&reg.tunnel_id),
                        account_tag: reg.auth.account_tag.clone(),
                        tenant_id: reg.auth.account_tag.clone(),
                        tenant: reg.auth.account_tag.clone(),
                        account_id: reg.auth.account_tag.clone(),
                        account: reg.auth.account_tag.clone(),
                        remote: peer.to_string(),
                    },
                );
                entries.lock().unwrap_or_else(|e| e.into_inner()).push((
                    reg.tunnel_id,
                    conn_uuid_str.clone(),
                    conn_key,
                ));

                // Make fallback origins routable: register the transport under the
                // same keys the QUIC `Registry` uses, so eyeball ClientOpen
                // traffic can be forwarded over this transport.
                let mut fb_keys = vec![reg.auth.account_tag.clone()];
                if reg.tunnel_id != [0u8; 16] {
                    fb_keys.push(opentun_core::auth::hex_encode(&reg.tunnel_id));
                }
                for k in &fb_keys {
                    let mut v = state.fallback_connections.entry(k.clone()).or_default();
                    if !v.iter().any(|t| Arc::ptr_eq(t, &transport)) {
                        v.push(transport.clone());
                    }
                }
                let assigned_port = crate::eyeball::allocate_and_bind_public_port(
                    &state,
                    reg.tunnel_id,
                    &reg.auth.account_tag,
                    conn_key,
                );
                let resp = RegisterConnectionResponse {
                    conn_uuid: [0u8; 16],
                    location: "local".into(),
                    remotely_managed: false,
                    sync_config: true,
                    capabilities: negotiated_caps,
                    min_protocol_version: opentun_proto::PROTOCOL_VERSION,
                    assigned_port,
                };
                let resp_payload = match opentun_proto::encode(&resp) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::error!(%e, "encode register response");
                        return;
                    }
                };
                let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
                let bytes = match opentun_proto::encode(&resp_env) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::error!(%e, "encode envelope");
                        return;
                    }
                };
                if send
                    .write_all(&(bytes.len() as u32).to_be_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if send.write_all(&bytes).await.is_err() {
                    break;
                }
                if send.flush().await.is_err() {
                    break;
                }
                // Cleanly close the response stream so peers do not observe
                // a CANCEL reset when the handle is dropped.
                let _ = send.shutdown().await;
                // Return to accept_bi immediately to service subsequent streams.
            }
            Err(e) => {
                tracing::info!(%e, "accept_bi ended");
                break;
            }
        }
    }
    // Cleanup is handled by FallbackRegGuard on drop (including early
    // returns / cancellation), so there is nothing to do here.
    drop(_guard);
}

pub async fn run_binary(args: Args) -> anyhow::Result<()> {
    run(args).await
}

#[cfg(test)]
mod origin_auth_tests {
    use super::*;

    fn make_reg(tunnel_id: [u8; 16], account_tag: &str, secret: &[u8]) -> RegisterConnection {
        RegisterConnection {
            auth: opentun_proto::TunnelAuth {
                account_tag: account_tag.to_string(),
                tunnel_secret: secret.to_vec(),
            },
            tunnel_id,
            conn_index: 0,
            config_hash: 0,
            options: opentun_proto::ConnectionOptions {
                client_version: "0.1.0".into(),
                os_arch: "x86_64".into(),
                replace_existing: false,
                compression_quality: 0,
                num_previous_attempts: 0,
            },
            capabilities: 0,
            min_protocol_version: opentun_proto::PROTOCOL_VERSION,
        }
    }

    #[test]
    fn origin_auth_accepts_shared_secret_or_provisioned_token_and_fails_closed() {
        let admin_reg = AdminRegistry::new();
        let tid = [0x42u8; 16];
        admin_reg.register_provisioned_tunnel(
            tid,
            "prov-tun".into(),
            "acme".into(),
            "ot_orig_valid",
        );

        let shared_hash = opentun_core::auth::hash_secret_argon2(b"shared-secret").unwrap();
        let valid_shared = make_reg(tid, "acme", b"shared-secret");
        let valid_prov = make_reg(tid, "acme", b"ot_orig_valid");
        let wrong_tenant = make_reg(tid, "other", b"ot_orig_valid");
        let wrong_secret = make_reg(tid, "acme", b"wrong");

        assert!(is_origin_authorized(
            Some(&shared_hash),
            false,
            &admin_reg,
            &valid_shared
        ));
        assert!(is_origin_authorized(
            Some(&shared_hash),
            false,
            &admin_reg,
            &valid_prov
        ));
        assert!(!is_origin_authorized(
            Some(&shared_hash),
            false,
            &admin_reg,
            &wrong_tenant
        ));
        assert!(!is_origin_authorized(
            Some(&shared_hash),
            false,
            &admin_reg,
            &wrong_secret
        ));

        assert!(is_origin_authorized(None, false, &admin_reg, &valid_prov));
        assert!(!is_origin_authorized(
            None,
            false,
            &admin_reg,
            &wrong_secret
        ));
        assert!(is_origin_authorized(None, true, &admin_reg, &wrong_secret));
    }

    #[tokio::test]
    async fn send_registration_error_writes_error_envelope() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        send_registration_error(&mut server, 401, "invalid origin credentials", false).await;
        drop(server);

        let mut len_buf = [0u8; 4];
        client.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        client.read_exact(&mut payload).await.unwrap();
        let env: Envelope = opentun_proto::decode(&payload).unwrap();
        assert_eq!(env.kind, MessageKind::Error);
        let err: opentun_proto::ProtoErrorPayload = opentun_proto::decode(&env.payload).unwrap();
        assert_eq!(err.code, 401);
        assert!(!err.retryable);
        assert_eq!(err.message, "invalid origin credentials");
    }

    #[test]
    fn validate_edge_registration_returns_expected_fatal_and_retryable_errors() {
        let admin_reg = AdminRegistry::new();
        let state = EdgeState::new();
        let tid = [0x11u8; 16];
        let reg = make_reg(tid, "acme", b"good");
        let mut env = Envelope::new(MessageKind::RegisterConnection, vec![]);

        // Low envelope version -> fatal 400.
        env.version = 0;
        assert_eq!(
            validate_edge_registration(&env, &reg, None, true, &admin_reg, &state),
            Some((400, "origin protocol version below edge minimum", false))
        );
        env.version = opentun_proto::PROTOCOL_VERSION;

        // Higher min_protocol_version -> fatal 400.
        let mut high_ver = reg.clone();
        high_ver.min_protocol_version = opentun_proto::PROTOCOL_VERSION + 1;
        assert_eq!(
            validate_edge_registration(&env, &high_ver, None, true, &admin_reg, &state),
            Some((
                400,
                "origin requires newer protocol than edge supports",
                false
            ))
        );

        // Invalid reg (min_protocol_version == 0) -> fatal 400.
        let mut invalid_reg = reg.clone();
        invalid_reg.min_protocol_version = 0;
        assert_eq!(
            validate_edge_registration(&env, &invalid_reg, None, true, &admin_reg, &state),
            Some((400, "invalid registration", false))
        );

        // Auth failure -> fatal 401.
        assert_eq!(
            validate_edge_registration(&env, &reg, None, false, &admin_reg, &state),
            Some((401, "invalid origin credentials", false))
        );

        // Cordoned -> retryable 503.
        state.set_cordoned(true);
        assert_eq!(
            validate_edge_registration(&env, &reg, None, true, &admin_reg, &state),
            Some((503, "edge cordoned", true))
        );
        state.set_cordoned(false);

        // Draining -> retryable 503.
        state
            .registry
            .register(crate::registry::ActiveConn::new(tid, 0));
        assert!(state.drain_tunnel(tid));
        assert_eq!(
            validate_edge_registration(&env, &reg, None, true, &admin_reg, &state),
            Some((503, "tunnel draining", true))
        );
        assert!(state.undrain_tunnel(tid));
        state.registry.remove(tid);

        assert_eq!(
            validate_edge_registration(&env, &reg, None, true, &admin_reg, &state),
            None
        );
    }

    #[test]
    fn resolve_eyeball_addr_handles_defaults_custom_and_off() {
        let v4: std::net::IpAddr = "0.0.0.0".parse().unwrap();
        assert_eq!(
            resolve_eyeball_addr(None, None, v4, 8080).unwrap(),
            Some("0.0.0.0:8080".parse().unwrap())
        );
        assert_eq!(
            resolve_eyeball_addr(Some("127.0.0.1:0"), None, v4, 8080).unwrap(),
            Some("127.0.0.1:0".parse().unwrap())
        );
        assert_eq!(
            resolve_eyeball_addr(Some("off"), None, v4, 8443).unwrap(),
            None
        );
        assert_eq!(
            resolve_eyeball_addr(None, Some("DISABLED"), v4, 8443).unwrap(),
            None
        );
        assert!(resolve_eyeball_addr(Some("not-an-addr"), None, v4, 8443).is_err());
    }

    #[tokio::test]
    async fn register_edge_origin_tracks_and_cleans_up_unified_state() {
        struct DummyTransport;
        impl opentun_core::TunnelTransport for DummyTransport {
            fn open_bi<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<
                                (
                                    Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                                    (),
                                ),
                                opentun_core::transport::TransportError,
                            >,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
            }
            fn accept_bi<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<
                                (
                                    Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                                    (),
                                ),
                                opentun_core::transport::TransportError,
                            >,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
            }
            fn send_datagram<'life0, 'async_trait>(
                &'life0 self,
                _data: bytes::Bytes,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<(), opentun_core::transport::TransportError>,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
            }
            fn recv_datagram<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<bytes::Bytes, opentun_core::transport::TransportError>,
                        > + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
            }
            fn close<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _reason: &'life1 str,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {})
            }
        }

        let cfg = opentun_core::config::EdgeConfig {
            tenant_limits: Some([("acme".to_string(), 1)].into_iter().collect()),
            ..Default::default()
        };
        let state = EdgeState::from_config(&cfg);
        let t1 = [0xaa; 16];
        let t2 = [0xbb; 16];
        let tr1: Arc<dyn opentun_core::TunnelTransport + Send + Sync> = Arc::new(DummyTransport);
        let tr2: Arc<dyn opentun_core::TunnelTransport + Send + Sync> = Arc::new(DummyTransport);

        assert!(register_edge_origin(
            &state,
            &make_reg(t1, "acme", b"s"),
            tr1.clone(),
            None,
            opentun_proto::ORIGIN_CAPABILITIES
        ));
        assert!(state.connections.contains_key(&t1));
        assert_eq!(
            state.conn_capabilities.get(&t1).map(|r| *r.value()),
            Some(opentun_proto::ORIGIN_CAPABILITIES)
        );
        assert!(state.registry.find(t1).is_some());

        // Second connection under same tenant exceeds quota=1 and must roll back cleanly.
        assert!(!register_edge_origin(
            &state,
            &make_reg(t2, "acme", b"s"),
            tr2.clone(),
            None,
            opentun_proto::ORIGIN_CAPABILITIES
        ));
        assert!(!state.connections.contains_key(&t2));
        assert!(state.conn_capabilities.get(&t2).is_none());
        assert!(state.registry.find(t2).is_none());

        unregister_edge_origin(&state, t1, &tr1, None, None);
        assert!(!state.connections.contains_key(&t1));
        assert!(state.conn_capabilities.get(&t1).is_none());
        assert!(state.registry.find(t1).is_none());

        // Exercise DummyTransport methods directly so test stub doesn't leave dead branches.
        assert!(tr1.open_bi().await.is_err());
        assert!(tr1.accept_bi().await.is_err());
        assert!(tr1
            .send_datagram(bytes::Bytes::from_static(b"x"))
            .await
            .is_err());
        assert!(tr1.recv_datagram().await.is_err());
        tr1.close("done").await;
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn run_with_shutdown_starts_eyeball_health_and_exits_cleanly() {
        use clap::Parser;
        let args = super::Args::try_parse_from([
            "opentun-edge",
            "--listen",
            "127.0.0.1:0",
            "--eyeball-listen",
            "127.0.0.1:0",
            "--eyeball-http-listen",
            "127.0.0.1:0",
            "--admin-listen",
            "127.0.0.1:0",
            "--admin-token",
            "tok-test",
            "--dev-mode",
        ])
        .unwrap();
        let shutdown = opentun_core::CancellationToken::new();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            cancel.cancel();
        });
        assert!(super::run_with_shutdown(args, shutdown).await.is_ok());
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn handle_stream_registers_applies_local_config_heartbeats_and_cleans_up() {
        opentun_core::tls::install_crypto();
        let srv_tls = opentun_core::tls::dev_server_config();
        let quic_srv =
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls.as_ref().clone()).unwrap();
        let srv_ep = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic_srv)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let cli_tls = opentun_core::tls::dev_client_config();
        let quic_cli =
            quinn::crypto::rustls::QuicClientConfig::try_from(cli_tls.as_ref().clone()).unwrap();
        let mut cli_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        cli_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_cli)));

        let registry = super::Registry::new();
        let admin_registry = AdminRegistry::new();
        let state = Arc::new(EdgeState::new());
        let tunnel_ids = Arc::new(DashMap::new());
        let tid = [0x42u8; 16];

        let st_srv = state.clone();
        let reg_srv = registry.clone();
        let areg_srv = admin_registry.clone();
        let tids_srv = tunnel_ids.clone();
        let srv_ep_accept = srv_ep.clone();
        let srv_task = tokio::spawn(async move {
            let conn = srv_ep_accept.accept().await.unwrap().await.unwrap();
            let mut tasks = Vec::new();
            while let Ok((send, recv)) = conn.accept_bi().await {
                let c = conn.clone();
                let r = reg_srv.clone();
                let ar = areg_srv.clone();
                let s = st_srv.clone();
                let t = tids_srv.clone();
                tasks.push(tokio::spawn(async move {
                    let _ = handle_stream(c, send, recv, r, ar, s, None, true, t).await;
                }));
            }
            for h in tasks {
                let _ = h.await;
            }
        });

        let conn = cli_ep
            .connect(srv_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut s0, mut r0) = conn.open_bi().await.unwrap();
        let reg_env = Envelope::new(
            MessageKind::RegisterConnection,
            opentun_proto::encode(&make_reg(tid, "acme", b"dev")).unwrap(),
        );
        let rb = opentun_proto::encode(&reg_env).unwrap();
        s0.write_all(&(rb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s0.write_all(&rb).await.unwrap();
        s0.flush().await.unwrap();

        let mut lb = [0u8; 4];
        r0.read_exact(&mut lb).await.unwrap();
        let mut rpl = vec![0u8; u32::from_be_bytes(lb) as usize];
        r0.read_exact(&mut rpl).await.unwrap();
        let resp_env: Envelope = opentun_proto::decode(&rpl).unwrap();
        assert_eq!(resp_env.kind, MessageKind::RegisterConnectionResponse);

        // Follow-up Heartbeat and SendLocalConfiguration on registration stream.
        let hb = opentun_proto::encode(&Envelope::new(MessageKind::Heartbeat, vec![])).unwrap();
        s0.write_all(&(hb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s0.write_all(&hb).await.unwrap();
        s0.flush().await.unwrap();
        r0.read_exact(&mut lb).await.unwrap();
        let mut hpl = vec![0u8; u32::from_be_bytes(lb) as usize];
        r0.read_exact(&mut hpl).await.unwrap();
        assert_eq!(
            opentun_proto::decode::<Envelope>(&hpl).unwrap().kind,
            MessageKind::HeartbeatAck
        );

        let slc = SendLocalConfiguration {
            config_hash: 1,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [{ "hostname": "stream0.test", "path": "*", "service_url": "http://127.0.0.1:8080" }]
            }))
            .unwrap(),
        };
        let slc_env = Envelope::new(
            MessageKind::SendLocalConfiguration,
            opentun_proto::encode(&slc).unwrap(),
        );
        let sb = opentun_proto::encode(&slc_env).unwrap();
        s0.write_all(&(sb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s0.write_all(&sb).await.unwrap();
        s0.flush().await.unwrap();

        // Separate control bi-stream: Heartbeat + SendLocalConfiguration.
        let (mut s1, mut r1) = conn.open_bi().await.unwrap();
        s1.write_all(&(hb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s1.write_all(&hb).await.unwrap();
        s1.flush().await.unwrap();
        r1.read_exact(&mut lb).await.unwrap();
        let mut hpl1 = vec![0u8; u32::from_be_bytes(lb) as usize];
        r1.read_exact(&mut hpl1).await.unwrap();
        assert_eq!(
            opentun_proto::decode::<Envelope>(&hpl1).unwrap().kind,
            MessageKind::HeartbeatAck
        );

        let (mut s2, _r2) = conn.open_bi().await.unwrap();
        let slc2 = SendLocalConfiguration {
            config_hash: 2,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [{ "hostname": "stream2.test", "path": "*", "service_url": "http://127.0.0.1:8080" }]
            }))
            .unwrap(),
        };
        let sb2 = opentun_proto::encode(&Envelope::new(
            MessageKind::SendLocalConfiguration,
            opentun_proto::encode(&slc2).unwrap(),
        ))
        .unwrap();
        s2.write_all(&(sb2.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s2.write_all(&sb2).await.unwrap();
        s2.flush().await.unwrap();
        let _ = s2.finish();

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !state.hostname_to_tunnel.contains_key("stream2.test") {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(state.connections.contains_key(&tid));

        conn.close(0u32.into(), b"done");
        drop(s0);
        drop(s1);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while state.connections.contains_key(&tid) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        srv_ep.close(0u32.into(), b"done");
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn handle_transport_registers_over_yamux_and_cleans_up_on_drop() {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        let (cli_io, srv_io) = tokio::io::duplex(65536);
        let cli_tr = Arc::new(YamuxTransport::client(cli_io.compat()));
        let srv_tr: Arc<dyn opentun_core::TunnelTransport + Send + Sync> =
            Arc::new(YamuxTransport::server(srv_io.compat()));

        let admin_reg = AdminRegistry::new();
        let state = Arc::new(EdgeState::new());
        let peer: SocketAddr = "127.0.0.1:4444".parse().unwrap();

        let st_h = state.clone();
        let ar_h = admin_reg.clone();
        let srv_task = tokio::spawn(async move {
            handle_transport(srv_tr, ar_h, st_h, None, true, peer).await;
        });

        let tid = [0x55u8; 16];
        let (mut st, ()) = cli_tr.open_bi().await.unwrap();
        let rb = opentun_proto::encode(&Envelope::new(
            MessageKind::RegisterConnection,
            opentun_proto::encode(&make_reg(tid, "acme", b"dev")).unwrap(),
        ))
        .unwrap();
        st.write_all(&(rb.len() as u32).to_be_bytes())
            .await
            .unwrap();
        st.write_all(&rb).await.unwrap();
        st.flush().await.unwrap();

        let mut lb = [0u8; 4];
        st.read_exact(&mut lb).await.unwrap();
        let mut rpl = vec![0u8; u32::from_be_bytes(lb) as usize];
        st.read_exact(&mut rpl).await.unwrap();
        assert_eq!(
            opentun_proto::decode::<Envelope>(&rpl).unwrap().kind,
            MessageKind::RegisterConnectionResponse
        );
        assert!(state.connections.contains_key(&tid));
        assert!(state.fallback_connections.contains_key("acme"));

        drop(st);
        cli_tr.close("done").await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv_task).await;
        assert!(!state.connections.contains_key(&tid));
        assert!(!state.fallback_connections.contains_key("acme"));
    }

    #[cfg(feature = "acme")]
    #[test]
    fn acme_dns_provider_builder_covers_all_variants() {
        use opentun_core::config::{AcmeConfig, Dns01Config};
        assert!(build_acme_dns_provider_from_config(&AcmeConfig::default()).is_none());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns_provider_type: Some("mock".into()),
            ..Default::default()
        })
        .is_some());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            cloudflare_api_token: Some("tok".into()),
            cloudflare_zone_id: Some("zone".into()),
            ..Default::default()
        })
        .is_some());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns01: Some(Dns01Config {
                provider_type: Some("webhook".into()),
                webhook_url: Some("http://127.0.0.1:8080/dns".into()),
                webhook_method: Some("PUT".into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .is_some());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns_provider: Some("exec".into()),
            hook_command: Some("true".into()),
            ..Default::default()
        })
        .is_some());
        // Explicit 'mock' must take precedence even if hook_command is also set.
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns_provider_type: Some("mock".into()),
            hook_command: Some("false".into()),
            ..Default::default()
        })
        .is_some());
        assert!(build_acme_dns_provider_from_config(&AcmeConfig {
            dns_provider_type: Some("webhook".into()),
            ..Default::default()
        })
        .is_none());
    }
}
