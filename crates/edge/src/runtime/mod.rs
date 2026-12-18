pub mod registration;
pub mod streams;
#[cfg(test)]
mod tests;

#[cfg(feature = "acme")]
use streams::build_acme_dns_provider_from_config;
use streams::{handle_conn, handle_transport};

use clap::Parser;
use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::control_sync::ControlSyncClient;
use crate::health;
use crate::registry::EdgeState;
use opentun_core::config::EdgeConfig;
#[cfg(feature = "dev-tls")]
use opentun_core::tls::dev_server_config;
use opentun_core::transport::http2::Http2Transport;
use opentun_core::transport::yamux::YamuxTransport;
use quinn::crypto::rustls::QuicServerConfig;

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
    #[arg(long, aliases = ["admin-cert-path"])]
    admin_cert: Option<String>,
    #[arg(long, aliases = ["admin-key-path"])]
    admin_key: Option<String>,
    #[arg(long, aliases = ["admin-ca-path"])]
    admin_ca: Option<String>,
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
    #[arg(long, aliases = ["pop", "location", "edge-location"])]
    pop_id: Option<String>,
    // Multi-PoP mesh transport
    #[arg(long, aliases = ["mesh-addr"])]
    mesh_listen: Option<String>,
    #[arg(long = "mesh-peer", alias = "mesh-peers")]
    mesh_peer: Vec<String>,
    #[arg(long)]
    mesh_token: Option<String>,
    #[arg(long)]
    mesh_token_hash: Option<String>,
    #[arg(long, aliases = ["mesh-ca-path"])]
    mesh_ca: Option<String>,
    #[arg(long, aliases = ["mesh-cert-path"])]
    mesh_cert: Option<String>,
    #[arg(long, aliases = ["mesh-key-path"])]
    mesh_key: Option<String>,
    #[arg(long)]
    mesh_max_hops: Option<u8>,
    #[arg(long)]
    mesh_probe_interval_ms: Option<u64>,
}

pub(super) struct Registry {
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

    // Local edge state (cordon/drain/snapshot flags) used for origin gating.
    if args.always_use_https {
        if let Some(c) = cfg.as_mut() {
            c.always_use_https = true;
        }
    }
    let state = if let Some(c) = cfg.as_ref() {
        EdgeState::from_config(c)
    } else {
        EdgeState::new()
    };
    let pop_id_env = std::env::var("OPENTUN_POP_ID").ok();
    if let Some(pop_id) = args
        .pop_id
        .as_deref()
        .or(pop_id_env.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        state.mesh.set_local_id(pop_id);
    }
    // Preserve the AdminRegistry constructed and wired inside EdgeState::new() so
    // cordon/drain/connection views remain connected to EdgeState fields.
    let admin_registry = state.admin_registry.clone();
    if args.always_use_https {
        state
            .always_use_https
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    for peer_addr in &args.mesh_peer {
        let trimmed = peer_addr.trim();
        if !trimmed.is_empty() {
            state.mesh.add_peer(opentun_core::mesh::Peer::new(
                trimmed.to_string(),
                trimmed.to_string(),
            ));
        }
    }
    if let Some(mh) = args.mesh_max_hops {
        state.set_mesh_max_hops(mh);
    }
    let state = std::sync::Arc::new(state);

    // Local health / control-plane agent surface (/healthz, /readyz, /metrics, /_edge/v1/*, plus deprecated /admin/* aliases).
    let health_state = state.clone();
    let health_token = if args.admin_token.trim().is_empty() {
        None
    } else {
        Some(args.admin_token.clone())
    };
    let health_pop_id = args
        .pop_id
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.pop_id.clone()));
    let env_signing_key = std::env::var("OPENTUN_CONTROL_SYNC_SIGNING_KEY").ok();
    let env_signing_key_hex = std::env::var("OPENTUN_CONTROL_SYNC_SIGNING_KEY_HEX").ok();
    let (signing_key_configured, health_signing_key) = resolve_configured_signing_key(
        args.control_sync_signing_key.as_deref(),
        env_signing_key.as_deref(),
        env_signing_key_hex.as_deref(),
    );
    let control_sync_signing_key = health_signing_key.clone();
    let admin_cert = args.admin_cert.clone();
    let admin_key = args.admin_key.clone();
    let admin_ca = args.admin_ca.clone();
    let shutdown_health = shutdown.clone();
    let health_handle = tokio::spawn(async move {
        let app = health::router_with_options(
            Some(health_state),
            health::EdgeAdminOptions {
                admin_token: health_token,
                allow_unauth_loopback: admin_addr.ip().is_loopback(),
                pop_id: health_pop_id,
                signing_key: health_signing_key,
                require_signed_snapshots: signing_key_configured,
            },
        );
        let tls_cfg = match (
            admin_cert.as_deref(),
            admin_key.as_deref(),
            admin_ca.as_deref(),
        ) {
            (Some(cert), Some(key), ca_opt) => {
                let res = (|| -> anyhow::Result<Arc<rustls::ServerConfig>> {
                    let cert_pem = read_pem(cert)?;
                    let key_pem = read_pem(key)?;
                    if let Some(ca) = ca_opt {
                        let ca_pem = read_pem(ca)?;
                        opentun_core::tls::control_sync_mtls_server_config(
                            &ca_pem, &cert_pem, &key_pem,
                        )
                    } else {
                        let resolver = opentun_core::tls::CertResolver::new();
                        resolver.load_pem(&cert_pem, &key_pem, &[])?;
                        Ok(opentun_core::tls::server_config_with_resolver(
                            std::sync::Arc::new(resolver),
                            None,
                        ))
                    }
                })();
                match res {
                    Ok(c) => Some(c),
                    Err(e) => {
                        tracing::error!(%e, "failed to load admin TLS config");
                        return;
                    }
                }
            }
            (None, None, None) => None,
            _ => {
                tracing::error!(
                    "partial admin TLS configuration: --admin-cert and --admin-key are both required when configuring admin TLS"
                );
                return;
            }
        };
        match tokio::net::TcpListener::bind(admin_addr).await {
            Ok(listener) => {
                if let Some(tls_cfg) = tls_cfg {
                    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
                    loop {
                        tokio::select! {
                            _ = shutdown_health.cancelled() => break,
                            res = listener.accept() => {
                                let Ok((stream, _)) = res else { continue; };
                                let acceptor = acceptor.clone();
                                let app = app.clone();
                                tokio::spawn(async move {
                                    if let Ok(tls) = acceptor.accept(stream).await {
                                        let io = hyper_util::rt::TokioIo::new(tls);
                                        let svc = hyper_util::service::TowerToHyperService::new(app);
                                        let _ = hyper_util::server::conn::auto::Builder::new(
                                            hyper_util::rt::TokioExecutor::new(),
                                        )
                                        .serve_connection(io, svc)
                                        .await;
                                    }
                                });
                            }
                        }
                    }
                } else if let Err(e) = axum::serve(listener, app)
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

    // Eyeball HTTPS uses its own resolver (shared on EdgeState so control-plane
    // EdgeSnapshot.certs hot-reloads take effect immediately) so customer cert
    // reloads never alter Origin-to-Edge TLS identity/trust.
    let eyeball_resolver = state.eyeball_resolver.clone();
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

    let control_sync_endpoint = args
        .control_sync_endpoint
        .clone()
        .or_else(|| std::env::var("OPENTUN_CONTROL_SYNC_ENDPOINT").ok())
        .or_else(|| std::env::var("CONTROL_SYNC_ENDPOINT").ok());

    if !loaded {
        #[cfg(feature = "dev-tls")]
        {
            if let Ok((dev_cert_pem, dev_key_pem)) = opentun_core::tls::dev_self_signed_pem() {
                let _ = eyeball_resolver.load_pem(
                    &dev_cert_pem,
                    &dev_key_pem,
                    &["localhost".to_string()],
                );
            }
        }
        #[cfg(not(feature = "dev-tls"))]
        {
            if control_sync_endpoint.is_none() {
                anyhow::bail!("no TLS certificate configured and dev-tls feature is disabled");
            }
        }
    }
    let eyeball_tls_server_config = opentun_core::tls::server_config_with_resolver(
        eyeball_resolver.clone(),
        tls_min_version.as_deref(),
    );
    let origin_tls_server_config = if origin_loaded {
        opentun_core::tls::tunnel_server_config_with_resolver(
            origin_resolver.clone(),
            tls_min_version.as_deref(),
        )
    } else if loaded {
        if dev_mode {
            tracing::warn!(
                "origin TLS resolver could not load certificates; falling back to eyeball resolver in dev mode"
            );
            opentun_core::tls::tunnel_server_config_with_resolver(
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
            if control_sync_endpoint.is_some() {
                tracing::warn!(
                    "no local TLS certificate configured; starting with control-sync resolver awaiting EdgeSnapshot.certs"
                );
                opentun_core::tls::tunnel_server_config_with_resolver(
                    eyeball_resolver.clone(),
                    tls_min_version.as_deref(),
                )
            } else {
                anyhow::bail!("no TLS certificate configured and dev-tls feature is disabled");
            }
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
    let mut control_sync_handle: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(endpoint) = control_sync_endpoint {
        let signing_key = control_sync_signing_key;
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

    // Start authenticated multi-PoP mesh listener & peer health/gossip prober.
    let mesh_listen = args
        .mesh_listen
        .clone()
        .or_else(|| cfg.as_ref().and_then(|c| c.mesh_listen.clone()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut mesh_server_handle: Option<tokio::task::JoinHandle<()>> = None;
    let mut mesh_prober_handle: Option<tokio::task::JoinHandle<()>> = None;
    if mesh_listen.is_some() || !state.mesh.peers().is_empty() {
        let mut mesh_cfg = cfg.clone().unwrap_or_default();
        if let Some(t) = &args.mesh_token {
            mesh_cfg.mesh_token = Some(t.clone());
        }
        if let Some(h) = &args.mesh_token_hash {
            mesh_cfg.mesh_token_hash = Some(h.clone());
        }
        if let Some(ca) = &args.mesh_ca {
            mesh_cfg.mesh_ca_path = Some(ca.clone());
        }
        if let Some(cert) = &args.mesh_cert {
            mesh_cfg.mesh_cert_path = Some(cert.clone());
        }
        if let Some(key) = &args.mesh_key {
            mesh_cfg.mesh_key_path = Some(key.clone());
        }
        if let Some(mh) = args.mesh_max_hops {
            mesh_cfg.mesh_max_hops = Some(mh);
        }
        let probe_ms = args
            .mesh_probe_interval_ms
            .or(mesh_cfg.mesh_probe_interval_ms)
            .unwrap_or(5_000);
        let mesh_auth = crate::mesh::MeshAuthConfig::from_edge_config(&mesh_cfg)?;
        let mesh_runtime = Arc::new(crate::mesh::MeshRuntime::new(
            mesh_auth,
            mesh_cfg.resolved_mesh_max_hops(),
            std::time::Duration::from_millis(probe_ms),
        ));
        state.set_mesh_runtime(mesh_runtime.clone());
        if let Some(listen_str) = mesh_listen {
            let mesh_addr: SocketAddr = listen_str.parse()?;
            let mesh_listener = TcpListener::bind(mesh_addr).await.map_err(|e| {
                tracing::error!(%mesh_addr, %e, "failed to bind mesh listener");
                e
            })?;
            let bound_mesh = mesh_listener.local_addr().unwrap_or(mesh_addr);
            tracing::info!(addr = %bound_mesh, "edge mesh listening");
            mesh_server_handle =
                Some(mesh_runtime.spawn_server(mesh_listener, state.clone(), shutdown.clone()));
        }
        mesh_prober_handle = Some(mesh_runtime.spawn_prober(state.clone(), shutdown.clone()));
        tracing::info!("multi-PoP mesh runtime started");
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
    if let Some(h) = mesh_server_handle {
        let _ = h.await;
    }
    if let Some(h) = mesh_prober_handle {
        let _ = h.await;
    }
    Ok(())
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

fn resolve_configured_signing_key(
    cli: Option<&str>,
    env_raw: Option<&str>,
    env_hex: Option<&str>,
) -> (bool, Vec<u8>) {
    if let Some(raw) = cli.or(env_raw).map(str::trim).filter(|s| !s.is_empty()) {
        return (true, resolve_signing_key(raw));
    }
    if let Some(hex) = env_hex.map(str::trim).filter(|s| !s.is_empty()) {
        let valid_hex = hex.len().is_multiple_of(2) && hex.bytes().all(|b| b.is_ascii_hexdigit());
        let bytes = if valid_hex {
            (0..hex.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                .collect()
        } else {
            Vec::new()
        };
        return (true, bytes);
    }
    (false, Vec::new())
}

fn resolve_signing_key(raw: &str) -> Vec<u8> {
    let raw_trim = raw.trim();
    if raw_trim.is_empty() {
        return Vec::new();
    }
    let is_hex = |v: &str| {
        !v.is_empty() && v.len().is_multiple_of(2) && v.bytes().all(|b| b.is_ascii_hexdigit())
    };
    let s = if is_hex(raw_trim) {
        raw_trim.to_string()
    } else if std::path::Path::new(raw_trim).is_file() {
        match std::fs::read_to_string(raw_trim) {
            Ok(content) => content.trim().to_string(),
            Err(e) => {
                tracing::warn!(path = raw_trim, %e, "failed to read signing key file; failing closed");
                return Vec::new();
            }
        }
    } else {
        raw_trim.to_string()
    };
    if is_hex(&s) {
        (0..s.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect()
    } else {
        s.into_bytes()
    }
}

fn read_pem(p: &str) -> std::io::Result<String> {
    if p.contains("-----BEGIN") {
        Ok(p.to_string())
    } else {
        std::fs::read_to_string(p)
    }
}

pub async fn run_binary(args: Args) -> anyhow::Result<()> {
    run(args).await
}

#[cfg(test)]
mod runtime_unit_tests {
    use super::*;

    #[test]
    fn resolve_signing_key_handles_hex_raw_file_and_dir() {
        assert_eq!(resolve_signing_key(""), Vec::<u8>::new());
        assert_eq!(
            resolve_signing_key("  deadbeef  "),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(resolve_signing_key("my-raw-secret"), b"my-raw-secret");

        let dir = std::env::temp_dir().join(format!("opentun-edge-rt-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        // Directory path must not abort startup; treated as literal bytes rather than failing.
        assert_eq!(
            resolve_signing_key(dir.to_str().unwrap()),
            dir.to_str().unwrap().as_bytes()
        );

        // Unreadable / non-UTF-8 file fails closed to empty key without aborting startup.
        let bad_file = dir.join("bad.key");
        std::fs::write(&bad_file, [0xffu8, 0xfe, 0xfd]).unwrap();
        assert_eq!(
            resolve_signing_key(bad_file.to_str().unwrap()),
            Vec::<u8>::new()
        );

        let hex_file = dir.join("key.hex");
        std::fs::write(&hex_file, "  cafebabe \n").unwrap();
        assert_eq!(
            resolve_signing_key(hex_file.to_str().unwrap()),
            vec![0xca, 0xfe, 0xba, 0xbe]
        );

        let raw_file = dir.join("key.txt");
        std::fs::write(&raw_file, "plain-key-value\n").unwrap();
        assert_eq!(
            resolve_signing_key(raw_file.to_str().unwrap()),
            b"plain-key-value"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pem_supports_inline_and_file() {
        let inline = "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----";
        assert_eq!(read_pem(inline).unwrap(), inline);

        let file =
            std::env::temp_dir().join(format!("opentun-edge-pem-{}.pem", std::process::id()));
        std::fs::write(&file, inline).unwrap();
        assert_eq!(read_pem(file.to_str().unwrap()).unwrap(), inline);
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn resolve_eyeball_addr_handles_defaults_and_disabled() {
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            resolve_eyeball_addr(None, None, ip, 8443).unwrap(),
            Some("127.0.0.1:8443".parse().unwrap())
        );
        assert_eq!(
            resolve_eyeball_addr(Some("off"), None, ip, 8443).unwrap(),
            None
        );
        assert_eq!(
            resolve_eyeball_addr(None, Some("disabled"), ip, 8443).unwrap(),
            None
        );
        assert_eq!(
            resolve_eyeball_addr(Some("0.0.0.0:9443"), None, ip, 8443).unwrap(),
            Some("0.0.0.0:9443".parse().unwrap())
        );
    }

    #[test]
    fn resolve_configured_signing_key_supports_cli_and_env_fallbacks() {
        assert_eq!(
            resolve_configured_signing_key(None, None, None),
            (false, vec![])
        );
        assert_eq!(
            resolve_configured_signing_key(Some("deadbeef"), Some("ignored"), Some("aa")),
            (true, vec![0xde, 0xad, 0xbe, 0xef])
        );
        assert_eq!(
            resolve_configured_signing_key(None, Some("env-secret"), Some("aa")),
            (true, b"env-secret".to_vec())
        );
        assert_eq!(
            resolve_configured_signing_key(None, None, Some("cafebabe")),
            (true, vec![0xca, 0xfe, 0xba, 0xbe])
        );
        // Invalid hex still marks configured=true so caller fails closed instead of allowing unsigned.
        assert_eq!(
            resolve_configured_signing_key(None, None, Some("not-hex")),
            (true, vec![])
        );
    }
}
