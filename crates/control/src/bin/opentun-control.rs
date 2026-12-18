#![allow(deprecated, clippy::while_let_loop)]
use clap::Parser;
use opentun_control::admin::{self as admin, AdminConfig, Registry};
use opentun_control::ControlState;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
struct Args {
    // Admin plane
    #[arg(long, default_value = "127.0.0.1:17840", aliases = ["admin-address", "admin-addr", "admin", "metrics", "admin-listen-address", "admin_listen_address"])]
    admin_listen: String,
    #[arg(long, default_value = "", aliases = ["admin-token", "token", "admin_password", "password"])]
    admin_token: String,
    #[arg(long, aliases = ["edge-address", "edge-endpoint", "public-edge-addr"])]
    edge_addr: Option<String>,
    #[arg(long, aliases = ["admin-advertised-addr", "public-admin-addr"])]
    admin_public_addr: Option<String>,

    // mTLS control-sync listen (edges dial outbound to this)
    #[arg(long, aliases = ["sync-listen", "sync-listen-address", "sync-addr", "sync-address", "sync_listen_address", "mtls-listen", "mtls-listen-address", "control-sync-listen", "control_sync_listen", "mtls-sync-listen", "sync-mtls-listen", "control-sync-listen-address"])]
    sync_listen: Option<String>,
    #[arg(long, aliases = ["sync-cert", "sync-cert-path", "mtls-cert", "mtls-cert-path", "tls-cert", "cert", "certificate"])]
    sync_cert: Option<String>,
    #[arg(long, aliases = ["sync-key", "sync-key-path", "mtls-key", "mtls-key-path", "tls-key", "key", "private-key"])]
    sync_key: Option<String>,
    #[arg(long, aliases = ["sync-ca", "sync-ca-path", "mtls-ca", "mtls-ca-path", "ca", "ca-cert", "ca-cert-path", "ca-bundle"])]
    sync_ca: Option<String>,
    #[arg(long, aliases = ["control-sync-signing-key", "sync-signing-key", "signing-key", "sync-signing-key-hex"])]
    sync_signing_key: Option<String>,

    // Audit store
    #[arg(long, aliases = ["audit-store", "audit-store-path", "audit-log", "audit-log-path", "audit_path", "audit-path", "audit_store", "audit_log_path"])]
    audit_store_path: Option<String>,
    // Persisted control state (tunnels, mappings, edges)
    #[arg(long, aliases = ["state-file", "state_path", "data-file"])]
    state_path: Option<PathBuf>,
    #[arg(long, default_value_t = false, aliases = ["auto-detect-edge"])]
    auto_detect_edges: bool,

    // Optional in-process Kubernetes controller
    #[arg(long, aliases = ["k8s", "enable-k8s", "kubernetes", "run-k8s", "k8s-enabled", "k8s-controller", "enable-k8s-controller", "k8s-controller-enabled", "run-k8s-controller", "kubernetes-controller"])]
    k8s: bool,
    #[arg(long, aliases = ["kubeconfig", "kube-config", "kube-config-path"])]
    kubeconfig: Option<PathBuf>,
    #[arg(long, aliases = ["namespace", "k8s-namespace", "ns"])]
    namespace: Option<String>,
    #[arg(long, default_value = "30", aliases = ["poll-seconds", "poll-interval", "sync-interval"])]
    poll_seconds: u64,
    #[arg(long, aliases = ["ingress-class", "ingress_class"])]
    ingress_class: Option<String>,
    #[arg(long, default_value = "opentun.io/tunnel-id", aliases = ["annotation", "tunnel-id-annotation"])]
    annotation: String,
    #[arg(long, aliases = ["edge-admin-url", "edge-url", "edge-admin-endpoint", "admin-url", "control-admin-url"])]
    edge_admin_url: Option<String>,
    #[arg(long, aliases = ["edge-admin-token", "edge-token", "admin-token-edge", "edge-admin-password"])]
    edge_admin_token: Option<String>,

    // Control-plane DNS record reconciliation
    #[arg(long, aliases = ["dns-provider-type"])]
    dns_provider: Option<String>,
    #[arg(long, aliases = ["dns-target"])]
    dns_edge_target: Option<String>,
    #[arg(long, default_value = "auto")]
    dns_record_type: String,
    #[arg(long, default_value_t = 120)]
    dns_ttl: u32,
    #[arg(long, aliases = ["cloudflare-api-token"])]
    dns_cloudflare_api_token: Option<String>,
    #[arg(long, aliases = ["cloudflare-zone-id"])]
    dns_cloudflare_zone_id: Option<String>,
    #[arg(long, aliases = ["dns-webhook"])]
    dns_webhook_url: Option<String>,
    #[arg(long)]
    dns_webhook_method: Option<String>,
    #[arg(long, aliases = ["dns-exec-hook"])]
    dns_hook_command: Option<String>,
    #[arg(long, aliases = ["dns-zone"])]
    dns_zone_suffix: Option<String>,

    // Centralized ACME DNS-01 provisioning (distributes certs via EdgeSnapshot.certs)
    #[arg(long, default_value_t = false)]
    acme_enabled: bool,
    #[arg(long)]
    acme_email: Option<String>,
    #[arg(long)]
    acme_directory_url: Option<String>,
    #[arg(long = "acme-domain", alias = "acme-domains")]
    acme_domain: Vec<String>,
    #[arg(long, default_value_t = false)]
    acme_accept_tos: bool,
    #[arg(long)]
    acme_cert_dir: Option<String>,
    #[arg(long)]
    acme_account_key_path: Option<String>,
    #[arg(long)]
    acme_renew_before_days: Option<u64>,

    // Observability
    #[arg(long, default_value = "", aliases = ["log-format"])]
    log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    log_json: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let json_logs = args.log_json || args.log_format.eq_ignore_ascii_case("json");
    opentun_core::tracing_init::init_with_otlp(json_logs, None, None, None);
    opentun_core::tls::install_crypto();

    // metrics
    let _ = opentun_core::metrics::install_prometheus().await;

    let admin_addr: SocketAddr = args.admin_listen.parse()?;

    let registry = Registry::new();
    let edge_state = Arc::new(ControlState::new());

    let audit_log = if let Some(path) = &args.audit_store_path {
        if !path.trim().is_empty() {
            Arc::new(opentun_core::audit::AuditLog::from_path(path.trim()))
        } else {
            Arc::new(opentun_core::audit::AuditLog::default())
        }
    } else {
        Arc::new(opentun_core::audit::AuditLog::default())
    };

    // Derive the advertised edge address from --edge-admin-url when --edge-addr
    // is not provided, so assigned public endpoints are not stuck on loopback.
    let derived_edge_addr = args.edge_addr.clone().or_else(|| {
        args.edge_admin_url.as_ref().map(|url| {
            let host = opentun_core::extract_edge_host(url);
            if host.trim().is_empty() {
                "127.0.0.1:7844".to_string()
            } else {
                format!("{}:7844", host)
            }
        })
    });

    let admin_cfg = AdminConfig {
        listen: admin_addr,
        admin_token: if args.admin_token.is_empty() {
            None
        } else {
            Some(args.admin_token.clone())
        },
        edge_addr: derived_edge_addr.clone(),
        admin_public_addr: args.admin_public_addr.clone(),
    };

    let edges = admin::EdgeDirectory::new();
    edges.set_state_path(args.state_path.clone());
    if let Some(path) = &args.state_path {
        if let Err(e) = admin::load_persisted_state(path, &registry, Some(&edge_state), &edges) {
            tracing::warn!(%e, path = %path.display(), "failed to load persisted control state");
        }
    }

    // Optional control-plane DNS record manager & centralized ACME provisioner.
    #[cfg(feature = "acme")]
    let dns_provider = non_empty_opt(args.dns_provider.clone());
    #[cfg(feature = "acme")]
    let dns_edge_target = non_empty_opt(args.dns_edge_target.clone());
    #[cfg(feature = "acme")]
    let dns_cloudflare_api_token = non_empty_opt(args.dns_cloudflare_api_token.clone())
        .or_else(|| non_empty_opt(std::env::var("OPENTUN_DNS_CLOUDFLARE_API_TOKEN").ok()));
    #[cfg(feature = "acme")]
    let dns_cloudflare_zone_id = non_empty_opt(args.dns_cloudflare_zone_id.clone())
        .or_else(|| non_empty_opt(std::env::var("OPENTUN_DNS_CLOUDFLARE_ZONE_ID").ok()));
    #[cfg(feature = "acme")]
    let dns_webhook_url = non_empty_opt(args.dns_webhook_url.clone());
    #[cfg(feature = "acme")]
    let dns_webhook_method = non_empty_opt(args.dns_webhook_method.clone());
    #[cfg(feature = "acme")]
    let dns_hook_command = non_empty_opt(args.dns_hook_command.clone());
    #[cfg(feature = "acme")]
    let dns_zone_suffix = non_empty_opt(args.dns_zone_suffix.clone());
    #[cfg(feature = "acme")]
    let mut control_dns_provider: Option<Arc<dyn opentun_core::acme::DnsProvider>> = None;
    #[cfg(feature = "acme")]
    {
        let dns_cfg = opentun_control::dns_acme::ControlDnsConfig {
            provider: dns_provider.clone(),
            edge_target: dns_edge_target
                .or_else(|| derived_edge_addr.clone())
                .unwrap_or_default(),
            record_type: opentun_control::dns_acme::ControlDnsRecordType::parse(
                &args.dns_record_type,
            ),
            ttl: args.dns_ttl,
            cloudflare_api_token: dns_cloudflare_api_token.clone(),
            cloudflare_zone_id: dns_cloudflare_zone_id.clone(),
            webhook_url: dns_webhook_url.clone(),
            webhook_method: dns_webhook_method.clone(),
            hook_command: dns_hook_command.clone(),
            managed_zone_suffix: dns_zone_suffix,
        };
        let has_dns_cfg = dns_cfg.provider.is_some()
            || dns_cfg.cloudflare_api_token.is_some()
            || dns_cfg.webhook_url.is_some()
            || dns_cfg.hook_command.is_some();
        if has_dns_cfg {
            if let Some(mgr) = opentun_control::dns_acme::ControlDnsManager::from_config(&dns_cfg) {
                control_dns_provider = Some(mgr.provider());
                tracing::info!(
                    target = %mgr.edge_target(),
                    record_type = %mgr.resolved_record_type(),
                    "control-plane DNS record reconciliation enabled"
                );
                edge_state.set_dns_manager(Arc::new(mgr));
            }
        }
    }

    let admin_state = Arc::new(admin::AdminState {
        admin_token: admin_cfg.admin_token.clone().filter(|t| !t.is_empty()),
        registry: registry.clone(),
        metrics_handle: opentun_core::metrics::get_prometheus(),
        loopback: admin_addr.ip().is_loopback(),
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: audit_log.clone(),
        edge_state: Some(edge_state.clone()),
        edge_addr: derived_edge_addr.clone(),
        listen_addr: Some(admin::resolve_advertised_admin_addr(
            admin_cfg.admin_public_addr.as_deref(),
            admin_addr,
        )),
        edges: edges.clone(),
    });

    let router = admin::build_admin_router(admin_state.clone());

    let shutdown = opentun_core::shutdown::signal_token();

    // Optional centralized ACME DNS-01 loop distributing certs via EdgeSnapshot.certs.
    #[cfg(feature = "acme")]
    if args.acme_enabled {
        let acme_cfg = opentun_core::config::AcmeConfig {
            enabled: true,
            email: args.acme_email.clone(),
            domains: args.acme_domain.clone(),
            challenge: "dns-01".to_string(),
            directory_url: args.acme_directory_url.clone(),
            cert_dir: args.acme_cert_dir.clone(),
            renew_before_days: args.acme_renew_before_days,
            account_key_path: args.acme_account_key_path.clone(),
            accept_tos: args.acme_accept_tos,
            dns_provider_type: dns_provider,
            cloudflare_api_token: dns_cloudflare_api_token,
            cloudflare_zone_id: dns_cloudflare_zone_id,
            webhook_url: dns_webhook_url,
            webhook_method: dns_webhook_method,
            hook_command: dns_hook_command,
            dns_ttl: Some(args.dns_ttl),
            ..Default::default()
        };
        let provisioner = opentun_control::dns_acme::build_control_acme_provisioner(
            &acme_cfg,
            control_dns_provider.clone(),
            edge_state.cert_store.clone(),
            edges.sync_notify.clone(),
        );
        let acme_shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = acme_shutdown.cancelled() => {}
                _ = provisioner.run() => {}
            }
        });
        tracing::info!(domains = ?args.acme_domain, "centralized control-plane ACME enabled");
    }

    // Outbound edge poll + snapshot push loop
    let outbound_signing_key =
        normalize_signing_key(args.sync_signing_key.clone().unwrap_or_default());
    let outbound_edges = edges.clone();
    let outbound_registry = registry.clone();
    let outbound_edge_state = edge_state.clone();
    let outbound_shutdown = shutdown.clone();
    let auto_detect = args.auto_detect_edges;
    let _outbound_edge_task = tokio::spawn(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(16));
        let prev_errors: Arc<tokio::sync::Mutex<std::collections::HashMap<String, String>>> =
            Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = outbound_shutdown.cancelled() => break,
                _ = ticker.tick() => {}
                _ = outbound_edges.sync_notify.notified() => {}
            }
            let list = outbound_edges.list();
            {
                let active_ids: std::collections::HashSet<&str> =
                    list.iter().map(|e| e.record.id.as_str()).collect();
                prev_errors
                    .lock()
                    .await
                    .retain(|id, _| active_ids.contains(id.as_str()));
            }
            if list.is_empty() {
                continue;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let version = outbound_edges.next_snapshot_version();
            let snap = Arc::new(build_control_snapshot(
                version,
                now,
                &outbound_registry,
                &outbound_edge_state,
                &outbound_signing_key,
            ));
            let mut join_set = tokio::task::JoinSet::new();
            for entry in list {
                let snap = snap.clone();
                let outbound_edges = outbound_edges.clone();
                let sem = semaphore.clone();
                let prev_errors = prev_errors.clone();
                join_set.spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return;
                    };
                    let runtime = admin::poll_and_sync_edge(&entry, Some(&snap)).await;
                    {
                        let mut errs = prev_errors.lock().await;
                        if let Some(err) = runtime.last_error.as_deref() {
                            let changed =
                                errs.get(&entry.record.id).map(String::as_str) != Some(err);
                            if changed {
                                errs.insert(entry.record.id.clone(), err.to_string());
                                tracing::warn!(
                                    edge_id = %entry.record.id,
                                    pop_id = %entry.record.pop_id,
                                    error = %err,
                                    "outbound edge poll/sync failed"
                                );
                            }
                        } else if errs.remove(&entry.record.id).is_some() {
                            tracing::info!(
                                edge_id = %entry.record.id,
                                pop_id = %entry.record.pop_id,
                                "outbound edge poll/sync recovered"
                            );
                        }
                    }
                    if auto_detect && !runtime.peers.is_empty() {
                        outbound_edges.register_detected_peers(&runtime.peers);
                    }
                    outbound_edges.update_runtime(&entry.record.id, runtime);
                });
            }
            while let Some(res) = join_set.join_next().await {
                if let Err(e) = res {
                    tracing::warn!(%e, "outbound edge poll task failed");
                }
            }
        }
    });

    // Admin server task
    let listener = TcpListener::bind(admin_addr).await?;
    tracing::info!(addr = %admin_addr, "control admin server listening");
    let shutdown_admin = shutdown.clone();
    let admin_task = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { shutdown_admin.cancelled().await })
        .await
        .map_err(|e| anyhow::anyhow!(e))
    });

    // Sync listen (mTLS) task
    let mut sync_task = None;
    if let Some(addr) = &args.sync_listen {
        if !addr.trim().is_empty() {
            let sync_addr: SocketAddr = addr.trim().parse()?;
            let read_pem = |s: String| -> String {
                if s.contains("-----BEGIN") {
                    s
                } else {
                    std::fs::read_to_string(&s).unwrap_or(s)
                }
            };
            let ca = read_pem(args.sync_ca.clone().unwrap_or_default());
            let cert = read_pem(args.sync_cert.clone().unwrap_or_default());
            let key = read_pem(args.sync_key.clone().unwrap_or_default());
            let signing_key =
                normalize_signing_key(args.sync_signing_key.clone().unwrap_or_default());
            let shutdown_sync = shutdown.clone();
            let sync_registry = registry.clone();
            let sync_edge_state = edge_state.clone();
            let handle = tokio::spawn(async move {
                run_sync_listener(
                    sync_addr,
                    &ca,
                    &cert,
                    &key,
                    signing_key,
                    sync_registry,
                    sync_edge_state,
                    shutdown_sync,
                )
                .await
            });
            sync_task = Some(handle);
        }
    }

    // Optional K8s controller
    let mut k8s_task = None;
    let run_k8s = args.k8s
        || args.kubeconfig.is_some()
        || args.namespace.is_some()
        || args.edge_admin_url.is_some();
    if run_k8s {
        let config = opentun_control::k8s::K8sConfig {
            kubeconfig: args.kubeconfig.clone(),
            namespace: args.namespace.clone(),
            poll_interval: std::time::Duration::from_secs(args.poll_seconds.max(1)),
            annotation: args.annotation.clone(),
            ingress_class: args.ingress_class.clone(),
            edge_admin_url: args.edge_admin_url.clone(),
            edge_admin_token: args.edge_admin_token.clone(),
            ..Default::default()
        };
        let controller = opentun_control::k8s::K8sController::new(config, edge_state.clone());
        let shutdown_k8s = shutdown.clone();
        let handle = tokio::spawn(async move {
            tokio::select! {
                _ = shutdown_k8s.cancelled() => Ok(()),
                res = controller.run() => res,
            }
        });
        k8s_task = Some(handle);
    }

    // Wait for shutdown
    let mut admin_task = Some(admin_task);
    let mut sync_task = sync_task;
    let mut k8s_task = k8s_task;
    let mut fatal_error: Option<anyhow::Error> = None;
    tokio::select! {
        res = async {
            if let Some(t) = admin_task.as_mut() { t.await } else { Ok(Ok(())) }
        }, if admin_task.is_some() => {
            admin_task = None;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(%e, "admin server failed");
                    fatal_error = fatal_error.or(Some(e));
                }
                Err(e) => {
                    tracing::error!(%e, "admin task panicked");
                    fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
                }
            }
        }
        r = async {
            if let Some(t) = sync_task.as_mut() { t.await } else { std::future::pending::<()>().await; Ok(Ok(())) }
        }, if sync_task.is_some() => {
            sync_task = None;
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(%e, "sync listener failed");
                    fatal_error = fatal_error.or(Some(e));
                }
                Err(e) => {
                    tracing::error!(%e, "sync task panicked");
                    fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
                }
            }
        }
        r = async {
            if let Some(t) = k8s_task.as_mut() { t.await } else { std::future::pending::<()>().await; Ok(Ok(())) }
        }, if k8s_task.is_some() => {
            k8s_task = None;
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(%e, "k8s controller failed");
                    fatal_error = fatal_error.or(Some(e));
                }
                Err(e) => {
                    tracing::error!(%e, "k8s task panicked");
                    fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
                }
            }
        }
        _ = shutdown.cancelled() => {}
    }

    shutdown.cancel();
    if let Some(h) = admin_task {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!(%e, "admin server failed");
                fatal_error = fatal_error.or(Some(e));
            }
            Err(e) => {
                tracing::error!(%e, "admin task panicked");
                fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
            }
        }
    }
    if let Some(h) = sync_task {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!(%e, "sync listener failed");
                fatal_error = fatal_error.or(Some(e));
            }
            Err(e) => {
                tracing::error!(%e, "sync task panicked");
                fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
            }
        }
    }
    if let Some(h) = k8s_task {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!(%e, "k8s controller failed");
                fatal_error = fatal_error.or(Some(e));
            }
            Err(e) => {
                tracing::error!(%e, "k8s task panicked");
                fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
            }
        }
    }
    if let Some(e) = fatal_error {
        return Err(e);
    }
    Ok(())
}

fn build_control_snapshot(
    version: u64,
    now: u64,
    registry: &Registry,
    edge_state: &ControlState,
    signing_key: &[u8],
) -> opentun_proto::EdgeSnapshot {
    let provisioned_bytes = serde_json::to_vec(&registry.provisioned_tunnels()).unwrap_or_default();
    let mut routes: Vec<opentun_proto::RouteMapping> = edge_state
        .hostname_to_tunnel
        .iter()
        .map(|entry| opentun_proto::RouteMapping {
            host: entry.key().clone(),
            hostname: entry.key().clone(),
            tunnel_id: *entry.value(),
            target: String::new(),
        })
        .collect();
    routes.sort_by(|a, b| a.host.cmp(&b.host));
    let certs = edge_state.cert_store.to_cert_bundle();
    let mut snap = opentun_proto::EdgeSnapshot {
        version,
        snapshot_version: version,
        issued_at: now,
        timestamp: now,
        routes,
        certs: certs.clone(),
        cert_bundle: certs,
        compiled_policy: opentun_proto::CompiledPolicy {
            data: provisioned_bytes,
            ..Default::default()
        },
        ..Default::default()
    };
    if !signing_key.is_empty() {
        let _ = opentun_core::sign_in_place(&mut snap, signing_key);
    }
    snap
}

#[allow(clippy::too_many_arguments)]
async fn run_sync_listener(
    addr: SocketAddr,
    ca: &str,
    cert: &str,
    key: &str,
    signing_key: Vec<u8>,
    registry: Registry,
    edge_state: Arc<ControlState>,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    use tokio_rustls::TlsAcceptor;
    if ca.trim().is_empty() || cert.trim().is_empty() || key.trim().is_empty() {
        anyhow::bail!("sync listen requires --sync-ca/--sync-cert/--sync-key");
    }
    let tls_cfg = opentun_core::tls::control_sync_mtls_server_config(ca, cert, key)?;
    let acceptor = TlsAcceptor::from(tls_cfg);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "control sync (mTLS) listener listening");
    let mut conn_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let acceptor = acceptor.clone();
                        let shutdown_conn = shutdown.clone();
                        let signing_key = signing_key.clone();
                        let registry = registry.clone();
                        let edge_state = edge_state.clone();
                        conn_tasks.spawn(async move {
                            let accepted = tokio::select! {
                                _ = shutdown_conn.cancelled() => {
                                    tracing::debug!(%peer, "sync connection shutting down during handshake");
                                    return;
                                }
                                res = acceptor.accept(stream) => res,
                            };
                            match accepted {
                                Ok(mut tls) => {
                                    tracing::info!(%peer, "control sync client connected");
                                    // Push signed/unsigned EdgeSnapshot frames periodically.
                                    use tokio::io::AsyncWriteExt;
                                    let mut version: u64 = 1;
                                    loop {
                                        if shutdown_conn.is_cancelled() {
                                            break;
                                        }
                                        let now = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .map(|d| d.as_secs())
                                            .unwrap_or(0);
                                        let snap = build_control_snapshot(
                                            version,
                                            now,
                                            &registry,
                                            &edge_state,
                                            &signing_key,
                                        );
                                        let bytes = match opentun_proto::encode(&snap) {
                                            Ok(b) => b,
                                            Err(e) => {
                                                tracing::warn!(%e, "encode snapshot failed");
                                                break;
                                            }
                                        };
                                        if tls.write_all(&(bytes.len() as u32).to_be_bytes()).await.is_err() {
                                            break;
                                        }
                                        if tls.write_all(&bytes).await.is_err() {
                                            break;
                                        }
                                        if tls.flush().await.is_err() {
                                            break;
                                        }
                                        tracing::debug!(version, "pushed control snapshot");
                                        version = version.saturating_add(1);
                                        tokio::select! {
                                            _ = shutdown_conn.cancelled() => break,
                                            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                                        }
                                    }
                                }
                                Err(e) => tracing::warn!(%peer, %e, "sync tls accept failed"),
                            }
                        });
                        // Reap completed connection tasks so handles do not accumulate.
                        while let Some(res) = conn_tasks.try_join_next() {
                            if let Err(e) = res {
                                tracing::warn!(%e, "sync connection task failed");
                            }
                        }
                    }
                    Err(e) => tracing::warn!(%e, "sync accept error"),
                }
            }
        }
    }
    // Cancel and await in-flight connection tasks so they do not outlive shutdown.
    conn_tasks.shutdown().await;
    Ok(())
}

#[cfg(feature = "acme")]
fn non_empty_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn normalize_signing_key(input: String) -> Vec<u8> {
    let trimmed = input.trim().to_string();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let source = if trimmed.contains("-----BEGIN") {
        trimmed.clone()
    } else {
        std::fs::read_to_string(&trimmed)
            .map(|s| s.trim().to_string())
            .unwrap_or(trimmed.clone())
    };
    if !source.is_empty() && source.len() % 2 == 0 && source.chars().all(|c| c.is_ascii_hexdigit())
    {
        let mut out = Vec::with_capacity(source.len() / 2);
        for i in (0..source.len()).step_by(2) {
            match u8::from_str_radix(&source[i..i + 2], 16) {
                Ok(b) => out.push(b),
                Err(_) => return source.as_bytes().to_vec(),
            }
        }
        return out;
    }
    source.as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_control_snapshot_embeds_provisioned_tunnels_routes_and_signs() {
        let reg = Registry::new();
        let es = ControlState::new();
        let tid = [0x12u8; 16];
        reg.register_provisioned_tunnel(tid, "ctrl-tun".into(), "acme".into(), "ot_orig_test");
        es.hostname_to_tunnel
            .insert("app.acme.internal".into(), tid);
        let unsigned = build_control_snapshot(7, 1_700_000_000, &reg, &es, &[]);
        assert_eq!(unsigned.version, 7);
        assert!(unsigned.signature.is_empty());
        assert_eq!(unsigned.routes.len(), 1);
        assert_eq!(unsigned.routes[0].host, "app.acme.internal");
        assert_eq!(unsigned.routes[0].tunnel_id, tid);
        let decoded: Vec<admin::ProvisionedTunnel> =
            serde_json::from_slice(&unsigned.compiled_policy.data).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].tunnel_id, admin::hex_encode(&tid));

        let signed = build_control_snapshot(8, 1_700_000_001, &reg, &es, b"signing-key");
        assert!(!signed.signature.is_empty());
    }

    #[test]
    fn normalize_signing_key_handles_empty_hex_raw_and_file() {
        assert!(normalize_signing_key("   ".into()).is_empty());
        assert_eq!(
            normalize_signing_key("deadbeef".into()),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(normalize_signing_key("secret-key".into()), b"secret-key");

        let key_file =
            std::env::temp_dir().join(format!("opentun-signing-key-{}.key", std::process::id()));
        std::fs::write(&key_file, "  cafebabe \n").unwrap();
        assert_eq!(
            normalize_signing_key(key_file.to_str().unwrap().to_string()),
            vec![0xca, 0xfe, 0xba, 0xbe]
        );
        let _ = std::fs::remove_file(&key_file);
    }

    #[test]
    fn build_control_snapshot_embeds_cert_bundle_from_cert_store() {
        let reg = Registry::new();
        let es = ControlState::new();
        es.cert_store
            .set_cert(vec!["*.opentun.local".into()], "CERT_PEM_A", "KEY_PEM_A");
        es.cert_store
            .set_cert(vec!["api.opentun.local".into()], "CERT_PEM_B", "KEY_PEM_B");

        let snap = build_control_snapshot(9, 1_700_000_002, &reg, &es, b"signing-key");
        assert!(!snap.signature.is_empty());
        assert_eq!(snap.certs.certs.len(), 2);
        assert_eq!(snap.cert_bundle.certs.len(), 2);
        // Wildcard cert (*.opentun.local) is deterministically selected as primary.
        assert_eq!(snap.certs.cert, b"CERT_PEM_A");
        assert_eq!(snap.certs.key, b"KEY_PEM_A");
    }
}
