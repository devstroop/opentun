pub mod args;
pub mod client_access;
pub mod dial;
#[cfg(test)]
mod tests;

pub use args::Args;
pub use dial::{dial_transport, filter_supported_candidates, is_supported_transport, RaceErr};

use arc_swap::ArcSwap;
use args::build_origin_config_from_args;
use client_access::{prepare_client_access_config, run_client_access_ha};
use dial::{edge_server_name, is_fallback_scheme, parse_target, register_transport};
use opentun_core::config::shared_config;
use opentun_core::shutdown::signal_token;
use opentun_core::TunnelTransport;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

use crate::ingress::IngressTable;
use crate::management::{serve_management_with_shutdown, ManagementConfig};
use crate::supervisor::{ConnTracker, OriginSupervisor, ReloadStatus};
use crate::SharedIngress;

pub async fn run(args: Args) -> anyhow::Result<()> {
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
    opentun_core::tls::install_crypto();
    // metrics
    // Build info is recorded by `install_prometheus` itself when it newly
    // installs a recorder; calling `record_build_info` here as well would
    // double-register the metric on the normal startup path.
    if opentun_core::metrics::install_prometheus().await.is_none() {
        tracing::warn!(
            "Prometheus recorder not installed; /metrics will return fallback until a recorder is available"
        );
    }

    let client_access_mode = args.dev_mode || args.service_token.is_some() || args.url.is_some();

    let shutdown = signal_token();

    let mgmt_ingress: SharedIngress = Arc::new(ArcSwap::from_pointee(IngressTable::default()));
    let mgmt_tracker = ConnTracker::new();
    let mgmt_reload = Arc::new(Mutex::new(ReloadStatus::default()));

    // management server
    let mgmt_addr: SocketAddr = args.management_listen.parse()?;
    if mgmt_addr.ip().is_unspecified() {
        tracing::warn!(%mgmt_addr, "management server bound to all interfaces; consider 127.0.0.1");
    }
    if args.management_token.is_none() && !mgmt_addr.ip().is_loopback() {
        tracing::warn!(
            "no management token configured for non-loopback bind; endpoints will deny requests"
        );
    }
    let mgmt_cfg = ManagementConfig {
        listen: mgmt_addr,
        connector_id: Uuid::new_v4(),
        label: args.management_label.clone(),
        service_ip: args.management_service_ip.clone(),
        enable_diagnostics: args.management_diagnostics,
        admin_token: args.management_token.clone().filter(|t| !t.is_empty()),
        config: None,
        ingress: Some(mgmt_ingress.clone()),
        conn_tracker: Some(mgmt_tracker.clone()),
        reload_status: Some(mgmt_reload.clone()),
    };
    let shutdown_for_mgmt = shutdown.clone();
    let mut mgmt_task =
        tokio::spawn(
            async move { serve_management_with_shutdown(mgmt_cfg, shutdown_for_mgmt).await },
        );

    let effective_edges = args.effective_edges();
    if effective_edges
        .iter()
        .any(|e| e.starts_with("ws://") || e.starts_with("wss://"))
    {
        anyhow::bail!("websocket transport is not supported");
    }
    let primary_edge = effective_edges[0].clone();

    // Fallback transport path (yamux over TCP/TLS) for non-QUIC edge URLs.
    if is_fallback_scheme(&primary_edge) {
        let (_prefer_quic, addr, server_name) = parse_target(&primary_edge)?;
        tracing::info!(%addr, %server_name, "origin starting (fallback)");

        let candidates = opentun_core::transport::transport_order(&primary_edge);
        let filtered_candidates = filter_supported_candidates(&candidates);
        if filtered_candidates.is_empty() {
            anyhow::bail!("no supported transport candidates for {}", primary_edge);
        }
        let transport: Box<dyn TunnelTransport> =
            opentun_core::transport::racing::race_futures(filtered_candidates, |c| {
                let server_name = server_name.clone();
                dial_transport(c, addr, server_name)
            })
            .await
            .map_err(|e: RaceErr| e.into_anyhow())?;

        tracing::info!("connected to edge");
        let (cfg, _) = build_origin_config_from_args(&args);
        let secret = args
            .service_token
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_else(|| cfg.tunnel_secret.as_bytes().to_vec());
        let tid = crate::connection::resolve_tunnel_id(&cfg.tunnel_id, 0);
        register_transport(&*transport, &cfg.account_tag, &secret, tid).await?;
        tracing::info!("registered");

        // Stay connected for the lifetime of the process; do not auto-exit.
        // The origin remains registered with the edge until a shutdown signal.
        // Supervise the management server alongside the shutdown token so an
        // early management failure is surfaced instead of being swallowed.
        let mut mgmt_done = false;
        tokio::select! {
            _ = shutdown.cancelled() => {}
            res = &mut mgmt_task => {
                mgmt_done = true;
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::error!(%e, "management server failed"),
                    Err(e) => tracing::error!(%e, "management task panicked"),
                }
                shutdown.cancel();
            }
        }
        transport.close("shutdown").await;
        shutdown.cancel();
        if !mgmt_done {
            let _ = mgmt_task.await;
        }
        return Ok(());
    }

    if !client_access_mode {
        // Multi-HA / config-managed mode (preserves prior features).
        let (mut cfg, watch_path) = build_origin_config_from_args(&args);
        mgmt_ingress.store(Arc::new(IngressTable::from_config(&cfg)));
        let edge_urls = {
            let urls = cfg.effective_edge_urls();
            if urls.is_empty() {
                effective_edges.clone()
            } else {
                urls
            }
        };
        let primary = edge_urls[0].clone();
        let server_name = edge_server_name(&primary)?;
        match crate::connection::resolve_edge_targets(&edge_urls, cfg.dev_mode).await {
            Ok(resolved) => {
                let min_ha = resolved.len().min(u8::MAX as usize) as u8;
                if cfg.ha_connections < min_ha {
                    cfg.ha_connections = min_ha;
                }
            }
            Err(e) if cfg.dev_mode && crate::connection::is_dev_mode_non_loopback_error(&e) => {
                return Err(e);
            }
            Err(e) => {
                tracing::warn!(error = %e, "initial edge DNS resolution failed; supervisor will retry");
            }
        }

        let store = shared_config(cfg);

        let supervisor = OriginSupervisor {
            config: store,
            config_path: watch_path,
            edge_addr: primary,
            server_name,
            token: shutdown.clone(),
            tracker: mgmt_tracker.clone(),
            ingress: Some(mgmt_ingress.clone()),
            http_upstream: None,
            config_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            reload_status: Some(mgmt_reload.clone()),
            pop_candidates: Vec::new(),
        };
        let mut sup_handle = tokio::spawn(async move { supervisor.run().await });

        tokio::select! {
            res = &mut mgmt_task => {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::error!(%e, "management server failed"),
                    Err(e) => tracing::error!(%e, "management task panicked"),
                }
            }
            res = &mut sup_handle => {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::error!(%e, "supervisor failed"),
                    Err(e) => tracing::error!(%e, "supervisor task panicked"),
                }
            }
        }
        shutdown.cancel();
        let _ = mgmt_task.await;
        let _ = sup_handle.await;
        return Ok(());
    }

    // Client-access bridge mode (multi-edge HA fan-out).
    use rand::RngCore;
    let setup = prepare_client_access_config(&args).await?;
    let tunnel_id = match setup.tunnel_id {
        Some(tid) => tid,
        None => {
            let mut tid = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut tid);
            tid
        }
    };
    if let Some(ref ing) = setup.ingress {
        mgmt_ingress.store(ing.load_full());
    }
    let session_ingress = setup.ingress.as_ref().map(|_| mgmt_ingress.clone());
    let loop_res = run_client_access_ha(
        &setup,
        tunnel_id,
        session_ingress,
        &shutdown,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    shutdown.cancel();
    let _ = mgmt_task.await;
    loop_res
}

pub async fn run_binary(args: Args) -> anyhow::Result<()> {
    run(args).await
}
