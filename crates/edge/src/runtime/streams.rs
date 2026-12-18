use super::registration::{
    register_edge_origin_with_key, send_registration_error, unregister_edge_origin,
    validate_edge_registration,
};
use super::Registry;
use crate::registry::EdgeState;
use dashmap::DashMap;
use opentun_control::admin::{self, ConnectionInfo, Registry as AdminRegistry};
use opentun_core::transport::quic::QuinnBiStream;
use opentun_core::TunnelTransport;
use opentun_proto::{
    self, ClientOpen, ClientOpenAck, Envelope, MessageKind, RegisterConnection,
    RegisterConnectionResponse, SendLocalConfiguration,
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

#[cfg(feature = "acme")]
pub(super) fn build_acme_dns_provider_from_config(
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

pub(super) async fn handle_conn(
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_stream(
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
                location: state.pop_location(),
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
                if let Some(mesh_rt) = state.mesh_runtime() {
                    let guard = opentun_core::mesh::MeshForwardGuard::new(state.mesh_max_hops());
                    let tid = crate::mesh::parse_tunnel_id_hex(&co.target);
                    match mesh_rt
                        .forward_tcp(
                            &state,
                            tid,
                            Some(co.target.clone()),
                            String::new(),
                            0,
                            true,
                            &guard,
                        )
                        .await
                    {
                        Ok(mut peer_stream) => {
                            tracing::info!(target = %co.target, "forwarding L4 stream across mesh");
                            send_ack(&mut send, true, None).await?;
                            let mut client_qs = QuinnBiStream { send, recv };
                            let _stream_guard = opentun_core::metrics::streams_active_guard();
                            let r = tokio::io::copy_bidirectional(&mut client_qs, &mut peer_stream)
                                .await;
                            opentun_core::metrics::stream_duration_seconds(
                                _stream_start.elapsed().as_secs_f64(),
                            );
                            if r.is_err() {
                                opentun_core::metrics::errors_inc("proxy");
                            }
                            return Ok(());
                        }
                        Err(crate::mesh::MeshForwardError::LoopDetected(_)) => {
                            send_ack(&mut send, false, Some("forwarding loop detected")).await?;
                            return Ok(());
                        }
                        Err(_) => {}
                    }
                }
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

pub(super) async fn handle_transport(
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
                    location: state.pop_location(),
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
