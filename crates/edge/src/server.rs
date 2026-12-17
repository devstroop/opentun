use crate::registry::{ActiveConn, EdgeRegistry};
use opentun_proto::{
    self, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse,
    SendLocalConfiguration, UnregisterConnection, UpdateConfiguration, UpdateConfigurationResponse,
};
use std::net::SocketAddr;
use std::sync::Arc;

pub struct EdgeServer {
    pub listen: SocketAddr,
    pub registry: Arc<EdgeRegistry>,
}

impl EdgeServer {
    pub fn new(listen: SocketAddr) -> Self {
        Self {
            listen,
            registry: Arc::new(EdgeRegistry::new()),
        }
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        #[cfg(not(feature = "dev-tls"))]
        {
            Err(anyhow::anyhow!(
                "dev-tls feature is required for EdgeServer::run without configured certificates"
            ))
        }
        #[cfg(feature = "dev-tls")]
        {
            let server_config = opentun_core::tls::dev_server_config();
            let quic_server_config =
                quinn::crypto::rustls::QuicServerConfig::try_from(server_config.as_ref().clone())?;
            let server_config =
                quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
            let endpoint = quinn::Endpoint::server(server_config, self.listen)?;
            tracing::info!(%self.listen, "edge listening (QUIC)");
            let state = std::sync::Arc::new({
                let cfg = std::env::var("OPENTUN_EDGE_CONFIG")
                    .or_else(|_| std::env::var("OPENTUN_CONFIG"))
                    .ok()
                    .and_then(|p| {
                        opentun_core::config::load_toml::<opentun_core::config::EdgeConfig>(
                            std::path::Path::new(&p),
                        )
                        .ok()
                    });
                match cfg {
                    Some(c) => crate::registry::EdgeState::from_config(&c),
                    None => crate::registry::EdgeState::new(),
                }
            });
            while let Some(conn) = endpoint.accept().await {
                let conn = match conn.await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(%e);
                        continue;
                    }
                };
                let registry = self.registry.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    handle_origin_conn(conn, registry, state).await;
                });
            }
            Ok(())
        }
    }
}

async fn read_frame(recv: &mut quinn::RecvStream) -> anyhow::Result<Envelope> {
    crate::wire::read_frame_envelope(recv).await
}

async fn write_frame(send: &mut quinn::SendStream, env: &Envelope) -> anyhow::Result<()> {
    crate::wire::write_frame_envelope(send, env).await
}

async fn handle_origin_conn(
    conn: quinn::Connection,
    registry: Arc<EdgeRegistry>,
    state: Arc<EdgeState>,
) {
    let (mut send, mut recv) = match conn.accept_bi().await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(%e, "accept_bi");
            return;
        }
    };
    let env: Envelope = match read_frame(&mut recv).await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(%e, "read reg");
            return;
        }
    };
    if env.kind != MessageKind::RegisterConnection {
        tracing::warn!("unexpected first message");
        return;
    }
    let reg: RegisterConnection = match opentun_proto::decode(&env.payload) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(%e, "decode reg");
            return;
        }
    };
    if registry.is_cordoned() {
        tracing::warn!("origin registration rejected: edge cordoned");
        return;
    }
    let uuid = reg.tunnel_id;
    if registry.is_tunnel_draining(uuid) {
        tracing::warn!("origin registration rejected: tunnel draining");
        return;
    }
    if env.version < opentun_proto::PROTOCOL_VERSION {
        tracing::warn!(
            version = env.version,
            "origin protocol version below edge minimum"
        );
        return;
    }
    if opentun_proto::PROTOCOL_VERSION < reg.min_protocol_version {
        tracing::warn!(
            min = reg.min_protocol_version,
            "origin requires newer protocol than edge supports"
        );
        return;
    }
    if opentun_proto::validation::Validate::validate(&reg).is_err() {
        tracing::warn!("origin registration rejected: invalid registration");
        return;
    }
    // preserve the full derived tunnel id; do not overwrite bytes with conn_index
    let conn_key = state.next_tunnel_conn_key();
    let active = ActiveConn::new(uuid, reg.conn_index).with_connection(conn.clone());
    registry.register(active);
    state.register_tunnel_conn(reg.tunnel_id, conn_key);
    tracing::info!(conn_index = reg.conn_index, "registered origin");

    // All origins registered with this edge are remotely managed by it.
    let assigned_port = crate::eyeball::allocate_and_bind_public_port(
        &state,
        reg.tunnel_id,
        &reg.auth.account_tag,
        conn_key,
    );
    let resp = RegisterConnectionResponse {
        conn_uuid: uuid,
        location: "local".into(),
        remotely_managed: true,
        sync_config: true,
        capabilities: opentun_proto::negotiate_capabilities(
            reg.capabilities,
            opentun_proto::EDGE_CAPABILITIES,
        ),
        min_protocol_version: opentun_proto::PROTOCOL_VERSION,
        assigned_port,
    };
    if let Ok(bytes) = opentun_proto::encode(&resp) {
        let resp_env = Envelope::new(MessageKind::RegisterConnectionResponse, bytes);
        let _ = write_frame(&mut send, &resp_env).await;
    }

    // keep handling streams until connection closes
    let tunnel_id_for_release = reg.tunnel_id;
    loop {
        match conn.accept_bi().await {
            Ok((mut s, mut r)) => {
                let registry = registry.clone();
                tokio::spawn(async move {
                    let env = match read_frame(&mut r).await {
                        Ok(e) => e,
                        Err(_) => {
                            let _ = s.finish();
                            return;
                        }
                    };
                    match env.kind {
                        MessageKind::UnregisterConnection => {
                            let uuid = if let Ok(u) =
                                opentun_proto::decode::<UnregisterConnection>(&env.payload)
                            {
                                u.conn_uuid
                            } else {
                                uuid
                            };
                            registry.unregister_connection(uuid, "remote");
                            registry.remove_drained();
                            let _ = s.finish();
                        }
                        MessageKind::Heartbeat => {
                            let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                            let _ = write_frame(&mut s, &ack).await;
                        }
                        MessageKind::HeartbeatAck => {
                            let _ = s.finish();
                        }
                        MessageKind::SendLocalConfiguration => {
                            // EdgeRegistry no longer retains local configuration; the
                            // keyed admin registry is the source of truth. This simple
                            // server path has no tunnel id in scope, so it does not
                            // store config.
                            let _ = opentun_proto::decode::<SendLocalConfiguration>(&env.payload);
                            let _ = s.finish();
                        }
                        _ => {
                            let _ = s.finish();
                        }
                    }
                });
            }
            Err(_) => break,
        }
    }

    registry.mark_draining(uuid);
    registry.remove_drained();
    state.release_tunnel_conn_if_unreferenced(tunnel_id_for_release, conn_key);
}

// push config helper
pub async fn push_config(
    conn: &quinn::Connection,
    cfg: &UpdateConfiguration,
) -> anyhow::Result<UpdateConfigurationResponse> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let env = Envelope::new(
        MessageKind::UpdateConfiguration,
        opentun_proto::encode(cfg)?,
    );
    write_frame(&mut send, &env).await?;
    // read response
    let resp_env = read_frame_quinn_recv(&mut recv).await?;
    if resp_env.kind == MessageKind::UpdateConfigurationResponse {
        let r: UpdateConfigurationResponse = opentun_proto::decode(&resp_env.payload)?;
        Ok(r)
    } else {
        Ok(UpdateConfigurationResponse {
            latest_applied_version: 0,
            err: Some("unexpected".into()),
        })
    }
}

async fn read_frame_quinn_recv(recv: &mut quinn::RecvStream) -> anyhow::Result<Envelope> {
    read_frame(recv).await
}

// --- http-proxy edge (EdgeConfig / run_edge / eyeball) ---

use crate::registry::{transport_from_conn, EdgeState};
use futures::{SinkExt, StreamExt};
use opentun_proto::framing::FrameCodec;
use quinn::crypto::rustls::QuicServerConfig;
use tokio_util::codec::Framed;

#[derive(Clone)]
pub struct EdgeConfig {
    pub quic_listen: SocketAddr,
    pub eyeball_listen: SocketAddr,
    /// Explicit Zero Trust access token (will be hashed). Takes precedence over
    /// `access_token_hash` when both are set.
    pub access_token: Option<String>,
    /// Pre-hashed Zero Trust access token (Argon2id PHC or legacy hex).
    pub access_token_hash: Option<String>,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            quic_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            eyeball_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            access_token: None,
            access_token_hash: None,
        }
    }
}

fn resolve_edge_secrets(config: &EdgeConfig, state: &Arc<EdgeState>) -> anyhow::Result<()> {
    if let Ok(secret) = std::env::var("OPENTUN_TUNNEL_SECRET") {
        if let Ok(mut guard) = state.tunnel_secret_hash_str.lock() {
            match opentun_core::auth::hash_secret_argon2(secret.as_bytes()) {
                Ok(h) => *guard = Some(h),
                Err(e) => tracing::error!(%e, "failed to hash tunnel secret"),
            }
        }
    }
    let explicit_config = config.access_token.is_some() || config.access_token_hash.is_some();
    let mut access_hash: Option<String> = None;
    if let Some(token) = &config.access_token {
        match opentun_core::auth::hash_secret_argon2(token.as_bytes()) {
            Ok(h) => access_hash = Some(h),
            Err(e) => {
                tracing::error!(%e, "failed to hash access token");
                return Err(anyhow::anyhow!(
                    "failed to hash configured access token: {e}"
                ));
            }
        }
    } else if let Some(hash) = &config.access_token_hash {
        access_hash = Some(hash.clone());
    }
    if access_hash.is_none() && !explicit_config {
        if let Ok(hash) = std::env::var("OPENTUN_ACCESS_TOKEN_HASH") {
            access_hash = Some(hash);
        } else if let Ok(secret) = std::env::var("OPENTUN_ACCESS_TOKEN") {
            match opentun_core::auth::hash_secret_argon2(secret.as_bytes()) {
                Ok(h) => access_hash = Some(h),
                Err(e) => {
                    tracing::error!(%e, "failed to hash access token");
                    return Err(anyhow::anyhow!("failed to hash OPENTUN_ACCESS_TOKEN: {e}"));
                }
            }
        }
    }
    if let Some(h) = access_hash {
        match state.access_token_hash_str.lock() {
            Ok(mut guard) => *guard = Some(h),
            Err(_) => {
                tracing::error!("access_token state mutex poisoned; refusing to start");
                return Err(anyhow::anyhow!(
                    "access_token state mutex poisoned; cannot install access token"
                ));
            }
        }
    }
    Ok(())
}

async fn bind_edge_listeners_with_tls(
    config: EdgeConfig,
    state: Arc<EdgeState>,
    tls_config: Arc<rustls::ServerConfig>,
) -> anyhow::Result<(
    SocketAddr,
    SocketAddr,
    tokio::task::JoinHandle<anyhow::Result<()>>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
)> {
    let quic_server_config = QuicServerConfig::try_from(tls_config.as_ref().clone())
        .map_err(|e| anyhow::anyhow!("build quic server config: {e}"))?;
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_server_config));
    let quic_endpoint = quinn::Endpoint::server(server_config, config.quic_listen)
        .map_err(|e| anyhow::anyhow!("bind quic endpoint: {e}"))?;
    let quic_addr = quic_endpoint
        .local_addr()
        .map_err(|e| anyhow::anyhow!("quic local addr: {e}"))?;

    let eyeball_listener = tokio::net::TcpListener::bind(config.eyeball_listen)
        .await
        .map_err(|e| anyhow::anyhow!("bind eyeball listener: {e}"))?;
    let eyeball_addr = eyeball_listener
        .local_addr()
        .map_err(|e| anyhow::anyhow!("eyeball local addr: {e}"))?;

    let state_quic = state.clone();
    let quic_handle = tokio::spawn(run_quic_listener(quic_endpoint, state_quic));
    let state_eye = state.clone();
    let eyeball_handle = tokio::spawn(crate::eyeball::run_eyeball_listener_with_tls(
        eyeball_listener,
        state_eye,
        tls_config,
    ));
    Ok((quic_addr, eyeball_addr, quic_handle, eyeball_handle))
}

async fn bind_edge_listeners(
    config: EdgeConfig,
    state: Arc<EdgeState>,
) -> anyhow::Result<(
    SocketAddr,
    SocketAddr,
    tokio::task::JoinHandle<anyhow::Result<()>>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
)> {
    #[cfg(not(feature = "dev-tls"))]
    {
        let _ = (config, state);
        Err(anyhow::anyhow!(
            "dev-tls feature is required for run_edge without configured certificates; use run_edge_with_tls"
        ))
    }
    #[cfg(feature = "dev-tls")]
    {
        bind_edge_listeners_with_tls(config, state, opentun_core::tls::dev_server_config()).await
    }
}

pub async fn run_edge(
    config: EdgeConfig,
    state: Arc<EdgeState>,
) -> anyhow::Result<(SocketAddr, SocketAddr)> {
    resolve_edge_secrets(&config, &state)?;
    tracing::info!(
        allowlist_size = state.hostname_to_tunnel.len(),
        "edge starting"
    );

    let (quic_addr, eyeball_addr, quic_handle, eyeball_handle) =
        bind_edge_listeners(config, state).await?;
    spawn_edge_monitors(quic_handle, eyeball_handle);
    Ok((quic_addr, eyeball_addr))
}

pub async fn run_edge_with_tls(
    config: EdgeConfig,
    state: Arc<EdgeState>,
    tls_config: Arc<rustls::ServerConfig>,
) -> anyhow::Result<(SocketAddr, SocketAddr)> {
    resolve_edge_secrets(&config, &state)?;
    tracing::info!(
        allowlist_size = state.hostname_to_tunnel.len(),
        "edge starting (configured TLS)"
    );
    let (quic_addr, eyeball_addr, quic_handle, eyeball_handle) =
        bind_edge_listeners_with_tls(config, state, tls_config).await?;
    spawn_edge_monitors(quic_handle, eyeball_handle);
    Ok((quic_addr, eyeball_addr))
}

fn spawn_edge_monitors(
    quic_handle: tokio::task::JoinHandle<anyhow::Result<()>>,
    eyeball_handle: tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let quic_abort = quic_handle.abort_handle();
    let eyeball_abort = eyeball_handle.abort_handle();

    // Return the resolved addresses immediately so callers can use them while
    // the server keeps running. A background task awaits the listeners and
    // aborts the sibling if one exits or panics.
    tokio::spawn(async move {
        tokio::select! {
            qr = quic_handle => {
                eyeball_abort.abort();
                match qr {
                    Err(e) => tracing::error!(%e, "quic listener task panicked"),
                    Ok(Err(e)) => tracing::error!(%e, "quic listener failed"),
                    Ok(Ok(())) => {}
                }
            }
            er = eyeball_handle => {
                quic_abort.abort();
                match er {
                    Err(e) => tracing::error!(%e, "eyeball listener task panicked"),
                    Ok(Err(e)) => tracing::error!(%e, "eyeball listener failed"),
                    Ok(Ok(())) => {}
                }
            }
        }
    });
}

pub async fn run_edge_with_k8s(
    config: EdgeConfig,
    state: Arc<EdgeState>,
    k8s_config: opentun_control::k8s::K8sConfig,
) -> anyhow::Result<()> {
    resolve_edge_secrets(&config, &state)?;
    let control_state = state.to_control_state();
    let controller = opentun_control::k8s::K8sController::new(k8s_config, control_state);
    let ctrl_handle = tokio::spawn(async move {
        if let Err(e) = controller.run().await {
            tracing::warn!(%e, "k8s ingress controller stopped");
        }
    });
    let bound = match bind_edge_listeners(config, state).await {
        Ok(b) => b,
        Err(e) => {
            ctrl_handle.abort();
            let _ = ctrl_handle.await;
            return Err(e);
        }
    };
    let (quic_addr, eyeball_addr, quic_handle, eyeball_handle) = bound;
    let _ = (quic_addr, eyeball_addr);
    let quic_abort = quic_handle.abort_handle();
    let eyeball_abort = eyeball_handle.abort_handle();

    tokio::spawn(async move {
        tokio::select! {
            qr = quic_handle => {
                eyeball_abort.abort();

                match qr {
                    Err(e) => tracing::error!(%e, "quic listener task panicked"),
                    Ok(Err(e)) => tracing::error!(%e, "quic listener failed"),
                    Ok(Ok(())) => {}
                }
            }
            er = eyeball_handle => {
                quic_abort.abort();

                match er {
                    Err(e) => tracing::error!(%e, "eyeball listener task panicked"),
                    Ok(Err(e)) => tracing::error!(%e, "eyeball listener failed"),
                    Ok(Ok(())) => {}
                }
            }
        }
        ctrl_handle.abort();
        let _ = ctrl_handle.await;
    });

    Ok(())
}

#[cfg_attr(not(feature = "dev-tls"), allow(dead_code))]
async fn run_quic_listener(endpoint: quinn::Endpoint, state: Arc<EdgeState>) -> anyhow::Result<()> {
    loop {
        match endpoint.accept().await {
            Some(incoming) => match incoming.await {
                Ok(conn) => {
                    let state = state.clone();
                    tokio::spawn(handle_origin_connection(conn, state));
                }
                Err(e) => {
                    tracing::warn!(%e, "incoming connection failed");
                }
            },
            None => break,
        }
    }
    Ok(())
}

struct OriginCleanupGuard {
    state: Arc<EdgeState>,
    tunnel_id: [u8; 16],
    transport: Arc<dyn opentun_core::TunnelTransport + Send + Sync>,
    conn_stable_id: usize,
}

impl Drop for OriginCleanupGuard {
    fn drop(&mut self) {
        // Only clean up if this guard still owns the registration, so a
        // re-registered tunnel (new transport) is not clobbered by a stale
        // guard.
        let is_current = self
            .state
            .connections
            .get(&self.tunnel_id)
            .map(|v| std::sync::Arc::ptr_eq(v.value(), &self.transport))
            .unwrap_or(false);
        if !is_current {
            return;
        }
        self.state.unregister_connection_tenant(self.tunnel_id);
        self.state.unclaim_hostnames_for_tunnel(self.tunnel_id);
        self.state
            .admin_registry
            .remove_local_configuration(self.tunnel_id);
        self.state.connections.remove_if(&self.tunnel_id, |_, v| {
            std::sync::Arc::ptr_eq(v, &self.transport)
        });
        // `conns` is keyed by tunnel id and holds a single active
        // quinn::Connection per tunnel; remove by stable id so a stale entry
        // from a replaced connection is not dropped.
        // Only remove negotiated capabilities when this guard still owns the
        // conns entry (matched by stable_id), so a stale/dropped guard cannot
        // wipe a newer connection's capabilities for the same tunnel id.
        let removed_conn = self
            .state
            .conns
            .remove_if(&self.tunnel_id, |_, c| c.stable_id() == self.conn_stable_id);
        if removed_conn.is_some() {
            self.state.conn_capabilities.remove(&self.tunnel_id);
        }
        self.state
            .release_tunnel_conn_if_unreferenced(self.tunnel_id, self.conn_stable_id);
        self.state.registry.remove(self.tunnel_id);
    }
}

fn is_origin_registration_allowed(state: &EdgeState, tunnel_id: [u8; 16]) -> bool {
    crate::router::is_tunnel_allowed(state, tunnel_id)
        || state.admin_registry.has_provisioned_tunnel(tunnel_id)
}

fn is_origin_registration_authorized(
    state: &EdgeState,
    reg: &RegisterConnection,
    dev_mode: bool,
) -> bool {
    let expected_str = state
        .tunnel_secret_hash_str
        .lock()
        .ok()
        .and_then(|g| g.clone());
    match &expected_str {
        Some(expected) => {
            opentun_core::auth::verify_secret_auto(&reg.auth.tunnel_secret, expected.as_str())
                || state.admin_registry.verify_provisioned_token(
                    reg.tunnel_id,
                    &reg.auth.account_tag,
                    &reg.auth.tunnel_secret,
                )
        }
        None => {
            dev_mode
                || state.admin_registry.verify_provisioned_token(
                    reg.tunnel_id,
                    &reg.auth.account_tag,
                    &reg.auth.tunnel_secret,
                )
        }
    }
}

fn check_server_registration(
    env: &Envelope,
    reg: &RegisterConnection,
    state: &EdgeState,
    dev_mode: bool,
) -> Option<(u16, &'static str, bool)> {
    if state.is_cordoned() {
        tracing::warn!("origin registration rejected: edge cordoned");
        return Some((503, "edge cordoned", true));
    }
    if state.is_tunnel_draining(reg.tunnel_id) {
        tracing::warn!("origin registration rejected: tunnel draining");
        return Some((503, "tunnel draining", true));
    }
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
    if !is_origin_registration_allowed(state, reg.tunnel_id) {
        tracing::warn!(tunnel_id = ?reg.tunnel_id, "origin registration rejected: not in allowlist");
        return Some((403, "tunnel not in allowlist", false));
    }
    let tenant = &reg.auth.account_tag;
    if tenant.is_empty() {
        tracing::warn!(tunnel_id = ?reg.tunnel_id, "origin registration rejected: missing tenant identity");
        return Some((400, "missing tenant identity", false));
    }
    let owns_host = state
        .hostname_to_tunnel
        .iter()
        .any(|e| *e.value() == reg.tunnel_id);
    if owns_host {
        match state.hostname_owner_by_tunnel(reg.tunnel_id) {
            Some(owner) if &owner == tenant => {}
            Some(owner) => {
                tracing::warn!(tenant = %tenant, owner = %owner, "origin registration rejected: hostname owned by another tenant");
                return Some((403, "hostname owned by another tenant", false));
            }
            None => {
                tracing::warn!(tenant = %tenant, "origin registration rejected: hostname has no resolvable tenant owner");
                return Some((403, "hostname has no resolvable tenant owner", false));
            }
        }
    }
    if !is_origin_registration_authorized(state, reg, dev_mode) {
        tracing::warn!(tunnel_id = ?reg.tunnel_id, "origin registration rejected: bad secret");
        return Some((401, "invalid origin credentials", false));
    }
    if !state.can_register_connection(tenant) {
        tracing::warn!(tenant = %tenant, "origin registration rejected: tenant connection limit");
        return Some((429, "tenant connection limit reached", true));
    }
    None
}

async fn send_framed_registration_error<S>(
    framed: &mut Framed<S, FrameCodec>,
    code: u16,
    message: &str,
    retryable: bool,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Ok(err_payload) = opentun_proto::encode(&opentun_proto::ProtoErrorPayload {
        code,
        message: message.into(),
        retryable,
    }) else {
        return;
    };
    let err_env = Envelope::new(MessageKind::Error, err_payload);
    if let Ok(bytes) = opentun_proto::encode(&err_env) {
        let _ = framed.send(bytes::Bytes::from(bytes)).await;
        let _ = framed.flush().await;
        let _ = framed.close().await;
    }
}

async fn handle_origin_connection(conn: quinn::Connection, state: Arc<EdgeState>) {
    let transport = transport_from_conn(conn.clone());
    // accept registration stream
    let (stream, _) = match transport.accept_bi().await {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut framed = Framed::new(stream, FrameCodec::new());
    // read one envelope
    let env: Envelope = match framed.next().await {
        Some(Ok(b)) => match opentun_proto::decode(&b) {
            Ok(e) => e,
            Err(_) => return,
        },
        _ => return,
    };
    if env.kind != MessageKind::RegisterConnection {
        return;
    }
    let reg: RegisterConnection = match opentun_proto::decode(&env.payload) {
        Ok(r) => r,
        Err(_) => return,
    };
    let dev_mode = std::env::var("OPENTUN_DEV_MODE").ok().as_deref() == Some("1");
    if let Some((code, msg, retryable)) = check_server_registration(&env, &reg, &state, dev_mode) {
        send_framed_registration_error(&mut framed, code, msg, retryable).await;
        return;
    }
    let tenant = reg.auth.account_tag.clone();

    // Register the connection in the transport map first, then record tenant
    // ownership atomically (re-checking the cap) so concurrent registrations
    // cannot exceed the configured limit.
    // Unified origin connection registry (ActiveConn).
    let negotiated_caps =
        opentun_proto::negotiate_capabilities(reg.capabilities, opentun_proto::EDGE_CAPABILITIES);
    let active = ActiveConn::new_with_tenant(reg.tunnel_id, reg.conn_index, tenant.clone())
        .with_connection(conn.clone())
        .with_capabilities(negotiated_caps);
    state.registry.register(active);
    state.connections.insert(reg.tunnel_id, transport.clone());
    state.conns.insert(reg.tunnel_id, conn.clone());
    state
        .conn_capabilities
        .insert(reg.tunnel_id, negotiated_caps);
    if !state.register_connection_tenant(reg.tunnel_id, tenant.clone()) {
        // Tenant registration was rejected, so the tenant maps were never
        // updated; only roll back the connection/transport/registry entries
        // inserted above.
        state.registry.remove(reg.tunnel_id);
        state
            .connections
            .remove_if(&reg.tunnel_id, |_, v| std::sync::Arc::ptr_eq(v, &transport));
        let removed_conn = state
            .conns
            .remove_if(&reg.tunnel_id, |_, c| c.stable_id() == conn.stable_id());
        if removed_conn.is_some() {
            state.conn_capabilities.remove(&reg.tunnel_id);
        }
        tracing::warn!(tenant = %tenant, "origin registration rejected: tenant connection limit");
        // Close the registration stream so the origin does not hang.
        send_framed_registration_error(&mut framed, 429, "tenant connection limit reached", true)
            .await;
        return;
    }

    // Cleanup runs via the guard on scope exit (and promptly when dropped).
    let conn_key = state.next_tunnel_conn_key();
    state.register_tunnel_conn(reg.tunnel_id, conn_key);
    let cleanup_guard = OriginCleanupGuard {
        state: state.clone(),
        tunnel_id: reg.tunnel_id,
        transport: transport.clone(),
        conn_stable_id: conn_key,
    };

    let assigned_port =
        crate::eyeball::allocate_and_bind_public_port(&state, reg.tunnel_id, &tenant, conn_key);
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
        Ok(p) => p,
        Err(e) => {
            tracing::error!(%e, "encode register response");
            drop(cleanup_guard);
            return;
        }
    };
    let env = Envelope::new(MessageKind::RegisterConnectionResponse, resp_payload);
    let bytes = match opentun_proto::encode(&env) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(%e, "encode register response envelope");
            drop(cleanup_guard);
            return;
        }
    };
    if let Err(e) = framed.send(bytes::Bytes::from(bytes)).await {
        tracing::error!(%e, "send register response");
    }
    let _ = framed.flush().await;

    // Keep the connection alive; handle follow-up control messages on the
    // registration stream and any newly opened control bi-streams until the
    // QUIC connection closes or UnregisterConnection arrives.
    let handle_ctrl = |env: &Envelope,
                       tunnel_id: [u8; 16],
                       tenant: &str,
                       state: &Arc<EdgeState>|
     -> Option<bytes::Bytes> {
        match env.kind {
            MessageKind::SendLocalConfiguration => {
                if let Ok(slc) = opentun_proto::decode::<SendLocalConfiguration>(&env.payload) {
                    state.apply_local_configuration_routes(tunnel_id, tenant, &slc);
                    // Key by tunnel id via the admin registry so per-tunnel data
                    // is retained; the single-slot EdgeRegistry is not used to
                    // avoid clobbering across origins/tunnels.
                    state
                        .admin_registry
                        .store_local_configuration(tunnel_id, slc);
                }
                None
            }
            MessageKind::Heartbeat => {
                let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                opentun_proto::encode(&ack).ok().map(bytes::Bytes::from)
            }
            MessageKind::UnregisterConnection => {
                if let Ok(u) = opentun_proto::decode::<UnregisterConnection>(&env.payload) {
                    state.unregister_connection_tenant(u.conn_uuid);
                }
                Some(bytes::Bytes::new())
            }
            _ => None,
        }
    };

    let mut reg_stream_open = true;
    let mut extra_streams = tokio::task::JoinSet::new();
    loop {
        while extra_streams.try_join_next().is_some() {}
        tokio::select! {
            _ = conn.closed() => break,
            res = framed.next(), if reg_stream_open => {
                match res {
                    Some(Ok(bytes)) => {
                        if let Ok(env) = opentun_proto::decode::<Envelope>(&bytes) {
                            if let Some(reply) = handle_ctrl(&env, reg.tunnel_id, &tenant, &state) {
                                if reply.is_empty() {
                                    break;
                                }
                                let _ = framed.send(reply).await;
                                let _ = framed.flush().await;
                            }
                        }
                    }
                    _ => {
                        reg_stream_open = false;
                    }
                }
            }
            accepted = transport.accept_bi() => {
                match accepted {
                    Ok((stream, _)) => {
                        let st = state.clone();
                        let tid = reg.tunnel_id;
                        let ten = tenant.clone();
                        let c = conn.clone();
                        extra_streams.spawn(async move {
                            let mut sub = Framed::new(stream, FrameCodec::new());
                            while let Some(Ok(bytes)) = sub.next().await {
                                if let Ok(env) = opentun_proto::decode::<Envelope>(&bytes) {
                                    if let Some(reply) = handle_ctrl(&env, tid, &ten, &st) {
                                        if reply.is_empty() {
                                            c.close(0u32.into(), b"unregistered");
                                            break;
                                        }
                                        let _ = sub.send(reply).await;
                                        let _ = sub.flush().await;
                                    }
                                }
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
    extra_streams.abort_all();
    drop(cleanup_guard);
}

#[cfg(test)]
mod frame_size_tests {
    #[tokio::test]
    async fn frame_size_ok_accepts_limit() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&0u32.to_be_bytes()).await.unwrap();
        let bytes = crate::wire::read_raw_frame(&mut reader, opentun_proto::MAX_FRAME_SIZE)
            .await
            .unwrap();
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn frame_size_ok_rejects_oversized() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let too_big = (opentun_proto::MAX_FRAME_SIZE + 1) as u32;
        writer.write_all(&too_big.to_be_bytes()).await.unwrap();
        let err = crate::wire::read_raw_frame(&mut reader, opentun_proto::MAX_FRAME_SIZE)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("frame too large"));
    }

    #[test]
    fn origin_registration_allowlist_and_secret_verification() {
        let state = super::EdgeState::new();
        let tid = [0x77u8; 16];
        assert!(!super::is_origin_registration_allowed(&state, tid));
        state.admin_registry.register_provisioned_tunnel(
            tid,
            "srv-tun".into(),
            "acme".into(),
            "ot_orig_tok",
        );
        assert!(super::is_origin_registration_allowed(&state, tid));

        let make_reg = |tenant: &str, secret: &[u8]| opentun_proto::RegisterConnection {
            auth: opentun_proto::TunnelAuth {
                account_tag: tenant.to_string(),
                tunnel_secret: secret.to_vec(),
            },
            tunnel_id: tid,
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
        };

        assert!(super::is_origin_registration_authorized(
            &state,
            &make_reg("acme", b"ot_orig_tok"),
            false
        ));
        assert!(!super::is_origin_registration_authorized(
            &state,
            &make_reg("acme", b"wrong"),
            false
        ));
        assert!(super::is_origin_registration_authorized(
            &state,
            &make_reg("acme", b"wrong"),
            true
        ));

        *state.tunnel_secret_hash_str.lock().unwrap() =
            Some(opentun_core::auth::hash_secret_argon2(b"global-sec").unwrap());
        assert!(super::is_origin_registration_authorized(
            &state,
            &make_reg("acme", b"global-sec"),
            false
        ));
        assert!(super::is_origin_registration_authorized(
            &state,
            &make_reg("acme", b"ot_orig_tok"),
            false
        ));
        assert!(!super::is_origin_registration_authorized(
            &state,
            &make_reg("other", b"ot_orig_tok"),
            false
        ));
    }

    #[tokio::test]
    async fn send_framed_registration_error_writes_error_envelope() {
        use futures::StreamExt;
        use opentun_proto::framing::FrameCodec;
        use tokio_util::codec::Framed;

        let (client, server) = tokio::io::duplex(1024);
        let mut server_framed = Framed::new(server, FrameCodec::new());
        super::send_framed_registration_error(
            &mut server_framed,
            401,
            "invalid origin credentials",
            false,
        )
        .await;

        let mut client_framed = Framed::new(client, FrameCodec::new());
        let frame = client_framed.next().await.unwrap().unwrap();
        let env: opentun_proto::Envelope = opentun_proto::decode(&frame).unwrap();
        assert_eq!(env.kind, opentun_proto::MessageKind::Error);
        let err: opentun_proto::ProtoErrorPayload = opentun_proto::decode(&env.payload).unwrap();
        assert_eq!(err.code, 401);
        assert!(!err.retryable);
        assert_eq!(err.message, "invalid origin credentials");
    }

    #[test]
    fn check_server_registration_covers_fatal_and_retryable_rejections() {
        let state = super::EdgeState::new();
        let tid = [0x88u8; 16];
        state.admin_registry.register_provisioned_tunnel(
            tid,
            "srv".into(),
            "acme".into(),
            "ot_orig_tok",
        );

        let mk = |tenant: &str, secret: &[u8]| opentun_proto::RegisterConnection {
            auth: opentun_proto::TunnelAuth {
                account_tag: tenant.into(),
                tunnel_secret: secret.to_vec(),
            },
            tunnel_id: tid,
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
        };
        let mut env =
            opentun_proto::Envelope::new(opentun_proto::MessageKind::RegisterConnection, vec![]);
        let valid = mk("acme", b"ot_orig_tok");

        state.set_cordoned(true);
        assert_eq!(
            super::check_server_registration(&env, &valid, &state, false),
            Some((503, "edge cordoned", true))
        );
        state.set_cordoned(false);

        state.registry.register(super::ActiveConn::new(tid, 0));
        assert!(state.drain_tunnel(tid));
        assert_eq!(
            super::check_server_registration(&env, &valid, &state, false),
            Some((503, "tunnel draining", true))
        );
        assert!(state.undrain_tunnel(tid));
        state.registry.remove(tid);

        env.version = 0;
        assert_eq!(
            super::check_server_registration(&env, &valid, &state, false),
            Some((400, "origin protocol version below edge minimum", false))
        );
        env.version = opentun_proto::PROTOCOL_VERSION;

        let mut high = valid.clone();
        high.min_protocol_version = opentun_proto::PROTOCOL_VERSION + 1;
        assert_eq!(
            super::check_server_registration(&env, &high, &state, false),
            Some((
                400,
                "origin requires newer protocol than edge supports",
                false
            ))
        );

        let mut zero_ver = valid.clone();
        zero_ver.min_protocol_version = 0;
        assert_eq!(
            super::check_server_registration(&env, &zero_ver, &state, false),
            Some((400, "invalid registration", false))
        );

        let mut unallowed = valid.clone();
        unallowed.tunnel_id = [0x99u8; 16];
        assert_eq!(
            super::check_server_registration(&env, &unallowed, &state, false),
            Some((403, "tunnel not in allowlist", false))
        );

        let empty_tenant = mk("", b"ot_orig_tok");
        assert_eq!(
            super::check_server_registration(&env, &empty_tenant, &state, false),
            Some((400, "invalid registration", false))
        );

        state
            .hostname_to_tunnel
            .insert("app.acme.local".into(), tid);
        assert_eq!(
            super::check_server_registration(&env, &valid, &state, false),
            Some((403, "hostname has no resolvable tenant owner", false))
        );
        assert!(state.claim_hostname("other", "app.acme.local", tid));
        assert_eq!(
            super::check_server_registration(&env, &valid, &state, false),
            Some((403, "hostname owned by another tenant", false))
        );
        state.unclaim_hostnames_for_tunnel(tid);
        state.hostname_to_tunnel.remove("app.acme.local");
        assert!(state.claim_hostname("acme", "app.acme.local", tid));

        let bad_sec = mk("acme", b"wrong");
        assert_eq!(
            super::check_server_registration(&env, &bad_sec, &state, false),
            Some((401, "invalid origin credentials", false))
        );

        assert_eq!(
            super::check_server_registration(&env, &valid, &state, false),
            None
        );
    }
}
