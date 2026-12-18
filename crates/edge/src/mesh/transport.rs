//! Authenticated multi-PoP mesh transport, connection pool, health/RTT prober,
//! gossip placement exchange, and L7/L4 cross-PoP forwarding runtime.

use super::protocol::{
    read_mesh_frame, read_mesh_frame_with_limit, write_mesh_frame, MeshAuth, MeshRequest,
    MeshResponse, MAX_MESH_CONTROL_FRAME_SIZE, MAX_MESH_FRAME_SIZE,
};
use crate::registry::EdgeState;
use bytes::Bytes;
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use opentun_core::mesh::{
    normalize_max_hops, MeshForwardGuard, Peer, DEFAULT_FAILURE_THRESHOLD,
    DEFAULT_PLACEMENT_TTL_SECS,
};
use opentun_core::transport::yamux::YamuxTransport;
use opentun_core::transport::{AsyncReadWrite, TunnelTransport};
use opentun_core::CancellationToken;
use opentun_proto::framing::FrameCodec;
use opentun_proto::{
    BodyChunk, BodyEnd, Envelope, HttpRequestHead, HttpResponseHead, MessageKind, TcpAck, TcpOpen,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;

const STREAM_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const FORWARD_TIMEOUT: Duration = Duration::from_secs(30);

/// Authentication and TLS configuration for the inter-PoP mesh transport.
#[derive(Clone)]
pub struct MeshAuthConfig {
    pub token: Option<String>,
    pub token_hash: Option<String>,
    uses_mtls: bool,
    tls_server: Arc<rustls::ServerConfig>,
    pub tls_client: Arc<rustls::ClientConfig>,
    pub server_name: Option<String>,
}

impl std::fmt::Debug for MeshAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshAuthConfig")
            .field("has_token", &self.token.is_some())
            .field("has_token_hash", &self.token_hash.is_some())
            .field("uses_mtls", &self.uses_mtls)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl MeshAuthConfig {
    /// Returns true when this config was constructed with mTLS client-certificate verification.
    pub fn uses_mtls(&self) -> bool {
        self.uses_mtls
    }

    /// Return the TLS server configuration.
    pub fn tls_server(&self) -> Arc<rustls::ServerConfig> {
        self.tls_server.clone()
    }

    /// Build an mTLS mesh configuration from PEM strings and optional peer token.
    pub fn from_mtls_pem(
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
        token: Option<String>,
        token_hash: Option<String>,
    ) -> anyhow::Result<Self> {
        let tls_server = opentun_core::tls::mtls_server_config_pem(ca_pem, cert_pem, key_pem)?;
        let tls_client = opentun_core::tls::mtls_client_config_pem(ca_pem, cert_pem, key_pem)?;
        Ok(Self {
            token,
            token_hash,
            uses_mtls: true,
            tls_server,
            tls_client,
            server_name: None,
        })
    }

    /// Build a dev-TLS mesh configuration with an optional shared peer token.
    /// Note: if `token` is `None`, `verify_inbound_auth` fails closed and rejects peers.
    #[cfg(feature = "dev-tls")]
    pub fn dev_with_token(token: Option<String>) -> Self {
        Self {
            token: token.filter(|s| !s.trim().is_empty()),
            token_hash: None,
            uses_mtls: false,
            tls_server: opentun_core::tls::dev_server_config(),
            tls_client: opentun_core::tls::dev_client_config(),
            server_name: Some("localhost".to_string()),
        }
    }

    /// Build from `EdgeConfig`, preferring mTLS PEM paths when configured.
    /// Fails closed if neither mTLS certificates nor a peer token/hash is configured.
    pub fn from_edge_config(cfg: &opentun_core::config::EdgeConfig) -> anyhow::Result<Self> {
        let token = cfg.mesh_token.clone().filter(|s| !s.trim().is_empty());
        let token_hash = cfg.mesh_token_hash.clone().filter(|s| !s.trim().is_empty());
        if let (Some(ca), Some(cert), Some(key)) = (
            cfg.mesh_ca_path.as_deref(),
            cfg.mesh_cert_path.as_deref(),
            cfg.mesh_key_path.as_deref(),
        ) {
            let read_pem = |p: &str| -> anyhow::Result<String> {
                if p.contains("-----BEGIN") {
                    Ok(p.to_string())
                } else {
                    Ok(std::fs::read_to_string(p)?)
                }
            };
            let ca_pem = read_pem(ca)?;
            let cert_pem = read_pem(cert)?;
            let key_pem = read_pem(key)?;
            return Self::from_mtls_pem(&ca_pem, &cert_pem, &key_pem, token, token_hash);
        }
        if token.is_none() && token_hash.is_none() {
            anyhow::bail!(
                "mesh transport requires mTLS (mesh_ca_path/mesh_cert_path/mesh_key_path) or mesh_token/mesh_token_hash"
            );
        }
        #[cfg(feature = "dev-tls")]
        {
            Ok(Self {
                token,
                token_hash,
                uses_mtls: false,
                tls_server: opentun_core::tls::dev_server_config(),
                tls_client: opentun_core::tls::dev_client_config(),
                server_name: Some("localhost".to_string()),
            })
        }
        #[cfg(not(feature = "dev-tls"))]
        {
            anyhow::bail!(
                "mesh mTLS requires mesh_ca_path, mesh_cert_path, and mesh_key_path when dev-tls is disabled"
            );
        }
    }

    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    pub fn outbound_auth(&self) -> MeshAuth {
        MeshAuth {
            token: self.token.clone(),
        }
    }

    /// Verify an incoming peer's authentication.
    /// Fails closed (`false`) unless a valid token/hash matches OR mTLS is configured
    /// AND the peer presented a verified client certificate on the TLS session.
    pub fn verify_inbound_auth(&self, auth: &MeshAuth, peer_has_verified_cert: bool) -> bool {
        if let Some(provided) = auth.token.as_deref() {
            if let Some(hash) = &self.token_hash {
                return opentun_core::auth::verify_secret_auto(provided.as_bytes(), hash);
            }
            if let Some(expected) = &self.token {
                return opentun_core::auth::ct_eq_str(provided, expected);
            }
        }
        self.uses_mtls && peer_has_verified_cert
    }
}

/// Outbound connection pool maintaining persistent TLS/mTLS + Yamux sessions per peer.
pub struct MeshClientPool {
    conns: DashMap<String, (u64, Arc<YamuxTransport>)>,
    connect_locks: DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    next_gen: std::sync::atomic::AtomicU64,
    tls_client: Arc<rustls::ClientConfig>,
    server_name: Option<String>,
}

impl MeshClientPool {
    pub fn new(tls_client: Arc<rustls::ClientConfig>, server_name: Option<String>) -> Self {
        Self {
            conns: DashMap::new(),
            connect_locks: DashMap::new(),
            next_gen: std::sync::atomic::AtomicU64::new(1),
            tls_client,
            server_name,
        }
    }

    fn resolve_sni(&self, addr: &str) -> String {
        if let Some(name) = &self.server_name {
            return name.clone();
        }
        let stripped = opentun_core::strip_port(addr.trim());
        if stripped == "127.0.0.1"
            || stripped == "::1"
            || stripped == "[::1]"
            || stripped.is_empty()
        {
            "localhost".to_string()
        } else {
            stripped.trim_matches(|c| c == '[' || c == ']').to_string()
        }
    }

    async fn connect_fresh_stream(
        &self,
        addr: &str,
    ) -> anyhow::Result<(Arc<YamuxTransport>, Box<dyn AsyncReadWrite + Send + Unpin>)> {
        let tcp = tokio::time::timeout(STREAM_TIMEOUT, TcpStream::connect(addr)).await??;
        let sni = self.resolve_sni(addr);
        let transport = tokio::time::timeout(
            STREAM_TIMEOUT,
            YamuxTransport::connect_tls(tcp, self.tls_client.clone(), &sni),
        )
        .await??;
        let arc = Arc::new(transport);
        let (stream, ()) = tokio::time::timeout(STREAM_TIMEOUT, arc.open_bi()).await??;
        Ok((arc, stream))
    }

    /// Open a bidirectional Yamux stream to `addr` along with its session generation counter.
    ///
    /// Lookup, eviction, and reconnect are serialized under the per-address lock. If the
    /// returned stream fails later due to a post-return TOCTOU disconnect, callers should pass
    /// the generation to [`Self::evict_generation`] so stale failures never evict a newer session.
    pub async fn open_stream_with_gen(
        &self,
        addr: &str,
    ) -> anyhow::Result<(u64, Box<dyn AsyncReadWrite + Send + Unpin>)> {
        let lock = self
            .connect_locks
            .entry(addr.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .value()
            .clone();
        let _guard = lock.lock().await;

        if let Some((gen, existing)) = self.conns.get(addr).map(|e| e.value().clone()) {
            if let Ok(Ok((stream, ()))) =
                tokio::time::timeout(STREAM_TIMEOUT, existing.open_bi()).await
            {
                return Ok((gen, stream));
            }
            self.conns.remove(addr);
        }

        let (fresh, stream) = self.connect_fresh_stream(addr).await?;
        let gen = self
            .next_gen
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.conns.insert(addr.to_string(), (gen, fresh));
        Ok((gen, stream))
    }

    /// Open a bidirectional Yamux stream to `addr`, reusing a pooled session when available.
    pub async fn open_stream(
        &self,
        addr: &str,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite + Send + Unpin>> {
        self.open_stream_with_gen(addr).await.map(|(_, s)| s)
    }

    /// Evict the pooled connection for `addr` only if its generation matches `expected_gen`.
    pub fn evict_generation(&self, addr: &str, expected_gen: u64) {
        self.conns.remove_if(addr, |_, (g, _)| *g == expected_gen);
    }

    pub fn evict(&self, addr: &str) {
        self.conns.remove(addr);
    }

    pub fn pooled_count(&self) -> usize {
        self.conns.len()
    }
}

#[derive(Debug)]
pub enum MeshForwardError {
    LoopDetected(String),
    Unauthorized,
    NoPeer,
    Upstream(String),
}

pub enum MeshHttpForwardOutcome {
    Response {
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
    },
    Upgraded {
        headers: Vec<(String, Vec<u8>)>,
        peer_stream: Box<dyn AsyncReadWrite + Send + Unpin>,
    },
}

/// Active mesh runtime attached to `EdgeState`.
pub struct MeshRuntime {
    pub pool: Arc<MeshClientPool>,
    pub auth: MeshAuthConfig,
    pub max_hops: u8,
    pub probe_interval: Duration,
    listen_addr: std::sync::Mutex<Option<SocketAddr>>,
}

/// Result summary of a full mesh peer probe cycle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MeshProbeSummary {
    pub probed: usize,
    pub healthy: usize,
    pub failed: usize,
    pub pruned_placements: usize,
}

impl MeshProbeSummary {
    /// Returns true if at least one probed peer failed health checks.
    pub fn is_degraded(&self) -> bool {
        self.failed > 0
    }

    /// Returns true if peers were probed and none succeeded (possible mesh partition).
    pub fn is_partitioned(&self) -> bool {
        self.probed > 0 && self.healthy == 0
    }
}

impl MeshRuntime {
    pub fn new(auth: MeshAuthConfig, max_hops: u8, probe_interval: Duration) -> Self {
        let pool = Arc::new(MeshClientPool::new(
            auth.tls_client.clone(),
            auth.server_name.clone(),
        ));
        Self {
            pool,
            auth,
            max_hops: normalize_max_hops(max_hops),
            probe_interval,
            listen_addr: std::sync::Mutex::new(None),
        }
    }

    pub fn set_listen_addr(&self, addr: SocketAddr) {
        *self.listen_addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(addr);
    }

    pub fn listen_addr(&self) -> Option<SocketAddr> {
        *self.listen_addr.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Spawn the authenticated mesh server accept loop.
    pub fn spawn_server(
        self: &Arc<Self>,
        listener: TcpListener,
        state: Arc<EdgeState>,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        if let Ok(local) = listener.local_addr() {
            self.set_listen_addr(local);
        }
        let runtime = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((tcp, _peer_addr)) => {
                                let rt = runtime.clone();
                                let st = state.clone();
                                tokio::spawn(async move {
                                    let acceptor = tokio_rustls::TlsAcceptor::from(rt.auth.tls_server());
                                    let tls = match acceptor.accept(tcp).await {
                                        Ok(t) => t,
                                        Err(e) => {
                                            tracing::debug!(%e, "mesh TLS accept failed");
                                            return;
                                        }
                                    };
                                    let peer_has_verified_cert = tls
                                        .get_ref()
                                        .1
                                        .peer_certificates()
                                        .map(|certs| !certs.is_empty())
                                        .unwrap_or(false);
                                    let transport = Arc::new(YamuxTransport::new_server_io(tls));
                                    loop {
                                        match transport.accept_bi().await {
                                            Ok((stream, ())) => {
                                                let rt2 = rt.clone();
                                                let st2 = st.clone();
                                                tokio::spawn(async move {
                                                    handle_mesh_stream(
                                                        stream,
                                                        st2,
                                                        rt2,
                                                        peer_has_verified_cert,
                                                    )
                                                    .await;
                                                });
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                opentun_core::metrics::errors_inc("mesh_accept");
                                tracing::warn!(%e, "mesh listener accept error");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        })
    }

    /// Spawn the background peer health/RTT prober and placement gossip task.
    pub fn spawn_prober(
        self: &Arc<Self>,
        state: Arc<EdgeState>,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let runtime = self.clone();
        let interval = self.probe_interval.max(Duration::from_millis(50));
        tokio::spawn(async move {
            // Immediate initial probe so placements & RTTs converge quickly.
            runtime.probe_all_peers(&state).await;
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        runtime.probe_all_peers(&state).await;
                    }
                }
            }
        })
    }

    /// Probe all configured/discovered peers once, updating health, RTT, and placement state,
    /// and pruning stale placement directories whose TTL has elapsed.
    ///
    /// Returns a [`MeshProbeSummary`] reporting healthy/failed counts and logs degradation or
    /// partition alerts when peers are unreachable.
    pub async fn probe_all_peers(&self, state: &EdgeState) -> MeshProbeSummary {
        let local_id = state.pop_location();
        let local_listen = self.listen_addr().map(|a| a.to_string());
        let peers = state.mesh.peers();
        let mut summary = MeshProbeSummary::default();
        for peer in peers {
            if peer.addr.trim().is_empty()
                || peer.matches_id(&local_id)
                || local_listen
                    .as_deref()
                    .map(|l| l.eq_ignore_ascii_case(&peer.addr))
                    .unwrap_or(false)
            {
                continue;
            }
            summary.probed += 1;
            if self.probe_peer_once(state, &peer).await {
                summary.healthy += 1;
            } else {
                summary.failed += 1;
            }
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let ttl_secs = self
            .probe_interval
            .as_secs()
            .saturating_mul(6)
            .max(DEFAULT_PLACEMENT_TTL_SECS);
        summary.pruned_placements = state.mesh.prune_stale_placements(now_secs, ttl_secs);
        if summary.pruned_placements > 0 {
            tracing::debug!(
                pruned = summary.pruned_placements,
                ttl_secs,
                "pruned stale mesh placement directories"
            );
        }
        if summary.is_partitioned() {
            opentun_core::metrics::errors_inc("mesh_partition");
            tracing::error!(
                probed = summary.probed,
                failed = summary.failed,
                "all mesh peers failed health probes; mesh may be partitioned"
            );
        } else if summary.is_degraded() {
            tracing::warn!(
                probed = summary.probed,
                healthy = summary.healthy,
                failed = summary.failed,
                "mesh probe cycle degraded: one or more peers unreachable"
            );
        }
        summary
    }

    /// Probe a single peer: measures RTT, exchanges gossip placements, and updates peer health.
    pub async fn probe_peer_once(&self, state: &EdgeState, peer: &Peer) -> bool {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let start = Instant::now();
        let (local_tunnels, local_hosts) = collect_local_gossip(state);
        let req = MeshRequest::GossipProbe {
            auth: self.auth.outbound_auth(),
            pop_id: state.pop_location(),
            region: state.mesh.region(),
            mesh_addr: self.listen_addr().map(|a| a.to_string()),
            load: state.connections.len(),
            tunnels: local_tunnels,
            hostnames: local_hosts,
            peers: state
                .mesh
                .peers()
                .into_iter()
                .map(|p| p.addr)
                .filter(|a| !a.is_empty())
                .collect(),
        };

        let res = tokio::time::timeout(PROBE_TIMEOUT, async {
            let mut stream = self.pool.open_stream(&peer.addr).await?;
            write_mesh_frame(&mut stream, &req).await?;
            let resp: MeshResponse =
                read_mesh_frame_with_limit(&mut stream, MAX_MESH_CONTROL_FRAME_SIZE).await?;
            Ok::<MeshResponse, anyhow::Error>(resp)
        })
        .await;

        match res {
            Ok(Ok(MeshResponse::GossipAck {
                pop_id,
                region,
                load,
                tunnels,
                hostnames,
                peers: discovered,
            })) => {
                if !state
                    .mesh
                    .upsert_peer_identity(&peer.addr, &pop_id, region.as_deref())
                {
                    opentun_core::metrics::errors_inc("mesh_auth");
                    tracing::warn!(
                        peer = %peer.addr,
                        claimed_pop_id = %pop_id,
                        "rejecting conflicting peer identity claim in gossip ack"
                    );
                    self.pool.evict(&peer.addr);
                    state
                        .mesh
                        .update_peer_probe(&peer.addr, false, 0, 0, now_secs);
                    return false;
                }
                let rtt_ms = start.elapsed().as_millis().max(1) as u64;
                state
                    .mesh
                    .update_peer_probe(&peer.addr, true, rtt_ms, load, now_secs);
                state
                    .mesh
                    .replace_pop_placements(&pop_id, &tunnels, &hostnames);
                merge_discovered_peers(state, self.listen_addr(), &discovered);
                true
            }
            Ok(Ok(MeshResponse::Error { code: 401, message })) => {
                opentun_core::metrics::errors_inc("mesh_auth");
                tracing::warn!(peer = %peer.addr, %message, "mesh probe rejected: unauthorized");
                self.pool.evict(&peer.addr);
                state
                    .mesh
                    .update_peer_probe(&peer.addr, false, 0, 0, now_secs);
                false
            }
            Ok(Ok(other)) => {
                opentun_core::metrics::errors_inc("mesh_protocol");
                tracing::warn!(peer = %peer.addr, ?other, "unexpected mesh probe response");
                self.pool.evict(&peer.addr);
                state
                    .mesh
                    .update_peer_probe(&peer.addr, false, 0, 0, now_secs);
                false
            }
            Ok(Err(e)) => {
                opentun_core::metrics::errors_inc("mesh_probe");
                tracing::warn!(peer = %peer.addr, %e, "mesh probe stream/protocol error");
                self.pool.evict(&peer.addr);
                state
                    .mesh
                    .update_peer_probe(&peer.addr, false, 0, 0, now_secs);
                false
            }
            Err(_) => {
                opentun_core::metrics::errors_inc("mesh_probe");
                tracing::warn!(peer = %peer.addr, "mesh probe timed out");
                self.pool.evict(&peer.addr);
                state
                    .mesh
                    .update_peer_probe(&peer.addr, false, 0, 0, now_secs);
                false
            }
        }
    }

    /// Forward an L7 HTTP or WebSocket upgrade request to a peer PoP with loop & failover guards.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_http(
        &self,
        state: &EdgeState,
        tunnel_id: Option<[u8; 16]>,
        host: &str,
        forwarded_proto: &str,
        method: &str,
        uri: &str,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
        is_upgrade: bool,
        guard: &MeshForwardGuard,
    ) -> Result<MeshHttpForwardOutcome, MeshForwardError> {
        let local_pop = state.pop_location();
        let next_guard = guard
            .advance(&local_pop)
            .map_err(|e| MeshForwardError::LoopDetected(e.to_string()))?;

        let candidates = self.select_http_candidates(state, tunnel_id, host, &next_guard);
        if candidates.is_empty() {
            return Err(MeshForwardError::NoPeer);
        }

        let mut last_err = MeshForwardError::NoPeer;
        for peer in candidates {
            if let Some(tid) = tunnel_id {
                let hex = opentun_core::auth::hex_encode(&tid);
                if !state.mesh.peer_owns_tunnel(&peer, &hex) {
                    opentun_core::metrics::errors_inc("mesh_routing");
                    tracing::warn!(peer = %peer.addr, tunnel = %hex, "skipping peer that does not own target tunnel_id");
                    continue;
                }
            }

            let req = MeshRequest::ForwardHttp {
                auth: self.auth.outbound_auth(),
                guard: next_guard.clone(),
                tunnel_id,
                host: host.to_string(),
                forwarded_proto: forwarded_proto.to_string(),
                method: method.to_string(),
                uri: uri.to_string(),
                headers: headers.clone(),
                body: body.clone(),
                is_upgrade,
            };

            let stream_res = self.pool.open_stream_with_gen(&peer.addr).await;
            let (gen, mut stream) = match stream_res {
                Ok(s) => s,
                Err(e) => {
                    opentun_core::metrics::errors_inc("mesh_forward");
                    tracing::warn!(peer = %peer.addr, %e, "mesh HTTP forward connect failed; failing over");
                    self.pool.evict(&peer.addr);
                    state
                        .mesh
                        .record_peer_transient_failure(&peer.addr, DEFAULT_FAILURE_THRESHOLD);
                    last_err = MeshForwardError::Upstream(e.to_string());
                    continue;
                }
            };

            let io_res = tokio::time::timeout(FORWARD_TIMEOUT, async {
                write_mesh_frame(&mut stream, &req).await?;
                let resp: MeshResponse = read_mesh_frame(&mut stream).await?;
                Ok::<MeshResponse, anyhow::Error>(resp)
            })
            .await;

            match io_res {
                Ok(Ok(MeshResponse::HttpResult {
                    status,
                    headers: resp_headers,
                    body: resp_body,
                    is_upgrade: upgraded,
                })) => {
                    state.mesh.record_peer_success(&peer.addr);
                    if upgraded && status == 101 {
                        return Ok(MeshHttpForwardOutcome::Upgraded {
                            headers: resp_headers,
                            peer_stream: stream,
                        });
                    }
                    return Ok(MeshHttpForwardOutcome::Response {
                        status,
                        headers: resp_headers,
                        body: resp_body,
                    });
                }
                Ok(Ok(MeshResponse::Error { code: 508, message })) => {
                    opentun_core::metrics::errors_inc("mesh_loop");
                    return Err(MeshForwardError::LoopDetected(message));
                }
                Ok(Ok(MeshResponse::Error { code: 401, .. })) => {
                    opentun_core::metrics::errors_inc("mesh_auth");
                    last_err = MeshForwardError::Unauthorized;
                }
                Ok(Ok(MeshResponse::Error { code: 403, message })) => {
                    opentun_core::metrics::errors_inc("mesh_routing");
                    last_err = MeshForwardError::Upstream(format!("403: {message}"));
                }
                Ok(Ok(MeshResponse::Error { code, message })) => {
                    opentun_core::metrics::errors_inc("mesh_forward");
                    last_err = MeshForwardError::Upstream(format!("{code}: {message}"));
                }
                Ok(Ok(other)) => {
                    opentun_core::metrics::errors_inc("mesh_protocol");
                    tracing::warn!(peer = %peer.addr, ?other, "unexpected mesh HTTP forward response; failing over");
                    self.pool.evict_generation(&peer.addr, gen);
                    state
                        .mesh
                        .record_peer_transient_failure(&peer.addr, DEFAULT_FAILURE_THRESHOLD);
                    last_err = MeshForwardError::Upstream("unexpected peer response".to_string());
                }
                Ok(Err(e)) => {
                    opentun_core::metrics::errors_inc("mesh_protocol");
                    tracing::warn!(peer = %peer.addr, %e, "mesh HTTP forward protocol/stream error; failing over");
                    self.pool.evict_generation(&peer.addr, gen);
                    state
                        .mesh
                        .record_peer_transient_failure(&peer.addr, DEFAULT_FAILURE_THRESHOLD);
                    last_err = MeshForwardError::Upstream(format!("peer stream error: {e}"));
                }
                Err(_) => {
                    opentun_core::metrics::errors_inc("mesh_forward");
                    tracing::warn!(peer = %peer.addr, "mesh HTTP forward timed out; failing over");
                    self.pool.evict_generation(&peer.addr, gen);
                    state
                        .mesh
                        .record_peer_transient_failure(&peer.addr, DEFAULT_FAILURE_THRESHOLD);
                    last_err = MeshForwardError::Upstream("peer forward timed out".to_string());
                }
            }
        }

        Err(last_err)
    }

    /// Forward an L4 raw TCP connection to a peer PoP with loop & failover guards.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_tcp(
        &self,
        state: &EdgeState,
        tunnel_id: Option<[u8; 16]>,
        routing_key: Option<String>,
        target_host: String,
        target_port: u16,
        raw_stream: bool,
        guard: &MeshForwardGuard,
    ) -> Result<Box<dyn AsyncReadWrite + Send + Unpin>, MeshForwardError> {
        let local_pop = state.pop_location();
        let next_guard = guard
            .advance(&local_pop)
            .map_err(|e| MeshForwardError::LoopDetected(e.to_string()))?;

        let candidates =
            self.select_tcp_candidates(state, tunnel_id, routing_key.as_deref(), &next_guard);
        if candidates.is_empty() {
            return Err(MeshForwardError::NoPeer);
        }

        let mut last_err = MeshForwardError::NoPeer;
        for peer in candidates {
            let owned = if let Some(tid) = tunnel_id {
                let hex = opentun_core::auth::hex_encode(&tid);
                state.mesh.peer_owns_tunnel(&peer, &hex)
            } else if let Some(rk) = routing_key.as_deref() {
                state.mesh.peer_owns_tunnel(&peer, rk)
            } else {
                false
            };
            if !owned {
                opentun_core::metrics::errors_inc("mesh_routing");
                tracing::warn!(peer = %peer.addr, "skipping peer that does not own target TCP tunnel");
                continue;
            }

            let req = MeshRequest::ForwardTcp {
                auth: self.auth.outbound_auth(),
                guard: next_guard.clone(),
                tunnel_id,
                routing_key: routing_key.clone(),
                target_host: target_host.clone(),
                target_port,
                raw_stream,
            };

            let (gen, mut stream) = match self.pool.open_stream_with_gen(&peer.addr).await {
                Ok(s) => s,
                Err(e) => {
                    opentun_core::metrics::errors_inc("mesh_forward");
                    tracing::warn!(peer = %peer.addr, %e, "mesh TCP forward connect failed; failing over");
                    self.pool.evict(&peer.addr);
                    state
                        .mesh
                        .record_peer_transient_failure(&peer.addr, DEFAULT_FAILURE_THRESHOLD);
                    last_err = MeshForwardError::Upstream(e.to_string());
                    continue;
                }
            };

            let ack_res = tokio::time::timeout(STREAM_TIMEOUT, async {
                write_mesh_frame(&mut stream, &req).await?;
                let resp: MeshResponse =
                    read_mesh_frame_with_limit(&mut stream, MAX_MESH_CONTROL_FRAME_SIZE).await?;
                Ok::<MeshResponse, anyhow::Error>(resp)
            })
            .await;

            match ack_res {
                Ok(Ok(MeshResponse::TcpAck { ok: true, .. })) => {
                    state.mesh.record_peer_success(&peer.addr);
                    return Ok(stream);
                }
                Ok(Ok(MeshResponse::Error { code: 508, message })) => {
                    opentun_core::metrics::errors_inc("mesh_loop");
                    return Err(MeshForwardError::LoopDetected(message));
                }
                Ok(Ok(MeshResponse::Error { code: 401, .. })) => {
                    opentun_core::metrics::errors_inc("mesh_auth");
                    last_err = MeshForwardError::Unauthorized;
                }
                Ok(Ok(MeshResponse::Error { code: 403, message })) => {
                    opentun_core::metrics::errors_inc("mesh_routing");
                    last_err = MeshForwardError::Upstream(format!("403: {message}"));
                }
                Ok(Ok(MeshResponse::Error { code, message })) => {
                    opentun_core::metrics::errors_inc("mesh_forward");
                    last_err = MeshForwardError::Upstream(format!("{code}: {message}"));
                }
                Ok(Ok(MeshResponse::TcpAck { ok: false, error })) => {
                    opentun_core::metrics::errors_inc("mesh_forward");
                    last_err = MeshForwardError::Upstream(
                        error.unwrap_or_else(|| "peer rejected tcp forward".to_string()),
                    );
                }
                Ok(Ok(other)) => {
                    opentun_core::metrics::errors_inc("mesh_protocol");
                    tracing::warn!(peer = %peer.addr, ?other, "unexpected mesh TCP forward response; failing over");
                    self.pool.evict_generation(&peer.addr, gen);
                    state
                        .mesh
                        .record_peer_transient_failure(&peer.addr, DEFAULT_FAILURE_THRESHOLD);
                    last_err = MeshForwardError::Upstream("unexpected peer response".to_string());
                }
                Ok(Err(e)) => {
                    opentun_core::metrics::errors_inc("mesh_protocol");
                    tracing::warn!(peer = %peer.addr, %e, "mesh TCP forward protocol/stream error; failing over");
                    self.pool.evict_generation(&peer.addr, gen);
                    state
                        .mesh
                        .record_peer_transient_failure(&peer.addr, DEFAULT_FAILURE_THRESHOLD);
                    last_err = MeshForwardError::Upstream(format!("peer tcp forward error: {e}"));
                }
                Err(_) => {
                    opentun_core::metrics::errors_inc("mesh_forward");
                    tracing::warn!(peer = %peer.addr, "mesh TCP forward timed out; failing over");
                    self.pool.evict_generation(&peer.addr, gen);
                    state
                        .mesh
                        .record_peer_transient_failure(&peer.addr, DEFAULT_FAILURE_THRESHOLD);
                    last_err = MeshForwardError::Upstream("peer tcp forward timed out".to_string());
                }
            }
        }

        Err(last_err)
    }

    fn select_http_candidates(
        &self,
        state: &EdgeState,
        tunnel_id: Option<[u8; 16]>,
        host: &str,
        guard: &MeshForwardGuard,
    ) -> Vec<Peer> {
        let mut out = Vec::new();
        if let Some(tid) = tunnel_id {
            let hex = opentun_core::auth::hex_encode(&tid);
            out.extend(state.mesh.peers_for_tunnel(&hex, &guard.visited));
        }
        if out.is_empty() && !host.is_empty() {
            if let Some((_, peers)) = state.mesh.resolve_host_placement(host, &guard.visited) {
                out.extend(peers);
            }
        }
        out
    }

    fn select_tcp_candidates(
        &self,
        state: &EdgeState,
        tunnel_id: Option<[u8; 16]>,
        routing_key: Option<&str>,
        guard: &MeshForwardGuard,
    ) -> Vec<Peer> {
        let mut out = Vec::new();
        if let Some(tid) = tunnel_id {
            let hex = opentun_core::auth::hex_encode(&tid);
            out.extend(state.mesh.peers_for_tunnel(&hex, &guard.visited));
        }
        if out.is_empty() {
            if let Some(rk) = routing_key {
                out.extend(state.mesh.peers_for_tunnel(rk, &guard.visited));
            }
        }
        out
    }
}

/// Collect active local tunnel IDs, routing keys, and hostnames whose origin is connected locally.
pub fn collect_local_gossip(state: &EdgeState) -> (Vec<String>, BTreeMap<String, String>) {
    let mut keys: Vec<String> = Vec::new();
    let mut active_tids: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();

    for entry in state.connections.iter() {
        let tid = *entry.key();
        active_tids.insert(tid);
        keys.push(opentun_core::auth::hex_encode(&tid));
    }
    for entry in state.conns.iter() {
        let tid = *entry.key();
        if active_tids.insert(tid) {
            keys.push(opentun_core::auth::hex_encode(&tid));
        }
    }
    for tid in &active_tids {
        if let Some(tenant) = state.connection_tenants.get(tid) {
            let t = tenant.value().trim();
            if !t.is_empty() {
                keys.push(t.to_ascii_lowercase());
            }
        }
    }
    for entry in state.fallback_connections.iter() {
        if !entry.value().is_empty() {
            keys.push(entry.key().to_ascii_lowercase());
        }
    }
    keys.sort();
    keys.dedup();

    let mut hostnames = BTreeMap::new();
    for entry in state.hostname_to_tunnel.iter() {
        let tid = *entry.value();
        if active_tids.contains(&tid) {
            hostnames.insert(
                entry.key().to_ascii_lowercase(),
                opentun_core::auth::hex_encode(&tid),
            );
        }
    }
    (keys, hostnames)
}

fn merge_discovered_peers(
    state: &EdgeState,
    local_listen: Option<SocketAddr>,
    discovered: &[String],
) {
    let local_id = state.pop_location();
    let local_addr = local_listen.map(|a| a.to_string());
    let existing = state.mesh.peers();
    for addr in discovered {
        let clean = addr.trim();
        if clean.is_empty() {
            continue;
        }
        if clean.eq_ignore_ascii_case(&local_id)
            || local_addr
                .as_deref()
                .map(|l| l.eq_ignore_ascii_case(clean))
                .unwrap_or(false)
        {
            continue;
        }
        if !existing.iter().any(|p| p.matches_id(clean)) {
            state
                .mesh
                .add_peer(Peer::new(clean.to_string(), clean.to_string()));
        }
    }
}

async fn handle_mesh_stream(
    mut stream: Box<dyn AsyncReadWrite + Send + Unpin>,
    state: Arc<EdgeState>,
    runtime: Arc<MeshRuntime>,
    peer_has_verified_cert: bool,
) {
    let req: MeshRequest =
        match tokio::time::timeout(STREAM_TIMEOUT, read_mesh_frame(&mut stream)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                opentun_core::metrics::errors_inc("mesh_protocol");
                tracing::warn!(%e, "mesh inbound frame decode/read error");
                let _ = write_mesh_frame(
                    &mut stream,
                    &MeshResponse::Error {
                        code: 400,
                        message: format!("invalid mesh frame: {e}"),
                    },
                )
                .await;
                return;
            }
            Err(_) => {
                opentun_core::metrics::errors_inc("mesh_protocol");
                tracing::warn!("mesh inbound stream timed out waiting for request frame");
                return;
            }
        };

    match req {
        MeshRequest::GossipProbe {
            auth,
            pop_id,
            region,
            mesh_addr,
            load,
            tunnels,
            hostnames,
            peers,
        } => {
            if !runtime
                .auth
                .verify_inbound_auth(&auth, peer_has_verified_cert)
            {
                opentun_core::metrics::errors_inc("mesh_auth");
                tracing::warn!(%pop_id, "rejecting unauthorized mesh gossip probe");
                let _ = write_mesh_frame(
                    &mut stream,
                    &MeshResponse::Error {
                        code: 401,
                        message: "unauthorized mesh peer".into(),
                    },
                )
                .await;
                return;
            }
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if let Some(addr) = mesh_addr.as_deref().filter(|s| !s.trim().is_empty()) {
                let exists = state
                    .mesh
                    .peers()
                    .iter()
                    .any(|p| p.addr.eq_ignore_ascii_case(addr));
                if !exists {
                    // Only register a new peer if no existing peer already owns `pop_id`.
                    let pop_conflict = state
                        .mesh
                        .peers()
                        .iter()
                        .any(|p| p.pop_id.eq_ignore_ascii_case(&pop_id));
                    if pop_conflict {
                        opentun_core::metrics::errors_inc("mesh_auth");
                        tracing::warn!(%addr, %pop_id, "rejecting gossip probe claiming existing pop_id from new address");
                        let _ = write_mesh_frame(
                            &mut stream,
                            &MeshResponse::Error {
                                code: 403,
                                message: "conflicting peer identity".into(),
                            },
                        )
                        .await;
                        return;
                    }
                    let mut p = Peer::new(addr.to_string(), addr.to_string());
                    p.pop_id = pop_id.clone();
                    p.pop = pop_id.clone();
                    p.name = pop_id.clone();
                    state.mesh.add_peer(p);
                }
                if !state
                    .mesh
                    .upsert_peer_identity(addr, &pop_id, region.as_deref())
                {
                    opentun_core::metrics::errors_inc("mesh_auth");
                    tracing::warn!(%addr, %pop_id, "rejecting conflicting peer identity in gossip probe");
                    let _ = write_mesh_frame(
                        &mut stream,
                        &MeshResponse::Error {
                            code: 403,
                            message: "conflicting peer identity".into(),
                        },
                    )
                    .await;
                    return;
                }
                state.mesh.update_peer_probe(addr, true, 1, load, now_secs);
            } else {
                state
                    .mesh
                    .update_peer_probe(&pop_id, true, 1, load, now_secs);
            }
            state
                .mesh
                .replace_pop_placements(&pop_id, &tunnels, &hostnames);
            merge_discovered_peers(&state, runtime.listen_addr(), &peers);

            let (local_tunnels, local_hosts) = collect_local_gossip(&state);
            let ack = MeshResponse::GossipAck {
                pop_id: state.pop_location(),
                region: state.mesh.region(),
                load: state.connections.len(),
                tunnels: local_tunnels,
                hostnames: local_hosts,
                peers: state
                    .mesh
                    .peers()
                    .into_iter()
                    .map(|p| p.addr)
                    .filter(|a| !a.is_empty())
                    .collect(),
            };
            if let Err(e) = write_mesh_frame(&mut stream, &ack).await {
                opentun_core::metrics::errors_inc("mesh_protocol");
                tracing::warn!(%e, "failed to write mesh gossip ack");
            }
        }
        MeshRequest::ForwardHttp {
            auth,
            mut guard,
            tunnel_id,
            host,
            forwarded_proto,
            method,
            uri,
            headers,
            body,
            is_upgrade,
        } => {
            if !runtime
                .auth
                .verify_inbound_auth(&auth, peer_has_verified_cert)
            {
                opentun_core::metrics::errors_inc("mesh_auth");
                tracing::warn!(%host, "rejecting unauthorized mesh HTTP forward");
                let _ = write_mesh_frame(
                    &mut stream,
                    &MeshResponse::Error {
                        code: 401,
                        message: "unauthorized mesh peer".into(),
                    },
                )
                .await;
                return;
            }
            let local_pop = state.pop_location();
            // Clamp peer-supplied max_hops to this PoP's configured limit so inbound peers cannot inflate hop budgets.
            guard.max_hops = guard.max_hops.min(runtime.max_hops);
            if let Err(e) = guard.validate_inbound(&local_pop) {
                opentun_core::metrics::errors_inc("mesh_loop");
                tracing::warn!(%host, %e, "rejecting looped mesh HTTP forward");
                let _ = write_mesh_frame(
                    &mut stream,
                    &MeshResponse::Error {
                        code: 508,
                        message: e.to_string(),
                    },
                )
                .await;
                return;
            }
            handle_inbound_http_forward(
                stream,
                state,
                runtime,
                guard,
                tunnel_id,
                host,
                forwarded_proto,
                method,
                uri,
                headers,
                body,
                is_upgrade,
            )
            .await;
        }
        MeshRequest::ForwardTcp {
            auth,
            mut guard,
            tunnel_id,
            routing_key,
            target_host,
            target_port,
            raw_stream,
        } => {
            if !runtime
                .auth
                .verify_inbound_auth(&auth, peer_has_verified_cert)
            {
                opentun_core::metrics::errors_inc("mesh_auth");
                tracing::warn!(%target_host, target_port, "rejecting unauthorized mesh TCP forward");
                let _ = write_mesh_frame(
                    &mut stream,
                    &MeshResponse::Error {
                        code: 401,
                        message: "unauthorized mesh peer".into(),
                    },
                )
                .await;
                return;
            }
            let local_pop = state.pop_location();
            // Clamp peer-supplied max_hops to this PoP's configured limit so inbound peers cannot inflate hop budgets.
            guard.max_hops = guard.max_hops.min(runtime.max_hops);
            if let Err(e) = guard.validate_inbound(&local_pop) {
                opentun_core::metrics::errors_inc("mesh_loop");
                tracing::warn!(%target_host, target_port, %e, "rejecting looped mesh TCP forward");
                let _ = write_mesh_frame(
                    &mut stream,
                    &MeshResponse::Error {
                        code: 508,
                        message: e.to_string(),
                    },
                )
                .await;
                return;
            }
            handle_inbound_tcp_forward(
                stream,
                state,
                runtime,
                guard,
                tunnel_id,
                routing_key,
                target_host,
                target_port,
                raw_stream,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_http_forward(
    mut peer_stream: Box<dyn AsyncReadWrite + Send + Unpin>,
    state: Arc<EdgeState>,
    runtime: Arc<MeshRuntime>,
    guard: MeshForwardGuard,
    tunnel_id: Option<[u8; 16]>,
    host: String,
    forwarded_proto: String,
    method: String,
    uri: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    is_upgrade_request: bool,
) {
    // 1. Validate tunnel_id/host consistency when both are supplied so a peer
    // cannot pair an unrelated tunnel_id with a different local hostname.
    if let Some(tid) = tunnel_id {
        if !host.is_empty() {
            if let Some((host_tid, _)) = crate::router::resolve_transport_for_host(&state, &host) {
                if host_tid != tid {
                    opentun_core::metrics::errors_inc("mesh_routing");
                    tracing::warn!(%host, "rejecting mesh HTTP forward with mismatched tunnel_id for host");
                    let _ = write_mesh_frame(
                        &mut peer_stream,
                        &MeshResponse::Error {
                            code: 403,
                            message: "tunnel_id does not match target host".into(),
                        },
                    )
                    .await;
                    return;
                }
            }
        }
    }

    // 2. Try local origin first.
    let resolved_local = if let Some(tid) = tunnel_id {
        state
            .connections
            .get(&tid)
            .map(|c| (tid, c.value().clone()))
            .or_else(|| {
                crate::router::resolve_transport_for_host(&state, &host)
                    .and_then(|(t, c)| c.map(|conn| (t, conn)))
            })
    } else {
        crate::router::resolve_transport_for_host(&state, &host)
            .and_then(|(t, c)| c.map(|conn| (t, conn)))
    };

    let Some((tid, conn)) = resolved_local else {
        // Not connected locally: attempt multi-hop forward (enforcing max_hops & visited).
        match runtime
            .forward_http(
                &state,
                tunnel_id,
                &host,
                &forwarded_proto,
                &method,
                &uri,
                headers,
                body,
                is_upgrade_request,
                &guard,
            )
            .await
        {
            Ok(MeshHttpForwardOutcome::Response {
                status,
                headers,
                body,
            }) => {
                let _ = write_mesh_frame(
                    &mut peer_stream,
                    &MeshResponse::HttpResult {
                        status,
                        headers,
                        body,
                        is_upgrade: false,
                    },
                )
                .await;
            }
            Ok(MeshHttpForwardOutcome::Upgraded {
                headers,
                peer_stream: mut upstream_peer,
            }) => {
                if write_mesh_frame(
                    &mut peer_stream,
                    &MeshResponse::HttpResult {
                        status: 101,
                        headers,
                        body: Vec::new(),
                        is_upgrade: true,
                    },
                )
                .await
                .is_ok()
                {
                    let _ =
                        tokio::io::copy_bidirectional(&mut peer_stream, &mut upstream_peer).await;
                }
            }
            Err(MeshForwardError::LoopDetected(msg)) => {
                let _ = write_mesh_frame(
                    &mut peer_stream,
                    &MeshResponse::Error {
                        code: 508,
                        message: msg,
                    },
                )
                .await;
            }
            Err(_) => {
                let _ = write_mesh_frame(
                    &mut peer_stream,
                    &MeshResponse::Error {
                        code: 502,
                        message: "no origin available".into(),
                    },
                )
                .await;
            }
        }
        return;
    };

    if state.is_tunnel_draining_bytes(tid) {
        let _ = write_mesh_frame(
            &mut peer_stream,
            &MeshResponse::Error {
                code: 503,
                message: "tunnel draining".into(),
            },
        )
        .await;
        return;
    }

    let zero_copy = state
        .conn_capabilities
        .get(&tid)
        .map(|c| *c.value() & opentun_proto::ZERO_COPY != 0)
        .unwrap_or(false);

    let (origin_stream, ()) = match conn.open_bi().await {
        Ok(s) => s,
        Err(e) => {
            let _ = write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::Error {
                    code: 502,
                    message: format!("origin open_bi failed: {e}"),
                },
            )
            .await;
            return;
        }
    };
    let mut framed = Framed::new(origin_stream, FrameCodec::new());
    let has_body = !body.is_empty();
    let content_length = if has_body { Some(body.len()) } else { None };
    let http_head = HttpRequestHead {
        method,
        uri,
        headers,
        has_body,
        content_length,
    };

    if send_proto_envelope(&mut framed, MessageKind::HttpRequestHead, &http_head)
        .await
        .is_err()
    {
        let _ = write_mesh_frame(
            &mut peer_stream,
            &MeshResponse::Error {
                code: 502,
                message: "origin send failed".into(),
            },
        )
        .await;
        return;
    }

    if zero_copy {
        if has_body && framed.get_mut().write_all(&body).await.is_err() {
            let _ = write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::Error {
                    code: 502,
                    message: "origin body write failed".into(),
                },
            )
            .await;
            return;
        }
        let _ = framed.get_mut().flush().await;
        if !is_upgrade_request {
            let _ = framed.get_mut().shutdown().await;
        }
    } else {
        if has_body {
            let chunk = BodyChunk { bytes: body };
            if send_proto_envelope(&mut framed, MessageKind::BodyChunk, &chunk)
                .await
                .is_err()
            {
                let _ = write_mesh_frame(
                    &mut peer_stream,
                    &MeshResponse::Error {
                        code: 502,
                        message: "origin chunk write failed".into(),
                    },
                )
                .await;
                return;
            }
        }
        if !is_upgrade_request {
            let end = BodyEnd { trailers: vec![] };
            let _ = send_proto_envelope(&mut framed, MessageKind::BodyEnd, &end).await;
        }
        let _ = framed.flush().await;
    }

    let mut status = 502u16;
    let mut resp_headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut resp_body: Vec<u8> = Vec::new();
    let mut is_upgrade = false;

    if zero_copy {
        if let Ok(Some(Ok(b))) = tokio::time::timeout(FORWARD_TIMEOUT, framed.next()).await {
            if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                if env.kind == MessageKind::HttpResponseHead {
                    if let Ok(h) = opentun_proto::decode::<HttpResponseHead>(&env.payload) {
                        status = h.status;
                        is_upgrade = status == 101;
                        resp_headers = h.headers;
                    }
                }
            }
        }
        if is_upgrade {
            if write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::HttpResult {
                    status: 101,
                    headers: resp_headers,
                    body: Vec::new(),
                    is_upgrade: true,
                },
            )
            .await
            .is_ok()
            {
                bridge_mesh_raw_ws(peer_stream, framed).await;
            }
            return;
        }
        // Cross-PoP HTTP responses are sent in a single `MeshResponse::HttpResult` frame
        // bounded by `MAX_MESH_FRAME_SIZE` (WebSocket upgrades switch to raw streaming above).
        // Reject with 502 rather than silently truncating oversized response bodies.
        let buf = framed.read_buffer_mut();
        resp_body = buf.split().freeze().to_vec();
        let mut exceeded_limit = resp_body.len() > MAX_MESH_FRAME_SIZE;
        if !exceeded_limit {
            let stream_ref = framed.get_mut();
            let mut tmp = vec![0u8; 8192];
            loop {
                match tokio::time::timeout(FORWARD_TIMEOUT, stream_ref.read(&mut tmp)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        if resp_body.len() + n > MAX_MESH_FRAME_SIZE {
                            exceeded_limit = true;
                            break;
                        }
                        resp_body.extend_from_slice(&tmp[..n]);
                    }
                }
            }
        }
        if exceeded_limit {
            opentun_core::metrics::errors_inc("mesh_forward");
            tracing::warn!(%host, max_bytes = MAX_MESH_FRAME_SIZE, "origin HTTP response exceeded mesh frame limit");
            let _ = write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::Error {
                    code: 502,
                    message: "origin response body exceeds mesh frame limit".into(),
                },
            )
            .await;
            return;
        }
    } else {
        let mut exceeded_limit = false;
        loop {
            let bytes = match tokio::time::timeout(FORWARD_TIMEOUT, framed.next()).await {
                Ok(Some(Ok(b))) => b,
                _ => break,
            };
            let Ok(env) = opentun_proto::decode::<Envelope>(&bytes) else {
                break;
            };
            match env.kind {
                MessageKind::HttpResponseHead => {
                    if let Ok(h) = opentun_proto::decode::<HttpResponseHead>(&env.payload) {
                        status = h.status;
                        is_upgrade = status == 101;
                        resp_headers = h.headers;
                    }
                }
                MessageKind::BodyChunk => {
                    if let Ok(c) = opentun_proto::decode::<BodyChunk>(&env.payload) {
                        if resp_body.len() + c.bytes.len() > MAX_MESH_FRAME_SIZE {
                            exceeded_limit = true;
                            break;
                        }
                        resp_body.extend(c.bytes);
                    }
                }
                MessageKind::BodyEnd => break,
                _ => {}
            }
            if is_upgrade {
                break;
            }
        }
        if exceeded_limit {
            opentun_core::metrics::errors_inc("mesh_forward");
            tracing::warn!(%host, max_bytes = MAX_MESH_FRAME_SIZE, "origin HTTP response exceeded mesh frame limit");
            let _ = write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::Error {
                    code: 502,
                    message: "origin response body exceeds mesh frame limit".into(),
                },
            )
            .await;
            return;
        }
        if is_upgrade {
            if write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::HttpResult {
                    status: 101,
                    headers: resp_headers,
                    body: Vec::new(),
                    is_upgrade: true,
                },
            )
            .await
            .is_ok()
            {
                bridge_mesh_ws(peer_stream, framed).await;
            }
            return;
        }
    }

    let _ = write_mesh_frame(
        &mut peer_stream,
        &MeshResponse::HttpResult {
            status,
            headers: resp_headers,
            body: resp_body,
            is_upgrade: false,
        },
    )
    .await;
}

/// Bridge raw WebSocket bytes on `peer_stream` to raw bytes on `framed` (used in `zero_copy` mode).
async fn bridge_mesh_raw_ws(
    mut peer_stream: Box<dyn AsyncReadWrite + Send + Unpin>,
    mut framed: Framed<Box<dyn AsyncReadWrite + Send + Unpin>, FrameCodec>,
) {
    let buffered = framed.read_buffer_mut().split().freeze();
    if !buffered.is_empty() {
        if peer_stream.write_all(&buffered).await.is_err() {
            let _ = peer_stream.shutdown().await;
            return;
        }
        let _ = peer_stream.flush().await;
    }
    if let Err(e) = tokio::io::copy_bidirectional(&mut peer_stream, framed.get_mut()).await {
        tracing::debug!(%e, "mesh raw ws bridge ended with io error");
    }
    let _ = peer_stream.shutdown().await;
    let _ = framed.get_mut().shutdown().await;
}

/// Bridge raw WebSocket bytes on `peer_stream` to framed `BodyChunk`/`BodyEnd` envelopes on `framed`.
async fn bridge_mesh_ws(
    mut peer_stream: Box<dyn AsyncReadWrite + Send + Unpin>,
    framed: Framed<Box<dyn AsyncReadWrite + Send + Unpin>, FrameCodec>,
) {
    let (mut sink, mut stream) = framed.split();
    let mut buf = [0u8; 8192];
    loop {
        tokio::select! {
            r = peer_stream.read(&mut buf) => {
                match r {
                    Ok(0) => {
                        if let Ok(payload) = opentun_proto::encode(&BodyEnd { trailers: vec![] }) {
                            let env = Envelope::new(MessageKind::BodyEnd, payload);
                            if let Ok(frame) = opentun_proto::encode(&env) {
                                let _ = sink.send(Bytes::from(frame)).await;
                            }
                        }
                        break;
                    }
                    Ok(n) => {
                        let chunk = BodyChunk { bytes: buf[..n].to_vec() };
                        if let Ok(payload) = opentun_proto::encode(&chunk) {
                            let env = Envelope::new(MessageKind::BodyChunk, payload);
                            if let Ok(frame) = opentun_proto::encode(&env) {
                                if sink.send(Bytes::from(frame)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            msg = stream.next() => {
                match msg {
                    Some(Ok(b)) => {
                        if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                            if env.kind == MessageKind::BodyChunk {
                                if let Ok(c) = opentun_proto::decode::<BodyChunk>(&env.payload) {
                                    if peer_stream.write_all(&c.bytes).await.is_err() {
                                        break;
                                    }
                                    let _ = peer_stream.flush().await;
                                }
                            } else if env.kind == MessageKind::BodyEnd {
                                let _ = peer_stream.shutdown().await;
                                break;
                            }
                        }
                    }
                    _ => break,
                }
            }
        }
    }
    let _ = peer_stream.shutdown().await;
    let _ = sink.flush().await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_tcp_forward(
    mut peer_stream: Box<dyn AsyncReadWrite + Send + Unpin>,
    state: Arc<EdgeState>,
    runtime: Arc<MeshRuntime>,
    guard: MeshForwardGuard,
    tunnel_id: Option<[u8; 16]>,
    routing_key: Option<String>,
    target_host: String,
    target_port: u16,
    raw_stream: bool,
) {
    let local_transport = find_local_tcp_transport(&state, tunnel_id, routing_key.as_deref());
    let Some((tid, transport)) = local_transport else {
        // Multi-hop fallback (enforces max_hops & visited).
        match runtime
            .forward_tcp(
                &state,
                tunnel_id,
                routing_key,
                target_host,
                target_port,
                raw_stream,
                &guard,
            )
            .await
        {
            Ok(mut upstream_peer) => {
                if write_mesh_frame(
                    &mut peer_stream,
                    &MeshResponse::TcpAck {
                        ok: true,
                        error: None,
                    },
                )
                .await
                .is_ok()
                {
                    let _ =
                        tokio::io::copy_bidirectional(&mut peer_stream, &mut upstream_peer).await;
                }
            }
            Err(MeshForwardError::LoopDetected(msg)) => {
                let _ = write_mesh_frame(
                    &mut peer_stream,
                    &MeshResponse::Error {
                        code: 508,
                        message: msg,
                    },
                )
                .await;
            }
            Err(e) => {
                let _ = write_mesh_frame(
                    &mut peer_stream,
                    &MeshResponse::Error {
                        code: 502,
                        message: format!("{e:?}"),
                    },
                )
                .await;
            }
        }
        return;
    };

    if let Some(id) = tid {
        if state.is_tunnel_draining_bytes(id) {
            let _ = write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::Error {
                    code: 503,
                    message: "tunnel draining".into(),
                },
            )
            .await;
            return;
        }
    }

    let Ok((mut origin_stream, ())) = transport.open_bi().await else {
        let _ = write_mesh_frame(
            &mut peer_stream,
            &MeshResponse::Error {
                code: 502,
                message: "origin open_bi failed".into(),
            },
        )
        .await;
        return;
    };

    if !raw_stream {
        let (resolved_host, resolved_port) = if target_port > 0 {
            (target_host, target_port)
        } else {
            tid.and_then(|id| {
                state
                    .public_port_tcp_targets
                    .get(&id)
                    .map(|e| e.value().clone())
            })
            .or_else(|| state.tcp_target.clone())
            .unwrap_or((target_host, target_port))
        };
        let mut framed = Framed::new(origin_stream, FrameCodec::new());
        let open = TcpOpen {
            target_host: resolved_host,
            target_port: resolved_port,
        };
        if send_proto_envelope(&mut framed, MessageKind::TcpOpen, &open)
            .await
            .is_err()
            || framed.flush().await.is_err()
        {
            let _ = write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::Error {
                    code: 502,
                    message: "origin TcpOpen failed".into(),
                },
            )
            .await;
            return;
        }
        let ack_ok = match tokio::time::timeout(STREAM_TIMEOUT, framed.next()).await {
            Ok(Some(Ok(bytes))) => match opentun_proto::decode::<Envelope>(&bytes) {
                Ok(env) if env.kind == MessageKind::TcpAck => {
                    opentun_proto::decode::<TcpAck>(&env.payload)
                        .map(|a| a.ok)
                        .unwrap_or(false)
                }
                _ => false,
            },
            _ => false,
        };
        if !ack_ok {
            let _ = write_mesh_frame(
                &mut peer_stream,
                &MeshResponse::Error {
                    code: 502,
                    message: "origin rejected TcpOpen".into(),
                },
            )
            .await;
            return;
        }
        if write_mesh_frame(
            &mut peer_stream,
            &MeshResponse::TcpAck {
                ok: true,
                error: None,
            },
        )
        .await
        .is_err()
        {
            return;
        }
        let buffered = framed.read_buffer().to_vec();
        let mut inner = framed.into_inner();
        if !buffered.is_empty() && peer_stream.write_all(&buffered).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut peer_stream, &mut inner).await;
    } else {
        if write_mesh_frame(
            &mut peer_stream,
            &MeshResponse::TcpAck {
                ok: true,
                error: None,
            },
        )
        .await
        .is_err()
        {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut peer_stream, &mut origin_stream).await;
    }
}

type LocalTcpTransport = (Option<[u8; 16]>, Arc<dyn TunnelTransport + Send + Sync>);

fn find_local_tcp_transport(
    state: &EdgeState,
    tunnel_id: Option<[u8; 16]>,
    routing_key: Option<&str>,
) -> Option<LocalTcpTransport> {
    if let Some(tid) = tunnel_id {
        if let Some(c) = state.connections.get(&tid) {
            return Some((Some(tid), c.value().clone()));
        }
    }
    if let Some(rk) = routing_key {
        if let Some(tid) = parse_tunnel_id_hex(rk) {
            if let Some(c) = state.connections.get(&tid) {
                return Some((Some(tid), c.value().clone()));
            }
        }
        if let Some(list) = state.tenant_connections.get(rk) {
            for tid in list.value() {
                if let Some(c) = state.connections.get(tid) {
                    return Some((Some(*tid), c.value().clone()));
                }
            }
        }
        if let Some(fbs) = state.fallback_connections.get(rk) {
            if let Some(t) = fbs.value().first() {
                return Some((None, t.clone()));
            }
        }
    }
    None
}

pub fn parse_tunnel_id_hex(s: &str) -> Option<[u8; 16]> {
    let hex = s.trim();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

async fn send_proto_envelope<T: serde::Serialize>(
    framed: &mut Framed<Box<dyn AsyncReadWrite + Send + Unpin>, FrameCodec>,
    kind: MessageKind,
    value: &T,
) -> Result<(), ()> {
    let payload = opentun_proto::encode(value).map_err(|_| ())?;
    let env = Envelope::new(kind, payload);
    let frame = opentun_proto::encode(&env).map_err(|_| ())?;
    framed.send(Bytes::from(frame)).await.map_err(|_| ())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_inbound_auth_supports_token_or_mtls_and_rejects_wrong_token() {
        let cfg = MeshAuthConfig {
            token: Some("mesh-secret".to_string()),
            token_hash: None,
            uses_mtls: true,
            tls_server: opentun_core::tls::dev_server_config(),
            tls_client: opentun_core::tls::dev_client_config(),
            server_name: None,
        };
        assert!(cfg.verify_inbound_auth(&MeshAuth { token: None }, true));
        assert!(cfg.verify_inbound_auth(
            &MeshAuth {
                token: Some("mesh-secret".to_string())
            },
            false
        ));
        assert!(!cfg.verify_inbound_auth(
            &MeshAuth {
                token: Some("wrong".to_string())
            },
            true
        ));
        assert!(!cfg.verify_inbound_auth(&MeshAuth { token: None }, false));
        assert_eq!(cfg.outbound_auth().token.as_deref(), Some("mesh-secret"));
    }

    #[test]
    fn parse_tunnel_id_hex_validates_length_and_digits() {
        assert_eq!(
            parse_tunnel_id_hex("01010101010101010101010101010101"),
            Some([0x01; 16])
        );
        assert_eq!(parse_tunnel_id_hex("too-short"), None);
        assert_eq!(
            parse_tunnel_id_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
            None
        );
    }

    #[cfg(feature = "dev-tls")]
    #[test]
    fn auth_config_debug_sni_and_from_edge_config() {
        let cfg = MeshAuthConfig::dev_with_token(Some("super-secret".into()))
            .with_server_name("mesh.example.internal");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(dbg.contains("has_token: true"));
        assert!(!cfg.uses_mtls());
        let _ = cfg.tls_server();

        let empty_edge_cfg = opentun_core::config::EdgeConfig::default();
        assert!(MeshAuthConfig::from_edge_config(&empty_edge_cfg).is_err());

        let tok_edge_cfg = opentun_core::config::EdgeConfig {
            mesh_token: Some("tok-123".into()),
            ..Default::default()
        };
        let built = MeshAuthConfig::from_edge_config(&tok_edge_cfg).unwrap();
        assert_eq!(built.outbound_auth().token.as_deref(), Some("tok-123"));

        let bad_pem_cfg = opentun_core::config::EdgeConfig {
            mesh_ca_path: Some("-----BEGIN FAKE-----".into()),
            mesh_cert_path: Some("-----BEGIN FAKE-----".into()),
            mesh_key_path: Some("-----BEGIN FAKE-----".into()),
            ..Default::default()
        };
        assert!(MeshAuthConfig::from_edge_config(&bad_pem_cfg).is_err());

        let pool_default = MeshClientPool::new(opentun_core::tls::dev_client_config(), None);
        assert_eq!(pool_default.resolve_sni("127.0.0.1:7844"), "localhost");
        assert_eq!(pool_default.resolve_sni("[::1]:7844"), "localhost");
        assert_eq!(
            pool_default.resolve_sni("pop-eu.internal:7844"),
            "pop-eu.internal"
        );
        assert_eq!(pool_default.pooled_count(), 0);
        pool_default.evict_generation("127.0.0.1:7844", 1);
        pool_default.evict("127.0.0.1:7844");

        let pool_named = MeshClientPool::new(
            opentun_core::tls::dev_client_config(),
            Some("custom-sni".into()),
        );
        assert_eq!(pool_named.resolve_sni("10.0.0.1:7844"), "custom-sni");
    }

    #[cfg(feature = "dev-tls")]
    #[test]
    fn probe_summary_candidates_gossip_and_peer_merge() {
        let ok = MeshProbeSummary {
            probed: 2,
            healthy: 2,
            failed: 0,
            pruned_placements: 0,
        };
        assert!(!ok.is_degraded());
        assert!(!ok.is_partitioned());

        let deg = MeshProbeSummary {
            probed: 2,
            healthy: 1,
            failed: 1,
            pruned_placements: 0,
        };
        assert!(deg.is_degraded());
        assert!(!deg.is_partitioned());

        let part = MeshProbeSummary {
            probed: 2,
            healthy: 0,
            failed: 2,
            pruned_placements: 1,
        };
        assert!(part.is_degraded());
        assert!(part.is_partitioned());

        let state = EdgeState::new();
        let addr: SocketAddr = "127.0.0.1:7844".parse().unwrap();
        let rt = MeshRuntime::new(
            MeshAuthConfig::dev_with_token(Some("tok".into())),
            0,
            Duration::from_secs(5),
        );
        assert!(rt.listen_addr().is_none());
        rt.set_listen_addr(addr);
        assert_eq!(rt.listen_addr(), Some(addr));

        // Peer discovery merge skips self/empty/existing and adds new peer
        state
            .mesh
            .add_peer(Peer::new("pop-existing", "10.0.0.1:7844"));
        merge_discovered_peers(
            &state,
            Some(addr),
            &[
                "".into(),
                state.pop_location(),
                addr.to_string(),
                "10.0.0.1:7844".into(),
                "10.0.0.2:7844".into(),
            ],
        );
        assert_eq!(state.mesh.peers().len(), 2);

        // Candidate selection for HTTP & TCP
        let tid = [0x22u8; 16];
        let tid_hex = opentun_core::auth::hex_encode(&tid);
        state.mesh.replace_pop_placements(
            "pop-existing",
            &[tid_hex.clone(), "tenant-a".into()],
            &BTreeMap::from([("app.example.com".into(), tid_hex)]),
        );
        let guard = MeshForwardGuard::new(2);
        assert_eq!(
            rt.select_http_candidates(&state, Some(tid), "", &guard)
                .len(),
            1
        );
        assert_eq!(
            rt.select_http_candidates(&state, None, "app.example.com", &guard)
                .len(),
            1
        );
        assert_eq!(
            rt.select_tcp_candidates(&state, Some(tid), None, &guard)
                .len(),
            1
        );
        assert_eq!(
            rt.select_tcp_candidates(&state, None, Some("tenant-a"), &guard)
                .len(),
            1
        );

        let (keys, hosts) = collect_local_gossip(&state);
        assert!(keys.is_empty());
        assert!(hosts.is_empty());
        assert!(find_local_tcp_transport(&state, Some(tid), Some("tenant-a")).is_none());
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn runtime_probe_and_forward_error_paths() {
        let state = EdgeState::new();
        let rt = MeshRuntime::new(
            MeshAuthConfig::dev_with_token(Some("tok".into())),
            2,
            Duration::from_secs(5),
        );

        // No peers -> empty summary
        let empty = rt.probe_all_peers(&state).await;
        assert_eq!(empty.probed, 0);

        // Forward with no candidates returns NoPeers / NoRoute
        let guard = MeshForwardGuard::new(2);
        let http_res = rt
            .forward_http(
                &state,
                None,
                "missing.example.com",
                "https",
                "GET",
                "/",
                vec![],
                vec![],
                false,
                &guard,
            )
            .await;
        assert!(http_res.is_err());

        let tcp_res = rt
            .forward_tcp(
                &state,
                None,
                Some("missing".to_string()),
                "127.0.0.1".into(),
                8080,
                true,
                &guard,
            )
            .await;
        assert!(tcp_res.is_err());

        // Add unreachable peer and probe once
        state.mesh.add_peer(Peer::new("pop-dead", "127.0.0.1:1"));
        let summary = rt.probe_all_peers(&state).await;
        assert_eq!(summary.probed, 1);
        assert_eq!(summary.failed, 1);
        assert!(summary.is_degraded());
        assert!(summary.is_partitioned());
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn server_handles_ping_gossip_conflict_loop_and_pool_eviction() {
        opentun_core::tls::install_crypto();
        let state = Arc::new(EdgeState::new());
        let auth = MeshAuthConfig::dev_with_token(Some("tok".into()));
        let server_rt = Arc::new(MeshRuntime::new(auth.clone(), 2, Duration::from_secs(5)));
        let shutdown = opentun_core::CancellationToken::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _srv = server_rt.spawn_server(listener, state.clone(), shutdown.clone());
        let addr_str = addr.to_string();

        let client_rt = MeshRuntime::new(auth.clone(), 2, Duration::from_secs(5));

        // 1. GossipProbe with wrong token -> 401
        let (gen1, mut s1) = client_rt
            .pool
            .open_stream_with_gen(&addr_str)
            .await
            .unwrap();
        assert_eq!(client_rt.pool.pooled_count(), 1);
        write_mesh_frame(
            &mut s1,
            &MeshRequest::GossipProbe {
                auth: MeshAuth {
                    token: Some("wrong".into()),
                },
                pop_id: "pop-b".into(),
                region: None,
                mesh_addr: None,
                load: 0,
                tunnels: vec![],
                hostnames: BTreeMap::new(),
                peers: vec![],
            },
        )
        .await
        .unwrap();
        let r1: MeshResponse = read_mesh_frame(&mut s1).await.unwrap();
        assert!(matches!(r1, MeshResponse::Error { code: 401, .. }));

        // 2. GossipProbe with valid token (reuses pooled Yamux session) -> registers pop-b & returns GossipAck
        let (gen2, mut s2) = client_rt
            .pool
            .open_stream_with_gen(&addr_str)
            .await
            .unwrap();
        assert_eq!(gen1, gen2);
        write_mesh_frame(
            &mut s2,
            &MeshRequest::GossipProbe {
                auth: auth.outbound_auth(),
                pop_id: "pop-b".into(),
                region: Some("eu".into()),
                mesh_addr: Some("10.0.0.9:7844".into()),
                load: 1,
                tunnels: vec!["t1".into()],
                hostnames: BTreeMap::new(),
                peers: vec![],
            },
        )
        .await
        .unwrap();
        let r2: MeshResponse = read_mesh_frame(&mut s2).await.unwrap();
        assert!(matches!(r2, MeshResponse::GossipAck { .. }));

        // 3. GossipProbe with conflicting address for pop-b -> 403
        let mut s4 = client_rt.pool.open_stream(&addr_str).await.unwrap();
        write_mesh_frame(
            &mut s4,
            &MeshRequest::GossipProbe {
                auth: auth.outbound_auth(),
                pop_id: "pop-b".into(),
                region: None,
                mesh_addr: Some("10.0.0.10:7844".into()),
                load: 0,
                tunnels: vec![],
                hostnames: BTreeMap::new(),
                peers: vec![],
            },
        )
        .await
        .unwrap();
        let r4: MeshResponse = read_mesh_frame(&mut s4).await.unwrap();
        assert!(matches!(r4, MeshResponse::Error { code: 403, .. }));

        // 4. Inbound ForwardHttp & ForwardTcp with looped guard -> 508
        let mut looped = MeshForwardGuard::new(2);
        looped.visited.push(state.pop_location());

        let mut s5 = client_rt.pool.open_stream(&addr_str).await.unwrap();
        write_mesh_frame(
            &mut s5,
            &MeshRequest::ForwardHttp {
                auth: auth.outbound_auth(),
                guard: looped.clone(),
                tunnel_id: None,
                host: "app.example.com".into(),
                forwarded_proto: "https".into(),
                method: "GET".into(),
                uri: "/".into(),
                headers: vec![],
                body: vec![],
                is_upgrade: false,
            },
        )
        .await
        .unwrap();
        let r5: MeshResponse = read_mesh_frame(&mut s5).await.unwrap();
        assert!(matches!(r5, MeshResponse::Error { code: 508, .. }));

        let mut s6 = client_rt.pool.open_stream(&addr_str).await.unwrap();
        write_mesh_frame(
            &mut s6,
            &MeshRequest::ForwardTcp {
                auth: auth.outbound_auth(),
                guard: looped.clone(),
                tunnel_id: None,
                routing_key: None,
                target_host: "127.0.0.1".into(),
                target_port: 80,
                raw_stream: true,
            },
        )
        .await
        .unwrap();
        let r6: MeshResponse = read_mesh_frame(&mut s6).await.unwrap();
        assert!(matches!(r6, MeshResponse::Error { code: 508, .. }));

        // 5. Outbound LoopDetected on forward_http & forward_tcp
        assert!(matches!(
            client_rt
                .forward_http(
                    &state,
                    None,
                    "app.example.com",
                    "https",
                    "GET",
                    "/",
                    vec![],
                    vec![],
                    false,
                    &looped,
                )
                .await,
            Err(MeshForwardError::LoopDetected(_))
        ));
        assert!(matches!(
            client_rt
                .forward_tcp(&state, None, None, "127.0.0.1".into(), 80, true, &looped)
                .await,
            Err(MeshForwardError::LoopDetected(_))
        ));

        // 6. evict_generation with wrong gen keeps entry, matching gen removes it
        client_rt.pool.evict_generation(&addr_str, gen1 + 99);
        assert_eq!(client_rt.pool.pooled_count(), 1);
        client_rt.pool.evict_generation(&addr_str, gen1);
        assert_eq!(client_rt.pool.pooled_count(), 0);

        // 7. Unknown host/tunnel with no peers returns 503 over mesh stream
        let mut s7 = client_rt.pool.open_stream(&addr_str).await.unwrap();
        write_mesh_frame(
            &mut s7,
            &MeshRequest::ForwardHttp {
                auth: auth.outbound_auth(),
                guard: MeshForwardGuard::new(2),
                tunnel_id: None,
                host: "unknown.mesh.example".into(),
                forwarded_proto: "https".into(),
                method: "GET".into(),
                uri: "/".into(),
                headers: vec![],
                body: vec![],
                is_upgrade: false,
            },
        )
        .await
        .unwrap();
        let r7: MeshResponse = read_mesh_frame(&mut s7).await.unwrap();
        assert!(matches!(r7, MeshResponse::Error { .. }));

        let mut s8 = client_rt.pool.open_stream(&addr_str).await.unwrap();
        write_mesh_frame(
            &mut s8,
            &MeshRequest::ForwardTcp {
                auth: auth.outbound_auth(),
                guard: MeshForwardGuard::new(2),
                tunnel_id: Some([0x99; 16]),
                routing_key: None,
                target_host: "127.0.0.1".into(),
                target_port: 80,
                raw_stream: true,
            },
        )
        .await
        .unwrap();
        let r8: MeshResponse = read_mesh_frame(&mut s8).await.unwrap();
        assert!(matches!(r8, MeshResponse::Error { .. }));

        // 8. collect_local_gossip + find_local_tcp_transport with active/tenant/fallback entries
        let (edge_io, _origin_io) = tokio::io::duplex(4096);
        let dummy: Arc<dyn opentun_core::TunnelTransport + Send + Sync> =
            Arc::new(YamuxTransport::new_client_io(edge_io));
        let tid = [0x44u8; 16];
        let tid_hex = opentun_core::auth::hex_encode(&tid);
        state.connections.insert(tid, dummy.clone());
        state.connection_tenants.insert(tid, "acme".into());
        state.hostname_to_tunnel.insert("api.acme.test".into(), tid);
        state.tenant_connections.insert("acme".into(), vec![tid]);
        state
            .fallback_connections
            .entry("fb-key".into())
            .or_default()
            .push(dummy);

        let (keys, hosts) = collect_local_gossip(&state);
        assert!(keys.contains(&tid_hex));
        assert!(keys.contains(&"acme".to_string()));
        assert!(keys.contains(&"fb-key".to_string()));
        assert_eq!(hosts.get("api.acme.test"), Some(&tid_hex));

        assert!(find_local_tcp_transport(&state, Some(tid), None).is_some());
        assert!(find_local_tcp_transport(&state, None, Some(&tid_hex)).is_some());
        assert!(find_local_tcp_transport(&state, None, Some("acme")).is_some());
        assert!(find_local_tcp_transport(&state, None, Some("fb-key")).is_some());

        // 9. Unauthorized ForwardHttp & ForwardTcp -> 401
        let mut s9 = client_rt.pool.open_stream(&addr_str).await.unwrap();
        write_mesh_frame(
            &mut s9,
            &MeshRequest::ForwardHttp {
                auth: MeshAuth {
                    token: Some("bad".into()),
                },
                guard: MeshForwardGuard::new(2),
                tunnel_id: None,
                host: "api.acme.test".into(),
                forwarded_proto: "https".into(),
                method: "GET".into(),
                uri: "/".into(),
                headers: vec![],
                body: vec![],
                is_upgrade: false,
            },
        )
        .await
        .unwrap();
        let r9: MeshResponse = read_mesh_frame(&mut s9).await.unwrap();
        assert!(matches!(r9, MeshResponse::Error { code: 401, .. }));

        let mut s10 = client_rt.pool.open_stream(&addr_str).await.unwrap();
        write_mesh_frame(
            &mut s10,
            &MeshRequest::ForwardTcp {
                auth: MeshAuth {
                    token: Some("bad".into()),
                },
                guard: MeshForwardGuard::new(2),
                tunnel_id: Some(tid),
                routing_key: None,
                target_host: "127.0.0.1".into(),
                target_port: 80,
                raw_stream: true,
            },
        )
        .await
        .unwrap();
        let r10: MeshResponse = read_mesh_frame(&mut s10).await.unwrap();
        assert!(matches!(r10, MeshResponse::Error { code: 401, .. }));

        // 10. spawn_prober ticks and exits cleanly on shutdown
        let prober_rt = Arc::new(MeshRuntime::new(auth.clone(), 2, Duration::from_millis(10)));
        let prober_handle = prober_rt.spawn_prober(state.clone(), shutdown.clone());
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 11. Outbound forward_http & forward_tcp to live mesh server (addr_str) returning 502/503 -> MeshForwardError::Upstream
        let fresh_client_rt = MeshRuntime::new(auth.clone(), 2, Duration::from_secs(5));
        let caller_state = Arc::new(EdgeState::new());
        caller_state.mesh.set_local_id("pop-caller");
        caller_state
            .mesh
            .add_peer(Peer::new("pop-srv", addr_str.clone()));
        caller_state.mesh.replace_pop_placements(
            "pop-srv",
            &[opentun_core::auth::hex_encode(&[0x77u8; 16])],
            &BTreeMap::from([(
                "missing-on-srv.example".to_string(),
                opentun_core::auth::hex_encode(&[0x77u8; 16]),
            )]),
        );
        let http_err = fresh_client_rt
            .forward_http(
                &caller_state,
                None,
                "missing-on-srv.example",
                "https",
                "GET",
                "/",
                vec![],
                vec![],
                false,
                &MeshForwardGuard::new(2),
            )
            .await;
        match &http_err {
            Err(MeshForwardError::Upstream(m)) => {
                assert!(m.contains("502: no origin available"), "http m={m}")
            }
            _ => panic!("expected Upstream, got http_err={:?}", http_err.is_ok()),
        }
        let tcp_err = fresh_client_rt
            .forward_tcp(
                &caller_state,
                Some([0x77u8; 16]),
                None,
                "127.0.0.1".into(),
                80,
                true,
                &MeshForwardGuard::new(2),
            )
            .await;
        match &tcp_err {
            Err(MeshForwardError::Upstream(m)) => {
                assert!(m.contains("502") || m.contains("503"), "tcp m={m}")
            }
            _ => panic!("expected Upstream, got tcp_err={:?}", tcp_err.is_ok()),
        }

        shutdown.cancel();
        let _ = prober_handle.await;
    }

    #[test]
    fn from_mtls_pem_and_edge_config_succeed_with_valid_certs() {
        opentun_core::tls::install_crypto();
        let mut ca_params = rcgen::CertificateParams::new(vec!["ca.local".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let ca_pem = ca_cert.pem();
        let cert_pem = leaf_cert.pem();
        let key_pem = leaf_key.serialize_pem();

        let cfg =
            MeshAuthConfig::from_mtls_pem(&ca_pem, &cert_pem, &key_pem, Some("tok".into()), None)
                .unwrap();
        assert!(cfg.uses_mtls());

        let edge_cfg = opentun_core::config::EdgeConfig {
            mesh_ca_path: Some(ca_pem),
            mesh_cert_path: Some(cert_pem),
            mesh_key_path: Some(key_pem),
            ..Default::default()
        };
        let from_cfg = MeshAuthConfig::from_edge_config(&edge_cfg).unwrap();
        assert!(from_cfg.uses_mtls());
    }

    #[tokio::test]
    async fn bridge_mesh_raw_ws_forwards_prebuffered_and_bidirectional_bytes() {
        let (peer_local, mut peer_remote) = tokio::io::duplex(4096);
        let (origin_local, mut origin_remote) = tokio::io::duplex(4096);

        let peer_box: Box<dyn AsyncReadWrite + Send + Unpin> = Box::new(peer_local);
        let origin_box: Box<dyn AsyncReadWrite + Send + Unpin> = Box::new(origin_local);
        let mut framed = Framed::new(origin_box, FrameCodec::new());
        framed.read_buffer_mut().extend_from_slice(b"prebuf-");

        let bridge_task = tokio::spawn(bridge_mesh_raw_ws(peer_box, framed));

        origin_remote.write_all(b"origin-msg").await.unwrap();
        origin_remote.flush().await.unwrap();
        peer_remote.write_all(b"peer-msg").await.unwrap();
        peer_remote.flush().await.unwrap();

        let mut from_origin = [0u8; 64];
        let n1 = peer_remote.read(&mut from_origin).await.unwrap();
        assert!(String::from_utf8_lossy(&from_origin[..n1]).starts_with("prebuf-"));

        let mut from_peer = [0u8; 64];
        let n2 = origin_remote.read(&mut from_peer).await.unwrap();
        assert_eq!(&from_peer[..n2], b"peer-msg");

        drop(peer_remote);
        drop(origin_remote);
        let _ = bridge_task.await;
    }
}
