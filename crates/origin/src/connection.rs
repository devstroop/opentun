use crate::ingress::SharedIngress;
use crate::supervisor::ReloadStatus;
use bytes::Bytes;
use opentun_core::config::{OriginConfig, SharedConfig};
use opentun_proto::{
    self, decode_datagram, encode_datagram, BodyChunk, BodyEnd, ConnectionOptions, Envelope,
    HttpRequestHead, HttpResponseHead, MessageKind, RegisterConnection, RegisterConnectionResponse,
    RegisterDatagramSession, RegisterDatagramSessionResponse, SendLocalConfiguration, TcpAck,
    TcpOpen, TunnelAuth, UnregisterConnection, UnregisterDatagramSession,
    UnregisterDatagramSessionResponse, UpdateConfiguration, UpdateConfigurationResponse,
};
use quinn::Connection as QuinnConnection;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

// (endpoint lifetime is managed by keeping a live handle until connect_once returns)

pub(crate) enum SessionOutcomeErr {
    Fatal(anyhow::Error),
    Retry(anyhow::Error),
}

pub(crate) fn build_quic_client_config(
    dev_mode: bool,
    ca_path: Option<&str>,
    pinned_cert: Option<&str>,
    tls_min_version: Option<&str>,
) -> anyhow::Result<quinn::ClientConfig> {
    let client_config = if dev_mode {
        #[cfg(feature = "dev-tls")]
        {
            opentun_core::tls::dev_client_config()
        }
        #[cfg(not(feature = "dev-tls"))]
        {
            opentun_core::tls::client_config_with_ca_or_pinned(
                ca_path.map(std::path::Path::new),
                pinned_cert.map(std::path::Path::new),
                tls_min_version,
            )?
        }
    } else {
        opentun_core::tls::client_config_with_ca_or_pinned(
            ca_path.map(std::path::Path::new),
            pinned_cert.map(std::path::Path::new),
            tls_min_version,
        )?
    };
    let quic_client_config =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config.as_ref().clone())?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_client_config));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

pub(crate) fn validate_registration_response(
    resp_env: Envelope,
) -> Result<RegisterConnectionResponse, SessionOutcomeErr> {
    if resp_env.kind == MessageKind::Error {
        let (msg, retryable) =
            match opentun_proto::decode::<opentun_proto::ProtoErrorPayload>(&resp_env.payload) {
                Ok(p) => (p.message, p.retryable),
                Err(_) => (
                    String::from_utf8_lossy(&resp_env.payload).into_owned(),
                    false,
                ),
            };
        let err = anyhow::anyhow!("edge registration failed: {}", msg);
        return Err(if retryable {
            SessionOutcomeErr::Retry(err)
        } else {
            SessionOutcomeErr::Fatal(err)
        });
    }
    if resp_env.kind != MessageKind::RegisterConnectionResponse {
        return Err(SessionOutcomeErr::Retry(anyhow::anyhow!(
            "unexpected response kind"
        )));
    }
    if resp_env.version < opentun_proto::PROTOCOL_VERSION {
        return Err(SessionOutcomeErr::Fatal(anyhow::anyhow!(
            "edge protocol version below origin minimum"
        )));
    }
    let resp: RegisterConnectionResponse =
        opentun_proto::decode(&resp_env.payload).map_err(|e| SessionOutcomeErr::Retry(e.into()))?;
    if opentun_proto::PROTOCOL_VERSION < resp.min_protocol_version {
        return Err(SessionOutcomeErr::Fatal(anyhow::anyhow!(
            "edge requires newer protocol than origin supports"
        )));
    }
    if opentun_proto::validation::Validate::validate(&resp).is_err() {
        return Err(SessionOutcomeErr::Fatal(anyhow::anyhow!(
            "invalid registration response"
        )));
    }
    Ok(resp)
}

pub struct OriginConnection {
    pub edge_addr: String,
    pub server_name: String,
    pub conn_index: u8,
    pub config: SharedConfig<OriginConfig>,
    pub token: CancellationToken,
    pub http_upstream: Option<std::net::SocketAddr>,
    pub ingress: Option<SharedIngress>,
    pub reload_status: Option<Arc<std::sync::Mutex<ReloadStatus>>>,
    pub config_notify: Option<Arc<tokio::sync::Notify>>,
}

impl OriginConnection {
    pub async fn run(&self) {
        self.run_with_tracker(None).await;
    }

    pub async fn run_with_tracker(&self, tracker: Option<crate::supervisor::ConnTracker>) {
        self.run_with_tracker_pinned(tracker, false).await;
    }

    pub(crate) async fn run_with_tracker_pinned(
        &self,
        tracker: Option<crate::supervisor::ConnTracker>,
        pin_edge_addr: bool,
    ) {
        let mut backoff = opentun_core::reconnect::Backoff::new(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(30),
        )
        .with_jitter(0.3);
        let circuit = opentun_core::circuit_breaker::CircuitBreaker::new(
            5,
            std::time::Duration::from_secs(30),
        );
        loop {
            if self.token.is_cancelled() {
                return;
            }
            if !circuit.allow_request() {
                if let Some(ref t) = tracker {
                    t.set_state(self.conn_index, crate::supervisor::ConnState::Disconnected);
                }
                tracing::warn!(
                    conn_index = self.conn_index,
                    "circuit breaker open; waiting"
                );
                tokio::select! {
                    _ = self.token.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                }
                continue;
            }
            if let Some(ref t) = tracker {
                t.set_state(self.conn_index, crate::supervisor::ConnState::Connecting);
            }
            match self.connect_once(tracker.as_ref(), pin_edge_addr).await {
                Ok(()) => {
                    circuit.record_success();
                    backoff.reset();
                    if let Some(ref t) = tracker {
                        t.set_state(self.conn_index, crate::supervisor::ConnState::Disconnected);
                    }
                }
                Err(SessionOutcomeErr::Fatal(e)) => {
                    if let Some(ref t) = tracker {
                        t.set_state(self.conn_index, crate::supervisor::ConnState::Disconnected);
                    }
                    tracing::error!(
                        error = %e,
                        conn_index = self.conn_index,
                        "fatal origin registration error; stopping retries"
                    );
                    self.token.cancel();
                    return;
                }
                Err(SessionOutcomeErr::Retry(e)) => {
                    circuit.record_failure();
                    if let Some(ref t) = tracker {
                        t.set_state(self.conn_index, crate::supervisor::ConnState::Disconnected);
                    }
                    tracing::warn!(error = %e, conn_index = self.conn_index, "connection failed");
                    let sleep = backoff.next_backoff();
                    tokio::select! {
                        _ = self.token.cancelled() => return,
                        _ = tokio::time::sleep(sleep) => {}
                    }
                }
            }
            if self.token.is_cancelled() {
                return;
            }
        }
    }

    /// Send this connection's local configuration to the edge.
    pub async fn send_local_configuration(&self, conn: &QuinnConnection) -> anyhow::Result<()> {
        let cfg = self.config.load();
        let routes = if let Some(ing) = &self.ingress {
            let table = ing.load();
            crate::encode_local_configuration_routes(&table.rules, cfg.route.as_deref())
        } else {
            crate::encode_local_configuration_routes(&[], cfg.route.as_deref())
        };
        let config_hash = crate::local_config_hash(&routes);
        crate::send_local_configuration(conn, config_hash, routes).await
    }

    /// Alias for [`Self::send_local_configuration`].
    pub async fn send_local_config(&self, conn: &QuinnConnection) -> anyhow::Result<()> {
        self.send_local_configuration(conn).await
    }

    async fn connect_once(
        &self,
        tracker: Option<&crate::supervisor::ConnTracker>,
        pin_edge_addr: bool,
    ) -> Result<(), SessionOutcomeErr> {
        let cfg = self.config.load();
        let client_config = build_quic_client_config(
            cfg.dev_mode,
            cfg.ca_path.as_deref(),
            cfg.pinned_cert.as_deref(),
            cfg.tls_min_version.as_deref(),
        )
        .map_err(SessionOutcomeErr::Fatal)?;

        // Re-resolve configured edge endpoints on every connect/reconnect so
        // DNS changes and hot-reloaded config take effect without restarting.
        let raw_urls: Vec<String> = if pin_edge_addr && !self.edge_addr.is_empty() {
            vec![self.edge_addr.clone()]
        } else {
            let cfg_urls = cfg.effective_edge_urls();
            if cfg_urls.is_empty() {
                vec![self.edge_addr.clone()]
            } else {
                cfg_urls
            }
        };
        let targets = resolve_edge_targets(&raw_urls, cfg.dev_mode)
            .await
            .map_err(|e| {
                if cfg.dev_mode && is_dev_mode_non_loopback_error(&e) {
                    SessionOutcomeErr::Fatal(e)
                } else {
                    SessionOutcomeErr::Retry(e)
                }
            })?;
        let selected = &targets[self.conn_index as usize % targets.len()];
        let addr = selected.addr;
        let edge_url = selected.source_url.clone();
        let server_name = if pin_edge_addr {
            effective_server_name(&self.server_name, &selected.server_name)
        } else {
            selected.server_name.as_str()
        };
        let bind_addr: SocketAddr = if addr.is_ipv6() {
            "[::]:0"
                .parse()
                .map_err(|e: std::net::AddrParseError| SessionOutcomeErr::Fatal(e.into()))?
        } else {
            "0.0.0.0:0"
                .parse()
                .map_err(|e: std::net::AddrParseError| SessionOutcomeErr::Fatal(e.into()))?
        };
        let mut endpoint =
            quinn::Endpoint::client(bind_addr).map_err(|e| SessionOutcomeErr::Fatal(e.into()))?;
        endpoint.set_default_client_config(client_config);

        let connecting = endpoint
            .connect(addr, server_name)
            .map_err(|e| SessionOutcomeErr::Fatal(e.into()))?;
        let conn = connecting
            .await
            .map_err(|e| SessionOutcomeErr::Retry(e.into()))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| SessionOutcomeErr::Retry(e.into()))?;
        // reload cfg in case it changed; reuse for registration
        let cfg = self.config.load();
        let reg = RegisterConnection {
            auth: TunnelAuth {
                account_tag: cfg.account_tag.clone(),
                tunnel_secret: cfg.tunnel_secret.as_bytes().to_vec(),
            },
            tunnel_id: resolve_tunnel_id(&cfg.tunnel_id, self.conn_index),
            conn_index: self.conn_index,
            config_hash: 0,
            options: ConnectionOptions {
                client_version: "0.1.0".into(),
                os_arch: std::env::consts::ARCH.into(),
                replace_existing: false,
                compression_quality: 0,
                num_previous_attempts: 0,
            },
            capabilities: opentun_proto::ORIGIN_CAPABILITIES,
            min_protocol_version: opentun_proto::PROTOCOL_VERSION,
        };
        let conn_uuid = reg.tunnel_id;
        let reg_bytes =
            opentun_proto::encode(&reg).map_err(|e| SessionOutcomeErr::Fatal(e.into()))?;
        let env = Envelope::new(MessageKind::RegisterConnection, reg_bytes);
        write_frame(&mut send, &env)
            .await
            .map_err(SessionOutcomeErr::Retry)?;
        // read response
        let resp_env = read_frame(&mut recv)
            .await
            .map_err(SessionOutcomeErr::Retry)?;
        let resp = validate_registration_response(resp_env)?;
        let zero_copy = resp.capabilities & opentun_proto::ZERO_COPY != 0;

        // Honor the edge's remote-management intent from registration.
        if resp.remotely_managed {
            self.config.rcu(|cur| {
                let mut cfg = (**cur).clone();
                cfg.remotely_managed = true;
                Arc::new(cfg)
            });
            // Notify event-driven consumers (e.g. supervisor) that config changed.
            if let Some(n) = &self.config_notify {
                n.notify_waiters();
            }
        }
        if let Some(port) = resp.assigned_port {
            let host = opentun_core::extract_edge_host(&edge_url);
            let endpoint = opentun_core::format_host_port(&host, port)
                .unwrap_or_else(|| format!("unknown:{port}"));
            tracing::info!(
                conn_index = self.conn_index,
                assigned_port = port,
                public_endpoint = %endpoint,
                "registered with edge"
            );
        } else {
            tracing::info!(conn_index = self.conn_index, "registered with edge");
        }
        if let Some(t) = tracker {
            t.set_assigned_endpoint(&edge_url, resp.assigned_port);
            t.set_state(self.conn_index, crate::supervisor::ConnState::Connected);
        }
        if let Some(ing) = &self.ingress {
            crate::ingress::spawn_health_checks(ing.clone());
        }

        // Send local configuration if the edge requested it.
        if resp.sync_config {
            let _ = self.send_local_configuration(&conn).await;
        }

        // Datagram session state.
        let sessions: Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let tasks: Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        // Datagram recv loop: edge -> local sockets.
        let conn_for_dg = conn.clone();
        let sessions_for_dg = sessions.clone();
        let dg_handle = tokio::spawn(async move {
            loop {
                match conn_for_dg.read_datagram().await {
                    Ok(data) => {
                        if let Some((sid, payload)) = decode_datagram(&data) {
                            if sid == 0 {
                                continue;
                            }
                            let sock = sessions_for_dg.lock().await.get(&sid).cloned();
                            if let Some(sock) = sock {
                                let _ = sock.send(payload).await;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        // control loop: handle incoming streams from edge + shutdown
        let conn_clone = conn.clone();
        let endpoint_clone = endpoint.clone();
        let token = self.token.clone();
        let config = self.config.clone();
        let http_upstream = self.http_upstream;
        let ingress = self.ingress.clone();
        let reload_status = self.reload_status.clone();
        let config_notify = self.config_notify.clone();
        let sessions_for_ctl = sessions.clone();
        let tasks_for_ctl = tasks.clone();
        let conn_for_ctl = conn.clone();
        let handle = tokio::spawn(async move {
            control_loop(
                conn_clone,
                endpoint_clone,
                config,
                token,
                http_upstream,
                ingress,
                reload_status,
                config_notify,
                sessions_for_ctl,
                tasks_for_ctl,
                conn_for_ctl,
                zero_copy,
            )
            .await;
        });
        let mut handle = Some(handle);
        let mut dg_handle = Some(dg_handle);

        // wait for shutdown or connection close
        let clean_shutdown = tokio::select! {
            _ = self.token.cancelled() => {
                // unregister
                if let Ok((mut s, _r)) = conn.open_bi().await {
                    let unreg = UnregisterConnection { conn_uuid, reason: "shutdown".into() };
                    if let Ok(bytes) = opentun_proto::encode(&unreg) {
                        let env = Envelope::new(MessageKind::UnregisterConnection, bytes);
                        let _ = write_frame(&mut s, &env).await;
                    }
                }
                conn.close(0u32.into(), b"shutdown");
                if let Some(h) = handle.take() { let _ = h.await; }
                if let Some(h) = dg_handle.take() { h.abort(); }
                for (_, h) in tasks.lock().await.drain() { h.abort(); }
                true
            }
            _ = async {
                if let Some(h) = handle.as_mut() { let _ = h.await; }
            } => false
        };
        if clean_shutdown || self.token.is_cancelled() {
            Ok(())
        } else {
            if let Some(h) = dg_handle.take() {
                h.abort();
            }
            for (_, h) in tasks.lock().await.drain() {
                h.abort();
            }
            conn.close(0u32.into(), b"closed");
            endpoint.close(0u32.into(), b"closed");
            Err(SessionOutcomeErr::Retry(anyhow::anyhow!(
                "connection closed unexpectedly"
            )))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn control_loop(
    conn: QuinnConnection,
    endpoint: quinn::Endpoint,
    config: SharedConfig<OriginConfig>,
    token: CancellationToken,
    http_upstream: Option<std::net::SocketAddr>,
    ingress: Option<SharedIngress>,
    reload_status: Option<Arc<std::sync::Mutex<ReloadStatus>>>,
    config_notify: Option<Arc<tokio::sync::Notify>>,
    sessions: Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>>,
    tasks: Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>>,
    conn_for_sessions: QuinnConnection,
    zero_copy: bool,
) {
    // Keep the QUIC endpoint alive for the lifetime of this connection/control loop.
    let _endpoint = endpoint;
    loop {
        tokio::select! {
            _ = token.cancelled() => { for (_, h) in tasks.lock().await.drain() { h.abort(); } return; }
            bi = conn.accept_bi() => {
                match bi {
                    Ok((mut send, mut recv)) => {
                        let env = match read_frame(&mut recv).await {
                            Ok(e) => e,
                            Err(_) => { let _ = send.finish(); continue; }
                        };
                        match env.kind {
                            MessageKind::UpdateConfiguration => {
                                match opentun_proto::decode::<UpdateConfiguration>(&env.payload) {
                                    Ok(uc) => {
                                        let res = apply_remote_config(&config, &uc, ingress.as_ref(), reload_status.as_ref(), config_notify.as_ref());
                                        let resp = UpdateConfigurationResponse {
                                            latest_applied_version: config.load().applied_version,
                                            err: res.err().map(|e| e.to_string()),
                                        };
                                        if let Ok(bytes) = opentun_proto::encode(&resp) {
                                            let renv = Envelope::new(MessageKind::UpdateConfigurationResponse, bytes);
                                            let _ = write_frame(&mut send, &renv).await;
                                        }
                                        let _ = send.finish();
                                    }
                                    Err(e) => {
                                        let resp = UpdateConfigurationResponse {
                                            latest_applied_version: config.load().applied_version,
                                            err: Some(e.to_string()),
                                        };
                                        if let Ok(bytes) = opentun_proto::encode(&resp) {
                                            let renv = Envelope::new(MessageKind::UpdateConfigurationResponse, bytes);
                                            let _ = write_frame(&mut send, &renv).await;
                                        }
                                        let _ = send.finish();
                                    }
                                }
                            }
                            MessageKind::TcpOpen => {
                                let open: TcpOpen = match opentun_proto::decode(&env.payload) {
                                    Ok(o) => o,
                                    Err(_) => { let _ = send.finish(); continue; }
                                };
                                let config = config.clone();
                                tokio::spawn(async move {
                                    let result = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(async move {
                                        let mut send = send;
                                        let mut recv = recv;
                                        let ip = open.target_host.clone();
                                        let acl_host = if ip.contains(':') && !ip.starts_with('[') {
                                            format!("[{}]", ip)
                                        } else {
                                            ip.clone()
                                        };
                                        let target = format!("{}:{}", acl_host, open.target_port);
                                        let allowed = config.load().effective_allowed_targets_with_env();
                                        if !opentun_core::target_allowed(&target, &allowed) {
                                            let ack = TcpAck {
                                                ok: false,
                                                error: Some("target denied by ACL".into()),
                                            };
                                            let _ = write_proto_frame(&mut send, MessageKind::TcpAck, &ack).await;
                                            let _ = send.finish();
                                            return;
                                        }
                                        let connect_result = tokio::time::timeout(
                                            std::time::Duration::from_secs(10),
                                            tokio::net::TcpStream::connect((ip.as_str(), open.target_port)),
                                        )
                                        .await;
                                        match connect_result {
                                            Ok(Ok(mut tcp)) => {
                                                let ack = TcpAck { ok: true, error: None };
                                                let _ = write_proto_frame(&mut send, MessageKind::TcpAck, &ack).await;
                                                let (mut tr, mut tw) = tcp.split();
                                                let c1 = tokio::io::copy(&mut recv, &mut tw);
                                                let c2 = tokio::io::copy(&mut tr, &mut send);
                                                let _ = tokio::join!(c1, c2);
                                                let _ = send.finish();
                                            }
                                            Ok(Err(e)) => {
                                                let ack = TcpAck { ok: false, error: Some(e.to_string()) };
                                                let _ = write_proto_frame(&mut send, MessageKind::TcpAck, &ack).await;
                                                let _ = send.finish();
                                            }
                                            Err(_) => {
                                                let ack = TcpAck {
                                                    ok: false,
                                                    error: Some("connect timeout".into()),
                                                };
                                                let _ = write_proto_frame(&mut send, MessageKind::TcpAck, &ack).await;
                                                let _ = send.finish();
                                            }
                                        }
                                    }))
                                    .await;
                                    if let Err(e) = result {
                                        tracing::warn!(error = ?e, "spawned TCP proxy task failed");
                                    }
                                });
                            }
                            MessageKind::HttpRequestHead => {
                                let head: HttpRequestHead = match opentun_proto::decode(&env.payload) {
                                    Ok(h) => h,
                                    Err(_) => { let _ = send.finish(); continue; }
                                };
                                let config = config.clone();
                                let ingress = ingress.clone();
                                tokio::spawn(async move {
                                    let result = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(async move {
                                        let active_table = ingress
                                            .as_ref()
                                            .map(|i| i.load_full())
                                            .filter(|t| !t.rules.is_empty());
                                        if let Some(table) = active_table {
                                            let stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin> =
                                                Box::new(opentun_core::transport::quic::QuinnBiStream { send, recv });
                                            crate::proxy::handle_predecoded_http_request_with_table(
                                                head,
                                                stream,
                                                table,
                                                zero_copy,
                                            )
                                            .await;
                                        } else {
                                            handle_http_proxy(send, recv, head, http_upstream, &config, zero_copy).await;
                                        }
                                    }))
                                    .await;
                                    if let Err(e) = result {
                                        tracing::warn!(error = ?e, "spawned HTTP proxy task failed");
                                    }
                                });
                            }
                            MessageKind::Heartbeat => {
                                let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
                                let _ = write_frame(&mut send, &ack).await;
                                let _ = send.finish();
                            }
                            MessageKind::HeartbeatAck => {
                                let _ = send.finish();
                            }
                            MessageKind::SendLocalConfiguration => {
                                // Accept and acknowledge by finishing stream.
                                let _ = opentun_proto::decode::<SendLocalConfiguration>(&env.payload);
                                let _ = send.finish();
                            }
                            MessageKind::RegisterDatagramSession => {
                                let req: RegisterDatagramSession = match opentun_proto::decode(&env.payload) {
                                    Ok(r) => r,
                                    Err(_) => { let _ = send.finish(); continue; }
                                };
                                let target = if req.dst_ip.len() == 4 {
                                    format!(
                                        "{}.{}.{}.{}:{}",
                                        req.dst_ip[0], req.dst_ip[1], req.dst_ip[2], req.dst_ip[3],
                                        req.dst_port
                                    )
                                } else if req.dst_ip.len() == 16 {
                                    let mut arr = [0u8; 16];
                                    arr.copy_from_slice(&req.dst_ip);
                                    format!("[{}]:{}", std::net::Ipv6Addr::from(arr), req.dst_port)
                                } else {
                                    tracing::warn!(
                                        len = req.dst_ip.len(),
                                        "invalid datagram dst_ip length; denying"
                                    );
                                    String::new()
                                };
                                let allowed = config.load().effective_allowed_targets_with_env();
                                if target.is_empty() || !opentun_core::target_allowed(&target, &allowed) {
                                    let resp = RegisterDatagramSessionResponse {
                                        ok: false,
                                        error: Some("target denied by ACL".into()),
                                    };
                                    if let Ok(payload) = opentun_proto::encode(&resp) {
                                        let resp_env = Envelope::new(MessageKind::RegisterDatagramSessionResponse, payload);
                                        if let Ok(bytes) = opentun_proto::encode(&resp_env) {
                                            let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                                            let _ = send.write_all(&bytes).await;
                                            let _ = send.flush().await;
                                        }
                                    }
                                    let _ = send.finish();
                                    continue;
                                }
                                let ok = register_session_origin(
                                    req,
                                    &sessions,
                                    &tasks,
                                    &conn_for_sessions,
                                )
                                .await;
                                let resp = RegisterDatagramSessionResponse {
                                    ok,
                                    error: if ok { None } else { Some("failed".into()) },
                                };
                                if let Ok(payload) = opentun_proto::encode(&resp) {
                                    let resp_env = Envelope::new(MessageKind::RegisterDatagramSessionResponse, payload);
                                    if let Ok(bytes) = opentun_proto::encode(&resp_env) {
                                        let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                                        let _ = send.write_all(&bytes).await;
                                        let _ = send.flush().await;
                                    }
                                }
                                let _ = send.finish();
                            }
                            MessageKind::UnregisterDatagramSession => {
                                let req: UnregisterDatagramSession = match opentun_proto::decode(&env.payload) {
                                    Ok(r) => r,
                                    Err(_) => { let _ = send.finish(); continue; }
                                };
                                sessions.lock().await.remove(&req.session_id);
                                if let Some(h) = tasks.lock().await.remove(&req.session_id) {
                                    h.abort();
                                }
                                let resp = UnregisterDatagramSessionResponse {
                                    ok: true,
                                    error: None,
                                };
                                if let Ok(payload) = opentun_proto::encode(&resp) {
                                    let resp_env = Envelope::new(MessageKind::UnregisterDatagramSessionResponse, payload);
                                    if let Ok(bytes) = opentun_proto::encode(&resp_env) {
                                        let _ = send.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                                        let _ = send.write_all(&bytes).await;
                                        let _ = send.flush().await;
                                    }
                                }
                                let _ = send.finish();
                            }
                            _ => {
                                let _ = send.finish();
                            }
                        }
                    }
                    Err(_) => { for (_, h) in tasks.lock().await.drain() { h.abort(); } return; }
                }
            }
        }
    }
}

fn apply_remote_config(
    config: &SharedConfig<OriginConfig>,
    uc: &UpdateConfiguration,
    ingress: Option<&SharedIngress>,
    reload_status: Option<&Arc<std::sync::Mutex<ReloadStatus>>>,
    config_notify: Option<&Arc<tokio::sync::Notify>>,
) -> anyhow::Result<()> {
    // Attempt to parse config bytes as TOML OriginConfig; if fails keep current.
    let parsed: OriginConfig = if let Ok(s) = std::str::from_utf8(&uc.config) {
        match toml::from_str::<OriginConfig>(s) {
            Ok(c) => c,
            Err(_) => {
                tracing::warn!(
                    version = uc.version,
                    "remote config parse failed; keeping current"
                );
                if let Some(rs) = reload_status {
                    if let Ok(mut g) = rs.lock() {
                        g.last_error = Some("remote config parse failed".into());
                    }
                }
                return Err(anyhow::anyhow!("remote config parse failed"));
            }
        }
    } else {
        tracing::warn!(
            version = uc.version,
            "remote config not utf8; keeping current"
        );
        if let Some(rs) = reload_status {
            if let Ok(mut g) = rs.lock() {
                g.last_error = Some("remote config parse failed".into());
            }
        }
        return Err(anyhow::anyhow!("remote config parse failed"));
    };

    // Atomically apply with version check and field preservation, retrying on
    // concurrent updates so we never clobber a newer snapshot.
    let mut cur = config.load();
    loop {
        if uc.version <= cur.applied_version {
            tracing::warn!(
                version = uc.version,
                last = cur.applied_version,
                "stale remote config push ignored"
            );
            if let Some(rs) = reload_status {
                if let Ok(mut g) = rs.lock() {
                    g.last_error = Some("stale remote config version".into());
                }
            }
            return Err(anyhow::anyhow!("stale remote config version"));
        }
        // Build the new config from the parsed payload, preserving local-only
        // fields from the latest snapshot.
        let mut new_cfg = parsed.clone();
        new_cfg.config_path = cur.config_path.clone();
        if new_cfg.edge_url.is_empty() && new_cfg.edge_urls.is_empty() {
            new_cfg.edge_url = cur.edge_url.clone();
            new_cfg.edge_urls = cur.edge_urls.clone();
        }
        if new_cfg.ha_connections == 0 {
            new_cfg.ha_connections = cur.ha_connections;
        }
        if !cur.remotely_managed {
            new_cfg.account_tag = cur.account_tag.clone();
            new_cfg.tunnel_secret = cur.tunnel_secret.clone();
            new_cfg.tunnel_id = cur.tunnel_id.clone();
        }
        new_cfg.remotely_managed = cur.remotely_managed;
        new_cfg.applied_version = uc.version;
        let new_remotely_managed = new_cfg.remotely_managed;

        let new_arc = Arc::new(new_cfg);
        let prev = config.compare_and_swap(&*cur, new_arc);
        if std::sync::Arc::ptr_eq(&*cur, &*prev) {
            // swap succeeded
            tracing::info!(version = uc.version, "remote config applied");
            if let Some(rs) = reload_status {
                if let Ok(mut g) = rs.lock() {
                    g.applied_version = uc.version;
                    g.remotely_managed = new_remotely_managed;
                    g.last_error = None;
                    g.reload_count += 1;
                }
            }
            if let Some(ing) = ingress {
                let cfg = config.load();
                crate::ingress::replace_ingress_table(
                    ing,
                    crate::ingress::IngressTable::from_config(cfg.as_ref()),
                );
            }
            break;
        }
        // concurrent update; retry with latest snapshot
        cur = prev;
    }
    // Notify event-driven consumers on every successful reload, regardless of
    // which branch applied the config.
    if let Some(n) = config_notify {
        n.notify_waiters();
    }
    Ok(())
}

/// Returned when `--dev-mode` is active and an edge target resolves to a
/// non-loopback address.
#[derive(Debug, thiserror::Error)]
#[error("dev mode is not allowed for non-loopback edge targets ({0})")]
pub struct DevModeNonLoopbackError(pub SocketAddr);

pub(crate) fn is_dev_mode_non_loopback_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.is::<DevModeNonLoopbackError>())
}

/// A resolved edge socket target paired with its TLS SNI server name and
/// originating edge URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedEdgeTarget {
    pub addr: SocketAddr,
    pub server_name: String,
    pub source_url: String,
}

fn effective_server_name<'a>(configured: &'a str, selected: &'a str) -> &'a str {
    if !configured.is_empty()
        && configured.parse::<IpAddr>().is_err()
        && selected.parse::<IpAddr>().is_ok()
    {
        configured
    } else {
        selected
    }
}

fn has_explicit_port(host_port: &str) -> bool {
    if host_port.starts_with('[') {
        host_port.contains("]:")
    } else {
        host_port.contains(':')
    }
}

async fn resolve_single_edge_addrs(s: &str) -> anyhow::Result<(String, Vec<SocketAddr>)> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        anyhow::bail!("empty edge address");
    }
    let without_scheme = trimmed.split("://").nth(1).unwrap_or(trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or(without_scheme);

    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), vec![addr]));
    }
    if let Ok(ip) = host_port.parse::<IpAddr>() {
        return Ok((ip.to_string(), vec![SocketAddr::new(ip, 7844)]));
    }
    let server_name = crate::runtime::dial::edge_server_name(trimmed)?;
    let lookup_target = if has_explicit_port(host_port) {
        host_port.to_string()
    } else {
        format!("{host_port}:7844")
    };
    let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host(&lookup_target).await?.collect();
    if addrs.is_empty() {
        anyhow::bail!("no addresses resolved for {}", s);
    }
    // Stable-sort IPv4 before IPv6 per endpoint for deterministic ordering.
    addrs.sort_by_key(|a| a.is_ipv6());
    Ok((server_name, addrs))
}

/// Expand one or more edge URLs into all resolved `(SocketAddr, server_name)`
/// pairs, deduplicating while preserving order and enforcing the `--dev-mode`
/// loopback guard against every resolved address.
pub async fn resolve_edge_targets(
    edge_urls: &[String],
    dev_mode: bool,
) -> anyhow::Result<Vec<ResolvedEdgeTarget>> {
    let non_empty: Vec<&str> = edge_urls
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        anyhow::bail!("no edge endpoints configured");
    }

    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<(SocketAddr, String)> =
        std::collections::HashSet::new();
    let mut last_err: Option<anyhow::Error> = None;

    for raw in non_empty {
        match resolve_single_edge_addrs(raw).await {
            Ok((server_name, addrs)) => {
                for addr in addrs {
                    if dev_mode && !addr.ip().is_loopback() {
                        return Err(DevModeNonLoopbackError(addr).into());
                    }
                    if seen.insert((addr, server_name.clone())) {
                        out.push(ResolvedEdgeTarget {
                            addr,
                            server_name: server_name.clone(),
                            source_url: raw.to_string(),
                        });
                    }
                }
            }
            Err(e) => {
                tracing::warn!(edge = %raw, error = %e, "failed to resolve edge endpoint");
                last_err = Some(e);
            }
        }
    }

    if out.is_empty() {
        return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no edge addresses resolved")));
    }
    Ok(out)
}

pub async fn resolve_edge_addr(s: &str) -> anyhow::Result<std::net::SocketAddr> {
    let (_, addrs) = resolve_single_edge_addrs(s).await?;
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no addresses resolved for {}", s))
}

fn decode_hex_16(s: &str) -> Option<[u8; 16]> {
    let trimmed = s.trim();
    if trimmed.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub(crate) fn resolve_tunnel_id(tunnel_id: &str, conn_index: u8) -> [u8; 16] {
    decode_hex_16(tunnel_id)
        .unwrap_or_else(|| parse_tunnel_id(&format!("{tunnel_id}:{conn_index}")))
}

fn parse_tunnel_id(s: &str) -> [u8; 16] {
    let hash = opentun_core::auth::hash_secret(s.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

pub(crate) async fn read_frame(recv: &mut quinn::RecvStream) -> anyhow::Result<Envelope> {
    let mut buf = vec![0u8; 4];
    recv.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > opentun_proto::MAX_FRAME_SIZE {
        anyhow::bail!("frame too large: {len}");
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    Ok(opentun_proto::decode(&payload)?)
}

pub(crate) async fn write_frame(
    send: &mut quinn::SendStream,
    env: &Envelope,
) -> anyhow::Result<()> {
    let bytes = opentun_proto::encode(env)?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    send.flush().await?;
    Ok(())
}

async fn write_proto_frame<T: serde::Serialize>(
    send: &mut quinn::SendStream,
    kind: MessageKind,
    msg: &T,
) -> anyhow::Result<()> {
    let bytes = opentun_proto::encode(msg)?;
    write_frame(send, &Envelope::new(kind, bytes)).await
}

async fn handle_http_proxy(
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
    head: HttpRequestHead,
    http_upstream: Option<std::net::SocketAddr>,
    config: &SharedConfig<OriginConfig>,
    zero_copy: bool,
) {
    let upstream = http_upstream.or_else(|| {
        config
            .load()
            .local_target
            .as_ref()
            .and_then(|s| s.parse().ok())
    });
    let Some(upstream) = upstream else {
        let resp = HttpResponseHead {
            status: 502,
            headers: vec![],
            has_body: false,
        };
        let _ = write_proto_frame(&mut send, MessageKind::HttpResponseHead, &resp).await;
        if !zero_copy {
            let end = BodyEnd { trailers: vec![] };
            let _ = write_proto_frame(&mut send, MessageKind::BodyEnd, &end).await;
        }
        let _ = send.finish();
        return;
    };
    // Enforce target ACLs on this origin proxy path (fail-closed).
    let target = if upstream.is_ipv6() {
        format!("[{}]:{}", upstream.ip(), upstream.port())
    } else {
        format!("{}:{}", upstream.ip(), upstream.port())
    };
    let allowed = config.load().effective_allowed_targets_with_env();
    if !opentun_core::target_allowed(&target, &allowed) {
        let resp = HttpResponseHead {
            status: 403,
            headers: vec![],
            has_body: false,
        };
        let _ = write_proto_frame(&mut send, MessageKind::HttpResponseHead, &resp).await;
        if !zero_copy {
            let end = BodyEnd { trailers: vec![] };
            let _ = write_proto_frame(&mut send, MessageKind::BodyEnd, &end).await;
        }
        let _ = send.finish();
        return;
    }
    let mut tcp = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect(upstream),
    )
    .await
    {
        Ok(Ok(t)) => t,
        _ => {
            let resp = HttpResponseHead {
                status: 502,
                headers: vec![],
                has_body: false,
            };
            let _ = write_proto_frame(&mut send, MessageKind::HttpResponseHead, &resp).await;
            if !zero_copy {
                let end = BodyEnd { trailers: vec![] };
                let _ = write_proto_frame(&mut send, MessageKind::BodyEnd, &end).await;
            }
            let _ = send.finish();
            return;
        }
    };
    // Validate request line and headers to prevent HTTP/1.1 CRLF/NUL injection.
    if !validate_http_request_head(&head.method, &head.uri, &head.headers) {
        let resp = HttpResponseHead {
            status: 400,
            headers: vec![],
            has_body: false,
        };
        let _ = write_proto_frame(&mut send, MessageKind::HttpResponseHead, &resp).await;
        if !zero_copy {
            let end = BodyEnd { trailers: vec![] };
            let _ = write_proto_frame(&mut send, MessageKind::BodyEnd, &end).await;
        }
        let _ = send.finish();
        return;
    }
    // build request
    let mut req = format!("{} {} HTTP/1.1\r\n", head.method, head.uri);
    for (k, v) in &head.headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(&String::from_utf8_lossy(v));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    let _ = tcp.write_all(req.as_bytes()).await;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let (tr, mut tw) = tcp.into_split();
    let mut tr = BufReader::new(tr);
    let is_upgrade_request = head.headers.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("connection")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("upgrade"))
            || k.eq_ignore_ascii_case("upgrade")
    });

    // Keep the receive stream available for bidirectional forwarding on upgrade.
    let mut recv = Some(recv);

    // request body forwarding
    if head.has_body {
        if zero_copy {
            if is_upgrade_request {
                // Upgrade requests keep the recv stream open for bidirectional
                // bridging, so we must NOT drain until EOF here (it would hang).
                // The body is empty for upgrades; skip draining and proceed.
                let _ = tw.flush().await;
            } else if let Some(r) = recv.take() {
                let mut r = r;
                let mut buf = [0u8; 8192];
                loop {
                    match r.read(&mut buf).await {
                        Ok(Some(0)) => break,
                        Ok(Some(n)) => {
                            let _ = tw.write_all(&buf[..n]).await;
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
                let _ = tw.flush().await;
            }
        } else if is_upgrade_request {
            if let Some(r) = recv.as_mut() {
                loop {
                    match read_frame(r).await {
                        Ok(env) => match env.kind {
                            MessageKind::BodyChunk => {
                                if let Ok(chunk) = opentun_proto::decode::<BodyChunk>(&env.payload)
                                {
                                    let _ = tw.write_all(&chunk.bytes).await;
                                } else {
                                    break;
                                }
                            }
                            MessageKind::BodyEnd => break,
                            _ => break,
                        },
                        Err(_) => break,
                    }
                }
                let _ = tw.flush().await;
            }
        } else {
            if let Some(r) = recv.take() {
                let mut r = r;
                loop {
                    match read_frame(&mut r).await {
                        Ok(env) => match env.kind {
                            MessageKind::BodyChunk => {
                                if let Ok(chunk) = opentun_proto::decode::<BodyChunk>(&env.payload)
                                {
                                    let _ = tw.write_all(&chunk.bytes).await;
                                } else {
                                    break;
                                }
                            }
                            MessageKind::BodyEnd => break,
                            _ => break,
                        },
                        Err(_) => break,
                    }
                }
                let _ = tw.flush().await;
            }
        }
    } else if !is_upgrade_request && !zero_copy {
        let _ = tw.shutdown().await;
    }

    // read response headers
    let mut header_bytes = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = tr.read_line(&mut line).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        header_bytes.extend_from_slice(line.as_bytes());
        if line == "\r\n" || line == "\n" {
            break;
        }
        if header_bytes.len() > 65536 {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status = 502u16;
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() >= 2 {
        status = parts[1].parse().unwrap_or(502);
    }
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().as_bytes().to_vec()));
        }
    }
    // Determine response body framing from headers.
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("content-length") {
            if let Ok(n) = String::from_utf8_lossy(v).trim().parse::<usize>() {
                content_length = Some(n);
            }
        }
        if k.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("chunked")
        {
            chunked = true;
        }
    }
    let is_101 = status == 101;
    let resp = HttpResponseHead {
        status,
        headers: headers.clone(),
        has_body: !is_101,
    };
    let _ = write_proto_frame(&mut send, MessageKind::HttpResponseHead, &resp).await;
    if is_101 {
        // Bidirectional forwarding for protocol upgrades (e.g. WebSocket).
        let c1 = tokio::io::copy(&mut tr, &mut send);
        if let Some(r) = recv.as_mut() {
            let c2 = tokio::io::copy(r, &mut tw);
            let _ = tokio::join!(c1, c2);
        } else {
            let _ = c1.await;
        }
        let _ = send.finish();
        return;
    }
    // forward body respecting Content-Length or chunked transfer encoding.
    let mut buf = [0u8; 8192];
    if chunked {
        // Decode chunked transfer encoding and forward the decoded bytes.
        loop {
            // read chunk size line
            let mut size_line = String::new();
            let mut size_overflow = false;
            loop {
                let mut c = [0u8; 1];
                match tr.read(&mut c).await {
                    Ok(0) => break,
                    Ok(_) => {
                        size_line.push(c[0] as char);
                        if size_line.len() > 8192 {
                            size_overflow = true;
                            break;
                        }
                        if size_line.ends_with('\n') {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if size_overflow {
                let _ = send.finish();
                return;
            }
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
            if size == 0 {
                // consume trailers until blank line
                loop {
                    let mut tline = String::new();
                    let mut tline_overflow = false;
                    loop {
                        let mut c = [0u8; 1];
                        match tr.read(&mut c).await {
                            Ok(0) => break,
                            Ok(_) => {
                                tline.push(c[0] as char);
                                if tline.len() > 8192 {
                                    tline_overflow = true;
                                    break;
                                }
                                if tline.ends_with('\n') {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if tline_overflow {
                        let _ = send.finish();
                        return;
                    }
                    if tline == "\r\n" || tline == "\n" || tline.is_empty() {
                        break;
                    }
                }
                break;
            }
            let mut remaining = size;
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                let n = tr.read(&mut buf[..to_read]).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                if zero_copy {
                    if send.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                } else {
                    let chunk = BodyChunk {
                        bytes: buf[..n].to_vec(),
                    };
                    if write_proto_frame(&mut send, MessageKind::BodyChunk, &chunk)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                remaining -= n;
            }
            // consume trailing CRLF after chunk data
            let mut crlf = [0u8; 2];
            let _ = tr.read_exact(&mut crlf).await;
        }
    } else if let Some(cl) = content_length {
        let mut remaining = cl;
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let n = tr.read(&mut buf[..to_read]).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            if zero_copy {
                if send.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            } else {
                let chunk = BodyChunk {
                    bytes: buf[..n].to_vec(),
                };
                if write_proto_frame(&mut send, MessageKind::BodyChunk, &chunk)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            remaining -= n;
        }
    } else {
        // No framing info: read until EOF (connection close).
        loop {
            let n = tr.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            if zero_copy {
                if send.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            } else {
                let chunk = BodyChunk {
                    bytes: buf[..n].to_vec(),
                };
                if write_proto_frame(&mut send, MessageKind::BodyChunk, &chunk)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    if !zero_copy {
        let end = BodyEnd { trailers: vec![] };
        let _ = write_proto_frame(&mut send, MessageKind::BodyEnd, &end).await;
    }
    let _ = send.finish();
}

async fn register_session_origin(
    req: RegisterDatagramSession,
    sessions: &Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>>,
    tasks: &Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>>,
    conn: &QuinnConnection,
) -> bool {
    let ip = if req.dst_ip.len() == 4 {
        IpAddr::V4(std::net::Ipv4Addr::new(
            req.dst_ip[0],
            req.dst_ip[1],
            req.dst_ip[2],
            req.dst_ip[3],
        ))
    } else if req.dst_ip.len() == 16 {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&req.dst_ip);
        IpAddr::V6(std::net::Ipv6Addr::from(arr))
    } else {
        return false;
    };
    let dst = SocketAddr::new(ip, req.dst_port);
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return false,
    };
    if sock.connect(dst).await.is_err() {
        return false;
    }
    let sock = Arc::new(sock);
    sessions.lock().await.insert(req.session_id, sock.clone());
    let conn = conn.clone();
    let sid = req.session_id;
    let sock_clone = sock.clone();
    let sessions_task = sessions.clone();
    let tasks_clone = tasks.clone();
    let mut tasks_guard = tasks.lock().await;
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match sock_clone.recv(&mut buf).await {
                Ok(n) => {
                    let frame = encode_datagram(sid, &buf[..n]);
                    if let Err(e) = conn.send_datagram(Bytes::from(frame)) {
                        tracing::debug!(%e, "failed to send datagram");
                    }
                }
                Err(_) => break,
            }
        }
        let removed = {
            let mut map = sessions_task.lock().await;
            if map
                .get(&sid)
                .map(|s| Arc::ptr_eq(s, &sock_clone))
                .unwrap_or(false)
            {
                map.remove(&sid);
                true
            } else {
                false
            }
        };
        if removed {
            tasks_clone.lock().await.remove(&sid);
        }
    });
    tasks_guard.insert(req.session_id, handle);
    drop(tasks_guard);
    true
}

pub fn validate_http_request_head(method: &str, uri: &str, headers: &[(String, Vec<u8>)]) -> bool {
    let valid_token = |s: &str| {
        !s.is_empty()
            && !s.bytes().any(|b| {
                b == b'\r' || b == b'\n' || b == b'\0' || b == b':' || b.is_ascii_whitespace()
            })
    };
    let valid_uri = |b: &[u8]| {
        !b.iter()
            .any(|&c| c == b'\r' || c == b'\n' || c == b'\0' || c.is_ascii_whitespace())
    };
    let valid_val = |b: &[u8]| !b.iter().any(|&c| c == b'\r' || c == b'\n' || c == b'\0');
    valid_token(method)
        && !uri.is_empty()
        && valid_uri(uri.as_bytes())
        && headers.iter().all(|(k, v)| valid_token(k) && valid_val(v))
}

#[cfg(test)]
mod connection_validation_tests {
    use super::*;

    #[test]
    fn valid_request_head() {
        let headers = vec![("Host".to_string(), b"example.com".to_vec())];
        assert!(validate_http_request_head("GET", "/", &headers));
    }

    #[test]
    fn invalid_request_head() {
        assert!(!validate_http_request_head("", "/", &[]));
        assert!(!validate_http_request_head("GET", "", &[]));
        assert!(!validate_http_request_head("GET", "/a b", &[]));
    }

    #[test]
    fn invalid_header_name_or_value() {
        let headers = vec![("Bad:Name".to_string(), b"v".to_vec())];
        assert!(!validate_http_request_head("GET", "/", &headers));
        let headers = vec![("X".to_string(), b"v\r\n".to_vec())];
        assert!(!validate_http_request_head("GET", "/", &headers));
        let headers = vec![("".to_string(), b"v".to_vec())];
        assert!(!validate_http_request_head("GET", "/", &headers));
        assert!(!validate_http_request_head("GET\n", "/", &[]));
        assert!(!validate_http_request_head("GET", "/\0", &[]));
        assert!(!validate_http_request_head(
            "GET",
            "/",
            &[("X".into(), b"a\0b".to_vec())]
        ));
    }

    #[test]
    fn parse_tunnel_id_and_apply_remote_config_behavior() {
        let a = parse_tunnel_id("tun-1:0");
        let b = parse_tunnel_id("tun-1:1");
        assert_eq!(a, parse_tunnel_id("tun-1:0"));
        assert_ne!(a, b);
        let provisioned = "0123456789abcdef0123456789abcdef";
        let resolved = resolve_tunnel_id(provisioned, 0);
        assert_eq!(
            resolved,
            [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef,
            ]
        );
        assert_eq!(resolve_tunnel_id(provisioned, 2), resolved);
        assert_eq!(resolve_tunnel_id("tun-1", 0), a);

        let initial = OriginConfig {
            edge_url: "127.0.0.1:4433".into(),
            ha_connections: 4,
            account_tag: "local-acct".into(),
            tunnel_secret: "local-sec".into(),
            tunnel_id: "local-tid".into(),
            applied_version: 5,
            remotely_managed: false,
            ..Default::default()
        };
        let shared = opentun_core::config::shared_config(initial);
        let reload_status = Arc::new(std::sync::Mutex::new(ReloadStatus::default()));
        let notify = Arc::new(tokio::sync::Notify::new());
        let ing: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::ingress::IngressTable::from_config(&shared.load()),
        ));

        let bad_utf8 = UpdateConfiguration {
            version: 6,
            config: vec![0xff, 0xfe],
        };
        assert!(apply_remote_config(
            &shared,
            &bad_utf8,
            Some(&ing),
            Some(&reload_status),
            Some(&notify)
        )
        .is_err());
        assert_eq!(
            reload_status.lock().unwrap().last_error.as_deref(),
            Some("remote config parse failed")
        );

        let bad_toml = UpdateConfiguration {
            version: 6,
            config: b"ha_connections = [not_valid".to_vec(),
        };
        assert!(apply_remote_config(&shared, &bad_toml, None, Some(&reload_status), None).is_err());

        let stale = UpdateConfiguration {
            version: 5,
            config: b"route = 'r1'".to_vec(),
        };
        assert!(apply_remote_config(&shared, &stale, None, Some(&reload_status), None).is_err());
        assert_eq!(
            reload_status.lock().unwrap().last_error.as_deref(),
            Some("stale remote config version")
        );

        let good = UpdateConfiguration {
            version: 7,
            config: b"route = 'r2'\naccount_tag = 'remote-acct'\n".to_vec(),
        };
        apply_remote_config(
            &shared,
            &good,
            Some(&ing),
            Some(&reload_status),
            Some(&notify),
        )
        .unwrap();
        let cur = shared.load();
        assert_eq!(cur.applied_version, 7);
        assert_eq!(cur.route.as_deref(), Some("r2"));
        assert_eq!(cur.edge_url, "127.0.0.1:4433");
        assert_eq!(cur.ha_connections, 4);
        assert_eq!(cur.account_tag, "local-acct");
        let st = reload_status.lock().unwrap();
        assert_eq!(st.applied_version, 7);
        assert_eq!(st.reload_count, 1);
        assert!(st.last_error.is_none());
        drop(st);

        // Remote payload specifying edge_urls replaces prior edge_url rather than merging it.
        let replace_urls = UpdateConfiguration {
            version: 8,
            config: b"edge_urls = ['127.0.0.1:7845']\n".to_vec(),
        };
        apply_remote_config(&shared, &replace_urls, None, None, None).unwrap();
        assert_eq!(
            shared.load().effective_edge_urls(),
            vec!["127.0.0.1:7845".to_string()]
        );

        // Remote payload specifying edge_url replaces prior edge_urls rather than merging them.
        let replace_url = UpdateConfiguration {
            version: 9,
            config: b"edge_url = '127.0.0.1:7846'\n".to_vec(),
        };
        apply_remote_config(&shared, &replace_url, None, None, None).unwrap();
        assert_eq!(
            shared.load().effective_edge_urls(),
            vec!["127.0.0.1:7846".to_string()]
        );
    }

    #[tokio::test]
    async fn resolve_edge_addr_parses_ip_and_localhost() {
        let ip = resolve_edge_addr("127.0.0.1:4433").await.unwrap();
        assert_eq!(ip, "127.0.0.1:4433".parse::<SocketAddr>().unwrap());
        let bare_v4 = resolve_edge_addr("127.0.0.1").await.unwrap();
        assert_eq!(bare_v4, "127.0.0.1:7844".parse::<SocketAddr>().unwrap());
        let bare_v6 = resolve_edge_addr("::1").await.unwrap();
        assert_eq!(bare_v6, "[::1]:7844".parse::<SocketAddr>().unwrap());
        let bracket_v6 = resolve_edge_addr("[::1]").await.unwrap();
        assert_eq!(bracket_v6, "[::1]:7844".parse::<SocketAddr>().unwrap());
        let host = resolve_edge_addr("localhost:4433").await.unwrap();
        assert_eq!(host.port(), 4433);
        let bare = resolve_edge_addr("localhost").await.unwrap();
        assert_eq!(bare.port(), 7844);
        let quic = resolve_edge_addr("quic://localhost:4433").await.unwrap();
        assert_eq!(quic.port(), 4433);
        // Existing explicit port must not get ":4433" appended on failure.
        let bad_port = resolve_edge_addr("localhost:notaport").await;
        assert!(bad_port.is_err());
        assert!(!bad_port.unwrap_err().to_string().contains("4433"));
    }

    #[tokio::test]
    async fn resolve_edge_targets_expands_dedupes_and_enforces_dev_mode() {
        let targets = resolve_edge_targets(
            &[
                "127.0.0.1:7844".into(),
                "127.0.0.1:7844".into(), // duplicate
                "127.0.0.1:7845".into(),
                "quic://[::1]:7846".into(),
            ],
            true,
        )
        .await
        .unwrap();
        assert_eq!(targets.len(), 3);
        assert_eq!(targets[0].addr, "127.0.0.1:7844".parse().unwrap());
        assert_eq!(targets[1].addr, "127.0.0.1:7845".parse().unwrap());
        assert_eq!(targets[2].addr, "[::1]:7846".parse().unwrap());
        assert_eq!(targets[2].server_name, "::1");

        // Hostname preserves SNI while expanding all resolved loopback IPs.
        let host_targets = resolve_edge_targets(&["quic://localhost:7844".into()], true)
            .await
            .unwrap();
        assert!(!host_targets.is_empty());
        assert!(host_targets.iter().all(|t| t.server_name == "localhost"));
        assert!(host_targets.iter().all(|t| t.addr.port() == 7844));
        assert!(host_targets.iter().all(|t| t.addr.ip().is_loopback()));

        // Dev-mode loopback guard rejects if ANY resolved address is non-loopback.
        let non_loopback =
            resolve_edge_targets(&["127.0.0.1:7844".into(), "203.0.113.10:7844".into()], true)
                .await;
        assert!(non_loopback.is_err());
        assert!(non_loopback
            .unwrap_err()
            .to_string()
            .contains("non-loopback"));

        // Non-dev mode allows non-loopback targets.
        let prod_targets = resolve_edge_targets(
            &["127.0.0.1:7844".into(), "203.0.113.10:7844".into()],
            false,
        )
        .await
        .unwrap();
        assert_eq!(prod_targets.len(), 2);

        // Empty list fails cleanly.
        assert!(resolve_edge_targets(&[], false).await.is_err());

        // IP-literal configured SNI must NOT override another IP-literal target's SNI.
        assert_eq!(effective_server_name("10.0.0.1", "10.0.0.2"), "10.0.0.2");
        assert_eq!(effective_server_name("::1", "127.0.0.1"), "127.0.0.1");
        // Non-IP hostname SNI still applies when dialing an IP-literal target.
        assert_eq!(
            effective_server_name("edge.example.com", "10.0.0.2"),
            "edge.example.com"
        );
        // Selected hostname SNI always wins over configured SNI.
        assert_eq!(
            effective_server_name("edge1.example.com", "edge2.example.com"),
            "edge2.example.com"
        );
    }

    #[test]
    fn build_quic_client_config_supports_prod_and_dev() {
        assert!(build_quic_client_config(false, None, None, Some("1.3")).is_ok());
        #[cfg(feature = "dev-tls")]
        assert!(build_quic_client_config(true, None, None, None).is_ok());
    }

    #[test]
    fn validate_registration_response_distinguishes_fatal_and_retryable_errors() {
        let fatal_err = Envelope::new(
            MessageKind::Error,
            opentun_proto::encode(&opentun_proto::ProtoErrorPayload {
                code: 401,
                message: "invalid origin credentials".into(),
                retryable: false,
            })
            .unwrap(),
        );
        assert!(matches!(
            validate_registration_response(fatal_err),
            Err(SessionOutcomeErr::Fatal(_))
        ));

        let retry_err = Envelope::new(
            MessageKind::Error,
            opentun_proto::encode(&opentun_proto::ProtoErrorPayload {
                code: 503,
                message: "edge cordoned".into(),
                retryable: true,
            })
            .unwrap(),
        );
        assert!(matches!(
            validate_registration_response(retry_err),
            Err(SessionOutcomeErr::Retry(_))
        ));

        let raw_err = Envelope::new(MessageKind::Error, b"denied".to_vec());
        assert!(matches!(
            validate_registration_response(raw_err),
            Err(SessionOutcomeErr::Fatal(_))
        ));

        let unexpected = Envelope::new(MessageKind::Heartbeat, vec![]);
        assert!(matches!(
            validate_registration_response(unexpected),
            Err(SessionOutcomeErr::Retry(_))
        ));
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn origin_connection_stops_retrying_on_fatal_registration_error() {
        opentun_core::tls::install_crypto();
        let srv_tls = opentun_core::tls::dev_server_config();
        let quic_srv =
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls.as_ref().clone()).unwrap();
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
        let srv_ep = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_srv = attempts.clone();
        let srv_task = tokio::spawn(async move {
            if let Some(inc) = srv_ep.accept().await {
                attempts_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let conn = inc.await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let mut lb = [0u8; 4];
                recv.read_exact(&mut lb).await.unwrap();
                let mut pl = vec![0u8; u32::from_be_bytes(lb) as usize];
                recv.read_exact(&mut pl).await.unwrap();
                let err_env = Envelope::new(
                    MessageKind::Error,
                    opentun_proto::encode(&opentun_proto::ProtoErrorPayload {
                        code: 401,
                        message: "invalid origin credentials".into(),
                        retryable: false,
                    })
                    .unwrap(),
                );
                let b = opentun_proto::encode(&err_env).unwrap();
                send.write_all(&(b.len() as u32).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&b).await.unwrap();
                send.flush().await.unwrap();
                let _ = send.finish();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        });

        let token = CancellationToken::new();
        let tracker = crate::supervisor::ConnTracker::new();
        let cfg = opentun_core::config::shared_config(OriginConfig {
            edge_url: srv_addr.to_string(),
            dev_mode: true,
            account_tag: "acme".into(),
            tunnel_secret: "wrong".into(),
            ..Default::default()
        });
        let oc = OriginConnection {
            edge_addr: srv_addr.to_string(),
            server_name: "localhost".into(),
            conn_index: 0,
            config: cfg,
            token: token.clone(),
            http_upstream: None,
            ingress: None,
            reload_status: None,
            config_notify: None,
        };

        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            oc.run_with_tracker(Some(tracker.clone())),
        )
        .await
        .expect("OriginConnection should exit immediately on fatal registration error");

        assert!(token.is_cancelled());
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            tracker.get_state(0),
            Some(crate::supervisor::ConnState::Disconnected)
        );
        let _ = srv_task.await;
    }
}
