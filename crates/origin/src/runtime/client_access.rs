use super::args::Args;
use super::dial::origin_target_from_url;
use crate::connection::{
    build_quic_client_config, is_dev_mode_non_loopback_error, resolve_edge_targets,
    validate_registration_response, ResolvedEdgeTarget, SessionOutcomeErr,
};
use crate::ingress::IngressTable;
use crate::SharedIngress;
use arc_swap::ArcSwap;
use opentun_core::config::{load_toml, OriginConfig};
use opentun_core::transport::quic::QuinnBiStream;
use opentun_proto::{ConnectionOptions, Envelope, MessageKind, RegisterConnection, TunnelAuth};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Shared IPv4/IPv6 QUIC client endpoints reused across concurrent HA slots.
pub struct ClientQuicEndpoints {
    client_config: quinn::ClientConfig,
    v4: std::sync::Mutex<Option<quinn::Endpoint>>,
    v6: std::sync::Mutex<Option<quinn::Endpoint>>,
}

impl ClientQuicEndpoints {
    fn bind_endpoint(
        bind_addr: SocketAddr,
        client_config: quinn::ClientConfig,
    ) -> anyhow::Result<quinn::Endpoint> {
        let mut ep = quinn::Endpoint::client(bind_addr)?;
        ep.set_default_client_config(client_config);
        Ok(ep)
    }

    pub fn new(
        client_config: quinn::ClientConfig,
        targets: &[ResolvedEdgeTarget],
    ) -> anyhow::Result<Self> {
        let need_v4 = targets.iter().any(|t| t.addr.is_ipv4()) || targets.is_empty();
        let need_v6 = targets.iter().any(|t| t.addr.is_ipv6());

        let v4 = match Self::bind_endpoint("0.0.0.0:0".parse()?, client_config.clone()) {
            Ok(ep) => Some(ep),
            Err(e) if need_v4 => return Err(e),
            Err(_) => None,
        };
        let v6 = match Self::bind_endpoint("[::]:0".parse()?, client_config.clone()) {
            Ok(ep) => Some(ep),
            Err(e) if need_v6 => return Err(e),
            Err(_) => None,
        };
        Ok(Self {
            client_config,
            v4: std::sync::Mutex::new(v4),
            v6: std::sync::Mutex::new(v6),
        })
    }

    pub fn endpoint_for(&self, addr: SocketAddr) -> anyhow::Result<quinn::Endpoint> {
        let (slot, bind_addr): (&std::sync::Mutex<Option<quinn::Endpoint>>, SocketAddr) =
            if addr.is_ipv6() {
                (&self.v6, "[::]:0".parse()?)
            } else {
                (&self.v4, "0.0.0.0:0".parse()?)
            };
        let mut guard = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(ep) = guard.as_ref() {
            return Ok(ep.clone());
        }
        let ep = Self::bind_endpoint(bind_addr, self.client_config.clone())?;
        *guard = Some(ep.clone());
        Ok(ep)
    }
}

pub struct ClientAccessSetup {
    pub edge_urls: Vec<String>,
    pub targets: Vec<ResolvedEdgeTarget>,
    pub dev_mode: bool,
    pub ha_connections: u8,
    pub account: String,
    pub service_token: String,
    pub target: String,
    pub tunnel_id: Option<[u8; 16]>,
    pub ingress: Option<SharedIngress>,
    pub client_config: quinn::ClientConfig,
}

pub(super) fn is_http_like_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
}

pub async fn prepare_client_access_config(args: &Args) -> anyhow::Result<ClientAccessSetup> {
    let file_cfg = args
        .config
        .as_ref()
        .and_then(|path| load_toml::<OriginConfig>(path).ok());
    let service_token = args
        .service_token
        .clone()
        .or_else(|| {
            file_cfg
                .as_ref()
                .map(|c| c.tunnel_secret.clone())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    if service_token.is_empty() && !args.dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to connect without authentication. \
             Pass --service-token or run with --dev-mode for development."
        );
    }
    let edge_urls = if args.has_explicit_edges() {
        args.effective_edges()
    } else if let Some(urls) = file_cfg
        .as_ref()
        .map(OriginConfig::effective_edge_urls)
        .filter(|v| !v.is_empty())
    {
        urls
    } else {
        args.effective_edges()
    };
    let targets = resolve_edge_targets(&edge_urls, args.dev_mode).await?;
    if args.dev_mode {
        tracing::warn!("dev mode enabled: authentication is disabled");
    }
    let target = if let Some(url) = &args.url {
        origin_target_from_url(url)?
    } else {
        args.target.clone()
    };
    let account = if args.account != "default" {
        args.account.clone()
    } else if let Some(tag) = file_cfg
        .as_ref()
        .map(|c| c.account_tag.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        tag
    } else {
        args.account.clone()
    };
    let tunnel_id = args
        .tunnel_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            file_cfg
                .as_ref()
                .map(|c| c.tunnel_id.trim())
                .filter(|s| !s.is_empty())
        })
        .map(|tid| crate::connection::resolve_tunnel_id(tid, 0));

    let mut rules = file_cfg
        .as_ref()
        .map(IngressTable::from_config)
        .map(|t| t.rules)
        .unwrap_or_default();
    let service_url = match args.url.as_deref() {
        Some(url) if url.contains("://") => url.to_string(),
        _ => format!("http://{target}"),
    };
    let mut added_host = false;
    for host in &args.hostname {
        let trimmed = host.trim();
        if !trimmed.is_empty() {
            rules.push(crate::ingress::IngressRule::new(trimmed, "*", &service_url));
            added_host = true;
        }
    }
    if !added_host && args.url.as_deref().is_some_and(is_http_like_url) {
        rules.push(crate::ingress::IngressRule::new("*", "*", &service_url));
    }
    let ingress = if rules.is_empty() {
        None
    } else {
        Some(Arc::new(ArcSwap::from_pointee(IngressTable {
            rules,
            ..Default::default()
        })))
    };

    let (file_ca, file_pinned, file_tls_min) = match file_cfg {
        Some(c) => (c.ca_path, c.pinned_cert, c.tls_min_version),
        None => (None, None, None),
    };
    let ca_path = args
        .ca_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .or(file_ca);
    let pinned_cert = args
        .pinned_cert
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .or(file_pinned);
    let tls_min = args.tls_min_version.clone().or(file_tls_min);
    let client_config = build_quic_client_config(
        args.dev_mode,
        ca_path.as_deref(),
        pinned_cert.as_deref(),
        tls_min.as_deref(),
    )?;
    let ha_connections = args.ha_connections.max(1);
    Ok(ClientAccessSetup {
        edge_urls,
        targets,
        dev_mode: args.dev_mode,
        ha_connections,
        account,
        service_token,
        target,
        tunnel_id,
        ingress,
        client_config,
    })
}

/// Spawn `N = max(ha_connections, targets.len())` concurrent client-access
/// loops distributed round-robin across all resolved edge targets.
#[allow(clippy::too_many_arguments)]
pub async fn run_client_access_ha(
    setup: &ClientAccessSetup,
    tunnel_id: [u8; 16],
    ingress: Option<SharedIngress>,
    shutdown: &opentun_core::CancellationToken,
    initial_backoff: Duration,
    max_backoff: Duration,
) -> anyhow::Result<()> {
    if setup.targets.is_empty() {
        anyhow::bail!("no resolved edge targets for client-access mode");
    }
    let endpoints = Arc::new(ClientQuicEndpoints::new(
        setup.client_config.clone(),
        &setup.targets,
    )?);
    let slot_count = (setup.ha_connections as usize)
        .max(setup.targets.len())
        .max(1)
        .min(u8::MAX as usize);

    let mut join_set = tokio::task::JoinSet::new();
    for i in 0..slot_count {
        let conn_index = i as u8;
        let initial_target = setup.targets[i % setup.targets.len()].clone();
        let endpoints = Arc::clone(&endpoints);
        let edge_urls = setup.edge_urls.clone();
        let dev_mode = setup.dev_mode;
        let account = setup.account.clone();
        let service_token = setup.service_token.clone();
        let target = setup.target.clone();
        let slot_ingress = ingress.clone();
        let slot_shutdown = shutdown.clone();
        let backoff =
            opentun_core::reconnect::Backoff::new(initial_backoff, max_backoff).with_jitter(0.3);

        join_set.spawn(async move {
            run_client_access_loop(
                &endpoints,
                &edge_urls,
                initial_target,
                dev_mode,
                conn_index,
                &account,
                &service_token,
                tunnel_id,
                &target,
                slot_ingress,
                &slot_shutdown,
                backoff,
            )
            .await
        });
    }

    let mut first_fatal: Option<anyhow::Error> = None;
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_fatal.is_none() {
                    first_fatal = Some(e);
                }
                shutdown.cancel();
            }
            Err(e) => {
                if first_fatal.is_none() {
                    first_fatal = Some(anyhow::anyhow!("client-access task panicked: {e}"));
                }
                shutdown.cancel();
            }
        }
    }
    if let Some(err) = first_fatal {
        return Err(err);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_client_access_loop(
    endpoints: &ClientQuicEndpoints,
    edge_urls: &[String],
    mut current_target: ResolvedEdgeTarget,
    dev_mode: bool,
    conn_index: u8,
    account: &str,
    service_token: &str,
    tunnel_id: [u8; 16],
    target: &str,
    ingress: Option<SharedIngress>,
    shutdown: &opentun_core::CancellationToken,
    mut backoff: opentun_core::reconnect::Backoff,
) -> anyhow::Result<()> {
    let mut attempt: u64 = 0;
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        // Re-resolve DNS on reconnect attempts so PoP IP changes take effect
        // without restarting opentun-origin.
        if attempt > 0 && !edge_urls.is_empty() {
            match resolve_edge_targets(edge_urls, dev_mode).await {
                Ok(fresh) if !fresh.is_empty() => {
                    current_target = fresh[conn_index as usize % fresh.len()].clone();
                }
                Ok(_) => {}
                Err(e) if dev_mode && is_dev_mode_non_loopback_error(&e) => {
                    return Err(e);
                }
                Err(e) => {
                    tracing::warn!(
                        conn_index,
                        error = %e,
                        "DNS re-resolution failed on reconnect; retaining previous edge target"
                    );
                }
            }
        }
        attempt = attempt.saturating_add(1);

        let endpoint = match endpoints.endpoint_for(current_target.addr) {
            Ok(ep) => ep,
            Err(e) => {
                let delay = backoff.next_backoff();
                tracing::warn!(
                    conn_index,
                    edge = %current_target.addr,
                    error = %e,
                    delay_ms = delay.as_millis() as u64,
                    "failed to bind QUIC endpoint for target; retrying"
                );
                tokio::select! {
                    _ = shutdown.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(delay) => continue,
                }
            }
        };
        match run_client_access_session(
            &endpoint,
            current_target.addr,
            &current_target.server_name,
            conn_index,
            account,
            service_token,
            tunnel_id,
            target,
            ingress.clone(),
            shutdown,
            &mut backoff,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(SessionOutcomeErr::Fatal(e)) => return Err(e),
            Err(SessionOutcomeErr::Retry(e)) => {
                if shutdown.is_cancelled() {
                    return Ok(());
                }
                let delay = backoff.next_backoff();
                tracing::warn!(
                    conn_index,
                    edge = %current_target.addr,
                    %e,
                    delay_ms = delay.as_millis() as u64,
                    "client-access origin session ended; reconnecting"
                );
                tokio::select! {
                    _ = shutdown.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
}

struct PrefixedStream<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            inner,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let data = self.prefix.get_ref();
        if pos < data.len() {
            let n = (data.len() - pos).min(buf.remaining());
            buf.put_slice(&data[pos..pos + n]);
            self.prefix.set_position((pos + n) as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn bridge_raw_tcp_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    target: &str,
    shutdown: &opentun_core::CancellationToken,
) {
    match TcpStream::connect(target).await {
        Ok(mut tcp) => {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    let _ = stream.shutdown().await;
                }
                r = tokio::io::copy_bidirectional(&mut tcp, &mut stream) => {
                    tracing::info!(?r, "origin bridge ended");
                }
            }
        }
        Err(e) => {
            tracing::warn!(%e, "origin failed to connect target");
            let _ = stream.shutdown().await;
        }
    }
}

pub(super) async fn dispatch_client_access_stream(
    mut qs: QuinnBiStream,
    target: &str,
    ingress: Option<SharedIngress>,
    shutdown: &opentun_core::CancellationToken,
    zero_copy: bool,
) {
    let Some(ing) = ingress else {
        bridge_raw_tcp_stream(qs, target, shutdown).await;
        return;
    };

    let mut hdr = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        match qs.recv.read(&mut hdr[filled..]).await {
            Ok(Some(0)) | Ok(None) => {
                if filled == 0 {
                    let _ = qs.send.finish();
                } else {
                    bridge_raw_tcp_stream(
                        PrefixedStream::new(hdr[..filled].to_vec(), qs),
                        target,
                        shutdown,
                    )
                    .await;
                }
                return;
            }
            Ok(Some(n)) => filled += n,
            Err(_) => {
                let _ = qs.send.finish();
                return;
            }
        }
    }

    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > opentun_proto::MAX_FRAME_SIZE {
        bridge_raw_tcp_stream(PrefixedStream::new(hdr.to_vec(), qs), target, shutdown).await;
        return;
    }

    let mut payload = vec![0u8; len];
    let mut read = 0usize;
    while read < len {
        match qs.recv.read(&mut payload[read..]).await {
            Ok(Some(0)) | Ok(None) => {
                let mut prefix = Vec::with_capacity(4 + read);
                prefix.extend_from_slice(&hdr);
                prefix.extend_from_slice(&payload[..read]);
                bridge_raw_tcp_stream(PrefixedStream::new(prefix, qs), target, shutdown).await;
                return;
            }
            Ok(Some(n)) => read += n,
            Err(_) => {
                let _ = qs.send.finish();
                return;
            }
        }
    }

    if let Ok(env) = opentun_proto::decode::<Envelope>(&payload) {
        match env.kind {
            MessageKind::HttpRequestHead => {
                if let Ok(head) =
                    opentun_proto::decode::<opentun_proto::HttpRequestHead>(&env.payload)
                {
                    let stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin> =
                        Box::new(qs);
                    crate::proxy::handle_predecoded_http_request(head, stream, ing, zero_copy)
                        .await;
                } else {
                    let _ = qs.send.finish();
                }
            }
            MessageKind::TcpOpen => {
                bridge_raw_tcp_stream(qs, target, shutdown).await;
            }
            MessageKind::Heartbeat => {
                let pong = Envelope::new(MessageKind::Heartbeat, env.payload);
                let _ = crate::connection::write_frame(&mut qs.send, &pong).await;
                let _ = qs.send.finish();
            }
            _ => {
                let _ = qs.send.finish();
            }
        }
        return;
    }

    let mut prefix = Vec::with_capacity(4 + payload.len());
    prefix.extend_from_slice(&hdr);
    prefix.extend_from_slice(&payload);
    bridge_raw_tcp_stream(PrefixedStream::new(prefix, qs), target, shutdown).await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_client_access_session(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    server_name: &str,
    conn_index: u8,
    account: &str,
    service_token: &str,
    tunnel_id: [u8; 16],
    target: &str,
    ingress: Option<SharedIngress>,
    shutdown: &opentun_core::CancellationToken,
    backoff: &mut opentun_core::reconnect::Backoff,
) -> Result<(), SessionOutcomeErr> {
    let local_routes = ingress
        .as_ref()
        .map(|ing| {
            let table = ing.load();
            crate::encode_local_configuration_routes(&table.rules, None)
        })
        .unwrap_or_default();
    let config_hash = if local_routes.is_empty() {
        0
    } else {
        crate::local_config_hash(&local_routes)
    };
    let capabilities = if ingress.is_some() {
        opentun_proto::ORIGIN_CAPABILITIES
    } else {
        0
    };

    let connecting = endpoint
        .connect(addr, server_name)
        .map_err(|e| SessionOutcomeErr::Fatal(e.into()))?;
    let conn = tokio::select! {
        _ = shutdown.cancelled() => return Ok(()),
        res = connecting => res.map_err(|e| SessionOutcomeErr::Retry(e.into()))?,
    };
    tracing::info!(conn_index, edge = %addr, "connected to edge");

    let reg = RegisterConnection {
        auth: TunnelAuth {
            account_tag: account.to_string(),
            tunnel_secret: service_token.as_bytes().to_vec(),
        },
        tunnel_id,
        conn_index,
        config_hash,
        options: ConnectionOptions {
            client_version: "0.1.0".into(),
            os_arch: std::env::consts::ARCH.into(),
            replace_existing: false,
            compression_quality: 0,
            num_previous_attempts: 0,
        },
        capabilities,
        min_protocol_version: opentun_proto::PROTOCOL_VERSION,
    };
    let reg_bytes = opentun_proto::encode(&reg).map_err(|e| SessionOutcomeErr::Fatal(e.into()))?;
    let env = Envelope::new(MessageKind::RegisterConnection, reg_bytes);
    let bytes = opentun_proto::encode(&env).map_err(|e| SessionOutcomeErr::Fatal(e.into()))?;

    let mut streams = tokio::task::JoinSet::new();
    let stream_sem = Arc::new(tokio::sync::Semaphore::new(256));

    let session_res: Result<(), SessionOutcomeErr> = async {
        let handshake = async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| SessionOutcomeErr::Retry(e.into()))?;
            send.write_all(&(bytes.len() as u32).to_be_bytes())
                .await
                .map_err(|e| SessionOutcomeErr::Retry(e.into()))?;
            send.write_all(&bytes)
                .await
                .map_err(|e| SessionOutcomeErr::Retry(e.into()))?;
            send.flush()
                .await
                .map_err(|e| SessionOutcomeErr::Retry(e.into()))?;

            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| SessionOutcomeErr::Retry(e.into()))?;
            let len = u32::from_be_bytes(buf) as usize;
            if len > opentun_proto::MAX_FRAME_SIZE {
                return Err(SessionOutcomeErr::Retry(anyhow::anyhow!(
                    "frame too large: {len}"
                )));
            }
            let mut payload = vec![0u8; len];
            recv.read_exact(&mut payload)
                .await
                .map_err(|e| SessionOutcomeErr::Retry(e.into()))?;
            Ok((send, recv, payload))
        };
        let (send, recv, payload) = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            res = handshake => res?,
        };
        let resp_env: Envelope =
            opentun_proto::decode(&payload).map_err(|e| SessionOutcomeErr::Retry(e.into()))?;
        let resp = validate_registration_response(resp_env)?;
        let zero_copy = resp.capabilities & opentun_proto::ZERO_COPY != 0;
        tracing::info!(?resp, zero_copy, assigned_port = ?resp.assigned_port, "registered");
        backoff.reset();
        drop(send);
        drop(recv);

        if resp.sync_config && !local_routes.is_empty() {
            if let Err(e) =
                crate::send_local_configuration(&conn, config_hash, local_routes.clone()).await
            {
                tracing::warn!(%e, "client-access SendLocalConfiguration failed");
            }
        }

        loop {
            while streams.try_join_next().is_some() {}
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                res = conn.accept_bi() => {
                    match res {
                        Ok((send, recv)) => {
                            let Ok(permit) = stream_sem.clone().try_acquire_owned() else {
                                tracing::warn!("client-access stream concurrency limit reached; rejecting stream");
                                let mut qs = QuinnBiStream { send, recv };
                                let _ = qs.send.finish();
                                continue;
                            };
                            let target = target.to_string();
                            let stream_ingress = ingress.clone();
                            let stream_shutdown = shutdown.clone();
                            streams.spawn(async move {
                                let _permit = permit;
                                dispatch_client_access_stream(
                                    QuinnBiStream { send, recv },
                                    &target,
                                    stream_ingress,
                                    &stream_shutdown,
                                    zero_copy,
                                )
                                .await;
                            });
                        }
                        Err(e) => {
                            return Err(SessionOutcomeErr::Retry(e.into()));
                        }
                    }
                }
            }
        }
    }
    .await;

    let close_reason: &[u8] = match &session_res {
        Ok(()) => b"shutdown",
        Err(SessionOutcomeErr::Fatal(_)) => b"fatal",
        Err(SessionOutcomeErr::Retry(_)) => b"reconnect",
    };
    conn.close(0u32.into(), close_reason);
    streams.shutdown().await;
    session_res
}
