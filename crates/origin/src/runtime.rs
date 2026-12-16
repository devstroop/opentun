use arc_swap::ArcSwap;
use clap::Parser;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use opentun_core::tls::dev_client_config;
use opentun_core::transport::http2::Http2Transport;
use opentun_core::transport::quic::QuinnBiStream;
use opentun_core::transport::quic::QuinnTransport;
use opentun_core::transport::yamux::YamuxTransport;
use opentun_core::transport::Transport;
use opentun_core::TunnelTransport;
use opentun_proto::{
    self, ConnectionOptions, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse,
    TunnelAuth,
};
use quinn::crypto::rustls::QuicClientConfig;

use crate::connection::{
    build_quic_client_config, resolve_edge_addr as resolve_edge_socket,
    validate_registration_response, SessionOutcomeErr,
};
use crate::ingress::IngressTable;
use crate::management::{serve_management_with_shutdown, ManagementConfig};
use crate::supervisor::{ConnTracker, OriginSupervisor, ReloadStatus};
use crate::SharedIngress;
use opentun_core::config::{load_toml, shared_config, OriginConfig};
use opentun_core::shutdown::signal_token;
use uuid::Uuid;

#[derive(Parser, Debug)]
pub struct Args {
    #[arg(short, long, default_value = "127.0.0.1:4433")]
    edge: String,
    #[arg(short, long)]
    config: Option<PathBuf>,
    // multi-ha / config mode
    #[arg(long)]
    tunnel_id: Option<String>,
    #[arg(long, default_value = "dev")]
    account_tag: String,
    #[arg(long, default_value = "secret")]
    tunnel_secret: String,
    #[arg(long, default_value_t = 4)]
    ha_connections: u8,
    // client-access mode
    #[arg(short, long, default_value = "127.0.0.1:8080")]
    target: String,
    #[arg(long)]
    url: Option<String>,
    #[arg(long, aliases = ["host"])]
    hostname: Vec<String>,
    #[arg(short, long, default_value = "default")]
    account: String,
    #[arg(long)]
    service_token: Option<String>,
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    dev_mode: bool,
    // TLS
    #[arg(long, aliases = ["ca", "ca-cert", "ca-bundle"])]
    ca_path: Option<PathBuf>,
    #[arg(long, aliases = ["pinned-cert"])]
    pinned_cert: Option<PathBuf>,
    #[arg(long, aliases = ["tls-min", "min-tls-version"])]
    tls_min_version: Option<String>,
    // management / observability
    #[arg(long, default_value = "127.0.0.1:20241", aliases = ["management-address", "management-addr", "management", "metrics"])]
    management_listen: String,
    #[arg(long, default_value = "", aliases = ["label", "hostname-label"])]
    management_label: String,
    #[arg(long, default_value = "1.1.1.1:80")]
    management_service_ip: String,
    #[arg(long, default_value = "true", action = clap::ArgAction::Set, value_parser = clap::value_parser!(bool))]
    management_diagnostics: bool,
    #[arg(long)]
    management_token: Option<String>,
    // observability / logging
    #[arg(long, default_value = "", aliases = ["log-format"])]
    log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    log_json: bool,
    #[arg(long)]
    log_sample_rate: Option<f64>,
    #[arg(long)]
    otlp_endpoint: Option<String>,
}

/// Wrapper error type for transport racing. Preserves the typed `anyhow::Error`
/// source chain while satisfying the `Default` bound required by
/// `race_futures`.
#[derive(Debug, Default)]
pub struct RaceErr(Option<anyhow::Error>);

impl std::fmt::Display for RaceErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(e) => write!(f, "{}", e),
            None => write!(f, "no transport candidates"),
        }
    }
}

impl std::error::Error for RaceErr {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.as_ref().map(|e| e.as_ref())
    }
}

impl RaceErr {
    fn into_anyhow(self) -> anyhow::Error {
        self.0
            .unwrap_or_else(|| anyhow::anyhow!("no transport candidates"))
    }
}

impl From<quinn::crypto::rustls::NoInitialCipherSuite> for RaceErr {
    fn from(e: quinn::crypto::rustls::NoInitialCipherSuite) -> Self {
        RaceErr(Some(anyhow::Error::from(e)))
    }
}

impl From<tokio::time::error::Elapsed> for RaceErr {
    fn from(e: tokio::time::error::Elapsed) -> Self {
        RaceErr(Some(anyhow::Error::from(e)))
    }
}

impl From<anyhow::Error> for RaceErr {
    fn from(e: anyhow::Error) -> Self {
        RaceErr(Some(e))
    }
}

impl From<opentun_core::transport::TransportError> for RaceErr {
    fn from(e: opentun_core::transport::TransportError) -> Self {
        RaceErr(Some(anyhow::Error::from(e)))
    }
}

pub fn is_supported_transport(c: &Transport) -> bool {
    matches!(
        c,
        Transport::Quic
            | Transport::QUIC
            | Transport::Http2
            | Transport::H2
            | Transport::HTTP2
            | Transport::Http
            | Transport::Https
            | Transport::Yamux
            | Transport::Tcp
            | Transport::TCP
            | Transport::Tls
            | Transport::TLS
    )
}

pub fn filter_supported_candidates(candidates: &[Transport]) -> Vec<Transport> {
    let mut filtered = Vec::new();
    for c in candidates {
        if is_supported_transport(c) {
            filtered.push(*c);
        } else {
            tracing::warn!(transport = %c, "skipping unsupported transport candidate");
        }
    }
    filtered
}

pub async fn dial_transport(
    c: Transport,
    addr: SocketAddr,
    server_name: String,
) -> Result<Box<dyn TunnelTransport>, RaceErr> {
    if matches!(c, Transport::Quic | Transport::QUIC) {
        let client_config = dev_client_config();
        let quic_client_config = Arc::new(
            QuicClientConfig::try_from(client_config.as_ref().clone()).map_err(RaceErr::from)?,
        );
        let conn = timeout(
            Duration::from_secs(3),
            connect_quic(addr, quic_client_config, server_name),
        )
        .await
        .map_err(RaceErr::from)?
        .map_err(RaceErr::from)?;
        Ok(Box::new(QuinnTransport { conn }) as Box<dyn TunnelTransport>)
    } else if matches!(
        c,
        Transport::Http2 | Transport::H2 | Transport::HTTP2 | Transport::Http | Transport::Https
    ) {
        let cfg = opentun_core::tls::dev_http2_client_config();
        let t = timeout(
            Duration::from_secs(3),
            Http2Transport::connect_tcp(addr, cfg, &server_name),
        )
        .await
        .map_err(RaceErr::from)?
        .map_err(RaceErr::from)?;
        Ok(Box::new(t) as Box<dyn TunnelTransport>)
    } else if matches!(
        c,
        Transport::Yamux | Transport::Tcp | Transport::TCP | Transport::Tls | Transport::TLS
    ) {
        let cfg = dev_client_config();
        let t = timeout(
            Duration::from_secs(3),
            YamuxTransport::connect_tcp(addr, cfg, &server_name),
        )
        .await
        .map_err(RaceErr::from)?
        .map_err(RaceErr::from)?;
        Ok(Box::new(t) as Box<dyn TunnelTransport>)
    } else {
        Err(RaceErr::from(anyhow::anyhow!(
            "unsupported transport candidate: {c:?}"
        )))
    }
}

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

    if args.edge.starts_with("ws://") || args.edge.starts_with("wss://") {
        anyhow::bail!("websocket transport is not supported");
    }

    // Fallback transport path (yamux over TCP/TLS) for non-QUIC edge URLs.
    if is_fallback_scheme(&args.edge) {
        let (_prefer_quic, addr, server_name) = parse_target(&args.edge)?;
        tracing::info!(%addr, %server_name, "origin starting (fallback)");

        let candidates = opentun_core::transport::transport_order(&args.edge);
        let filtered_candidates = filter_supported_candidates(&candidates);
        if filtered_candidates.is_empty() {
            anyhow::bail!("no supported transport candidates for {}", args.edge);
        }
        let transport: Box<dyn TunnelTransport> =
            opentun_core::transport::racing::race_futures(filtered_candidates, |c| {
                let server_name = server_name.clone();
                dial_transport(c, addr, server_name)
            })
            .await
            .map_err(|e: RaceErr| e.into_anyhow())?;

        tracing::info!("connected to edge");
        register_transport(&*transport).await?;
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
        let (cfg, watch_path) = build_origin_config_from_args(&args);
        mgmt_ingress.store(Arc::new(IngressTable::from_config(&cfg)));
        let server_name = edge_server_name(&args.edge)?;

        let store = shared_config(cfg);

        let supervisor = OriginSupervisor {
            config: store,
            config_path: watch_path,
            edge_addr: args.edge,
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

    // Client-access bridge mode.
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
    let bind_addr: SocketAddr = if setup.addr.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(setup.client_config);

    let backoff =
        opentun_core::reconnect::Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
    let loop_res = run_client_access_loop(
        &endpoint,
        setup.addr,
        &setup.server_name,
        &setup.account,
        &setup.service_token,
        tunnel_id,
        &setup.target,
        session_ingress,
        &shutdown,
        backoff,
    )
    .await;
    shutdown.cancel();
    let _ = mgmt_task.await;
    loop_res
}

struct ClientAccessSetup {
    addr: SocketAddr,
    server_name: String,
    account: String,
    service_token: String,
    target: String,
    tunnel_id: Option<[u8; 16]>,
    ingress: Option<SharedIngress>,
    client_config: quinn::ClientConfig,
}

fn is_http_like_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ws://")
        || lower.starts_with("wss://")
}

async fn prepare_client_access_config(args: &Args) -> anyhow::Result<ClientAccessSetup> {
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
    let server_name = edge_server_name(&args.edge)?;
    let addr = resolve_edge_socket(&args.edge).await?;
    if args.dev_mode {
        if !addr.ip().is_loopback() {
            anyhow::bail!("dev mode is not allowed for non-loopback edge targets");
        }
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
    Ok(ClientAccessSetup {
        addr,
        server_name,
        account,
        service_token,
        target,
        tunnel_id,
        ingress,
        client_config,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_client_access_loop(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    server_name: &str,
    account: &str,
    service_token: &str,
    tunnel_id: [u8; 16],
    target: &str,
    ingress: Option<SharedIngress>,
    shutdown: &opentun_core::CancellationToken,
    mut backoff: opentun_core::reconnect::Backoff,
) -> anyhow::Result<()> {
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        match run_client_access_session(
            endpoint,
            addr,
            server_name,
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

async fn dispatch_client_access_stream(
    mut qs: QuinnBiStream,
    target: &str,
    ingress: Option<SharedIngress>,
    shutdown: &opentun_core::CancellationToken,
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
                    crate::proxy::handle_predecoded_http_request(head, stream, ing, false).await;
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
async fn run_client_access_session(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    server_name: &str,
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
    tracing::info!("connected to edge");

    let reg = RegisterConnection {
        auth: TunnelAuth {
            account_tag: account.to_string(),
            tunnel_secret: service_token.as_bytes().to_vec(),
        },
        tunnel_id,
        conn_index: 0,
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
        tracing::info!(?resp, assigned_port = ?resp.assigned_port, "registered");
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

fn parse_target(s: &str) -> anyhow::Result<(bool, std::net::SocketAddr, String)> {
    // Derive a server name / SNI host from the edge URL, using the same
    // strict rules as edge_server_name so validation stays consistent.
    let server_name = edge_server_name(s)?;
    let (quic, rest) = if let Some(r) = s.strip_prefix("quic://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("tcp://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("tls://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("yamux://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("https://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("http2://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("h2://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("ws://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("wss://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("auto://") {
        (true, r)
    } else {
        (true, s)
    };
    let rest = rest.split('/').next().unwrap_or(rest);
    let addr = resolve_addr(rest)?;
    Ok((quic, addr, server_name))
}

fn resolve_addr(rest: &str) -> anyhow::Result<std::net::SocketAddr> {
    if let Ok(a) = rest.parse::<std::net::SocketAddr>() {
        return Ok(a);
    }
    if let Ok(it) = rest.to_socket_addrs() {
        let mut addrs: Vec<std::net::SocketAddr> = it.collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        if let Some(a) = addrs.into_iter().next() {
            return Ok(a);
        }
    }
    let with_port = format!("{}:4433", rest);
    if let Ok(it) = with_port.to_socket_addrs() {
        let mut addrs: Vec<std::net::SocketAddr> = it.collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        if let Some(a) = addrs.into_iter().next() {
            return Ok(a);
        }
    }
    anyhow::bail!("invalid or unresolvable address: {:?}", rest)
}

async fn connect_quic(
    addr: std::net::SocketAddr,
    quic_client_config: Arc<QuicClientConfig>,
    server_name: String,
) -> anyhow::Result<quinn::Connection> {
    let client_config = quinn::ClientConfig::new(quic_client_config);
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let sn = if server_name.is_empty() {
        "localhost".to_string()
    } else {
        server_name
    };
    let conn = endpoint.connect(addr, &sn)?.await?;
    Ok(conn)
}

async fn register_transport(transport: &dyn TunnelTransport) -> anyhow::Result<()> {
    let (stream, _) = transport
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    let (mut recv, mut send) = tokio::io::split(stream);
    let reg = RegisterConnection {
        auth: TunnelAuth {
            account_tag: "dev".into(),
            tunnel_secret: vec![1, 2, 3],
        },
        tunnel_id: [0u8; 16],
        conn_index: 0,
        config_hash: 0,
        options: ConnectionOptions {
            client_version: "0.1.0".into(),
            os_arch: "x86_64".into(),
            replace_existing: false,
            compression_quality: 0,
            num_previous_attempts: 0,
        },
        capabilities: 0,
        min_protocol_version: opentun_proto::PROTOCOL_VERSION,
    };
    let env = Envelope::new(
        MessageKind::RegisterConnection,
        opentun_proto::encode(&reg)?,
    );
    let bytes = opentun_proto::encode(&env)?;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
        send.write_all(&bytes).await?;
        send.flush().await?;
        let _ = send.shutdown().await;
        Ok::<(), std::io::Error>(())
    })
    .await??;

    let mut buf = vec![0u8; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        recv.read_exact(&mut buf),
    )
    .await??;
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > opentun_proto::MAX_FRAME_SIZE {
        anyhow::bail!("frame too large: {len}");
    }
    let mut payload = vec![0u8; len];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        recv.read_exact(&mut payload),
    )
    .await??;
    let resp_env: Envelope = opentun_proto::decode(&payload)?;
    // Surface auth/registration errors from older edges before version gating.
    if resp_env.kind == MessageKind::Error {
        let msg = match opentun_proto::decode::<opentun_proto::ProtoErrorPayload>(&resp_env.payload)
        {
            Ok(p) => p.message,
            Err(_) => String::from_utf8_lossy(&resp_env.payload).into_owned(),
        };
        anyhow::bail!("edge registration failed: {}", msg);
    }
    if resp_env.version < opentun_proto::PROTOCOL_VERSION {
        anyhow::bail!("edge protocol version below origin minimum");
    }
    let resp: RegisterConnectionResponse = opentun_proto::decode(&resp_env.payload)?;
    if opentun_proto::PROTOCOL_VERSION < resp.min_protocol_version {
        anyhow::bail!("edge requires newer protocol than origin supports");
    }
    if opentun_proto::validation::Validate::validate(&resp).is_err() {
        anyhow::bail!("invalid registration response");
    }
    Ok(())
}

fn origin_target_from_url(url: &str) -> anyhow::Result<String> {
    if url.contains("://") {
        let parsed =
            url::Url::parse(url).map_err(|e| anyhow::anyhow!("invalid --url {:?}: {}", url, e))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("invalid --url {:?}: missing host", url))?;
        let host = if matches!(parsed.host(), Some(url::Host::Ipv6(_))) {
            format!("[{}]", host)
        } else {
            host.to_string()
        };
        let port = parsed
            .port()
            .or_else(|| parsed.port_or_known_default())
            .unwrap_or(80);
        Ok(format!("{}:{}", host, port))
    } else {
        let rest = url.split('/').next().unwrap_or(url);
        if rest.is_empty() {
            anyhow::bail!("invalid --url {:?}: missing host", url);
        }
        // Preserve schemeless host[:port] inputs (including bracketed IPv6).
        if rest.starts_with('[') {
            // Bracketed IPv6 literal: an explicit port appears as "]:<digits>".
            if let Some(bracket) = rest.find(']') {
                let after = &rest[bracket + 1..];
                if let Some(port_str) = after.strip_prefix(':') {
                    if port_str.is_empty() {
                        anyhow::bail!("invalid --url {:?}: missing port after ']'", url)
                    }
                    if !port_str.chars().all(|c| c.is_ascii_digit()) {
                        anyhow::bail!("invalid --url {:?}: port must be numeric", url)
                    }
                    match port_str.parse::<u16>() {
                        Ok(port) if port >= 1 => return Ok(rest.to_string()),
                        _ => {
                            anyhow::bail!("invalid --url {:?}: port must be in 1..=65535", url)
                        }
                    }
                }
            }
            Ok(format!("{}:80", rest))
        } else if rest.matches(':').count() == 1 {
            // A single colon indicates host:port; only treat a trailing numeric
            // port as a port separator.
            if let Some(idx) = rest.rfind(':') {
                let (h, p) = rest.split_at(idx);
                if !h.is_empty() && p[1..].chars().all(|c| c.is_ascii_digit()) {
                    match p[1..].parse::<u16>() {
                        Ok(port) if port >= 1 => return Ok(rest.to_string()),
                        _ => {
                            anyhow::bail!("invalid --url {:?}: port must be in 1..=65535", url)
                        }
                    }
                }
            }
            anyhow::bail!("invalid --url {:?}: expected host:port", url)
        } else if rest.contains(':') {
            // Multiple colons => unbracketed IPv6 literal; append default port.
            Ok(format!("{}:80", rest))
        } else {
            Ok(format!("{}:80", rest))
        }
    }
}

pub async fn run_binary(args: Args) -> anyhow::Result<()> {
    run(args).await
}

fn is_fallback_scheme(s: &str) -> bool {
    opentun_core::is_fallback_scheme(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_parsing_http2() {
        for scheme in ["http2://", "h2://"] {
            let url = format!("{}127.0.0.1:4433", scheme);
            let (prefer_quic, addr, server_name) = parse_target(&url).unwrap();
            assert!(!prefer_quic);
            assert_eq!(addr, "127.0.0.1:4433".parse().unwrap());
            assert!(!server_name.is_empty());
        }
    }

    #[test]
    fn scheme_fallback_includes_http2() {
        assert!(opentun_core::is_fallback_scheme("http2://127.0.0.1:4433"));
        assert!(opentun_core::is_fallback_scheme("h2://127.0.0.1:4433"));
        assert!(!opentun_core::is_fallback_scheme("quic://127.0.0.1:4433"));
        assert!(is_fallback_scheme("http2://127.0.0.1:4433"));
        assert!(is_fallback_scheme("h2://127.0.0.1:4433"));
        assert!(!is_fallback_scheme("quic://127.0.0.1:4433"));
    }

    #[test]
    fn race_err_default_into_anyhow() {
        let e = RaceErr::default().into_anyhow();
        assert!(e.to_string().contains("no transport candidates"));
    }

    #[test]
    fn race_err_from_anyhow_preserves_message() {
        let e = RaceErr::from(anyhow::anyhow!("boom")).into_anyhow();
        assert!(e.to_string().contains("boom"));
    }

    #[test]
    fn race_err_from_transport_error() {
        let e = RaceErr::from(opentun_core::transport::TransportError::Closed).into_anyhow();
        assert!(e.to_string().contains("closed"));
    }

    #[test]
    fn race_err_from_no_initial_cipher_suite() {
        let fake: quinn::crypto::rustls::NoInitialCipherSuite = unsafe { std::mem::zeroed() };
        let e = RaceErr::from(fake).into_anyhow();
        assert!(!e.to_string().is_empty());
    }

    #[tokio::test]
    async fn race_err_from_elapsed() {
        let elapsed = tokio::time::timeout(
            std::time::Duration::from_nanos(0),
            std::future::pending::<()>(),
        )
        .await
        .unwrap_err();
        let e = RaceErr::from(elapsed).into_anyhow();
        assert!(!e.to_string().is_empty());
    }

    #[test]
    fn filter_supported_candidates_filters_unsupported() {
        let cands = vec![Transport::Quic, Transport::Ws, Transport::Http2];
        let filtered = filter_supported_candidates(&cands);
        assert_eq!(filtered, vec![Transport::Quic, Transport::Http2]);
        assert!(filter_supported_candidates(&[]).is_empty());
    }

    #[tokio::test]
    async fn dial_transport_unsupported_returns_error() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let res = dial_transport(Transport::Ws, addr, "localhost".into()).await;
        assert!(res.is_err());
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn dial_transport_quic_closed_port() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let res = dial_transport(Transport::Quic, addr, "localhost".into()).await;
        assert!(res.is_err());
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn dial_transport_http2_closed_port() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let res = dial_transport(Transport::Http2, addr, "localhost".into()).await;
        assert!(res.is_err());
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn dial_transport_yamux_closed_port() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let res = dial_transport(Transport::Yamux, addr, "localhost".into()).await;
        assert!(res.is_err());
    }
}

/// Derive the TLS SNI server name from an edge URL.
pub(crate) fn edge_server_name(edge_url: &str) -> anyhow::Result<String> {
    let host_candidate = edge_url.split("://").nth(1).unwrap_or(edge_url);
    let host_candidate = host_candidate.split('/').next().unwrap_or(host_candidate);
    if host_candidate.starts_with('[') {
        let close = host_candidate
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("invalid edge URL: malformed IPv6 host"))?;
        if close + 1 != host_candidate.len() && !host_candidate[close + 1..].starts_with(':') {
            anyhow::bail!("invalid edge URL: malformed IPv6 host");
        }
        if host_candidate[close + 1..].starts_with(':') {
            let port = &host_candidate[close + 2..];
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
                anyhow::bail!("invalid edge URL: malformed IPv6 port");
            }
        }
        let inner = &host_candidate[1..close];
        if inner.is_empty() {
            anyhow::bail!("invalid edge URL: malformed IPv6 host");
        }
        Ok(inner.to_string())
    } else if let Some(idx) = host_candidate.rfind(':') {
        let (h, p) = host_candidate.split_at(idx);
        if p.len() <= 1 || !p[1..].chars().all(|c| c.is_ascii_digit()) {
            anyhow::bail!("invalid edge URL: malformed port");
        } else if h.is_empty() {
            anyhow::bail!("invalid edge URL: missing host");
        } else {
            Ok(h.to_string())
        }
    } else if host_candidate.is_empty() {
        anyhow::bail!("invalid edge URL: missing host");
    } else {
        Ok(host_candidate.to_string())
    }
}

#[cfg(test)]
mod edge_server_name_tests {
    use super::edge_server_name;

    #[test]
    fn hostname_with_port() {
        assert_eq!(
            edge_server_name("edge.example.com:4433").unwrap(),
            "edge.example.com"
        );
    }

    #[test]
    fn hostname_no_port() {
        assert_eq!(
            edge_server_name("edge.example.com").unwrap(),
            "edge.example.com"
        );
    }

    #[test]
    fn scheme_stripped() {
        assert_eq!(
            edge_server_name("quic://edge.example.com:4433").unwrap(),
            "edge.example.com"
        );
    }

    #[test]
    fn ipv6_literal() {
        assert_eq!(edge_server_name("[::1]:4433").unwrap(), "::1");
    }

    #[test]
    fn ipv6_no_port() {
        assert_eq!(edge_server_name("[::1]").unwrap(), "::1");
    }

    #[test]
    fn empty_host_errors() {
        assert!(edge_server_name("").is_err());
    }

    #[test]
    fn malformed_ipv6_errors() {
        assert!(edge_server_name("[::1").is_err());
        assert!(edge_server_name("[::1]extra").is_err());
    }

    #[test]
    fn trailing_colon_errors() {
        assert!(edge_server_name("example.com:").is_err());
    }

    #[test]
    fn non_numeric_port_errors() {
        assert!(edge_server_name("example.com:abc").is_err());
    }

    #[test]
    fn empty_host_before_colon_errors() {
        assert!(edge_server_name(":443").is_err());
    }

    #[test]
    fn build_origin_config_from_args_applies_tunnel_id() {
        use clap::Parser;
        let tid = "0123456789abcdef0123456789abcdef";
        let args = super::Args::try_parse_from([
            "opentun-origin",
            "--edge",
            "127.0.0.1:4433",
            "--tunnel-id",
            tid,
            "--account-tag",
            "acme",
            "--tunnel-secret",
            "ot_orig_tok",
        ])
        .unwrap();
        let (cfg, watch) = super::build_origin_config_from_args(&args);
        assert!(watch.is_none());
        assert_eq!(cfg.tunnel_id, tid);
        assert_eq!(cfg.account_tag, "acme");
        assert_eq!(cfg.tunnel_secret, "ot_orig_tok");

        let fallback_args = super::Args::try_parse_from([
            "opentun-origin",
            "--config",
            "/nonexistent/origin.toml",
            "--tunnel-id",
            "fedcba9876543210fedcba9876543210",
        ])
        .unwrap();
        let (cfg2, watch2) = super::build_origin_config_from_args(&fallback_args);
        assert!(watch2.is_none());
        assert_eq!(cfg2.tunnel_id, "fedcba9876543210fedcba9876543210");
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn client_access_session_keeps_alive_retries_on_drop_and_stops_on_error_or_shutdown() {
        let endpoint = test_quic_client_endpoint();

        // Mock QUIC edge server: session 1 drops with close (Retry), session 2 returns Error frame (Fatal).
        let srv_tls = opentun_core::tls::dev_server_config();
        let quic_srv =
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls.as_ref().clone()).unwrap();
        let srv_cfg = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_srv));
        let srv_ep = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for idx in 0..2 {
                let Some(inc) = srv_ep.accept().await else {
                    break;
                };
                let conn = inc.await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let mut len_buf = [0u8; 4];
                recv.read_exact(&mut len_buf).await.unwrap();
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut payload = vec![0u8; len];
                recv.read_exact(&mut payload).await.unwrap();
                let env: opentun_proto::Envelope = opentun_proto::decode(&payload).unwrap();
                assert_eq!(env.kind, opentun_proto::MessageKind::RegisterConnection);

                let resp_env = if idx == 0 {
                    let ok = opentun_proto::RegisterConnectionResponse {
                        conn_uuid: [0u8; 16],
                        location: "local".into(),
                        remotely_managed: false,
                        sync_config: false,
                        capabilities: 0,
                        min_protocol_version: opentun_proto::PROTOCOL_VERSION,
                        assigned_port: None,
                    };
                    opentun_proto::Envelope::new(
                        opentun_proto::MessageKind::RegisterConnectionResponse,
                        opentun_proto::encode(&ok).unwrap(),
                    )
                } else {
                    let err = opentun_proto::ProtoErrorPayload {
                        code: 401,
                        message: "invalid origin credentials".into(),
                        retryable: false,
                    };
                    opentun_proto::Envelope::new(
                        opentun_proto::MessageKind::Error,
                        opentun_proto::encode(&err).unwrap(),
                    )
                };
                let bytes = opentun_proto::encode(&resp_env).unwrap();
                send.write_all(&(bytes.len() as u32).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(&bytes).await.unwrap();
                send.flush().await.unwrap();
                if idx == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    conn.close(0u32.into(), b"edge restart");
                } else {
                    let _ = send.finish();
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        });

        let shutdown = opentun_core::CancellationToken::new();
        let mut backoff = opentun_core::reconnect::Backoff::new(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(1),
        );
        let first = super::run_client_access_session(
            &endpoint,
            srv_addr,
            "localhost",
            "dev",
            "sec",
            [1u8; 16],
            "127.0.0.1:5500",
            None,
            &shutdown,
            &mut backoff,
        )
        .await;
        assert!(matches!(first, Err(super::SessionOutcomeErr::Retry(_))));

        let second = super::run_client_access_session(
            &endpoint,
            srv_addr,
            "localhost",
            "dev",
            "wrong",
            [1u8; 16],
            "127.0.0.1:5500",
            None,
            &shutdown,
            &mut backoff,
        )
        .await;
        assert!(matches!(second, Err(super::SessionOutcomeErr::Fatal(_))));
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn prepare_client_access_config_validates_auth_dev_dns_sni_and_target() {
        use clap::Parser;
        let missing_auth =
            super::Args::try_parse_from(["opentun-origin", "--url", "http://127.0.0.1:5500"])
                .unwrap();
        assert!(super::prepare_client_access_config(&missing_auth)
            .await
            .is_err());

        let non_loopback_dev = super::Args::try_parse_from([
            "opentun-origin",
            "--dev-mode",
            "--edge",
            "203.0.113.1:4433",
        ])
        .unwrap();
        assert!(super::prepare_client_access_config(&non_loopback_dev)
            .await
            .is_err());

        let ok_url = super::Args::try_parse_from([
            "opentun-origin",
            "--dev-mode",
            "--edge",
            "localhost",
            "--url",
            "http://127.0.0.1:5500",
        ])
        .unwrap();
        let s1 = super::prepare_client_access_config(&ok_url).await.unwrap();
        assert_eq!(s1.addr.port(), 4433);
        assert!(s1.addr.ip().is_loopback());
        assert_eq!(s1.server_name, "localhost");
        assert!(s1.service_token.is_empty());
        assert_eq!(s1.target, "127.0.0.1:5500");

        let ok_token = super::Args::try_parse_from([
            "opentun-origin",
            "--edge",
            "quic://localhost:4433",
            "--service-token",
            "tok",
            "--target",
            "127.0.0.1:9000",
        ])
        .unwrap();
        let s2 = super::prepare_client_access_config(&ok_token)
            .await
            .unwrap();
        assert_eq!(s2.addr.port(), 4433);
        assert_eq!(s2.server_name, "localhost");
        assert_eq!(s2.service_token, "tok");
        assert_eq!(s2.target, "127.0.0.1:9000");
    }

    #[cfg(feature = "dev-tls")]
    fn test_quic_client_endpoint() -> quinn::Endpoint {
        opentun_core::tls::install_crypto();
        let quic_cfg = super::build_quic_client_config(true, None, None, None).unwrap();
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quic_cfg);
        endpoint
    }

    #[cfg(feature = "dev-tls")]
    fn test_quic_server_endpoint() -> quinn::Endpoint {
        opentun_core::tls::install_crypto();
        let srv_tls = opentun_core::tls::dev_server_config();
        let quic_srv =
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls.as_ref().clone()).unwrap();
        let srv_cfg = quinn::ServerConfig::with_crypto(std::sync::Arc::new(quic_srv));
        quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn client_access_loop_bridges_tcp_retries_and_exits_on_fatal_and_shutdown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let endpoint = test_quic_client_endpoint();
        let srv_ep = test_quic_server_endpoint();
        let srv_addr = srv_ep.local_addr().unwrap();

        // Spawn local TCP echo server + reserve an unused closed port.
        let tcp_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = tcp_echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = tcp_echo.accept().await {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).await.is_ok() {
                    let _ = s.write_all(b"pong").await;
                }
            }
        });

        let srv_task = tokio::spawn(async move {
            // Session 0: accept registration, open bi-stream for TCP echo bridge, then drop conn (Retry).
            let conn0 = srv_ep.accept().await.unwrap().await.unwrap();
            let (mut reg_send, mut reg_recv) = conn0.accept_bi().await.unwrap();
            let mut lb = [0u8; 4];
            reg_recv.read_exact(&mut lb).await.unwrap();
            let mut pl = vec![0u8; u32::from_be_bytes(lb) as usize];
            reg_recv.read_exact(&mut pl).await.unwrap();
            let ok = opentun_proto::RegisterConnectionResponse {
                conn_uuid: [0u8; 16],
                location: "local".into(),
                remotely_managed: false,
                sync_config: false,
                capabilities: 0,
                min_protocol_version: opentun_proto::PROTOCOL_VERSION,
                assigned_port: None,
            };
            let ok_env = opentun_proto::Envelope::new(
                opentun_proto::MessageKind::RegisterConnectionResponse,
                opentun_proto::encode(&ok).unwrap(),
            );
            let ok_bytes = opentun_proto::encode(&ok_env).unwrap();
            reg_send
                .write_all(&(ok_bytes.len() as u32).to_be_bytes())
                .await
                .unwrap();
            reg_send.write_all(&ok_bytes).await.unwrap();
            reg_send.flush().await.unwrap();

            let (mut s_send, mut s_recv) = conn0.open_bi().await.unwrap();
            s_send.write_all(b"ping").await.unwrap();
            s_send.flush().await.unwrap();
            let mut reply = [0u8; 4];
            s_recv.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            conn0.close(0u32.into(), b"retry");

            // Session 1: fail with raw UTF-8 Error frame (Fatal).
            let conn1 = srv_ep.accept().await.unwrap().await.unwrap();
            let (mut s1, mut r1) = conn1.accept_bi().await.unwrap();
            r1.read_exact(&mut lb).await.unwrap();
            let mut pl1 = vec![0u8; u32::from_be_bytes(lb) as usize];
            r1.read_exact(&mut pl1).await.unwrap();
            let err_env = opentun_proto::Envelope::new(
                opentun_proto::MessageKind::Error,
                b"unauthorized raw".to_vec(),
            );
            let eb = opentun_proto::encode(&err_env).unwrap();
            s1.write_all(&(eb.len() as u32).to_be_bytes())
                .await
                .unwrap();
            s1.write_all(&eb).await.unwrap();
            s1.flush().await.unwrap();
            let _ = s1.finish();
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        });

        let shutdown = opentun_core::CancellationToken::new();
        let backoff = opentun_core::reconnect::Backoff::new(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_millis(20),
        );
        let res = super::run_client_access_loop(
            &endpoint,
            srv_addr,
            "localhost",
            "dev",
            "sec",
            [2u8; 16],
            &echo_addr.to_string(),
            None,
            &shutdown,
            backoff,
        )
        .await;
        assert!(res.is_err());
        let _ = echo_task.await;
        let _ = srv_task.await;

        // Pre-cancelled shutdown exits cleanly.
        let cancelled = opentun_core::CancellationToken::new();
        cancelled.cancel();
        let ok = super::run_client_access_loop(
            &endpoint,
            srv_addr,
            "localhost",
            "dev",
            "sec",
            [2u8; 16],
            &echo_addr.to_string(),
            None,
            &cancelled,
            opentun_core::reconnect::Backoff::new(
                std::time::Duration::from_millis(5),
                std::time::Duration::from_millis(5),
            ),
        )
        .await;
        assert!(ok.is_ok());
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn client_access_session_handles_protocol_errors_connect_fail_and_shutdown() {
        use tokio::io::AsyncWriteExt;

        let endpoint = test_quic_client_endpoint();
        let srv_ep = test_quic_server_endpoint();
        let srv_addr = srv_ep.local_addr().unwrap();

        let unused_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_target = unused_listener.local_addr().unwrap().to_string();
        drop(unused_listener);

        let srv_task = tokio::spawn(async move {
            let mut lb = [0u8; 4];
            for case in 0..6u8 {
                let conn = srv_ep.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                recv.read_exact(&mut lb).await.unwrap();
                let mut pl = vec![0u8; u32::from_be_bytes(lb) as usize];
                recv.read_exact(&mut pl).await.unwrap();

                match case {
                    0 => {
                        // Case 0: close stream abruptly before sending response (Retry).
                        let _ = send.finish();
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    1 => {
                        // Case 1: oversized frame length (Retry).
                        let too_big = (opentun_proto::MAX_FRAME_SIZE as u32) + 1;
                        send.write_all(&too_big.to_be_bytes()).await.unwrap();
                        send.flush().await.unwrap();
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    2 => {
                        // Case 2: old envelope version < PROTOCOL_VERSION (Fatal).
                        let ok = opentun_proto::RegisterConnectionResponse {
                            conn_uuid: [0u8; 16],
                            location: "local".into(),
                            remotely_managed: false,
                            sync_config: false,
                            capabilities: 0,
                            min_protocol_version: opentun_proto::PROTOCOL_VERSION,
                            assigned_port: None,
                        };
                        let mut env = opentun_proto::Envelope::new(
                            opentun_proto::MessageKind::RegisterConnectionResponse,
                            opentun_proto::encode(&ok).unwrap(),
                        );
                        env.version = 0;
                        let b = opentun_proto::encode(&env).unwrap();
                        send.write_all(&(b.len() as u32).to_be_bytes())
                            .await
                            .unwrap();
                        send.write_all(&b).await.unwrap();
                        send.flush().await.unwrap();
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    3 => {
                        // Case 3: resp.min_protocol_version > PROTOCOL_VERSION (Fatal).
                        let bad = opentun_proto::RegisterConnectionResponse {
                            conn_uuid: [0u8; 16],
                            location: "local".into(),
                            remotely_managed: false,
                            sync_config: false,
                            capabilities: 0,
                            min_protocol_version: opentun_proto::PROTOCOL_VERSION + 1,
                            assigned_port: None,
                        };
                        let env = opentun_proto::Envelope::new(
                            opentun_proto::MessageKind::RegisterConnectionResponse,
                            opentun_proto::encode(&bad).unwrap(),
                        );
                        let b = opentun_proto::encode(&env).unwrap();
                        send.write_all(&(b.len() as u32).to_be_bytes())
                            .await
                            .unwrap();
                        send.write_all(&b).await.unwrap();
                        send.flush().await.unwrap();
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    4 => {
                        // Case 4: Validate fails (min_protocol_version == 0 -> Fatal).
                        let bad = opentun_proto::RegisterConnectionResponse {
                            conn_uuid: [0u8; 16],
                            location: "local".into(),
                            remotely_managed: false,
                            sync_config: false,
                            capabilities: 0,
                            min_protocol_version: 0,
                            assigned_port: None,
                        };
                        let env = opentun_proto::Envelope::new(
                            opentun_proto::MessageKind::RegisterConnectionResponse,
                            opentun_proto::encode(&bad).unwrap(),
                        );
                        let b = opentun_proto::encode(&env).unwrap();
                        send.write_all(&(b.len() as u32).to_be_bytes())
                            .await
                            .unwrap();
                        send.write_all(&b).await.unwrap();
                        send.flush().await.unwrap();
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    _ => {
                        // Case 5: valid reg + bi-stream to closed TCP target + shutdown cancel (Ok).
                        let ok = opentun_proto::RegisterConnectionResponse {
                            conn_uuid: [0u8; 16],
                            location: "local".into(),
                            remotely_managed: false,
                            sync_config: false,
                            capabilities: 0,
                            min_protocol_version: opentun_proto::PROTOCOL_VERSION,
                            assigned_port: None,
                        };
                        let env = opentun_proto::Envelope::new(
                            opentun_proto::MessageKind::RegisterConnectionResponse,
                            opentun_proto::encode(&ok).unwrap(),
                        );
                        let b = opentun_proto::encode(&env).unwrap();
                        send.write_all(&(b.len() as u32).to_be_bytes())
                            .await
                            .unwrap();
                        send.write_all(&b).await.unwrap();
                        send.flush().await.unwrap();

                        let (mut ds, _dr) = conn.open_bi().await.unwrap();
                        ds.write_all(b"hello").await.unwrap();
                        ds.flush().await.unwrap();
                        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    }
                }
            }
        });

        let shutdown = opentun_core::CancellationToken::new();
        let mut backoff = opentun_core::reconnect::Backoff::new(
            std::time::Duration::from_millis(5),
            std::time::Duration::from_millis(50),
        );

        for expected_fatal in [false, false, true, true, true] {
            let res = super::run_client_access_session(
                &endpoint,
                srv_addr,
                "localhost",
                "dev",
                "sec",
                [3u8; 16],
                &closed_target,
                None,
                &shutdown,
                &mut backoff,
            )
            .await;
            if expected_fatal {
                assert!(matches!(res, Err(super::SessionOutcomeErr::Fatal(_))));
            } else {
                assert!(matches!(res, Err(super::SessionOutcomeErr::Retry(_))));
            }
        }

        let cancel_trigger = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            cancel_trigger.cancel();
        });
        let res5 = super::run_client_access_session(
            &endpoint,
            srv_addr,
            "localhost",
            "dev",
            "sec",
            [3u8; 16],
            &closed_target,
            None,
            &shutdown,
            &mut backoff,
        )
        .await;
        assert!(res5.is_ok());
        let _ = srv_task.await;
    }

    #[cfg(feature = "dev-tls")]
    #[tokio::test]
    async fn client_access_session_sends_local_config_and_handles_http_and_tcp() {
        use clap::Parser;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        // Start a local HTTP upstream server.
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = upstream_listener.accept().await else {
                    break;
                };
                let (reader, mut writer) = stream.split();
                let mut br = BufReader::new(reader);
                let mut first_line = String::new();
                let _ = br.read_line(&mut first_line).await;
                if first_line.starts_with("RAW ") {
                    let _ = writer.write_all(b"raw-ok").await;
                    let _ = writer.flush().await;
                } else {
                    loop {
                        let mut line = String::new();
                        if br.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                    }
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nhello\r\n";
                    let _ = writer.write_all(resp.as_bytes()).await;
                    let _ = writer.flush().await;
                }
            }
        });

        let args = super::Args::try_parse_from([
            "opentun-origin",
            "--edge",
            "127.0.0.1:4433",
            "--dev-mode",
            "--tunnel-id",
            "0102030405060708090a0b0c0d0e0f10",
            "--url",
            &format!("http://{upstream_addr}"),
            "--hostname",
            "app.example.com",
        ])
        .unwrap();
        let setup = super::prepare_client_access_config(&args).await.unwrap();
        assert_eq!(
            setup.tunnel_id,
            Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
        );
        let ingress = setup.ingress.expect("http --url should configure ingress");
        assert_eq!(ingress.load().rules.len(), 1);
        assert_eq!(ingress.load().rules[0].hostname, "app.example.com");

        let endpoint = test_quic_client_endpoint();
        let srv_ep = test_quic_server_endpoint();
        let srv_addr = srv_ep.local_addr().unwrap();

        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            let conn = srv_ep.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut lb = [0u8; 4];
            recv.read_exact(&mut lb).await.unwrap();
            let mut pl = vec![0u8; u32::from_be_bytes(lb) as usize];
            recv.read_exact(&mut pl).await.unwrap();
            let reg_env: opentun_proto::Envelope = opentun_proto::decode(&pl).unwrap();
            let reg: opentun_proto::RegisterConnection =
                opentun_proto::decode(&reg_env.payload).unwrap();
            assert_eq!(reg.capabilities, opentun_proto::ORIGIN_CAPABILITIES);
            assert_ne!(reg.config_hash, 0);

            let ok = opentun_proto::RegisterConnectionResponse {
                conn_uuid: reg.tunnel_id,
                location: "local".into(),
                remotely_managed: false,
                sync_config: true,
                capabilities: opentun_proto::ORIGIN_CAPABILITIES,
                min_protocol_version: opentun_proto::PROTOCOL_VERSION,
                assigned_port: None,
            };
            let env = opentun_proto::Envelope::new(
                opentun_proto::MessageKind::RegisterConnectionResponse,
                opentun_proto::encode(&ok).unwrap(),
            );
            let b = opentun_proto::encode(&env).unwrap();
            send.write_all(&(b.len() as u32).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&b).await.unwrap();
            send.flush().await.unwrap();

            // Expect SendLocalConfiguration containing app.example.com.
            let (_s_cfg, mut r_cfg) = conn.accept_bi().await.unwrap();
            r_cfg.read_exact(&mut lb).await.unwrap();
            let mut cfg_pl = vec![0u8; u32::from_be_bytes(lb) as usize];
            r_cfg.read_exact(&mut cfg_pl).await.unwrap();
            let cfg_env: opentun_proto::Envelope = opentun_proto::decode(&cfg_pl).unwrap();
            assert_eq!(
                cfg_env.kind,
                opentun_proto::MessageKind::SendLocalConfiguration
            );
            let slc: opentun_proto::SendLocalConfiguration =
                opentun_proto::decode(&cfg_env.payload).unwrap();
            let slc_json: serde_json::Value = serde_json::from_slice(&slc.routes).unwrap();
            assert_eq!(slc_json["rules"][0]["hostname"], "app.example.com");

            // 1) Open an eyeball HttpRequestHead stream.
            let (mut hs, mut hr) = conn.open_bi().await.unwrap();
            let head = opentun_proto::HttpRequestHead {
                method: "GET".into(),
                uri: "/hi".into(),
                headers: vec![("Host".into(), "app.example.com".into())],
                content_length: None,
                has_body: false,
            };
            let henv = opentun_proto::Envelope::new(
                opentun_proto::MessageKind::HttpRequestHead,
                opentun_proto::encode(&head).unwrap(),
            );
            let hb = opentun_proto::encode(&henv).unwrap();
            hs.write_all(&(hb.len() as u32).to_be_bytes())
                .await
                .unwrap();
            hs.write_all(&hb).await.unwrap();
            hs.flush().await.unwrap();
            let _ = hs.finish();

            hr.read_exact(&mut lb).await.unwrap();
            let mut rhead_pl = vec![0u8; u32::from_be_bytes(lb) as usize];
            hr.read_exact(&mut rhead_pl).await.unwrap();
            let rhead_env: opentun_proto::Envelope = opentun_proto::decode(&rhead_pl).unwrap();
            assert_eq!(rhead_env.kind, opentun_proto::MessageKind::HttpResponseHead);
            let rhead: opentun_proto::HttpResponseHead =
                opentun_proto::decode(&rhead_env.payload).unwrap();
            assert_eq!(rhead.status, 200);
            let mut body_out = Vec::new();
            loop {
                hr.read_exact(&mut lb).await.unwrap();
                let mut fpl = vec![0u8; u32::from_be_bytes(lb) as usize];
                hr.read_exact(&mut fpl).await.unwrap();
                let fenv: opentun_proto::Envelope = opentun_proto::decode(&fpl).unwrap();
                match fenv.kind {
                    opentun_proto::MessageKind::BodyChunk => {
                        let chunk: opentun_proto::BodyChunk =
                            opentun_proto::decode(&fenv.payload).unwrap();
                        body_out.extend_from_slice(&chunk.bytes);
                    }
                    opentun_proto::MessageKind::BodyEnd => break,
                    other => panic!("unexpected frame kind: {other:?}"),
                }
            }
            assert_eq!(&body_out, b"hello\r\n");

            // 2) Open a raw TCP stream fallback (non-envelope bytes "RAW ping\n").
            let (mut ts, mut tr) = conn.open_bi().await.unwrap();
            ts.write_all(b"RAW ping\n").await.unwrap();
            ts.flush().await.unwrap();
            let _ = ts.finish();
            let mut raw_resp = vec![0u8; 6];
            tr.read_exact(&mut raw_resp).await.unwrap();
            assert_eq!(&raw_resp, b"raw-ok");

            // 3) Heartbeat + TcpOpen + empty/short/invalid-envelope streams.
            let (mut hbs, mut hbr) = conn.open_bi().await.unwrap();
            let hbb = opentun_proto::encode(&opentun_proto::Envelope::new(
                opentun_proto::MessageKind::Heartbeat,
                b"ping".to_vec(),
            ))
            .unwrap();
            hbs.write_all(&(hbb.len() as u32).to_be_bytes())
                .await
                .unwrap();
            hbs.write_all(&hbb).await.unwrap();
            hbs.flush().await.unwrap();
            let _ = hbs.finish();
            hbr.read_exact(&mut lb).await.unwrap();
            let mut hbr_pl = vec![0u8; u32::from_be_bytes(lb) as usize];
            hbr.read_exact(&mut hbr_pl).await.unwrap();
            assert_eq!(
                opentun_proto::decode::<opentun_proto::Envelope>(&hbr_pl)
                    .unwrap()
                    .kind,
                opentun_proto::MessageKind::Heartbeat
            );

            let (mut empty_s, _empty_r) = conn.open_bi().await.unwrap();
            let _ = empty_s.finish();

            let (mut short_s, _short_r) = conn.open_bi().await.unwrap();
            short_s.write_all(b"GE").await.unwrap();
            let _ = short_s.finish();

            let _ = done_tx.send(());
        });

        let shutdown = opentun_core::CancellationToken::new();
        let shut_clone = shutdown.clone();
        tokio::spawn(async move {
            let _ = done_rx.await;
            shut_clone.cancel();
        });
        let mut backoff = opentun_core::reconnect::Backoff::new(
            std::time::Duration::from_millis(5),
            std::time::Duration::from_millis(50),
        );
        let res = super::run_client_access_session(
            &endpoint,
            srv_addr,
            "localhost",
            "dev",
            "",
            setup.tunnel_id.unwrap(),
            &setup.target,
            Some(ingress),
            &shutdown,
            &mut backoff,
        )
        .await;
        assert!(res.is_ok());
        srv_task.await.unwrap();
        upstream_task.abort();
    }

    #[tokio::test]
    async fn prepare_client_access_config_loads_toml_and_schemeless_hostname_rules() {
        use clap::Parser;
        let cfg_path =
            std::env::temp_dir().join(format!("opentun-origin-toml-{}.toml", uuid::Uuid::new_v4()));
        std::fs::write(
            &cfg_path,
            r#"
tunnel_id = "0a0b0c0d0e0f10111213141516171819"
account_tag = "team-a"
tunnel_secret = "toml-secret"
"#,
        )
        .unwrap();
        let args = super::Args::try_parse_from([
            "opentun-origin",
            "--edge",
            "127.0.0.1:4433",
            "--config",
            cfg_path.to_str().unwrap(),
            "--url",
            "127.0.0.1:5555",
            "--hostname",
            "toml.example.com",
        ])
        .unwrap();
        let setup = super::prepare_client_access_config(&args).await.unwrap();
        let _ = std::fs::remove_file(&cfg_path);
        assert_eq!(setup.account, "team-a");
        assert_eq!(setup.service_token, "toml-secret");
        assert!(setup.tunnel_id.is_some());
        let ing = setup.ingress.unwrap();
        assert_eq!(ing.load().rules[0].hostname, "toml.example.com");
        assert_eq!(ing.load().rules[0].service_url, "http://127.0.0.1:5555");
    }
}

fn build_origin_config_from_args(args: &Args) -> (OriginConfig, Option<PathBuf>) {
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
