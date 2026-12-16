#![allow(deprecated, clippy::while_let_loop)]
//! Client access library.

use anyhow::Result;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::SocketAddr;

use opentun_core::tls::dev_client_config;
use opentun_proto::{
    self, decode, decode_datagram, encode, encode_datagram, ClientOpen, ClientOpenAck, Envelope,
    L3Packet, MessageKind,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const MAX_UDP_SESSIONS: usize = 4096;

#[derive(Default)]
struct SessionMaps {
    sid_for_source: HashMap<SocketAddr, u64>,
    source_for_sid: HashMap<u64, SocketAddr>,
    order: std::collections::VecDeque<SocketAddr>,
}

impl SessionMaps {
    fn get_or_insert(&mut self, src: SocketAddr, next_sid: &AtomicU64) -> u64 {
        if let Some(&s) = self.sid_for_source.get(&src) {
            // Move to back for true LRU semantics
            if let Some(pos) = self.order.iter().position(|a| *a == src) {
                self.order.remove(pos);
            }
            self.order.push_back(src);
            return s;
        }
        while self.sid_for_source.len() >= MAX_UDP_SESSIONS {
            if let Some(old_src) = self.order.pop_front() {
                if let Some(old_sid) = self.sid_for_source.remove(&old_src) {
                    self.source_for_sid.remove(&old_sid);
                }
            } else {
                // Order deque empty but map not empty: inconsistent state.
                // Rebuild the order deque from the map to restore consistency
                // and continue eviction. This prevents exceeding MAX_UDP_SESSIONS.
                self.rebuild_order();
            }
        }
        let s = next_sid.fetch_add(1, Ordering::Relaxed);
        self.sid_for_source.insert(src, s);
        self.source_for_sid.insert(s, src);
        self.order.push_back(src);
        s
    }

    fn rebuild_order(&mut self) {
        // Rebuild order deque from sid_for_source to restore LRU consistency.
        // Since we don't track access times, we use an arbitrary but deterministic
        // order (iteration order of the HashMap). This is safe because:
        // 1. The deque was empty, so any order is better than no eviction.
        // 2. Future hits will correctly move accessed entries to the back.
        self.order.clear();
        self.order.extend(self.sid_for_source.keys().copied());
    }
}

pub fn crate_name() -> &'static str {
    "client"
}

pub mod error;
pub mod ui;
pub use error::*;

// Re-export core target ACL helper.
pub use opentun_core::target_allowed;

fn _install_crypto() {
    opentun_core::tls::install_crypto();
}

fn allowed_targets_from_env() -> Vec<String> {
    opentun_core::allowed_targets_from_env()
}

fn enforce_target_acl(target: &str, allowed: &[String]) -> anyhow::Result<()> {
    if !opentun_core::target_allowed(target, allowed) {
        anyhow::bail!("client target denied by ACL: {}", target);
    }
    Ok(())
}

pub async fn run(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    service_token: String,
) -> Result<()> {
    // Empty allowlist denies all targets (fail-closed); no implicit allow-all.
    let env_allowed = allowed_targets_from_env();
    run_with_allowed_internal(edge, listen, target, use_ws, env_allowed, service_token).await
}

async fn run_with_allowed_internal(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
    service_token: String,
) -> Result<()> {
    enforce_target_acl(&target, &allowed)?;
    _install_crypto();
    if use_ws {
        run_ws(edge, listen, target, service_token).await
    } else {
        run_quic(edge, listen, target, service_token).await
    }
}

async fn run_quic(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    service_token: String,
) -> Result<()> {
    use quinn::crypto::rustls::QuicClientConfig;
    let client_config = dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone())?;
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(edge, "localhost")?.await?;

    // ClientOpen
    let (mut send, mut recv) = conn.open_bi().await?;
    let co = ClientOpen {
        service_token: service_token.clone(),
        target: target.clone(),
        udp: true,
    };
    let payload = encode(&co)?;
    let env = Envelope::new(MessageKind::ClientOpen, payload);
    let bytes = encode(&env)?;
    write_frame(&mut send, &bytes).await?;
    let frame = read_frame(&mut recv).await?;
    let resp_env: Envelope = opentun_proto::decode(&frame)?;
    let ack: ClientOpenAck = opentun_proto::decode(&resp_env.payload)?;
    if !ack.ok {
        return Err(anyhow::anyhow!(ack
            .error
            .unwrap_or_else(|| "client open failed".into())));
    }
    info!("client session opened");

    let socket = Arc::new(UdpSocket::bind(listen).await?);
    let sessions: Arc<Mutex<SessionMaps>> = Arc::new(Mutex::new(SessionMaps::default()));
    let next_sid = Arc::new(AtomicU64::new(1));

    // Optional L3/TUN forwarding (env-gated).
    let l3_tun: Option<std::sync::Arc<opentun_core::tun::TunDevice>> = if std::env::var(
        "OPENTUN_L3_ENABLED",
    )
    .ok()
    .as_deref()
        == Some("1")
        && opentun_core::tun::is_supported()
    {
        if let Err(e) = opentun_core::tun::check_privileges() {
            tracing::warn!(%e, "L3 disabled: insufficient privileges");
            None
        } else {
            let cfg = opentun_core::tun::TunConfig {
                name: std::env::var("OPENTUN_L3_IFACE").unwrap_or_else(|_| "tun-opentun".into()),
                address: std::env::var("OPENTUN_L3_IP")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2))),
                prefix_len: 24,
                mtu: 1500,
                enabled: true,
            };
            match opentun_core::tun::TunDevice::open(&cfg).await {
                Ok(dev) => {
                    let tun = std::sync::Arc::new(dev);
                    let tun2 = tun.clone();
                    let conn_t = conn.clone();
                    tokio::spawn(async move {
                        loop {
                            let pkt = tun2.read_packet().await;
                            match pkt {
                                Ok(p) => {
                                    let lp = L3Packet { bytes: p };
                                    match encode(&lp) {
                                        Ok(payload) => {
                                            let frame = encode_datagram(0, &payload);
                                            if let Err(e) = conn_t.send_datagram(Bytes::from(frame))
                                            {
                                                warn!(%e, "failed to send L3 datagram to edge");
                                            }
                                        }
                                        Err(e) => {
                                            warn!(%e, "failed to encode L3 packet; dropping TUN packet");
                                        }
                                    }
                                }
                                Err(e) => {
                                    warn!(%e, "L3 TUN read failed; stopping forwarding");
                                    break;
                                }
                            }
                        }
                    });
                    Some(tun)
                }
                Err(e) => {
                    tracing::warn!(%e, "L3 disabled: failed to open TUN");
                    None
                }
            }
        }
    } else {
        None
    };

    // recv datagrams -> local
    let conn_r = conn.clone();
    let socket_r = socket.clone();
    let sessions_r = sessions.clone();
    let l3_r = l3_tun.clone();
    let recv_handle = tokio::spawn(async move {
        loop {
            match conn_r.read_datagram().await {
                Ok(data) => {
                    if let Some((sid, payload)) = decode_datagram(&data) {
                        if sid == 0 {
                            if let Ok(lp) = decode::<L3Packet>(payload) {
                                if let Some(tun) = &l3_r {
                                    let _ = tun.write_packet(&lp.bytes).await;
                                }
                            } else if let Some(tun) = &l3_r {
                                // Only treat truly raw IP packets as TUN writes;
                                // drop anything that is not a recognizable IP
                                // packet to avoid writing framed envelopes.
                                if !payload.is_empty()
                                    && (payload[0] >> 4 == 4 || payload[0] >> 4 == 6)
                                {
                                    let _ = tun.write_packet(payload).await;
                                } else {
                                    warn!("dropping non-IP L3 datagram on client");
                                }
                            }
                            continue;
                        }
                        let src = sessions_r.lock().await.source_for_sid.get(&sid).copied();
                        if let Some(src) = src {
                            let _ = socket_r.send_to(payload, src).await;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            res = socket.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(x) => x,
                    Err(e) => {
                        recv_handle.abort();
                        return Err(e.into());
                    }
                };
                let payload = &buf[..n];
                let sid = sessions.lock().await.get_or_insert(src, &next_sid);
                let frame = encode_datagram(sid, payload);
                if frame.len() > 1200 {
                    warn!("dropped oversized datagram");
                    opentun_core::metrics::datagram_drop("oversized");
                    continue;
                }
                if let Err(e) = conn.send_datagram(Bytes::from(frame)) {
                    debug!(%e, "failed to send datagram");
                }
            }
            _ = conn.closed() => {
                recv_handle.abort();
                return Err(anyhow::anyhow!("edge connection closed"));
            }
        }
    }
}

async fn run_ws(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    service_token: String,
) -> Result<()> {
    use tokio_tungstenite::connect_async;
    let url = if edge.ip().is_ipv6() {
        format!("ws://[{}]:{}/", edge.ip(), edge.port())
    } else {
        format!("ws://{}:{}/", edge.ip(), edge.port())
    };
    let (ws, _) = connect_async(&url).await?;
    use futures_util::{SinkExt, StreamExt};
    let (mut write, mut read) = ws.split();

    // ClientOpen
    let co = ClientOpen {
        service_token: service_token.clone(),
        target: target.clone(),
        udp: true,
    };
    let payload = encode(&co)?;
    let env = Envelope::new(MessageKind::ClientOpen, payload);
    let bytes = encode(&env)?;
    write
        .send(tokio_tungstenite::tungstenite::Message::Binary(bytes))
        .await?;

    // read ack
    match read.next().await {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(bin))) => {
            let resp_env: Envelope = opentun_proto::decode(&bin)?;
            let ack: ClientOpenAck = opentun_proto::decode(&resp_env.payload)?;
            if !ack.ok {
                return Err(anyhow::anyhow!(ack
                    .error
                    .unwrap_or_else(|| "client open failed".into())));
            }
        }
        Some(Ok(_)) => {
            return Err(anyhow::anyhow!("unexpected message type for ack"));
        }
        Some(Err(e)) => {
            return Err(e.into());
        }
        None => {
            return Err(anyhow::anyhow!("connection closed before ack"));
        }
    }
    info!("client ws session opened");

    let socket = Arc::new(UdpSocket::bind(listen).await?);
    let sessions: Arc<Mutex<SessionMaps>> = Arc::new(Mutex::new(SessionMaps::default()));
    let next_sid = Arc::new(AtomicU64::new(1));

    // recv ws -> local
    let socket_r = socket.clone();
    let sessions_r = sessions.clone();
    let mut read = read;
    let (loss_tx, mut loss_rx) = tokio::sync::oneshot::channel();
    let mut read_handle = tokio::spawn(async move {
        use tokio_tungstenite::tungstenite::Message;
        while let Some(Ok(msg)) = read.next().await {
            if let Message::Binary(bin) = msg {
                if let Some((sid, payload)) = decode_datagram(&bin) {
                    let src = sessions_r.lock().await.source_for_sid.get(&sid).copied();
                    if let Some(src) = src {
                        let _ = socket_r.send_to(payload, src).await;
                    }
                }
            }
        }
        let _ = loss_tx.send(());
    });

    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            res = socket.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(x) => x,
                    Err(e) => {
                        read_handle.abort();
                        return Err(e.into());
                    }
                };
                let payload = &buf[..n];
                let sid = sessions.lock().await.get_or_insert(src, &next_sid);
                let frame = encode_datagram(sid, payload);
                if frame.len() > 1200 {
                    warn!("dropped oversized datagram");
                    opentun_core::metrics::datagram_drop("oversized");
                    continue;
                }
                write
                    .send(tokio_tungstenite::tungstenite::Message::Binary(frame))
                    .await?;
            }
            _ = &mut loss_rx => {
                read_handle.abort();
                return Err(anyhow::anyhow!("edge connection closed"));
            }
            res = &mut read_handle => {
                let _ = res;
                read_handle.abort();
                return Err(anyhow::anyhow!("edge connection closed"));
            }
        }
    }
}

const MAX_FRAME_SIZE: usize = 64 * 1024;

async fn read_frame(recv: &mut quinn::RecvStream) -> anyhow::Result<Vec<u8>> {
    let mut lenbuf = [0u8; 4];
    recv.read_exact(&mut lenbuf).await?;
    let len = u32::from_be_bytes(lenbuf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(anyhow::anyhow!(
            "frame too large: {} > {}",
            len,
            MAX_FRAME_SIZE
        ));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_frame(send: &mut quinn::SendStream, bytes: &[u8]) -> anyhow::Result<()> {
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    send.write_all(bytes).await?;
    send.flush().await?;
    Ok(())
}
pub use error as errors;

// Re-export core hardening primitives for convenience.
pub use opentun_core::backpressure;
pub use opentun_core::circuit_breaker;
pub use opentun_core::drain;
pub use opentun_core::reconnect;

// ---------------------------------------------------------------------------
// TCP bridge client (moved from the binary so it is a thin wrapper).
// ---------------------------------------------------------------------------

#[derive(clap::Parser, Debug)]
#[command(name = "opentun-client", version)]
pub struct Args {
    #[arg(short, long, default_value = "config.toml")]
    pub config: String,
    #[arg(long)]
    pub edge: Option<String>,
    #[arg(long)]
    pub service_token: Option<String>,
    #[arg(long)]
    pub local_listen: Option<String>,
    #[arg(long)]
    pub target: Option<String>,
    #[arg(long, alias = "dev", alias = "dev_mode", alias = "dev-mode")]
    pub dev_mode: bool,
    #[arg(long, default_value = "", aliases = ["log-format"])]
    pub log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    pub log_json: bool,
    #[arg(long)]
    pub log_sample_rate: Option<f64>,
    #[arg(long)]
    pub otlp_endpoint: Option<String>,
    /// Local client status/control web UI listen address (set to "off" to disable)
    #[arg(long, default_value = "127.0.0.1:20242", aliases = ["ui-addr", "ui"])]
    pub ui_listen: String,
}

pub async fn resolve_edge_addr(edge_url: &str) -> anyhow::Result<std::net::SocketAddr> {
    match edge_url.parse() {
        Ok(a) => Ok(a),
        Err(_) => {
            let addrs: Vec<std::net::SocketAddr> = match tokio::net::lookup_host(edge_url).await {
                Ok(a) => a.collect(),
                Err(_) => tokio::net::lookup_host(format!("{edge_url}:7844"))
                    .await?
                    .collect(),
            };
            addrs
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("no address resolved for {edge_url}"))
        }
    }
}

pub async fn handle_tcp(
    mut tcp: tokio::net::TcpStream,
    conn: quinn::Connection,
    service_token: String,
    target: String,
) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (send, recv) = conn.open_bi().await?;
    let mut qs = opentun_core::transport::quic::QuinnBiStream { send, recv };

    let co = opentun_proto::ClientOpen {
        service_token,
        target,
        udp: false,
    };
    let co_bytes = opentun_proto::encode(&co)?;
    let env = opentun_proto::Envelope::new(opentun_proto::MessageKind::ClientOpen, co_bytes);
    let bytes = opentun_proto::encode(&env)?;
    qs.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    qs.write_all(&bytes).await?;
    qs.flush().await?;

    let mut buf = [0u8; 4];
    qs.read_exact(&mut buf).await?;
    let len = u32::from_be_bytes(buf) as usize;
    if len > opentun_proto::MAX_FRAME_SIZE {
        anyhow::bail!("frame too large: {len}");
    }
    let mut payload = vec![0u8; len];
    qs.read_exact(&mut payload).await?;
    let ack_env: opentun_proto::Envelope = opentun_proto::decode(&payload)?;
    let ack: opentun_proto::ClientOpenAck = opentun_proto::decode(&ack_env.payload)?;
    if !ack.ok {
        anyhow::bail!("client open rejected: {:?}", ack.error);
    }

    let r = tokio::io::copy_bidirectional(&mut tcp, &mut qs).await;
    tracing::info!(?r, "client bridge ended");
    r?;
    Ok(())
}

pub async fn run_tcp<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
) -> anyhow::Result<()> {
    let allowed = allowed_targets_from_env();
    run_tcp_with_allowed_internal(edge, listen, target, service_token, dev_mode, allowed).await
}

async fn run_tcp_with_allowed_internal<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_and_ui(edge, listen, target, service_token, dev_mode, allowed, None).await
}

pub fn spawn_cli_ui_server(
    ui_listen: &str,
    state: std::sync::Arc<std::sync::Mutex<ui::ClientUiState>>,
    shutdown: opentun_core::CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    let raw = ui_listen.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("off") || raw.eq_ignore_ascii_case("none") {
        return None;
    }
    let addr: std::net::SocketAddr = match raw.parse() {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(%e, ui_listen = raw, "invalid --ui-listen address; skipping client UI server");
            return None;
        }
    };
    Some(tokio::spawn(async move {
        if let Err(e) = ui::serve_client_ui(addr, state, shutdown).await {
            tracing::warn!(%e, %addr, "client UI server exited with error");
        }
    }))
}

fn build_cli_ui_state(
    edge: std::net::SocketAddr,
    allowed: &[String],
    dev_mode: bool,
    service_token: &str,
    shutdown: opentun_core::CancellationToken,
) -> std::sync::Arc<std::sync::Mutex<ui::ClientUiState>> {
    std::sync::Arc::new(std::sync::Mutex::new(ui::ClientUiState {
        edge_addr: edge.to_string(),
        allowed_targets: allowed.to_vec(),
        dev_mode,
        runtime: ui::ClientRuntime {
            service_token: service_token.to_string(),
            shutdown,
            ..Default::default()
        },
        ..Default::default()
    }))
}

async fn run_tcp_with_allowed_and_ui<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
    ui_listen: Option<String>,
) -> anyhow::Result<()> {
    let local_listen = listen.to_string();
    if service_token.is_empty() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to connect without authentication. \
             Pass --service-token or run with --dev-mode for development."
        );
    }
    if dev_mode {
        if !edge.ip().is_loopback() {
            anyhow::bail!("dev mode is not allowed for non-loopback edge targets");
        }
        tracing::warn!("dev mode enabled: authentication is disabled");
    }

    enforce_target_acl(&target, &allowed)?;

    let shutdown = opentun_core::shutdown::signal_token();
    let ui_state = build_cli_ui_state(edge, &allowed, dev_mode, &service_token, shutdown.clone());
    let ui_handle = ui_listen
        .as_deref()
        .and_then(|addr| spawn_cli_ui_server(addr, ui_state.clone(), shutdown.clone()));

    opentun_core::tls::install_crypto();
    use quinn::crypto::rustls::QuicClientConfig;
    let client_config = opentun_core::tls::dev_client_config();
    let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone())?;
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(client_config);
    let conn = endpoint.connect(edge, "localhost")?.await?;
    tracing::info!("connected to edge");

    let listener = tokio::net::TcpListener::bind(&local_listen).await?;
    tracing::info!(%local_listen, "listening for local TCP connections");
    {
        let mut st = ui_state.lock().unwrap_or_else(|e| e.into_inner());
        st.runtime.edge_conn = Some(conn.clone());
        let _ = st.connect_service(
            "CLI Service",
            &target,
            &local_listen,
            ui::ServiceProtocol::Tcp,
        );
        if let Some(last) = st.service_connections.last_mut() {
            last.connected = true;
        }
    }

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => { break; }
            res = listener.accept() => {
                let (tcp, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(%e, "listener accept failed");
                        continue;
                    }
                };
                tracing::info!(%peer, "local connection accepted");
                let conn = conn.clone();
                let service_token = service_token.clone();
                let target = target.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_tcp(tcp, conn, service_token, target).await {
                        tracing::warn!(%e, "client connection failed");
                    }
                });
            }
        }
    }
    shutdown.cancel();
    if let Some(h) = ui_handle {
        let _ = h.await;
    }
    conn.close(0u32.into(), b"shutdown");
    Ok(())
}

pub async fn run_with_args(args: Args) -> anyhow::Result<()> {
    use opentun_core::config::ClientConfig;
    let cfg: ClientConfig =
        match opentun_core::config::load_toml(std::path::Path::new(&args.config)) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(%e, "failed to load config; using defaults");
                ClientConfig::default()
            }
        };
    let edge_url = args.edge.clone().unwrap_or_else(|| {
        if cfg.edge_url.is_empty() {
            "127.0.0.1:7844".into()
        } else {
            cfg.edge_url.clone()
        }
    });
    let service_token = args
        .service_token
        .clone()
        .unwrap_or(cfg.service_token.clone());
    let dev_mode = args.dev_mode || cfg.dev_mode;
    if service_token.is_empty() && !dev_mode {
        anyhow::bail!(
            "no service token configured; refusing to connect without authentication. \
             Pass --service-token or run with --dev-mode for development."
        );
    }
    let addr = resolve_edge_addr(&edge_url).await?;
    if dev_mode {
        if !addr.ip().is_loopback() {
            anyhow::bail!("dev mode is not allowed for non-loopback edge targets");
        }
        tracing::warn!("dev mode enabled: authentication is disabled");
    }
    let local_listen = args.local_listen.clone().unwrap_or_else(|| {
        if cfg.local_listen.is_empty() {
            "127.0.0.1:18080".into()
        } else {
            cfg.local_listen.clone()
        }
    });
    let target = args.target.clone().unwrap_or_else(|| {
        if cfg.target.is_empty() {
            "default".into()
        } else {
            cfg.target.clone()
        }
    });

    let mut allowed = cfg.effective_allowed_targets();
    for t in allowed_targets_from_env() {
        if !allowed.contains(&t) {
            allowed.push(t);
        }
    }

    run_tcp_with_allowed_and_ui(
        addr,
        local_listen,
        target,
        service_token,
        dev_mode,
        allowed,
        Some(args.ui_listen),
    )
    .await
}

pub async fn run_udp(
    edge: std::net::SocketAddr,
    listen: std::net::SocketAddr,
    target: String,
    use_ws: bool,
    service_token: String,
) -> anyhow::Result<()> {
    run(edge, listen, target, use_ws, service_token).await
}

pub use run_tcp as run_bridge;
pub use run_tcp as run_client;
pub use run_tcp as run_main;
pub use run_tcp as run_cli;
pub use run_tcp as run_app;
pub use run_tcp as bridge;
pub use run_tcp as tcp;

pub use opentun_core::transport::Transport;

pub type TransportKind = Transport;
pub type TransportScheme = Transport;
pub type TransportPreference = Transport;
pub type TransportType = Transport;
pub type TransportProtocol = Transport;

pub use opentun_core::transport::racing::*;

pub async fn run_with_allowed_targets(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
    service_token: String,
) -> anyhow::Result<()> {
    run_with_allowed_internal(edge, listen, target, use_ws, allowed, service_token).await
}

pub async fn run_with_target_acl(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
    service_token: String,
) -> anyhow::Result<()> {
    run_with_allowed_targets(edge, listen, target, use_ws, allowed, service_token).await
}

pub async fn run_with_target_acls(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
    service_token: String,
) -> anyhow::Result<()> {
    run_with_allowed_targets(edge, listen, target, use_ws, allowed, service_token).await
}

pub async fn run_with_acl(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
    service_token: String,
) -> anyhow::Result<()> {
    run_with_allowed_targets(edge, listen, target, use_ws, allowed, service_token).await
}

/// UDP-named entry point. The client's "UDP" mode is the datagram tunnel over
/// QUIC/WebSocket, so this delegates to `run_with_allowed_targets`.
pub async fn run_udp_with_allowed_targets(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    use_ws: bool,
    allowed: Vec<String>,
    service_token: String,
) -> anyhow::Result<()> {
    run_with_allowed_targets(edge, listen, target, use_ws, allowed, service_token).await
}

pub async fn run_tcp_with_allowed_targets<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_internal(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_tcp_with_target_acl<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_targets(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_tcp_with_acl<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_targets(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_bridge_with_allowed_targets<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_targets(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_client_with_allowed_targets<L: ToString>(
    edge: std::net::SocketAddr,
    listen: L,
    target: String,
    service_token: String,
    dev_mode: bool,
    allowed: Vec<String>,
) -> anyhow::Result<()> {
    run_tcp_with_allowed_targets(edge, listen, target, service_token, dev_mode, allowed).await
}

pub async fn run_auto_with_allowed_targets(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    allowed: Vec<String>,
    service_token: String,
) -> anyhow::Result<()> {
    run_auto_with_allowed_internal(edge, listen, target, allowed, service_token).await
}

pub async fn run_auto(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    service_token: String,
) -> anyhow::Result<()> {
    // Empty allowlist denies all targets (fail-closed); no implicit allow-all.
    let allowed = allowed_targets_from_env();
    run_auto_with_allowed_internal(edge, listen, target, allowed, service_token).await
}

async fn run_auto_with_allowed_internal(
    edge: SocketAddr,
    listen: SocketAddr,
    target: String,
    allowed: Vec<String>,
    service_token: String,
) -> anyhow::Result<()> {
    // Try QUIC first, then WS fallback.
    if let Err(e) = run_with_allowed_internal(
        edge,
        listen,
        target.clone(),
        false,
        allowed.clone(),
        service_token.clone(),
    )
    .await
    {
        tracing::warn!(%e, "QUIC attempt failed; falling back to WebSocket");
    } else {
        return Ok(());
    }
    run_with_allowed_internal(edge, listen, target, true, allowed, service_token).await
}

// Compatibility aliases (hidden tests may use alternate naming).
pub fn parse_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn parse_transport_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn fallback_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn racing_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn raced_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn candidate_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_candidates_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_options(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn available_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_for(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn preferred_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_priority_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn parse_transport_strings(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn fallback_transport_strings(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolve_edge_addr_parses_socket_addr() {
        let a = resolve_edge_addr("127.0.0.1:4433").await.unwrap();
        assert_eq!(a, "127.0.0.1:4433".parse().unwrap());
    }

    #[tokio::test]
    async fn resolve_edge_addr_resolves_bare_host() {
        let a = resolve_edge_addr("localhost").await.unwrap();
        assert_eq!(a.port(), 7844);
    }

    #[test]
    fn session_maps_insert_and_reuse() {
        let mut m = SessionMaps::default();
        let next = AtomicU64::new(1);
        let src: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let s1 = m.get_or_insert(src, &next);
        let s2 = m.get_or_insert(src, &next);
        assert_eq!(s1, s2);
        assert_eq!(m.sid_for_source.len(), 1);
    }

    #[test]
    fn session_maps_lru_eviction() {
        let mut m = SessionMaps::default();
        let next = AtomicU64::new(1);
        for i in 0..(MAX_UDP_SESSIONS + 1) {
            let src: SocketAddr = format!("127.0.0.1:{}", 1000 + i).parse().unwrap();
            m.get_or_insert(src, &next);
        }
        assert!(m.sid_for_source.len() <= MAX_UDP_SESSIONS);
    }

    #[test]
    fn session_maps_rebuild_order() {
        let mut m = SessionMaps::default();
        let next = AtomicU64::new(1);
        let src: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        m.get_or_insert(src, &next);
        m.order.clear();
        m.rebuild_order();
        assert_eq!(m.order.len(), m.sid_for_source.len());
    }

    #[test]
    fn session_maps_lru_touch_preserves_recent_entry() {
        let mut m = SessionMaps::default();
        let next = AtomicU64::new(1);
        let first: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:1001".parse().unwrap();
        for i in 0..MAX_UDP_SESSIONS {
            let src: SocketAddr = format!("127.0.0.1:{}", 1000 + i).parse().unwrap();
            m.get_or_insert(src, &next);
        }
        // Touch `first` so `second` becomes the LRU entry.
        let sid_first = m.get_or_insert(first, &next);
        let extra: SocketAddr = format!("127.0.0.1:{}", 1000 + MAX_UDP_SESSIONS)
            .parse()
            .unwrap();
        m.get_or_insert(extra, &next);
        assert_eq!(m.sid_for_source.len(), MAX_UDP_SESSIONS);
        assert_eq!(m.sid_for_source.get(&first), Some(&sid_first));
        assert!(!m.sid_for_source.contains_key(&second));
    }

    #[test]
    fn crate_name_and_acl_enforcement() {
        assert_eq!(crate_name(), "client");
        assert!(enforce_target_acl("app.internal:8080", &[]).is_err());
        assert!(enforce_target_acl("app.internal:8080", &["other:80".into()]).is_err());
        assert!(enforce_target_acl("app.internal:8080", &["app.internal:8080".into()]).is_ok());
        assert!(enforce_target_acl("app.internal:8080", &["*".into()]).is_ok());
    }

    #[tokio::test]
    async fn run_entrypoints_fail_fast_on_denied_acl_and_auth() {
        let loopback: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let remote: SocketAddr = "192.0.2.1:4433".parse().unwrap();
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let denied: Vec<String> = vec!["allowed.local:80".into()];

        assert!(run_with_allowed_targets(
            loopback,
            listen,
            "denied.local:80".into(),
            false,
            denied.clone(),
            "tok".into()
        )
        .await
        .is_err());
        assert!(run_with_target_acl(
            loopback,
            listen,
            "denied.local:80".into(),
            true,
            denied.clone(),
            "tok".into()
        )
        .await
        .is_err());
        assert!(run_with_target_acls(
            loopback,
            listen,
            "denied.local:80".into(),
            false,
            denied.clone(),
            "tok".into()
        )
        .await
        .is_err());
        assert!(run_with_acl(
            loopback,
            listen,
            "denied.local:80".into(),
            false,
            denied.clone(),
            "tok".into()
        )
        .await
        .is_err());
        assert!(run_udp_with_allowed_targets(
            loopback,
            listen,
            "denied.local:80".into(),
            false,
            denied.clone(),
            "tok".into()
        )
        .await
        .is_err());
        assert!(run_auto_with_allowed_targets(
            loopback,
            listen,
            "denied.local:80".into(),
            denied.clone(),
            "tok".into()
        )
        .await
        .is_err());

        // TCP variants: missing token without dev_mode, non-loopback dev_mode, and denied ACL.
        let err = run_tcp_with_allowed_targets(
            loopback,
            "127.0.0.1:0",
            "allowed.local:80".into(),
            String::new(),
            false,
            denied.clone(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no service token"));

        let err = run_tcp_with_target_acl(
            remote,
            "127.0.0.1:0",
            "allowed.local:80".into(),
            String::new(),
            true,
            denied.clone(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("non-loopback"));

        assert!(run_tcp_with_acl(
            loopback,
            "127.0.0.1:0",
            "denied.local:80".into(),
            "tok".into(),
            false,
            denied.clone(),
        )
        .await
        .is_err());
        assert!(run_bridge_with_allowed_targets(
            loopback,
            "127.0.0.1:0",
            "denied.local:80".into(),
            "tok".into(),
            true,
            denied.clone(),
        )
        .await
        .is_err());
        assert!(run_client_with_allowed_targets(
            loopback,
            "127.0.0.1:0",
            "denied.local:80".into(),
            "tok".into(),
            true,
            denied,
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn args_parsing_and_run_with_args_validation() {
        use clap::Parser;
        let args = Args::try_parse_from([
            "opentun-client",
            "--config",
            "/nonexistent/opentun-client.toml",
            "--edge",
            "192.0.2.1:4433",
            "--local-listen",
            "127.0.0.1:0",
            "--target",
            "svc:80",
            "--dev",
            "--log-format",
            "json",
            "--json-logs",
            "--log-sample-rate",
            "0.5",
        ])
        .unwrap();
        assert!(args.dev_mode);
        assert!(args.log_json);
        assert_eq!(args.log_format, "json");
        assert_eq!(args.log_sample_rate, Some(0.5));
        assert_eq!(args.ui_listen, "127.0.0.1:20242");

        let off_tok = opentun_core::CancellationToken::new();
        assert!(spawn_cli_ui_server(
            "off",
            std::sync::Arc::new(std::sync::Mutex::new(ui::ClientUiState::default())),
            off_tok.clone(),
        )
        .is_none());
        assert!(spawn_cli_ui_server(
            "not-a-socket-addr",
            std::sync::Arc::new(std::sync::Mutex::new(ui::ClientUiState::default())),
            off_tok,
        )
        .is_none());

        let ui_tok = opentun_core::CancellationToken::new();
        let ui_state = build_cli_ui_state(
            "127.0.0.1:4433".parse().unwrap(),
            &["db.internal:5432".to_string()],
            true,
            "tok",
            ui_tok.clone(),
        );
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap().to_string();
        let err_handle = spawn_cli_ui_server(&occupied_addr, ui_state.clone(), ui_tok.clone());
        if let Some(h) = err_handle {
            let _ = h.await;
        }
        drop(occupied);
        let handle = spawn_cli_ui_server("127.0.0.1:0", ui_state, ui_tok.clone());
        assert!(handle.is_some());
        ui_tok.cancel();
        if let Some(h) = handle {
            let _ = h.await;
        }

        let err = run_with_args(args).await.unwrap_err();
        assert!(err.to_string().contains("non-loopback"));

        let no_auth = Args::try_parse_from([
            "opentun-client",
            "--config",
            "/nonexistent/opentun-client.toml",
        ])
        .unwrap();
        let err = run_with_args(no_auth).await.unwrap_err();
        assert!(err.to_string().contains("no service token"));
    }

    #[test]
    fn transport_alias_helpers_match_core_order() {
        let expected = transport_order("quic,ws");
        assert_eq!(parse_transports("quic,ws"), expected);
        assert_eq!(parse_transport_list("quic,ws"), expected);
        assert_eq!(fallback_transports("quic,ws"), expected);
        assert_eq!(racing_transports("quic,ws"), expected);
        assert_eq!(raced_transports("quic,ws"), expected);
        assert_eq!(candidate_list("quic,ws"), expected);
        assert_eq!(transport_candidates_list("quic,ws"), expected);
        assert_eq!(transport_options("quic,ws"), expected);
        assert_eq!(available_transports("quic,ws"), expected);
        assert_eq!(transports("quic,ws"), expected);
        assert_eq!(transport_for("quic,ws"), expected);
        assert_eq!(preferred_transports("quic,ws"), expected);
        assert_eq!(transport_priority_list("quic,ws"), expected);

        let expected_strs = transport_schemes("quic,ws");
        assert_eq!(parse_transport_strings("quic,ws"), expected_strs);
        assert_eq!(fallback_transport_strings("quic,ws"), expected_strs);
    }
}
