use opentun_core::tls::dev_client_config;
use opentun_core::transport::http2::Http2Transport;
use opentun_core::transport::quic::QuinnTransport;
use opentun_core::transport::yamux::YamuxTransport;
use opentun_core::transport::Transport;
use opentun_core::TunnelTransport;
use opentun_proto::{
    ConnectionOptions, Envelope, MessageKind, RegisterConnection, RegisterConnectionResponse,
    TunnelAuth,
};
use quinn::crypto::rustls::QuicClientConfig;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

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
    pub(super) fn into_anyhow(self) -> anyhow::Error {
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

pub(super) fn parse_target(s: &str) -> anyhow::Result<(bool, std::net::SocketAddr, String)> {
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

pub(super) fn resolve_addr(rest: &str) -> anyhow::Result<std::net::SocketAddr> {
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
    let with_port = format!("{}:7844", rest);
    if let Ok(it) = with_port.to_socket_addrs() {
        let mut addrs: Vec<std::net::SocketAddr> = it.collect();
        addrs.sort_by_key(|a| a.is_ipv6());
        if let Some(a) = addrs.into_iter().next() {
            return Ok(a);
        }
    }
    anyhow::bail!("invalid or unresolvable address: {:?}", rest)
}

pub(super) async fn connect_quic(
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

pub(super) async fn register_transport(
    transport: &dyn TunnelTransport,
    account_tag: &str,
    tunnel_secret: &[u8],
    tunnel_id: [u8; 16],
) -> anyhow::Result<()> {
    let (stream, _) = transport
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    let (mut recv, mut send) = tokio::io::split(stream);
    let reg = RegisterConnection {
        auth: TunnelAuth {
            account_tag: account_tag.to_string(),
            tunnel_secret: tunnel_secret.to_vec(),
        },
        tunnel_id,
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

pub(super) fn origin_target_from_url(url: &str) -> anyhow::Result<String> {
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

pub(super) fn is_fallback_scheme(s: &str) -> bool {
    opentun_core::is_fallback_scheme(s)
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
