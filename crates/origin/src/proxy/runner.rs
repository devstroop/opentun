use super::handle_data_stream_inner;
use crate::ingress::SharedIngress;
use futures::{SinkExt, StreamExt};
use opentun_core::transport::TunnelTransport;
use opentun_proto::framing::FrameCodec;
use opentun_proto::{self, Envelope, MessageKind};
use std::sync::Arc;
use tokio_util::codec::Framed;

// run_origin helper
pub async fn run_origin(
    edge_addr: std::net::SocketAddr,
    tunnel_id: [u8; 16],
    ingress: SharedIngress,
    account_tag: String,
) {
    run_origin_with_secret(edge_addr, tunnel_id, ingress, account_tag, None).await;
}

pub(super) fn resolve_origin_tunnel_secret(tunnel_secret_override: Option<&[u8]>) -> Vec<u8> {
    tunnel_secret_override
        .map(|s| s.to_vec())
        .or_else(|| {
            std::env::var("OPENTUN_TUNNEL_SECRET")
                .ok()
                .map(|s| s.into_bytes())
        })
        .unwrap_or_else(|| {
            let mut buf = vec![0u8; 32];
            if let Err(e) = getrandom::getrandom(&mut buf) {
                tracing::error!(%e, "getrandom failed; set OPENTUN_TUNNEL_SECRET");
                return vec![];
            }
            buf
        })
}

pub async fn run_origin_with_secret(
    edge_addr: std::net::SocketAddr,
    tunnel_id: [u8; 16],
    ingress: SharedIngress,
    account_tag: String,
    tunnel_secret_override: Option<Vec<u8>>,
) {
    // Retain a strong reference for the lifetime of this origin so the
    // weakly-held health-check task is not silently terminated while the
    // origin is still running.
    let _ingress_keepalive = ingress.clone();
    // Spawn background health checks once per live ingress instance.
    crate::ingress::spawn_health_checks(ingress.clone());
    use opentun_core::tls::dev_client_config;
    use quinn::crypto::rustls::QuicClientConfig;
    use std::time::Duration;

    let mut backoff = Duration::from_secs(1);
    loop {
        let client_config = dev_client_config();
        let quic_client_config = match QuicClientConfig::try_from(client_config.as_ref().clone()) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(%e, "build quic client config");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
        let mut endpoint =
            match quinn::Endpoint::client(std::net::SocketAddr::from(([0, 0, 0, 0], 0))) {
                Ok(e) => e,
                Err(e) => {
                    tracing::error!(%e, "create quic client endpoint");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
        endpoint.set_default_client_config(client_config);

        let conn = match endpoint.connect(edge_addr, "localhost") {
            Ok(c) => match c.await {
                Ok(conn) => conn,
                Err(e) => {
                    tracing::error!(%e, "connect to edge");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            },
            Err(e) => {
                tracing::error!(%e, "start connect to edge");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        let transport: Arc<dyn TunnelTransport + Send + Sync> =
            Arc::new(opentun_core::transport::quic::QuinnTransport { conn: conn.clone() });

        // register
        let stream = match transport.open_bi().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::error!(%e, "open registration stream");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let mut framed = Framed::new(stream, FrameCodec::new());
        let tunnel_secret = resolve_origin_tunnel_secret(tunnel_secret_override.as_deref());
        if tunnel_secret.is_empty() {
            tracing::error!("no tunnel secret available; set OPENTUN_TUNNEL_SECRET");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
            continue;
        }
        let reg = opentun_proto::RegisterConnection {
            auth: opentun_proto::TunnelAuth {
                account_tag: account_tag.clone(),
                tunnel_secret,
            },
            tunnel_id,
            conn_index: 0,
            config_hash: 0,
            options: opentun_proto::ConnectionOptions {
                client_version: "0.1.0".into(),
                os_arch: "x86_64".into(),
                replace_existing: false,
                compression_quality: 0,
                num_previous_attempts: 0,
            },
            capabilities: opentun_proto::ORIGIN_CAPABILITIES,
            min_protocol_version: opentun_proto::PROTOCOL_VERSION,
        };
        let reg_payload = match opentun_proto::encode(&reg) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(%e, "encode register connection");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let env = Envelope::new(MessageKind::RegisterConnection, reg_payload);
        let env_bytes = match opentun_proto::encode(&env) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(%e, "encode register envelope");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        if framed.send(bytes::Bytes::from(env_bytes)).await.is_err() {
            tracing::error!("send register envelope");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
            continue;
        }
        let _ = framed.flush().await;
        // read response
        let mut zero_copy = false;
        if let Some(Ok(b)) = framed.next().await {
            if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                if let Ok(resp) =
                    opentun_proto::decode::<opentun_proto::RegisterConnectionResponse>(&env.payload)
                {
                    zero_copy = resp.capabilities & opentun_proto::ZERO_COPY != 0;
                }
            }
        }

        // spawn accept loop
        let transport_clone = transport.clone();
        let ingress_clone = ingress.clone();
        let accept_handle = tokio::spawn(async move {
            loop {
                match transport_clone.accept_bi().await {
                    Ok((stream, _)) => {
                        let ing = ingress_clone.clone();
                        tokio::spawn(handle_data_stream_inner(stream, ing, zero_copy));
                    }
                    Err(_) => break,
                }
            }
        });

        // keep alive until connection closes
        conn.closed().await;
        accept_handle.abort();
        tracing::warn!("edge connection closed; reconnecting");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}
