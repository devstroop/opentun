use super::{send_proto, serve_eyeball_stream_for_tunnel};
use crate::registry::EdgeState;
use futures::{SinkExt, StreamExt};
use opentun_proto::framing::FrameCodec;
use opentun_proto::{self, Envelope, MessageKind};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_util::codec::Framed;

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
    b"CONNECT ",
];

pub(super) fn looks_like_http_request(prefix: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|m| prefix.starts_with(m))
}

pub(super) fn could_be_http_method_prefix(prefix: &[u8]) -> bool {
    !prefix.is_empty()
        && HTTP_METHODS
            .iter()
            .any(|m| m.len() > prefix.len() && m.starts_with(prefix))
}

pub(super) async fn classify_public_port_stream_is_http(tcp: &tokio::net::TcpStream) -> bool {
    const MAX_POLLS: usize = 20;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(150);
    let mut peek_buf = [0u8; 16];
    let mut last_len = 0usize;
    let mut stalled_polls = 0usize;
    for _ in 0..MAX_POLLS {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline - now;
        match tokio::time::timeout(remaining, tcp.peek(&mut peek_buf)).await {
            Ok(Ok(0)) | Err(_) => return false,
            Ok(Ok(n)) => {
                let sample = &peek_buf[..n];
                if looks_like_http_request(sample) {
                    return true;
                }
                if !could_be_http_method_prefix(sample) {
                    return false;
                }
                if n > last_len {
                    last_len = n;
                    stalled_polls = 0;
                } else {
                    stalled_polls += 1;
                    // Abort early if a client sends a partial HTTP prefix byte
                    // and stalls instead of completing the method token.
                    if stalled_polls >= 10 {
                        return false;
                    }
                }
                let step = std::time::Duration::from_millis(5).min(remaining);
                tokio::time::sleep(step).await;
            }
            Ok(Err(_)) => return false,
        }
    }
    false
}

/// Allocate an opt-in dynamic public port for a tunnel without hostnames, and
/// when `state.public_port_bind_ip()` is configured, synchronously bind and
/// spawn its TCP/HTTP listener before returning the assigned port.
pub(crate) fn allocate_and_bind_public_port(
    state: &Arc<EdgeState>,
    tunnel_id: [u8; 16],
    tenant: &str,
    conn_key: usize,
) -> Option<u16> {
    // Enforce the refcount invariant atomically alongside allocation so every
    // allocated dynamic port has a registered connection key for cleanup.
    state.register_tunnel_conn(tunnel_id, conn_key);
    if !state.public_ports_enabled() || state.tunnel_has_hostnames(tunnel_id) {
        return None;
    }
    let port = state.allocate_public_port(tunnel_id, tenant).ok()?;
    let Some(bind_ip) = state.public_port_bind_ip() else {
        return Some(port);
    };
    if state.public_port_listeners.contains_key(&port) {
        return Some(port);
    }
    let addr = std::net::SocketAddr::new(bind_ip, port);
    let std_listener = match std::net::TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(%addr, %e, "failed to bind dynamic public port listener");
            state.release_public_port(port);
            return None;
        }
    };
    if let Err(e) = std_listener.set_nonblocking(true) {
        tracing::warn!(%addr, %e, "failed to configure nonblocking public port listener");
        state.release_public_port(port);
        return None;
    }
    let listener = match TcpListener::from_std(std_listener) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(%addr, %e, "failed to adopt tokio public port listener");
            state.release_public_port(port);
            return None;
        }
    };
    static NEXT_LISTENER_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let listener_id = NEXT_LISTENER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let cancel = opentun_core::CancellationToken::new();
    state
        .public_port_listeners
        .insert(port, (listener_id, cancel.clone()));
    let state_clone = state.clone();
    tracing::info!(%addr, "dynamic public port listening");
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((tcp, _peer)) => {
                            let st = state_clone.clone();
                            tokio::spawn(serve_public_port_stream(tcp, st, tunnel_id));
                        }
                        Err(e) => {
                            tracing::debug!(%e, "dynamic public port accept error");
                            break;
                        }
                    }
                }
            }
        }
        state_clone
            .public_port_listeners
            .remove_if(&port, |_, (id, _)| *id == listener_id);
    });
    Some(port)
}

pub(super) async fn serve_public_port_stream(
    tcp: tokio::net::TcpStream,
    state: Arc<EdgeState>,
    tunnel_id: [u8; 16],
) {
    if classify_public_port_stream_is_http(&tcp).await {
        serve_eyeball_stream_for_tunnel(tcp, state, "http", Some(tunnel_id)).await;
        return;
    }

    if state.is_tunnel_draining_bytes(tunnel_id) {
        return;
    }
    let (target_host, target_port) = state
        .public_port_tcp_targets
        .get(&tunnel_id)
        .map(|e| e.value().clone())
        .or_else(|| state.tcp_target.clone())
        .unwrap_or_else(|| ("127.0.0.1".to_string(), 0));
    let Some(conn) = state.connections.get(&tunnel_id).map(|c| c.value().clone()) else {
        if let Some(mesh_rt) = state.mesh_runtime() {
            let guard = opentun_core::mesh::MeshForwardGuard::new(state.mesh_max_hops());
            if let Ok(mut peer_stream) = mesh_rt
                .forward_tcp(
                    &state,
                    Some(tunnel_id),
                    None,
                    target_host,
                    target_port,
                    false,
                    &guard,
                )
                .await
            {
                let mut tcp = tcp;
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut peer_stream).await;
            }
        }
        return;
    };
    let Ok((stream, _)) = conn.open_bi().await else {
        return;
    };
    let mut framed = Framed::new(stream, FrameCodec::new());
    let open = opentun_proto::TcpOpen {
        target_host,
        target_port,
    };
    if send_proto(&mut framed, MessageKind::TcpOpen, &open)
        .await
        .is_err()
        || framed.flush().await.is_err()
    {
        return;
    }
    let ack_ok = match tokio::time::timeout(std::time::Duration::from_secs(10), framed.next()).await
    {
        Ok(Some(Ok(bytes))) => match opentun_proto::decode::<Envelope>(&bytes) {
            Ok(env) if env.kind == MessageKind::TcpAck => {
                opentun_proto::decode::<opentun_proto::TcpAck>(&env.payload)
                    .map(|a| a.ok)
                    .unwrap_or(false)
            }
            _ => false,
        },
        _ => false,
    };
    if !ack_ok {
        return;
    }
    use tokio::io::AsyncWriteExt;
    let mut tcp = tcp;
    let buffered = framed.read_buffer().to_vec();
    let mut tunnel_stream = framed.into_inner();
    if !buffered.is_empty() && tcp.write_all(&buffered).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut tunnel_stream).await;
}
