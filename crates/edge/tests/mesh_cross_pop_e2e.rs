#![cfg(feature = "dev-tls")]

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use opentun_core::mesh::{MeshForwardGuard, Peer, HEADER_MESH_HOPS, HEADER_MESH_VISITED};
use opentun_core::transport::yamux::YamuxTransport;
use opentun_core::transport::TunnelTransport;
use opentun_core::CancellationToken;
use opentun_edge::eyeball::run_eyeball_http_listener;
use opentun_edge::mesh::{MeshAuthConfig, MeshForwardError, MeshRuntime};
use opentun_edge::registry::EdgeState;
use opentun_proto::framing::FrameCodec;
use opentun_proto::{
    BodyChunk, BodyEnd, Envelope, HttpRequestHead, HttpResponseHead, MessageKind, TcpAck, TcpOpen,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;

fn init_crypto() {
    opentun_core::tls::install_crypto();
}

/// Spawn a mock origin over an in-memory duplex Yamux transport and attach it to `state`.
/// Supports L7 HTTP, L7 WebSocket (`101`), and L4 `TcpOpen` streams.
fn attach_mock_origin(
    state: &Arc<EdgeState>,
    tunnel_id: [u8; 16],
    hostnames: &[&str],
    origin_tag: &'static str,
) {
    let (edge_io, origin_io) = tokio::io::duplex(64 * 1024);
    let edge_transport: Arc<dyn TunnelTransport + Send + Sync> =
        Arc::new(YamuxTransport::new_client_io(edge_io));
    let origin_transport = Arc::new(YamuxTransport::new_server_io(origin_io));

    state.connections.insert(tunnel_id, edge_transport);
    for h in hostnames {
        state
            .hostname_to_tunnel
            .insert(h.to_ascii_lowercase(), tunnel_id);
    }

    tokio::spawn(async move {
        while let Ok((stream, ())) = origin_transport.accept_bi().await {
            tokio::spawn(async move {
                let mut framed = Framed::new(stream, FrameCodec::new());
                let Some(Ok(first)) = framed.next().await else {
                    return;
                };
                let Ok(env) = opentun_proto::decode::<Envelope>(&first) else {
                    return;
                };
                match env.kind {
                    MessageKind::HttpRequestHead => {
                        let Ok(head) = opentun_proto::decode::<HttpRequestHead>(&env.payload)
                        else {
                            return;
                        };
                        let is_ws = head.headers.iter().any(|(k, v)| {
                            k.eq_ignore_ascii_case("upgrade")
                                && String::from_utf8_lossy(v)
                                    .to_ascii_lowercase()
                                    .contains("websocket")
                        });
                        if is_ws {
                            let resp_head = HttpResponseHead {
                                status: 101,
                                headers: vec![
                                    ("Upgrade".into(), b"websocket".to_vec()),
                                    ("Connection".into(), b"Upgrade".to_vec()),
                                    ("Sec-WebSocket-Accept".into(), b"mesh-test-accept".to_vec()),
                                    ("X-Served-By".into(), origin_tag.as_bytes().to_vec()),
                                ],
                                has_body: false,
                            };
                            let env = Envelope::new(
                                MessageKind::HttpResponseHead,
                                opentun_proto::encode(&resp_head).unwrap(),
                            );
                            let _ = framed
                                .send(Bytes::from(opentun_proto::encode(&env).unwrap()))
                                .await;
                            let _ = framed.flush().await;

                            // Echo WebSocket BodyChunks back with a tag prefix.
                            while let Some(Ok(frame)) = framed.next().await {
                                if let Ok(ev) = opentun_proto::decode::<Envelope>(&frame) {
                                    if ev.kind == MessageKind::BodyChunk {
                                        if let Ok(c) =
                                            opentun_proto::decode::<BodyChunk>(&ev.payload)
                                        {
                                            let mut out = format!("ws-{origin_tag}:").into_bytes();
                                            out.extend_from_slice(&c.bytes);
                                            let reply = Envelope::new(
                                                MessageKind::BodyChunk,
                                                opentun_proto::encode(&BodyChunk { bytes: out })
                                                    .unwrap(),
                                            );
                                            if framed
                                                .send(Bytes::from(
                                                    opentun_proto::encode(&reply).unwrap(),
                                                ))
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                            let _ = framed.flush().await;
                                        }
                                    } else if ev.kind == MessageKind::BodyEnd {
                                        break;
                                    }
                                }
                            }
                            return;
                        }

                        // Collect request body chunks until BodyEnd.
                        let mut req_body = Vec::new();
                        while let Some(Ok(frame)) = framed.next().await {
                            if let Ok(ev) = opentun_proto::decode::<Envelope>(&frame) {
                                match ev.kind {
                                    MessageKind::BodyChunk => {
                                        if let Ok(c) =
                                            opentun_proto::decode::<BodyChunk>(&ev.payload)
                                        {
                                            req_body.extend_from_slice(&c.bytes);
                                        }
                                    }
                                    MessageKind::BodyEnd => break,
                                    _ => {}
                                }
                            }
                        }

                        let body = format!(
                            "origin={origin_tag} method={} uri={} body={}",
                            head.method,
                            head.uri,
                            String::from_utf8_lossy(&req_body)
                        )
                        .into_bytes();
                        let resp_head = HttpResponseHead {
                            status: 200,
                            headers: vec![
                                ("Content-Type".into(), b"text/plain".to_vec()),
                                ("Content-Length".into(), body.len().to_string().into_bytes()),
                                ("X-Served-By".into(), origin_tag.as_bytes().to_vec()),
                            ],
                            has_body: true,
                        };
                        let e1 = Envelope::new(
                            MessageKind::HttpResponseHead,
                            opentun_proto::encode(&resp_head).unwrap(),
                        );
                        let e2 = Envelope::new(
                            MessageKind::BodyChunk,
                            opentun_proto::encode(&BodyChunk { bytes: body }).unwrap(),
                        );
                        let e3 = Envelope::new(
                            MessageKind::BodyEnd,
                            opentun_proto::encode(&BodyEnd { trailers: vec![] }).unwrap(),
                        );
                        let _ = framed
                            .send(Bytes::from(opentun_proto::encode(&e1).unwrap()))
                            .await;
                        let _ = framed
                            .send(Bytes::from(opentun_proto::encode(&e2).unwrap()))
                            .await;
                        let _ = framed
                            .send(Bytes::from(opentun_proto::encode(&e3).unwrap()))
                            .await;
                        let _ = framed.flush().await;
                    }
                    MessageKind::TcpOpen => {
                        let Ok(_open) = opentun_proto::decode::<TcpOpen>(&env.payload) else {
                            return;
                        };
                        let ack = Envelope::new(
                            MessageKind::TcpAck,
                            opentun_proto::encode(&TcpAck {
                                ok: true,
                                error: None,
                            })
                            .unwrap(),
                        );
                        if framed
                            .send(Bytes::from(opentun_proto::encode(&ack).unwrap()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let _ = framed.flush().await;
                        let mut raw = framed.into_inner();
                        let mut buf = [0u8; 1024];
                        if let Ok(n) = raw.read(&mut buf).await {
                            if n > 0 {
                                let mut out = format!("tcp-{origin_tag}:").into_bytes();
                                out.extend_from_slice(&buf[..n]);
                                let _ = raw.write_all(&out).await;
                                let _ = raw.flush().await;
                            }
                        }
                        let _ = raw.shutdown().await;
                    }
                    _ => {}
                }
            });
        }
    });
}

/// Spawn a mock raw-stream L4 origin (for `ClientOpen` raw stream forwarding).
fn attach_mock_raw_tcp_origin(
    state: &Arc<EdgeState>,
    tunnel_id: [u8; 16],
    origin_tag: &'static str,
) {
    let (edge_io, origin_io) = tokio::io::duplex(64 * 1024);
    let edge_transport: Arc<dyn TunnelTransport + Send + Sync> =
        Arc::new(YamuxTransport::new_client_io(edge_io));
    let origin_transport = Arc::new(YamuxTransport::new_server_io(origin_io));
    state.connections.insert(tunnel_id, edge_transport);

    tokio::spawn(async move {
        while let Ok((mut stream, ())) = origin_transport.accept_bi().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = stream.read(&mut buf).await {
                    if n > 0 {
                        let mut out = format!("raw-{origin_tag}:").into_bytes();
                        out.extend_from_slice(&buf[..n]);
                        let _ = stream.write_all(&out).await;
                        let _ = stream.flush().await;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
}

async fn start_pop(
    pop_id: &str,
    auth: MeshAuthConfig,
    max_hops: u8,
) -> (
    Arc<EdgeState>,
    Arc<MeshRuntime>,
    SocketAddr,
    CancellationToken,
) {
    let state = Arc::new(EdgeState::new());
    state.mesh.set_local_id(pop_id);
    state.set_mesh_max_hops(max_hops);
    let runtime = Arc::new(MeshRuntime::new(auth, max_hops, Duration::from_millis(100)));
    state.set_mesh_runtime(runtime.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mesh_addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    runtime.spawn_server(listener, state.clone(), shutdown.clone());
    (state, runtime, mesh_addr, shutdown)
}

async fn start_eyeball_http(state: Arc<EdgeState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_eyeball_http_listener(listener, state).await;
    });
    addr
}

async fn send_raw_http(addr: SocketAddr, raw_req: &str) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(raw_req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut resp)).await;
    String::from_utf8_lossy(&resp).to_string()
}

fn generate_mtls_bundle() -> (String, String, String) {
    let mut ca_params = rcgen::CertificateParams::new(vec!["opentun-mesh-ca".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    leaf_params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    (ca_cert.pem(), leaf_cert.pem(), leaf_key.serialize_pem())
}

#[tokio::test]
async fn mesh_auth_rejects_bad_token_and_accepts_mtls_with_rtt_and_placement_gossip() {
    init_crypto();
    let (ca_pem, cert_pem, key_pem) = generate_mtls_bundle();
    let auth_b = MeshAuthConfig::from_mtls_pem(
        &ca_pem,
        &cert_pem,
        &key_pem,
        Some("mesh-secret-123".into()),
        None,
    )
    .unwrap()
    .with_server_name("localhost");
    let auth_a_ok = auth_b.clone();
    let auth_a_bad = MeshAuthConfig::from_mtls_pem(
        &ca_pem,
        &cert_pem,
        &key_pem,
        Some("wrong-secret".into()),
        None,
    )
    .unwrap()
    .with_server_name("localhost");

    let (pop_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", auth_b, 2).await;
    let tid = [0x42u8; 16];
    attach_mock_origin(&pop_b, tid, &["mtls.mesh.example"], "pop-b");

    // 1. Bad token is rejected by PoP B.
    let (pop_bad, rt_bad, _addr_bad, sd_bad) = start_pop("pop-bad", auth_a_bad, 2).await;
    let peer_b = Peer::new(addr_b.to_string(), addr_b.to_string());
    pop_bad.mesh.add_peer(peer_b.clone());
    assert!(
        !rt_bad.probe_peer_once(&pop_bad, &peer_b).await,
        "peer with wrong token must be rejected"
    );
    assert!(
        pop_bad.mesh.healthy_peers().is_empty(),
        "rejected peer must be marked unhealthy"
    );

    // 2. Valid mTLS + matching token succeeds, records RTT & last_seen, and gossips placements.
    let (pop_a, rt_a, _addr_a, sd_a) = start_pop("pop-a", auth_a_ok, 2).await;
    pop_a.mesh.add_peer(peer_b.clone());
    assert!(rt_a.probe_peer_once(&pop_a, &peer_b).await);

    let healthy = pop_a.mesh.healthy_peers();
    assert_eq!(healthy.len(), 1);
    assert_eq!(healthy[0].pop_id, "pop-b");
    assert!(healthy[0].last_seen > 0);
    assert!(healthy[0].latency_ms >= 1);

    let tid_hex = opentun_core::auth::hex_encode(&tid);
    assert_eq!(pop_a.mesh.pops_for_tunnel(&tid_hex), vec!["pop-b"]);
    let (resolved_tid, peers) = pop_a
        .mesh
        .resolve_host_placement("mtls.mesh.example", &[])
        .expect("hostname placement must be gossiped");
    assert_eq!(resolved_tid, tid_hex);
    assert_eq!(peers[0].pop_id, "pop-b");

    sd_a.cancel();
    sd_b.cancel();
    sd_bad.cancel();
}

#[tokio::test]
async fn cross_pop_l7_http_forwarding_from_pop_a_to_pop_b() {
    init_crypto();
    let auth = MeshAuthConfig::dev_with_token(Some("shared-mesh-key".into()));
    let (pop_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", auth.clone(), 2).await;
    let tid = [0x11u8; 16];
    attach_mock_origin(&pop_b, tid, &["app.mesh.example"], "pop-b");

    let (pop_a, rt_a, _addr_a, sd_a) = start_pop("pop-a", auth, 2).await;
    pop_a
        .mesh
        .add_peer(Peer::new(addr_b.to_string(), addr_b.to_string()));
    rt_a.probe_all_peers(&pop_a).await;

    let eye_a = start_eyeball_http(pop_a.clone()).await;
    let raw_req = concat!(
        "POST /hello?from=pop-a HTTP/1.1\r\n",
        "Host: app.mesh.example\r\n",
        "Content-Length: 16\r\n",
        "Connection: close\r\n",
        "\r\n",
        "ping-across-pops"
    );
    let resp = send_raw_http(eye_a, raw_req).await;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK, got:\n{resp}"
    );
    assert!(
        resp.to_ascii_lowercase().contains("x-served-by: pop-b"),
        "expected X-Served-By: pop-b header, got:\n{resp}"
    );
    assert!(
        resp.contains("origin=pop-b method=POST uri=/hello?from=pop-a body=ping-across-pops"),
        "expected forwarded body from PoP B origin, got:\n{resp}"
    );

    sd_a.cancel();
    sd_b.cancel();
}

#[tokio::test]
async fn cross_pop_l7_websocket_upgrade_forwarding() {
    init_crypto();
    let auth = MeshAuthConfig::dev_with_token(Some("ws-mesh-key".into()));
    let (pop_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", auth.clone(), 2).await;
    let tid = [0x22u8; 16];
    attach_mock_origin(&pop_b, tid, &["ws.mesh.example"], "pop-b");

    let (pop_a, rt_a, _addr_a, sd_a) = start_pop("pop-a", auth, 2).await;
    pop_a
        .mesh
        .add_peer(Peer::new(addr_b.to_string(), addr_b.to_string()));
    rt_a.probe_all_peers(&pop_a).await;

    let eye_a = start_eyeball_http(pop_a.clone()).await;
    let mut tcp = TcpStream::connect(eye_a).await.unwrap();
    let upgrade_req = concat!(
        "GET /ws HTTP/1.1\r\n",
        "Host: ws.mesh.example\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Sec-WebSocket-Version: 13\r\n",
        "\r\n"
    );
    tcp.write_all(upgrade_req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();

    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !head_buf.ends_with(b"\r\n\r\n") {
            let n = tcp.read(&mut byte).await.unwrap();
            assert!(n > 0, "unexpected EOF before 101 response");
            head_buf.push(byte[0]);
        }
    })
    .await
    .unwrap();

    let head_str = String::from_utf8_lossy(&head_buf);
    assert!(
        head_str.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got:\n{head_str}"
    );

    // Send payload over the upgraded stream and verify PoP B origin echoes it back.
    tcp.write_all(b"hello-ws-mesh").await.unwrap();
    tcp.flush().await.unwrap();
    let mut echo = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo[..n], b"ws-pop-b:hello-ws-mesh");

    sd_a.cancel();
    sd_b.cancel();
}

#[tokio::test]
async fn cross_pop_l4_raw_tcp_forwarding() {
    init_crypto();
    let auth = MeshAuthConfig::dev_with_token(Some("tcp-mesh-key".into()));
    let (pop_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", auth.clone(), 2).await;

    // Tunnel 1: public-port TcpOpen/TcpAck mode (raw_stream = false).
    let tid_framed = [0x33u8; 16];
    attach_mock_origin(&pop_b, tid_framed, &[], "pop-b");

    // Tunnel 2: ClientOpen raw stream mode (raw_stream = true).
    let tid_raw = [0x44u8; 16];
    attach_mock_raw_tcp_origin(&pop_b, tid_raw, "pop-b");

    let (pop_a, rt_a, _addr_a, sd_a) = start_pop("pop-a", auth, 2).await;
    pop_a
        .mesh
        .add_peer(Peer::new(addr_b.to_string(), addr_b.to_string()));
    rt_a.probe_all_peers(&pop_a).await;

    // 1. Public-port TcpOpen/TcpAck cross-PoP L4 forwarding.
    let mut s1 = rt_a
        .forward_tcp(
            &pop_a,
            Some(tid_framed),
            None,
            "127.0.0.1".into(),
            5432,
            false,
            &MeshForwardGuard::new(2),
        )
        .await
        .expect("framed L4 TCP forward must succeed");
    s1.write_all(b"pg-wire-hello").await.unwrap();
    s1.flush().await.unwrap();
    let mut buf1 = [0u8; 64];
    let n1 = tokio::time::timeout(Duration::from_secs(5), s1.read(&mut buf1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf1[..n1], b"tcp-pop-b:pg-wire-hello");

    // 2. ClientOpen raw L4 cross-PoP forwarding.
    let tid_raw_hex = opentun_core::auth::hex_encode(&tid_raw);
    let mut s2 = rt_a
        .forward_tcp(
            &pop_a,
            Some(tid_raw),
            Some(tid_raw_hex),
            String::new(),
            0,
            true,
            &MeshForwardGuard::new(2),
        )
        .await
        .expect("raw L4 TCP forward must succeed");
    s2.write_all(b"ssh-banner").await.unwrap();
    s2.flush().await.unwrap();
    let mut buf2 = [0u8; 64];
    let n2 = tokio::time::timeout(Duration::from_secs(5), s2.read(&mut buf2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf2[..n2], b"raw-pop-b:ssh-banner");

    sd_a.cancel();
    sd_b.cancel();
}

#[tokio::test]
async fn unhealthy_peer_failover_active_and_passive() {
    init_crypto();
    let auth = MeshAuthConfig::dev_with_token(Some("failover-key".into()));
    let tid = [0x55u8; 16];

    let (pop_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", auth.clone(), 2).await;
    attach_mock_origin(&pop_b, tid, &["failover.mesh.example"], "pop-b");

    let (pop_c, _rt_c, addr_c, sd_c) = start_pop("pop-c", auth.clone(), 2).await;
    attach_mock_origin(&pop_c, tid, &["failover.mesh.example"], "pop-c");

    let (pop_a, rt_a, _addr_a, sd_a) = start_pop("pop-a", auth, 2).await;
    pop_a
        .mesh
        .add_peer(Peer::new(addr_b.to_string(), addr_b.to_string()));
    pop_a
        .mesh
        .add_peer(Peer::new(addr_c.to_string(), addr_c.to_string()));
    rt_a.probe_all_peers(&pop_a).await;
    assert_eq!(pop_a.mesh.healthy_peers().len(), 2);

    // Make PoP B appear lower latency so PoP A tries PoP B first.
    pop_a
        .mesh
        .update_peer_probe(&addr_b.to_string(), true, 1, 0, 100);
    pop_a
        .mesh
        .update_peer_probe(&addr_c.to_string(), true, 50, 0, 100);

    // Shut down PoP B and evict its pooled connection so the next request hits a dead PoP B.
    sd_b.cancel();
    rt_a.pool.evict(&addr_b.to_string());
    // Give the listener loop a moment to exit and drop the socket.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let eye_a = start_eyeball_http(pop_a.clone()).await;
    let raw_req = concat!(
        "GET /health-failover HTTP/1.1\r\n",
        "Host: failover.mesh.example\r\n",
        "Connection: close\r\n",
        "\r\n"
    );
    let resp = send_raw_http(eye_a, raw_req).await;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "expected passive failover 200 OK via PoP C, got:\n{resp}"
    );
    assert!(
        resp.to_ascii_lowercase().contains("x-served-by: pop-c"),
        "expected PoP C to serve after PoP B failed, got:\n{resp}"
    );

    // Active prober also confirms PoP B is unhealthy while PoP C stays healthy.
    rt_a.probe_all_peers(&pop_a).await;
    let healthy = pop_a.mesh.healthy_peers();
    assert_eq!(healthy.len(), 1);
    assert_eq!(healthy[0].pop_id, "pop-c");

    sd_a.cancel();
    sd_c.cancel();
}

#[tokio::test]
async fn loop_and_hop_guard_rejects_excess_hops_and_circular_forwarding() {
    init_crypto();
    let auth = MeshAuthConfig::dev_with_token(Some("loop-key".into()));
    let (pop_a, rt_a, addr_a, sd_a) = start_pop("pop-a", auth.clone(), 2).await;
    let (pop_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", auth, 2).await;

    pop_a.mesh.add_peer(Peer::new("pop-b", addr_b.to_string()));
    pop_b.mesh.add_peer(Peer::new("pop-a", addr_a.to_string()));

    // Configure circular placement: PoP A thinks loop.mesh.example is on PoP B,
    // and PoP B thinks loop.mesh.example is on PoP A (neither holds a local origin).
    let tid_hex = opentun_core::auth::hex_encode(&[0x99u8; 16]);
    let mut hosts = BTreeMap::new();
    hosts.insert("loop.mesh.example".to_string(), tid_hex.clone());
    pop_a
        .mesh
        .replace_pop_placements("pop-b", std::slice::from_ref(&tid_hex), &hosts);
    pop_b
        .mesh
        .replace_pop_placements("pop-a", std::slice::from_ref(&tid_hex), &hosts);

    let eye_a = start_eyeball_http(pop_a.clone()).await;

    // 1. Incoming request with X-Opentun-Hops > max_hops is rejected with 508.
    let excess_hops_req = format!(
        "GET /test HTTP/1.1\r\nHost: loop.mesh.example\r\n{HEADER_MESH_HOPS}: 3\r\nConnection: close\r\n\r\n"
    );
    let resp1 = send_raw_http(eye_a, &excess_hops_req).await;
    assert!(
        resp1.starts_with("HTTP/1.1 508"),
        "expected 508 Loop Detected for excess hops, got:\n{resp1}"
    );

    // 2. Incoming request with X-Opentun-Visited containing pop-a is rejected with 508.
    let visited_req = format!(
        "GET /test HTTP/1.1\r\nHost: loop.mesh.example\r\n{HEADER_MESH_HOPS}: 1\r\n{HEADER_MESH_VISITED}: pop-a\r\nConnection: close\r\n\r\n"
    );
    let resp2 = send_raw_http(eye_a, &visited_req).await;
    assert!(
        resp2.starts_with("HTTP/1.1 508"),
        "expected 508 Loop Detected for visited pop-a, got:\n{resp2}"
    );

    // 3. Direct circular forwarding PoP A -> PoP B -> (cannot bounce back to PoP A).
    // PoP B filters out visited pop-a and returns NoPeer/502, terminating cleanly without looping.
    let circular_req = concat!(
        "GET /circular HTTP/1.1\r\n",
        "Host: loop.mesh.example\r\n",
        "Connection: close\r\n",
        "\r\n"
    );
    let resp3 = send_raw_http(eye_a, circular_req).await;
    assert!(
        resp3.starts_with("HTTP/1.1 404")
            || resp3.starts_with("HTTP/1.1 502")
            || resp3.starts_with("HTTP/1.1 508"),
        "circular forwarding must terminate cleanly without looping, got:\n{resp3}"
    );

    // 4. Direct forward_http with an already-exhausted guard returns LoopDetected.
    let exhausted = MeshForwardGuard {
        hops: 2,
        max_hops: 2,
        visited: vec!["pop-x".into(), "pop-y".into()],
    };
    let err = rt_a
        .forward_http(
            &pop_a,
            None,
            "loop.mesh.example",
            "http",
            "GET",
            "/",
            vec![],
            vec![],
            false,
            &exhausted,
        )
        .await;
    assert!(matches!(err, Err(MeshForwardError::LoopDetected(_))));

    sd_a.cancel();
    sd_b.cancel();
}

#[tokio::test]
async fn mesh_auth_fails_closed_without_token_or_mtls_and_allows_mtls_only() {
    init_crypto();
    // 1. EdgeConfig with neither mTLS nor token fails closed.
    let empty_cfg = opentun_core::config::EdgeConfig::default();
    assert!(
        MeshAuthConfig::from_edge_config(&empty_cfg).is_err(),
        "from_edge_config must fail closed when neither mTLS nor token is configured"
    );

    // 2. dev_with_token(None) fails closed and rejects unauthenticated probes.
    let unauth = MeshAuthConfig::dev_with_token(None);
    let (_pop_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", unauth.clone(), 2).await;
    let (pop_a, rt_a, _addr_a, sd_a) = start_pop("pop-a", unauth, 2).await;
    let peer_b = Peer::new(addr_b.to_string(), addr_b.to_string());
    pop_a.mesh.add_peer(peer_b.clone());
    assert!(
        !rt_a.probe_peer_once(&pop_a, &peer_b).await,
        "unauthenticated peer must be rejected when no token or mTLS is configured"
    );
    sd_a.cancel();
    sd_b.cancel();

    // 3. mTLS-only (no token) succeeds because client certificate verification is active.
    let (ca_pem, cert_pem, key_pem) = generate_mtls_bundle();
    let mtls_only = MeshAuthConfig::from_mtls_pem(&ca_pem, &cert_pem, &key_pem, None, None)
        .unwrap()
        .with_server_name("localhost");
    let (_pop_d, _rt_d, addr_d, sd_d) = start_pop("pop-d", mtls_only.clone(), 2).await;
    let (pop_c, rt_c, _addr_c, sd_c) = start_pop("pop-c", mtls_only, 2).await;
    let peer_d = Peer::new(addr_d.to_string(), addr_d.to_string());
    pop_c.mesh.add_peer(peer_d.clone());
    assert!(
        rt_c.probe_peer_once(&pop_c, &peer_d).await,
        "mTLS-only peer with valid client cert must be accepted"
    );
    sd_c.cancel();
    sd_d.cancel();
}

#[tokio::test]
async fn mesh_forward_rejects_mismatched_tunnel_id() {
    init_crypto();
    let auth = MeshAuthConfig::dev_with_token(Some("routing-check-key".into()));
    let (pop_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", auth.clone(), 2).await;
    let real_tid = [0x77u8; 16];
    let other_tid = [0x88u8; 16];
    attach_mock_origin(&pop_b, real_tid, &["owned.mesh.example"], "pop-b");

    let (pop_a, rt_a, _addr_a, sd_a) = start_pop("pop-a", auth, 2).await;
    pop_a
        .mesh
        .add_peer(Peer::new(addr_b.to_string(), addr_b.to_string()));
    rt_a.probe_all_peers(&pop_a).await;

    // 1. Outbound forward_http skips peers that do not own `other_tid` in placement directory.
    let err = rt_a
        .forward_http(
            &pop_a,
            Some(other_tid),
            "owned.mesh.example",
            "http",
            "GET",
            "/",
            vec![],
            vec![],
            false,
            &MeshForwardGuard::new(2),
        )
        .await;
    assert!(
        matches!(err, Err(MeshForwardError::NoPeer)),
        "forward_http must not forward unowned tunnel_id to peer"
    );

    // 2. Even if placement claims pop-b owns `other_tid`, pop-b's inbound handler
    // rejects mismatched (other_tid, owned.mesh.example) with 403.
    let other_hex = opentun_core::auth::hex_encode(&other_tid);
    pop_a.mesh.register_placement(&other_hex, "pop-b");
    let err2 = rt_a
        .forward_http(
            &pop_a,
            Some(other_tid),
            "owned.mesh.example",
            "http",
            "GET",
            "/",
            vec![],
            vec![],
            false,
            &MeshForwardGuard::new(2),
        )
        .await;
    match err2 {
        Err(MeshForwardError::Upstream(msg)) => {
            assert!(
                msg.contains("403"),
                "expected 403 mismatch error, got {msg}"
            );
        }
        other => panic!("expected 403 upstream rejection, got {:?}", other.is_ok()),
    }

    sd_a.cancel();
    sd_b.cancel();
}

#[tokio::test]
async fn cross_pop_multi_hop_http_and_raw_tcp_forwarding() {
    init_crypto();
    let auth = MeshAuthConfig::dev_with_token(Some("hop-secret".into()));
    let (state_a, _rt_a, _addr_a, sd_a) = start_pop("pop-a", auth.clone(), 3).await;
    let (state_b, _rt_b, addr_b, sd_b) = start_pop("pop-b", auth.clone(), 3).await;
    let (state_c, rt_c, addr_c, sd_c) = start_pop("pop-c", auth.clone(), 3).await;

    let tid_http = [0x61u8; 16];
    let tid_tcp = [0x62u8; 16];
    attach_mock_origin(&state_c, tid_http, &["multihop.mesh.example"], "pop-c-http");
    attach_mock_raw_tcp_origin(&state_c, tid_tcp, "pop-c-tcp");

    let tid_http_hex = opentun_core::auth::hex_encode(&tid_http);
    let tid_tcp_hex = opentun_core::auth::hex_encode(&tid_tcp);
    let hosts_map = BTreeMap::from([("multihop.mesh.example".to_string(), tid_http_hex.clone())]);

    // PoP A only knows PoP B; PoP B knows PoP C (where origins live).
    state_a
        .mesh
        .add_peer(Peer::new("pop-b", addr_b.to_string()));
    state_a.mesh.replace_pop_placements(
        "pop-b",
        &[tid_http_hex.clone(), tid_tcp_hex.clone()],
        &hosts_map,
    );

    state_b
        .mesh
        .add_peer(Peer::new("pop-c", addr_c.to_string()));
    state_b
        .mesh
        .replace_pop_placements("pop-c", &[tid_http_hex, tid_tcp_hex], &hosts_map);

    // 1. L7 HTTP: Eyeball -> PoP A -> PoP B -> PoP C -> mock origin
    let eyeball_a = start_eyeball_http(state_a.clone()).await;
    let resp = send_raw_http(
        eyeball_a,
        "GET /hop HTTP/1.1\r\nHost: multihop.mesh.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.contains("200 OK"), "unexpected HTTP resp: {resp}");
    assert!(resp.contains("origin=pop-c-http"), "resp={resp}");

    // 2. L4 Raw TCP: PoP A -> PoP B -> PoP C -> raw TCP origin
    let mut fwd = rt_c
        .forward_tcp(
            &state_a,
            Some(tid_tcp),
            None,
            "127.0.0.1".into(),
            9000,
            true,
            &MeshForwardGuard::new(3),
        )
        .await
        .unwrap();
    fwd.write_all(b"ping-hop").await.unwrap();
    fwd.flush().await.unwrap();
    let mut buf = [0u8; 64];
    let n = fwd.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"raw-pop-c-tcp:ping-hop");

    sd_a.cancel();
    sd_b.cancel();
    sd_c.cancel();
}
