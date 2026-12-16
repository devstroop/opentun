#![cfg(feature = "dev-tls")]

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use opentun_core::config::{shared_config, OriginConfig};
use opentun_core::CancellationToken;
use opentun_edge::eyeball::run_eyeball_http_listener;
use opentun_edge::registry::EdgeState;
use opentun_edge::server::{run_edge_with_tls, EdgeConfig};
use opentun_origin::{IngressRule, IngressTable, OriginConnection};

#[tokio::test]
async fn eyeball_http_and_https_route_through_origin_via_send_local_config() {
    opentun_core::tls::install_crypto();

    // 1. Upstream HTTP service that echoes request method, path, and X-Forwarded-Proto.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let (reader, mut writer) = stream.split();
                let mut br = BufReader::new(reader);
                let mut req_line = String::new();
                if br.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut proto = String::new();
                loop {
                    let mut line = String::new();
                    if br.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("x-forwarded-proto") {
                            proto = v.trim().to_string();
                        }
                    }
                }
                let body = format!("ok proto={proto} req={}", req_line.trim());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = writer.write_all(resp.as_bytes()).await;
                let _ = writer.flush().await;
            });
        }
    });

    // 2. Edge state + HTTPS eyeball + QUIC tunnel listener via run_edge_with_tls,
    //    plus HTTP eyeball listener sharing the same EdgeState.
    let state = Arc::new(EdgeState::new());
    let tid = [
        0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe,
        0xef,
    ];
    let origin_secret = "eyeball-test-secret";
    state.admin_registry.register_provisioned_tunnel(
        tid,
        "eyeball-e2e".into(),
        "dev".into(),
        origin_secret,
    );
    let tls_cfg = opentun_core::tls::dev_server_config();

    let probe_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let quic_addr = probe_udp.local_addr().unwrap();
    drop(probe_udp);

    let probe_https = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let https_addr = probe_https.local_addr().unwrap();
    drop(probe_https);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();

    let edge_state_for_srv = state.clone();
    let tls_for_srv = tls_cfg.clone();
    tokio::spawn(async move {
        let _ = run_edge_with_tls(
            EdgeConfig {
                quic_listen: quic_addr,
                eyeball_listen: https_addr,
                access_token: None,
                access_token_hash: None,
            },
            edge_state_for_srv,
            tls_for_srv,
        )
        .await;
    });
    let edge_state_for_http = state.clone();
    tokio::spawn(async move {
        let _ = run_eyeball_http_listener(http_listener, edge_state_for_http).await;
    });

    // Give listeners a moment to bind.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 3. Provisioned origin connects via OriginConnection with an IngressRule
    //    and announces `app.eyeball.test` to EdgeState via SendLocalConfiguration.
    let token = CancellationToken::new();
    let cfg = OriginConfig {
        edge_url: quic_addr.to_string(),
        tunnel_id: "deadbeefdeadbeefdeadbeefdeadbeef".into(),
        account_tag: "dev".into(),
        tunnel_secret: origin_secret.into(),
        dev_mode: true,
        ..Default::default()
    };

    let mut table = IngressTable::default();
    table.rules.push(IngressRule::new(
        "app.eyeball.test",
        "*",
        &format!("http://{upstream_addr}"),
    ));
    let ingress = Arc::new(ArcSwap::from_pointee(table));

    let origin = OriginConnection {
        edge_addr: quic_addr.to_string(),
        server_name: "localhost".into(),
        conn_index: 0,
        config: shared_config(cfg),
        token: token.clone(),
        http_upstream: None,
        ingress: Some(ingress),
        reload_status: None,
        config_notify: None,
    };
    let origin_handle = tokio::spawn(async move {
        origin.run().await;
    });

    // Wait for origin registration + SendLocalConfiguration hostname claim.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if state.hostname_to_tunnel.contains_key("app.eyeball.test")
                && !state.connections.is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("origin should register and claim app.eyeball.test");

    // 4. Hit plain HTTP eyeball listener -> X-Forwarded-Proto: http (even if client spoofs https).
    let mut http_conn = tokio::net::TcpStream::connect(http_addr).await.unwrap();
    http_conn
        .write_all(b"GET /plain HTTP/1.1\r\nHost: app.eyeball.test\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = String::new();
    http_conn.read_to_string(&mut http_resp).await.unwrap();
    assert!(http_resp.starts_with("HTTP/1.1 200"), "{http_resp}");
    assert!(
        http_resp.contains("ok proto=http req=GET /plain HTTP/1.1"),
        "{http_resp}"
    );

    // 5. Hit HTTPS eyeball listener -> X-Forwarded-Proto: https.
    let client_tls = opentun_core::tls::dev_client_config();
    let connector = tokio_rustls::TlsConnector::from(client_tls);
    let tcp_tls = tokio::net::TcpStream::connect(https_addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("app.eyeball.test".to_string()).unwrap();
    let mut https_conn = connector.connect(sni, tcp_tls).await.unwrap();
    https_conn
        .write_all(b"GET /secure HTTP/1.1\r\nHost: app.eyeball.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut https_resp = String::new();
    https_conn.read_to_string(&mut https_resp).await.unwrap();
    assert!(https_resp.starts_with("HTTP/1.1 200"), "{https_resp}");
    assert!(
        https_resp.contains("ok proto=https req=GET /secure HTTP/1.1"),
        "{https_resp}"
    );

    // 6. Exercise server::handle_origin_connection follow-up Heartbeat + UnregisterConnection
    //    on an extra bi-stream.
    let cli_quic = quinn::crypto::rustls::QuicClientConfig::try_from(
        opentun_core::tls::dev_client_config().as_ref().clone(),
    )
    .unwrap();
    let mut ctrl_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ctrl_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(cli_quic)));
    let tid2 = [0x99u8; 16];
    state.admin_registry.register_provisioned_tunnel(
        tid2,
        "ctrl-probe".into(),
        "dev".into(),
        origin_secret,
    );
    let qconn = ctrl_ep
        .connect(quic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut s0, mut r0) = qconn.open_bi().await.unwrap();
    let reg = opentun_proto::RegisterConnection {
        auth: opentun_proto::TunnelAuth {
            account_tag: "dev".into(),
            tunnel_secret: origin_secret.as_bytes().to_vec(),
        },
        tunnel_id: tid2,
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
    let rb = opentun_proto::encode(&opentun_proto::Envelope::new(
        opentun_proto::MessageKind::RegisterConnection,
        opentun_proto::encode(&reg).unwrap(),
    ))
    .unwrap();
    s0.write_all(&(rb.len() as u32).to_be_bytes())
        .await
        .unwrap();
    s0.write_all(&rb).await.unwrap();
    s0.flush().await.unwrap();
    let mut lb = [0u8; 4];
    r0.read_exact(&mut lb).await.unwrap();
    let mut rpl = vec![0u8; u32::from_be_bytes(lb) as usize];
    r0.read_exact(&mut rpl).await.unwrap();
    assert_eq!(
        opentun_proto::decode::<opentun_proto::Envelope>(&rpl)
            .unwrap()
            .kind,
        opentun_proto::MessageKind::RegisterConnectionResponse
    );
    let (mut shb, mut rhb) = qconn.open_bi().await.unwrap();
    let hb = opentun_proto::encode(&opentun_proto::Envelope::new(
        opentun_proto::MessageKind::Heartbeat,
        vec![],
    ))
    .unwrap();
    shb.write_all(&(hb.len() as u32).to_be_bytes())
        .await
        .unwrap();
    shb.write_all(&hb).await.unwrap();
    shb.flush().await.unwrap();
    rhb.read_exact(&mut lb).await.unwrap();
    let mut hpl = vec![0u8; u32::from_be_bytes(lb) as usize];
    rhb.read_exact(&mut hpl).await.unwrap();
    assert_eq!(
        opentun_proto::decode::<opentun_proto::Envelope>(&hpl)
            .unwrap()
            .kind,
        opentun_proto::MessageKind::HeartbeatAck
    );
    let unreg = opentun_proto::encode(&opentun_proto::Envelope::new(
        opentun_proto::MessageKind::UnregisterConnection,
        opentun_proto::encode(&opentun_proto::UnregisterConnection {
            conn_uuid: tid2,
            reason: "test".into(),
        })
        .unwrap(),
    ))
    .unwrap();
    shb.write_all(&(unreg.len() as u32).to_be_bytes())
        .await
        .unwrap();
    shb.write_all(&unreg).await.unwrap();
    shb.flush().await.unwrap();
    let _ = shb.finish();
    drop(s0);

    token.cancel();
    let _ = origin_handle.await;
}
