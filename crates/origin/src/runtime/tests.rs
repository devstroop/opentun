use super::dial::*;
use opentun_core::transport::Transport;
use std::net::SocketAddr;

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

#[cfg(test)]
mod edge_server_name_tests {
    use super::super::args::*;
    use super::super::client_access::*;
    use super::super::dial::edge_server_name;
    #[cfg(feature = "dev-tls")]
    use crate::connection::{build_quic_client_config, SessionOutcomeErr};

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
        let args = Args::try_parse_from([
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
        let (cfg, watch) = build_origin_config_from_args(&args);
        assert!(watch.is_none());
        assert_eq!(cfg.tunnel_id, tid);
        assert_eq!(cfg.account_tag, "acme");
        assert_eq!(cfg.tunnel_secret, "ot_orig_tok");

        let fallback_args = Args::try_parse_from([
            "opentun-origin",
            "--config",
            "/nonexistent/origin.toml",
            "--tunnel-id",
            "fedcba9876543210fedcba9876543210",
        ])
        .unwrap();
        let (cfg2, watch2) = build_origin_config_from_args(&fallback_args);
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
        let first = run_client_access_session(
            &endpoint,
            srv_addr,
            "localhost",
            0,
            "dev",
            "sec",
            [1u8; 16],
            "127.0.0.1:5500",
            None,
            &shutdown,
            &mut backoff,
        )
        .await;
        assert!(matches!(first, Err(SessionOutcomeErr::Retry(_))));

        let second = run_client_access_session(
            &endpoint,
            srv_addr,
            "localhost",
            0,
            "dev",
            "wrong",
            [1u8; 16],
            "127.0.0.1:5500",
            None,
            &shutdown,
            &mut backoff,
        )
        .await;
        assert!(matches!(second, Err(SessionOutcomeErr::Fatal(_))));
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn prepare_client_access_config_validates_auth_dev_dns_sni_and_target() {
        use clap::Parser;
        let missing_auth =
            Args::try_parse_from(["opentun-origin", "--url", "http://127.0.0.1:5500"]).unwrap();
        assert!(prepare_client_access_config(&missing_auth).await.is_err());

        let non_loopback_dev =
            Args::try_parse_from(["opentun-origin", "--dev-mode", "--edge", "203.0.113.1:4433"])
                .unwrap();
        assert!(prepare_client_access_config(&non_loopback_dev)
            .await
            .is_err());

        let ok_url = Args::try_parse_from([
            "opentun-origin",
            "--dev-mode",
            "--edge",
            "localhost",
            "--url",
            "http://127.0.0.1:5500",
        ])
        .unwrap();
        let s1 = prepare_client_access_config(&ok_url).await.unwrap();
        assert_eq!(s1.targets[0].addr.port(), 7844);
        assert!(s1.targets[0].addr.ip().is_loopback());
        assert_eq!(s1.targets[0].server_name, "localhost");
        assert!(s1.service_token.is_empty());
        assert_eq!(s1.target, "127.0.0.1:5500");

        let ok_token = Args::try_parse_from([
            "opentun-origin",
            "--edge",
            "quic://localhost:4433",
            "--edge",
            "127.0.0.1:4434",
            "--service-token",
            "tok",
            "--target",
            "127.0.0.1:9000",
        ])
        .unwrap();
        let s2 = prepare_client_access_config(&ok_token).await.unwrap();
        assert_eq!(s2.targets[0].addr.port(), 4433);
        assert_eq!(s2.targets[0].server_name, "localhost");
        assert!(s2.targets.iter().any(|t| t.addr.port() == 4434));
        assert_eq!(s2.service_token, "tok");
        assert_eq!(s2.target, "127.0.0.1:9000");
    }

    #[cfg(feature = "dev-tls")]
    fn test_quic_client_endpoint() -> quinn::Endpoint {
        opentun_core::tls::install_crypto();
        let quic_cfg = build_quic_client_config(true, None, None, None).unwrap();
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

        let srv_ep = test_quic_server_endpoint();
        let srv_addr = srv_ep.local_addr().unwrap();
        let resolved = crate::connection::ResolvedEdgeTarget {
            addr: srv_addr,
            server_name: "localhost".into(),
            source_url: srv_addr.to_string(),
        };
        let client_cfg = build_quic_client_config(true, None, None, None).unwrap();
        let endpoints =
            ClientQuicEndpoints::new(client_cfg, std::slice::from_ref(&resolved)).unwrap();
        let edge_urls = vec![srv_addr.to_string()];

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
        let res = run_client_access_loop(
            &endpoints,
            &edge_urls,
            resolved.clone(),
            true,
            0,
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
        let ok = run_client_access_loop(
            &endpoints,
            &edge_urls,
            resolved,
            true,
            0,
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
            let res = run_client_access_session(
                &endpoint,
                srv_addr,
                "localhost",
                0,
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
                assert!(matches!(res, Err(SessionOutcomeErr::Fatal(_))));
            } else {
                assert!(matches!(res, Err(SessionOutcomeErr::Retry(_))));
            }
        }

        let cancel_trigger = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            cancel_trigger.cancel();
        });
        let res5 = run_client_access_session(
            &endpoint,
            srv_addr,
            "localhost",
            0,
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

        let args = Args::try_parse_from([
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
        let setup = prepare_client_access_config(&args).await.unwrap();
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
            let body_out = hr.read_to_end(1024).await.unwrap();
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
        let res = run_client_access_session(
            &endpoint,
            srv_addr,
            "localhost",
            0,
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
        let args = Args::try_parse_from([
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
        let setup = prepare_client_access_config(&args).await.unwrap();
        let _ = std::fs::remove_file(&cfg_path);
        assert_eq!(setup.account, "team-a");
        assert_eq!(setup.service_token, "toml-secret");
        assert!(setup.tunnel_id.is_some());
        let ing = setup.ingress.unwrap();
        assert_eq!(ing.load().rules[0].hostname, "toml.example.com");
        assert_eq!(ing.load().rules[0].service_url, "http://127.0.0.1:5555");
    }

    #[tokio::test]
    async fn build_origin_config_from_args_handles_multi_edge_overrides_and_fallbacks() {
        use clap::Parser;
        let cfg_path = std::env::temp_dir().join(format!(
            "opentun-origin-edges-{}.toml",
            uuid::Uuid::new_v4()
        ));
        // 1. Config with no edge_url/edge_urls defaults to 127.0.0.1:7844.
        std::fs::write(&cfg_path, "ha_connections = 2\n").unwrap();
        let args_default =
            Args::try_parse_from(["opentun-origin", "--config", cfg_path.to_str().unwrap()])
                .unwrap();
        let (cfg_def, watch_def) = build_origin_config_from_args(&args_default);
        assert!(watch_def.is_some());
        assert_eq!(cfg_def.effective_edge_urls(), vec!["127.0.0.1:7844"]);

        // 2. Explicit --edge flags override config file edge_urls.
        let args_override = Args::try_parse_from([
            "opentun-origin",
            "--config",
            cfg_path.to_str().unwrap(),
            "--edge",
            "127.0.0.1:9001",
            "--edge",
            "127.0.0.1:9002",
        ])
        .unwrap();
        let (cfg_ovr, _) = build_origin_config_from_args(&args_override);
        assert_eq!(
            cfg_ovr.effective_edge_urls(),
            vec!["127.0.0.1:9001", "127.0.0.1:9002"]
        );

        // 3. Invalid TOML falls back to CLI edges with hot-reload disabled.
        std::fs::write(&cfg_path, "not valid = [toml").unwrap();
        let (cfg_bad, watch_bad) = build_origin_config_from_args(&args_override);
        assert!(watch_bad.is_none());
        assert_eq!(
            cfg_bad.effective_edge_urls(),
            vec!["127.0.0.1:9001", "127.0.0.1:9002"]
        );
        let _ = std::fs::remove_file(&cfg_path);

        // 4. ClientQuicEndpoints & empty-target guard in run_client_access_ha.
        let client_cfg = build_quic_client_config(true, None, None, None).unwrap();
        let eps = ClientQuicEndpoints::new(client_cfg.clone(), &[]).unwrap();
        assert!(eps.endpoint_for("127.0.0.1:7844".parse().unwrap()).is_ok());
        assert!(eps.endpoint_for("[::1]:7844".parse().unwrap()).is_ok());

        let empty_setup = ClientAccessSetup {
            edge_urls: vec![],
            targets: vec![],
            dev_mode: true,
            ha_connections: 1,
            account: "dev".into(),
            service_token: String::new(),
            target: "127.0.0.1:8080".into(),
            tunnel_id: None,
            ingress: None,
            client_config: client_cfg,
        };
        let tok = opentun_core::CancellationToken::new();
        let err = run_client_access_ha(
            &empty_setup,
            [0u8; 16],
            None,
            &tok,
            std::time::Duration::from_millis(10),
            std::time::Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no resolved edge targets"));
    }
}
