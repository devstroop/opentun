use super::oidc::*;
use super::public_ports::*;
use super::*;

#[test]
fn percent_encode_basic() {
    assert_eq!(percent_encode("a/b c"), "a/b%20c");
}

#[test]
fn safe_redirect_valid() {
    assert_eq!(safe_redirect("/foo?x=1"), "/foo?x=1");
    assert_eq!(safe_redirect("http://evil"), "/");
    assert_eq!(safe_redirect("//evil"), "/");
    assert_eq!(safe_redirect("/\\evil"), "/");
}

#[test]
fn url_decode_basic() {
    assert_eq!(url_decode("a+b%20c"), "a b c");
    assert_eq!(url_decode("100%"), "100%");
}

#[test]
fn base64_url_encode_roundtrip_len() {
    let s = base64_url_encode(b"abc");
    assert_eq!(s, "YWJj");
    let h = base64_url_sha256("abc");
    assert!(!h.is_empty());
}

#[test]
fn ephemeral_preview_host_normalizes_port_and_avoids_false_positives() {
    assert!(is_ephemeral_preview_host("demo.tryopentun.dev"));
    assert!(is_ephemeral_preview_host("demo.tryopentun.dev:8443"));
    assert!(is_ephemeral_preview_host("DEMO.QUICK.OPENTUN.DEV:443."));
    assert!(is_ephemeral_preview_host("foo.preview.opentun.dev:8080"));
    assert!(is_ephemeral_preview_host(
        "0123456789abcdef0123456789abcdef.opentun.dev:8443"
    ));
    assert!(is_ephemeral_preview_host(
        "0123456789abcdef0123456789abcdef.preview.acme.internal:8443"
    ));

    // 32-hex first labels on non-preview domains must not trigger preview warning
    assert!(!is_ephemeral_preview_host(
        "0123456789abcdef0123456789abcdef.example.com"
    ));
    assert!(!is_ephemeral_preview_host(
        "0123456789abcdef0123456789abcdef.api.acme.com:8443"
    ));
    assert!(!is_ephemeral_preview_host("app.example.com:8443"));
}

#[test]
fn preview_ack_and_app_launcher_filter_authorized_apps() {
    let mut headers = HeaderMap::new();
    assert!(!has_preview_ack(&headers, "foo=bar"));
    assert!(has_preview_ack(&headers, "foo=bar&opentun_preview_ack=1"));
    headers.insert(
        hyper::header::COOKIE,
        hyper::header::HeaderValue::from_static("a=1; opentun_preview_ack=1"),
    );
    assert!(has_preview_ack(&headers, ""));

    let state = EdgeState::new();
    state.claim_hostname("acme", "allowed.acme.internal", [1u8; 16]);
    state.claim_hostname("acme", "denied.acme.internal", [2u8; 16]);
    {
        let mut rules = state.rbac_rules.lock().unwrap();
        rules.push(opentun_control::policy::RbacRule {
            host: Some("allowed.acme.internal".into()),
            path: Some("/".into()),
            emails: vec!["alice@acme.com".into()],
            ..Default::default()
        });
        rules.push(opentun_control::policy::RbacRule {
            host: Some("denied.acme.internal".into()),
            path: Some("/".into()),
            emails: vec!["bob@acme.com".into()],
            ..Default::default()
        });
    }
    let mut claims = opentun_core::jwt::JwtClaims {
        sub: Some("sub-alice".into()),
        ..Default::default()
    };
    claims
        .extra
        .insert("email".into(), serde_json::json!("alice@acme.com"));
    let resp = handle_app_launcher(&state, Some(&claims));
    assert_eq!(resp.status(), hyper::StatusCode::OK);
    let anon_resp = handle_app_launcher(&state, None);
    assert_eq!(anon_resp.status(), hyper::StatusCode::OK);

    // Poisoning rbac_rules must fail closed rather than allowing access.
    let state_clone = std::sync::Arc::new(state);
    let poison_target = state_clone.clone();
    let _ = std::thread::spawn(move || {
        let _guard = poison_target.rbac_rules.lock().unwrap();
        panic!("intentional poison test");
    })
    .join();
    assert_eq!(
        read_rbac_rules(&state_clone).unwrap_err(),
        "rbac rules lock poisoned"
    );
}

#[test]
fn always_use_https_redirects_to_configured_https_port() {
    assert_eq!(
        https_redirect_authority("app.example", 8443),
        "app.example:8443"
    );
    assert_eq!(https_redirect_authority("app.example", 443), "app.example");
    assert_eq!(https_redirect_authority("app.example", 0), "app.example");
    assert_eq!(https_redirect_authority("[::1]", 8443), "[::1]:8443");
}

#[tokio::test]
async fn always_use_https_http_request_redirects_with_query() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let state = Arc::new(EdgeState::new());
    state
        .always_use_https
        .store(true, std::sync::atomic::Ordering::SeqCst);
    state
        .eyeball_https_port
        .store(8443, std::sync::atomic::Ordering::SeqCst);
    let (mut client, server) = tokio::io::duplex(4096);
    let srv = tokio::spawn(serve_eyeball_stream(server, state, "http"));
    client
        .write_all(
            b"GET /hello?k=v HTTP/1.1\r\nHost: app.example:8080\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 301"));
    assert!(resp.contains("https://app.example:8443/hello?k=v"));
    let _ = srv.await;
}

#[tokio::test]
async fn dynamic_public_port_binds_and_serves_raw_tcp_and_releases_on_close() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let cfg = opentun_core::config::EdgeConfig {
        public_port_range: Some("22100-22110".to_string()),
        ..Default::default()
    };
    let state = Arc::new(EdgeState::from_config(&cfg));
    state.set_public_port_bind_ip(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));

    // Bind an ephemeral listener with a custom mock transport that speaks TcpOpen/TcpAck + echoes bytes.
    struct EchoTransport;
    impl opentun_core::transport::TunnelTransport for EchoTransport {
        fn open_bi<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            (
                                Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                                (),
                            ),
                            opentun_core::transport::TransportError,
                        >,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async {
                let (client_side, server_side) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let boxed: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin> =
                        Box::new(server_side);
                    let mut framed = Framed::new(boxed, FrameCodec::new());
                    if let Some(Ok(bytes)) = framed.next().await {
                        if let Ok(env) = opentun_proto::decode::<Envelope>(&bytes) {
                            if env.kind == MessageKind::TcpOpen {
                                let ack = opentun_proto::TcpAck {
                                    ok: true,
                                    error: None,
                                };
                                let _ = send_proto(&mut framed, MessageKind::TcpAck, &ack).await;
                                let _ = framed.flush().await;
                                let mut inner = framed.into_inner();
                                let mut buf = [0u8; 64];
                                if let Ok(n) = inner.read(&mut buf).await {
                                    let _ = inner.write_all(&buf[..n]).await;
                                }
                            }
                        }
                    }
                });
                Ok((
                    Box::new(client_side)
                        as Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                    (),
                ))
            })
        }
        fn accept_bi<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            (
                                Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                                (),
                            ),
                            opentun_core::transport::TransportError,
                        >,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
        }
        fn send_datagram<'life0, 'async_trait>(
            &'life0 self,
            _data: bytes::Bytes,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<(), opentun_core::transport::TransportError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
        }
        fn recv_datagram<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bytes::Bytes, opentun_core::transport::TransportError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
        }
        fn close<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _reason: &'life1 str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async {})
        }
    }

    let tid = [0x42u8; 16];
    state.connections.insert(tid, Arc::new(EchoTransport));
    let port = allocate_and_bind_public_port(&state, tid, "dev", 1).expect("port bound");
    assert!((22100..=22110).contains(&port));
    assert!(state.public_port_listeners.contains_key(&port));

    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect dynamic public port");
    client.write_all(b"ping-tcp").await.unwrap();
    let mut echo = [0u8; 8];
    client.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping-tcp");

    // Second connection on the same dynamic public port using plain HTTP
    // exercises the HTTP eyeball dispatch branch (`serve_eyeball_stream_for_tunnel`).
    let mut http_client = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect dynamic public port for http");
    http_client
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp_buf = vec![0u8; 64];
    let n = tokio::io::AsyncReadExt::read(&mut http_client, &mut resp_buf)
        .await
        .unwrap();
    let resp_head = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(resp_head.starts_with("HTTP/1."));

    assert!(state.release_tunnel_conn_if_unreferenced(tid, 1));
    tokio::task::yield_now().await;
    assert!(!state.public_port_listeners.contains_key(&port));
}

#[tokio::test]
async fn classify_public_port_handles_fragmented_http_and_rejects_binary_fast() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // 1. Fragmented HTTP method ("G" then "ET / HTTP/1.1\r\n")
    let (c1, s1) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
    let mut c1 = c1.unwrap();
    let (s1, _) = s1.unwrap();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        c1.write_all(b"G").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        c1.write_all(b"ET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
    });
    assert!(classify_public_port_stream_is_http(&s1).await);

    // 2. Non-HTTP binary/SSH banner fails fast without waiting full timeout
    let (c2, s2) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
    let mut c2 = c2.unwrap();
    let (s2, _) = s2.unwrap();
    {
        use tokio::io::AsyncWriteExt;
        c2.write_all(b"SSH-2.0-OpenSSH\r\n").await.unwrap();
    }
    let start = std::time::Instant::now();
    assert!(!classify_public_port_stream_is_http(&s2).await);
    assert!(start.elapsed() < std::time::Duration::from_millis(100));
}

#[tokio::test]
async fn eyeball_http2_authority_without_host_header_is_accepted() {
    use http_body_util::Empty;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let state = Arc::new(EdgeState::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_state = state.clone();
    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = TokioIo::new(stream);
        let svc = hyper::service::service_fn(move |req| {
            let st = srv_state.clone();
            async move { handle_request_inner(st, req, "https", None).await }
        });
        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    });

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri("https://h2-only.example/cdn-cgi/trace")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), hyper::StatusCode::OK);
    srv.abort();
}
