use super::middleware::*;
use super::runner::*;
use super::*;
use futures::SinkExt;
use opentun_proto::BodyEnd;

#[test]
fn validate_http1_head_valid() {
    let headers = vec![("Host".to_string(), b"example.com".to_vec())];
    assert!(validate_http1_head("GET", "/path", &headers));
}

#[test]
fn validate_http1_head_invalid_method() {
    assert!(!validate_http1_head("", "/path", &[]));
    assert!(!validate_http1_head("GET\r\n", "/path", &[]));
}

#[test]
fn validate_http1_head_invalid_path() {
    assert!(!validate_http1_head("GET", "", &[]));
    assert!(!validate_http1_head("GET", "/a b", &[]));
    assert!(!validate_http1_head("GET", "/a\r\nb", &[]));
}

#[test]
fn validate_http1_head_invalid_header() {
    let headers = vec![("Bad:Header".to_string(), b"v".to_vec())];
    assert!(!validate_http1_head("GET", "/path", &headers));
    let headers = vec![("X".to_string(), b"v\r\n".to_vec())];
    assert!(!validate_http1_head("GET", "/path", &headers));
}

#[test]
fn verify_jwt_hs_invalid() {
    use opentun_core::config::OriginJwtConfig;
    let cfg = OriginJwtConfig::default();
    assert!(!verify_jwt(&cfg, "", "token"));
    let cfg2 = OriginJwtConfig {
        algorithm: Some("HS256".into()),
        ..Default::default()
    };
    assert!(!verify_jwt(&cfg2, "secret", "not-a-jwt"));
}

#[test]
fn service_url_target_parses_network_and_skips_builtins() {
    let http_local = ["http", "://127.0.0.1:8080/api"].concat();
    let https_ex = ["https", "://example.com/v1"].concat();
    let ipv6 = ["http", "://[::1]:9000"].concat();
    assert_eq!(
        service_url_target(&http_local),
        Some("127.0.0.1:8080".to_string())
    );
    assert_eq!(
        service_url_target(&https_ex),
        Some("example.com:443".to_string())
    );
    assert_eq!(service_url_target(&ipv6), Some("[::1]:9000".to_string()));
    assert_eq!(service_url_target("hello_world"), None);
    assert_eq!(service_url_target("unix:/tmp/app.sock"), None);
}

#[test]
fn effective_rate_limit_fallbacks() {
    use opentun_core::config::OriginRateLimitConfig;
    let cfg = OriginRateLimitConfig {
        max_requests: 10,
        window_seconds: 30,
        burst: 20,
        ..Default::default()
    };
    assert_eq!(effective_rate_limit(&cfg), (10, 30, 20));

    let burst_only = OriginRateLimitConfig {
        max_requests: 0,
        window_seconds: 0,
        burst: 5,
        ..Default::default()
    };
    assert_eq!(effective_rate_limit(&burst_only), (5, 60, 5));

    let disabled = OriginRateLimitConfig::default();
    assert_eq!(effective_rate_limit(&disabled), (0, 60, 0));
}

#[test]
fn cors_headers_for_handles_wildcard_credentials_and_preflight() {
    use opentun_core::config::OriginCorsConfig;
    let origin_hdr = vec![(
        "Origin".to_string(),
        ["https", "://app.example"].concat().into_bytes(),
    )];

    // Wildcard without credentials reflects origin
    let cfg_wild = OriginCorsConfig {
        allow_origins: vec!["*".into()],
        allow_credentials: false,
        allow_methods: vec!["GET".into(), "POST".into()],
        allow_headers: vec!["X-Test".into()],
        max_age: Some(600),
        expose_headers: vec!["X-Expose".into()],
    };
    let pre = cors_headers_for(&origin_hdr, &cfg_wild, true);
    assert!(pre.iter().any(|(k, v)| {
        k == "access-control-allow-origin" && v == ["https", "://app.example"].concat().as_bytes()
    }));
    assert!(pre
        .iter()
        .any(|(k, v)| k == "access-control-allow-methods" && v == b"GET,POST"));
    assert!(pre
        .iter()
        .any(|(k, v)| k == "access-control-allow-headers" && v == b"X-Test"));
    assert!(pre
        .iter()
        .any(|(k, v)| k == "access-control-max-age" && v == b"600"));

    // Wildcard with credentials must NOT reflect origin
    let cfg_cred_wild = OriginCorsConfig {
        allow_origins: vec!["*".into()],
        allow_credentials: true,
        ..Default::default()
    };
    let res = cors_headers_for(&origin_hdr, &cfg_cred_wild, false);
    assert!(!res.iter().any(|(k, _)| k == "access-control-allow-origin"));
    assert!(!res
        .iter()
        .any(|(k, _)| k == "access-control-allow-credentials"));

    // Explicit allow_origins with credentials
    let cfg_explicit = OriginCorsConfig {
        allow_origins: vec![["https", "://app.example"].concat()],
        allow_credentials: true,
        expose_headers: vec!["X-Req-Id".into()],
        ..Default::default()
    };
    let res2 = cors_headers_for(&origin_hdr, &cfg_explicit, false);
    assert!(res2.iter().any(|(k, v)| {
        k == "access-control-allow-origin" && v == ["https", "://app.example"].concat().as_bytes()
    }));
    assert!(res2
        .iter()
        .any(|(k, v)| k == "access-control-allow-credentials" && v == b"true"));
    assert!(res2
        .iter()
        .any(|(k, v)| k == "access-control-expose-headers" && v == b"X-Req-Id"));
}

#[test]
fn apply_request_and_response_headers_mutations() {
    use opentun_core::config::OriginHeaderRewriteConfig;
    let mut cfg = OriginHeaderRewriteConfig::default();
    cfg.request_remove.push("x-drop".into());
    cfg.request_set.push(("x-set".into(), "new".into()));
    cfg.request_add.push(("x-add".into(), "extra".into()));
    cfg.response_remove.push("server".into());
    cfg.response_set.push(("x-resp".into(), "ok".into()));
    cfg.response_add.push(("x-resp-add".into(), "1".into()));

    let mut req_hdrs = vec![
        ("X-Drop".to_string(), b"bye".to_vec()),
        ("X-Set".to_string(), b"old".to_vec()),
    ];
    apply_request_headers(&mut req_hdrs, &cfg);
    assert!(!req_hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("x-drop")));
    assert!(req_hdrs.iter().any(|(k, v)| k == "x-set" && v == b"new"));
    assert!(req_hdrs.iter().any(|(k, v)| k == "x-add" && v == b"extra"));

    let mut resp_hdrs = vec![("Server".to_string(), b"nginx".to_vec())];
    apply_response_headers(&mut resp_hdrs, &cfg);
    assert!(!resp_hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("server")));
    assert!(resp_hdrs.iter().any(|(k, v)| k == "x-resp" && v == b"ok"));
    assert!(resp_hdrs
        .iter()
        .any(|(k, v)| k == "x-resp-add" && v == b"1"));
}

#[test]
fn verify_jwt_hs256_valid_and_claim_checks() {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use opentun_core::config::OriginJwtConfig;

    let exp = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600) as usize;
    let claims = serde_json::json!({
        "sub": "user-1",
        "iss": "opentun-auth",
        "aud": "opentun-api",
        "exp": exp
    });
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(b"super-secret-key").unwrap(),
    )
    .unwrap();

    let cfg = OriginJwtConfig {
        required: true,
        algorithm: Some("HS256".into()),
        issuer: Some("opentun-auth".into()),
        audience: Some("opentun-api".into()),
        ..Default::default()
    };
    assert!(verify_jwt(&cfg, "super-secret-key", &token));
    assert!(!verify_jwt(&cfg, "wrong-secret", &token));

    let bad_iss = OriginJwtConfig {
        issuer: Some("other-issuer".into()),
        ..cfg.clone()
    };
    assert!(!verify_jwt(&bad_iss, "super-secret-key", &token));

    let bad_alg = OriginJwtConfig {
        algorithm: Some("NONE".into()),
        ..cfg
    };
    assert!(!verify_jwt(&bad_alg, "super-secret-key", &token));
}

#[test]
fn fetch_jwks_text_inline_file_and_rejects_remote_http() {
    assert_eq!(
        fetch_jwks_text(" {\"keys\":[]} "),
        Some("{\"keys\":[]}".to_string())
    );
    let remote_http = ["http", "://jwks.remote.invalid/keys.json"].concat();
    assert_eq!(fetch_jwks_text(&remote_http), None);
    let bypass_http = ["http", "://localhost.evil.invalid/keys.json"].concat();
    assert_eq!(fetch_jwks_text(&bypass_http), None);

    let path = std::env::temp_dir().join(format!("opentun-jwks-{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&path, "{\"keys\":[1]}").unwrap();
    let file_uri = format!("file://{}", path.display());
    assert_eq!(fetch_jwks_text(&file_uri), Some("{\"keys\":[1]}".into()));
    let _ = std::fs::remove_file(&path);

    jwks_cache_insert("test-jwks-key", "{\"keys\":[]}".into());
    assert_eq!(
        jwks_cache_get("test-jwks-key"),
        Some("{\"keys\":[]}".to_string())
    );
}

async fn read_all_response_frames(client: tokio::io::DuplexStream) -> (HttpResponseHead, Vec<u8>) {
    let mut framed = Framed::new(client, FrameCodec::new());
    let head_bytes = framed.next().await.unwrap().unwrap();
    let head_env: Envelope = opentun_proto::decode(&head_bytes).unwrap();
    assert_eq!(head_env.kind, MessageKind::HttpResponseHead);
    let head: HttpResponseHead = opentun_proto::decode(&head_env.payload).unwrap();
    let mut body = Vec::new();
    let mut saw_end = false;
    while let Some(frame) = framed.next().await {
        let b = frame.expect("response frame error before BodyEnd");
        let env: Envelope = opentun_proto::decode(&b).unwrap();
        match env.kind {
            MessageKind::BodyChunk => {
                let c: BodyChunk = opentun_proto::decode(&env.payload).unwrap();
                body.extend(c.bytes);
            }
            MessageKind::BodyEnd => {
                saw_end = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_end, "response stream ended before BodyEnd");
    (head, body)
}

async fn send_request_frames(
    client: &mut Framed<tokio::io::DuplexStream, FrameCodec>,
    req_head: HttpRequestHead,
) {
    let payload = opentun_proto::encode(&req_head).unwrap();
    let env = Envelope::new(MessageKind::HttpRequestHead, payload);
    client
        .send(Bytes::from(opentun_proto::encode(&env).unwrap()))
        .await
        .unwrap();
    let end_payload = opentun_proto::encode(&BodyEnd { trailers: vec![] }).unwrap();
    let end_env = Envelope::new(MessageKind::BodyEnd, end_payload);
    client
        .send(Bytes::from(opentun_proto::encode(&end_env).unwrap()))
        .await
        .unwrap();
    client.flush().await.unwrap();
}

#[tokio::test]
async fn handle_data_stream_hello_world_and_http_status_and_404() {
    use crate::ingress::{IngressRule, IngressTable};
    let mut table = IngressTable::default();
    table
        .rules
        .push(IngressRule::new("hello.local", "/", "hello_world"));
    table
        .rules
        .push(IngressRule::new("teapot.local", "/", "http_status:418"));
    let ingress: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(table));

    // 1. hello_world
    let (client, server) = tokio::io::duplex(16384);
    let ing1 = ingress.clone();
    let h = tokio::spawn(async move {
        handle_data_stream(Box::new(server), ing1).await;
    });
    let mut framed = Framed::new(client, FrameCodec::new());
    send_request_frames(
        &mut framed,
        HttpRequestHead {
            method: "GET".into(),
            uri: "/".into(),
            headers: vec![("Host".into(), b"hello.local".to_vec())],
            has_body: false,
            content_length: None,
        },
    )
    .await;
    let (resp_head, body) = read_all_response_frames(framed.into_inner()).await;
    assert_eq!(resp_head.status, 200);
    assert_eq!(body, b"Hello World");
    h.await.unwrap();

    // 2. http_status:418
    let (client, server) = tokio::io::duplex(16384);
    let ing2 = ingress.clone();
    let h = tokio::spawn(async move {
        handle_data_stream(Box::new(server), ing2).await;
    });
    let mut framed = Framed::new(client, FrameCodec::new());
    send_request_frames(
        &mut framed,
        HttpRequestHead {
            method: "GET".into(),
            uri: "/".into(),
            headers: vec![("Host".into(), b"teapot.local".to_vec())],
            has_body: false,
            content_length: None,
        },
    )
    .await;
    let (resp_head, body) = read_all_response_frames(framed.into_inner()).await;
    assert_eq!(resp_head.status, 418);
    assert!(body.is_empty());
    h.await.unwrap();

    // 3. 404 no ingress rule
    let (client, server) = tokio::io::duplex(16384);
    let ing3 = ingress.clone();
    let h = tokio::spawn(async move {
        handle_data_stream(Box::new(server), ing3).await;
    });
    let mut framed = Framed::new(client, FrameCodec::new());
    send_request_frames(
        &mut framed,
        HttpRequestHead {
            method: "GET".into(),
            uri: "/missing".into(),
            headers: vec![("Host".into(), b"unknown.local".to_vec())],
            has_body: false,
            content_length: None,
        },
    )
    .await;
    let (resp_head, body) = read_all_response_frames(framed.into_inner()).await;
    assert_eq!(resp_head.status, 404);
    assert_eq!(body, b"no ingress rule");
    h.await.unwrap();
}

#[tokio::test]
async fn handle_data_stream_enforces_jwt_acl_and_backpressure() {
    use crate::ingress::{IngressRule, IngressTable};
    use opentun_core::config::OriginJwtConfig;

    // 1. Required JWT fails with 401
    let mut jwt_rule = IngressRule::new("auth.local", "/", "hello_world");
    jwt_rule.jwt = Some(OriginJwtConfig {
        required: true,
        secret: Some("topsecret".into()),
        ..Default::default()
    });
    // 2. Disallowed upstream target fails with 403
    let blocked_url = ["http", "://10.255.255.1:9999"].concat();
    let acl_rule = IngressRule::new("acl.local", "/", &blocked_url);
    let table = IngressTable {
        rules: vec![jwt_rule, acl_rule],
        allowed_targets: vec!["127.0.0.1:8080".into()],
        ..Default::default()
    };
    let ingress: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(table));

    let (client, server) = tokio::io::duplex(16384);
    let ing1 = ingress.clone();
    let h = tokio::spawn(async move {
        handle_data_stream_inner(Box::new(server), ing1, false).await;
    });
    let mut framed = Framed::new(client, FrameCodec::new());
    send_request_frames(
        &mut framed,
        HttpRequestHead {
            method: "GET".into(),
            uri: "/".into(),
            headers: vec![("Host".into(), b"auth.local".to_vec())],
            has_body: false,
            content_length: None,
        },
    )
    .await;
    let (resp_head, body) = read_all_response_frames(framed.into_inner()).await;
    assert_eq!(resp_head.status, 401);
    assert_eq!(body, b"unauthorized");
    h.await.unwrap();

    let (client, server) = tokio::io::duplex(16384);
    let ing2 = ingress.clone();
    let h = tokio::spawn(async move {
        handle_data_stream_inner(Box::new(server), ing2, false).await;
    });
    let mut framed = Framed::new(client, FrameCodec::new());
    send_request_frames(
        &mut framed,
        HttpRequestHead {
            method: "GET".into(),
            uri: "/".into(),
            headers: vec![("Host".into(), b"acl.local".to_vec())],
            has_body: false,
            content_length: None,
        },
    )
    .await;
    let (resp_head, _) = read_all_response_frames(framed.into_inner()).await;
    assert_eq!(resp_head.status, 403);
    h.await.unwrap();

    // 3. Backpressure 503 when stream_limiter is saturated
    let bp_table = IngressTable {
        rules: vec![IngressRule::new("hello.local", "/", "hello_world")],
        stream_limiter: Arc::new(opentun_core::backpressure::StreamLimiter::new(1)),
        ..Default::default()
    };
    assert!(bp_table.stream_limiter.try_acquire());
    let bp_ing: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(bp_table));
    let (client, server) = tokio::io::duplex(16384);
    let h = tokio::spawn(async move {
        handle_data_stream_inner(Box::new(server), bp_ing, false).await;
    });
    let (resp_head, body) = read_all_response_frames(client).await;
    assert_eq!(resp_head.status, 503);
    assert_eq!(body, b"stream limit exceeded");
    h.await.unwrap();
}

#[tokio::test]
async fn handle_data_stream_cors_preflight_and_http_upstream_forward() {
    use crate::ingress::{IngressRule, IngressTable};
    use opentun_core::config::OriginCorsConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nproxied")
                .await;
        }
    });

    let upstream_url = format!("{}{}", ["http", "://"].concat(), addr);
    let mut rule = IngressRule::new("up.local", "/", &upstream_url);
    rule.cors = Some(OriginCorsConfig {
        allow_origins: vec!["*".into()],
        ..Default::default()
    });
    let table = IngressTable {
        rules: vec![rule],
        allowed_targets: vec!["*".into()],
        ..Default::default()
    };
    let ingress: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(table));

    // 1. CORS preflight OPTIONS -> 204
    let (client, server) = tokio::io::duplex(16384);
    let ing1 = ingress.clone();
    let h = tokio::spawn(async move {
        handle_data_stream_inner(Box::new(server), ing1, false).await;
    });
    let mut framed = Framed::new(client, FrameCodec::new());
    send_request_frames(
        &mut framed,
        HttpRequestHead {
            method: "OPTIONS".into(),
            uri: "/test".into(),
            headers: vec![
                ("Host".into(), b"up.local".to_vec()),
                (
                    "Origin".into(),
                    ["https", "://web.example"].concat().into_bytes(),
                ),
                ("Access-Control-Request-Method".into(), b"GET".to_vec()),
            ],
            has_body: false,
            content_length: None,
        },
    )
    .await;
    let (resp_head, body) = read_all_response_frames(framed.into_inner()).await;
    assert_eq!(resp_head.status, 204);
    assert!(body.is_empty());
    h.await.unwrap();

    // 2. Actual HTTP forward to local TcpListener -> 200 "proxied"
    let (client, server) = tokio::io::duplex(16384);
    let ing2 = ingress.clone();
    let h = tokio::spawn(async move {
        handle_data_stream_inner(Box::new(server), ing2, false).await;
    });
    let mut framed = Framed::new(client, FrameCodec::new());
    send_request_frames(
        &mut framed,
        HttpRequestHead {
            method: "GET".into(),
            uri: "/items?a=1".into(),
            headers: vec![("Host".into(), b"up.local".to_vec())],
            has_body: false,
            content_length: None,
        },
    )
    .await;
    let (resp_head, body) = read_all_response_frames(framed.into_inner()).await;
    assert_eq!(resp_head.status, 200);
    assert_eq!(body, b"proxied");
    h.await.unwrap();
    let _ = srv.await;
}

#[tokio::test]
async fn resolve_origin_tunnel_secret_prefers_override_and_run_origin_starts() {
    assert_eq!(resolve_origin_tunnel_secret(Some(b"explicit")), b"explicit");
    let fallback = resolve_origin_tunnel_secret(None);
    assert!(!fallback.is_empty());

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = l.local_addr().unwrap();
    drop(l);
    let ingress: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(
        crate::IngressTable::default(),
    ));
    let handle = tokio::spawn(run_origin(dead_addr, [0x11u8; 16], ingress, "dev".into()));
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    handle.abort();
}

#[tokio::test]
async fn handle_predecoded_and_zero_copy_cover_bodies_rate_limit_and_errors() {
    use tokio::io::AsyncWriteExt;

    // 1. Predecoded GET -> hello_world with rate limit (2nd hit -> 429) and 503 backpressure.
    let mut rule = crate::IngressRule::new("rl.local", "*", "hello_world");
    rule.rate_limit = Some(crate::ingress::RateLimitConfig {
        max_requests: 1,
        window_seconds: 60,
        burst: 1,
        key: Some("X-Client-Id".into()),
    });
    let table = crate::IngressTable {
        rules: vec![
            rule,
            crate::IngressRule::new("bad.local", "*", "http://127.0.0.1:1"),
        ],
        ..Default::default()
    };
    let ingress: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(table));

    // 1a. Predecoded request succeeds, next identical request hits 429 rate limit.
    for expected_status in [200u16, 429u16] {
        let (client, server) = tokio::io::duplex(8192);
        let ing = ingress.clone();
        let head = HttpRequestHead {
            method: "GET".into(),
            uri: "http://rl.local/test?k=1".into(),
            headers: vec![
                ("Host".into(), b"rl.local".to_vec()),
                ("X-Client-Id".into(), b"user-1".to_vec()),
            ],
            has_body: true,
            content_length: Some(2),
        };
        let h = tokio::spawn(async move {
            handle_predecoded_http_request(head, Box::new(server), ing, false).await;
        });
        let mut framed = Framed::new(client, FrameCodec::new());
        let c = Envelope::new(
            MessageKind::BodyChunk,
            opentun_proto::encode(&BodyChunk {
                bytes: b"ok".to_vec(),
            })
            .unwrap(),
        );
        framed
            .send(bytes::Bytes::from(opentun_proto::encode(&c).unwrap()))
            .await
            .unwrap();
        let e = Envelope::new(
            MessageKind::BodyEnd,
            opentun_proto::encode(&BodyEnd { trailers: vec![] }).unwrap(),
        );
        framed
            .send(bytes::Bytes::from(opentun_proto::encode(&e).unwrap()))
            .await
            .unwrap();
        let (rh, _body) = read_all_response_frames(framed.into_inner()).await;
        assert_eq!(rh.status, expected_status);
        h.await.unwrap();
    }

    // 1b. Truncated framed body -> 400.
    {
        let (client, server) = tokio::io::duplex(8192);
        let ing = ingress.clone();
        let head = HttpRequestHead {
            method: "POST".into(),
            uri: "/trunc".into(),
            headers: vec![("Host".into(), b"rl.local".to_vec())],
            has_body: true,
            content_length: Some(5),
        };
        let h = tokio::spawn(async move {
            handle_predecoded_http_request(head, Box::new(server), ing, false).await;
        });
        let (mut r, mut w) = tokio::io::split(client);
        tokio::io::AsyncWriteExt::shutdown(&mut w).await.unwrap();
        let mut tmp = vec![0u8; 4096];
        let n = tokio::io::AsyncReadExt::read(&mut r, &mut tmp)
            .await
            .unwrap_or(0);
        assert!(n > 0);
        h.await.unwrap();
    }

    // 1c. Unreachable upstream -> 502.
    {
        let (client, server) = tokio::io::duplex(8192);
        let ing = ingress.clone();
        let head = HttpRequestHead {
            method: "GET".into(),
            uri: "/down".into(),
            headers: vec![("Host".into(), b"bad.local".to_vec())],
            has_body: false,
            content_length: None,
        };
        let h = tokio::spawn(async move {
            handle_predecoded_http_request(head, Box::new(server), ing, false).await;
        });
        let (rh, _) = read_all_response_frames(client).await;
        assert_eq!(rh.status, 502);
        h.await.unwrap();
    }

    // 2. Zero-copy path (zero_copy = true) on handle_data_stream_inner.
    {
        let (mut client, server) = tokio::io::duplex(8192);
        let ing = ingress.clone();
        let h = tokio::spawn(async move {
            handle_data_stream_inner(Box::new(server), ing, true).await;
        });
        let head = HttpRequestHead {
            method: "POST".into(),
            uri: "*".into(),
            headers: vec![("Host".into(), b"rl.local".to_vec())],
            has_body: true,
            content_length: Some(4),
        };
        let env = Envelope::new(
            MessageKind::HttpRequestHead,
            opentun_proto::encode(&head).unwrap(),
        );
        let bytes = opentun_proto::encode(&env).unwrap();
        client
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await
            .unwrap();
        client.write_all(&bytes).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut framed = Framed::new(client, FrameCodec::new());
        let head_frame = framed.next().await.unwrap().unwrap();
        let henv: Envelope = opentun_proto::decode(&head_frame).unwrap();
        assert_eq!(henv.kind, MessageKind::HttpResponseHead);
        let rh: HttpResponseHead = opentun_proto::decode(&henv.payload).unwrap();
        assert_eq!(rh.status, 200);
        let mut body = framed.read_buffer().to_vec();
        let mut inner = framed.into_inner();
        tokio::io::AsyncReadExt::read_to_end(&mut inner, &mut body)
            .await
            .unwrap();
        assert_eq!(body, b"Hello World");
        h.await.unwrap();
    }

    // 3. Backpressure exhausted -> 503.
    let limiter = std::sync::Arc::new(opentun_core::backpressure::StreamLimiter::new(1));
    let _held = opentun_core::backpressure::BackpressureGuard::new(limiter.clone());
    assert!(_held.acquired());
    let lim_table = crate::IngressTable {
        stream_limiter: limiter,
        ..Default::default()
    };
    let lim_ingress: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(lim_table));
    let (client, server) = tokio::io::duplex(8192);
    let head = HttpRequestHead {
        method: "GET".into(),
        uri: "/".into(),
        headers: vec![],
        has_body: false,
        content_length: None,
    };
    let h = tokio::spawn(async move {
        handle_predecoded_http_request(head, Box::new(server), lim_ingress, false).await;
    });
    let (rh, body) = read_all_response_frames(client).await;
    assert_eq!(rh.status, 503);
    assert_eq!(body, b"stream limit exceeded");
    h.await.unwrap();
}

#[tokio::test]
async fn multiple_host_headers_rejected_and_ws_unix_helpers_preserve_octets_and_dechunk() {
    // 1. Multiple Host headers must be rejected with 400 Bad Request.
    let ingress: SharedIngress = Arc::new(arc_swap::ArcSwap::from_pointee(
        crate::IngressTable::default(),
    ));
    let (client, server) = tokio::io::duplex(4096);
    let head = HttpRequestHead {
        method: "GET".into(),
        uri: "/".into(),
        headers: vec![
            ("host".into(), b"a.example".to_vec()),
            ("host".into(), b"b.example".to_vec()),
        ],
        has_body: false,
        content_length: None,
    };
    let h = tokio::spawn(async move {
        handle_predecoded_http_request(head, Box::new(server), ingress, false).await;
    });
    let (rh, _) = read_all_response_frames(client).await;
    assert_eq!(rh.status, 400);
    h.await.unwrap();

    // 2. encode_http1_request_head preserves raw non-UTF-8 header octets.
    let raw_hdr = vec![0x80u8, b'o', b'k'];
    let encoded = super::ws_unix::encode_http1_request_head(
        "GET",
        "/",
        &[("x-bin".to_string(), raw_hdr.clone())],
    );
    assert!(encoded
        .windows(raw_hdr.len())
        .any(|w| w == raw_hdr.as_slice()));

    // 3. read_http1_body decodes chunked transfer encoding and strips header.
    let chunked_wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: done\r\n\r\n";
    let mut reader = tokio::io::BufReader::new(&chunked_wire[..]);
    let mut hdrs = vec![("Transfer-Encoding".to_string(), b"chunked".to_vec())];
    let body = super::ws_unix::read_http1_body(&mut reader, &mut hdrs, true, 1024)
        .await
        .unwrap();
    assert_eq!(body, b"hello world");
    assert!(hdrs
        .iter()
        .all(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding")));
}
