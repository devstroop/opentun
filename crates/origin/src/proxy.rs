use crate::ingress::SharedIngress;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use opentun_core::transport::TunnelTransport;
use opentun_proto::framing::FrameCodec;
use opentun_proto::{
    self, BodyChunk, BodyEnd, Envelope, HttpRequestHead, HttpResponseHead, MessageKind,
};
use std::sync::Arc;
use std::sync::OnceLock;
use tokio_util::codec::Framed;

tokio::task_local! {
    static ZERO_COPY: bool;
}

/// Extract a `host:port` target string from an origin service URL, if it
/// refers to a network endpoint. Returns `None` for built-in/unix targets.
fn service_url_target(service_url: &str) -> Option<String> {
    let url = url::Url::parse(service_url).ok()?;
    let host = match url.host()? {
        url::Host::Domain(s) => s.to_string(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => format!("[{}]", ip),
    };
    let port = url.port_or_known_default()?;
    Some(format!("{}:{}", host, port))
}

pub async fn handle_data_stream(
    stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
    ingress: SharedIngress,
) {
    let start = std::time::Instant::now();
    let _guard = opentun_core::metrics::data_streams_active_guard();
    handle_data_stream_inner(stream, ingress, false).await;
    opentun_core::metrics::stream_duration_seconds(start.elapsed().as_secs_f64());
}

pub async fn handle_data_stream_inner(
    stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
    ingress: SharedIngress,
    zero_copy: bool,
) {
    ZERO_COPY
        .scope(zero_copy, async move {
            // Read request head/body. For zero-copy, the body arrives as raw bytes
            // after the single header frame instead of framed BodyChunks.
            let (head, req_body, mut framed) = if zero_copy {
                use tokio::io::AsyncReadExt;
                // Backpressure guard, mirroring the framed branch: zero-copy
                // streams must be subject to the same concurrency/backpressure
                // limits.
                let _bp_guard = opentun_core::backpressure::BackpressureGuard::new(
                    ingress.load().stream_limiter.clone(),
                );
                if !_bp_guard.acquired() {
                    let mut framed = Framed::new(stream, FrameCodec::new());
                    let resp_head = HttpResponseHead {
                        status: 503,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_ok() {
                        let _ = send_chunk(
                            &mut framed,
                            BodyChunk {
                                bytes: b"stream limit exceeded".to_vec(),
                            },
                        )
                        .await;
                        let _ = send_end(&mut framed).await;
                    }
                    return;
                }
                // read header frame manually
                let mut stream = stream;
                let mut len_buf = [0u8; 4];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if len > opentun_proto::MAX_FRAME_SIZE {
                    return;
                }
                let mut fbuf = vec![0u8; len];
                if stream.read_exact(&mut fbuf).await.is_err() {
                    return;
                }
                let env: Envelope = match opentun_proto::decode(&fbuf) {
                    Ok(e) => e,
                    Err(_) => return,
                };
                if env.kind != MessageKind::HttpRequestHead {
                    return;
                }
                let head: HttpRequestHead = match opentun_proto::decode(&env.payload) {
                    Ok(h) => h,
                    Err(_) => return,
                };
                let is_upgrade = head.headers.iter().any(|(k, v)| {
                    (k.eq_ignore_ascii_case("connection")
                        && String::from_utf8_lossy(v)
                            .to_ascii_lowercase()
                            .contains("upgrade"))
                        || k.eq_ignore_ascii_case("upgrade")
                });
                // read raw body until EOF (only non-upgrade; upgrades keep stream open)
                const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
                let mut req_body = Vec::new();
                if !is_upgrade {
                    let mut tmp = vec![0u8; 8192];
                    let mut too_large = false;
                    loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if req_body.len() + n > MAX_BODY_BYTES {
                                    too_large = true;
                                    break;
                                }
                                req_body.extend_from_slice(&tmp[..n]);
                            }
                            Err(_) => break,
                        }
                    }
                    if too_large {
                        // Send 413 and return without forwarding.
                        let mut framed = Framed::new(stream, FrameCodec::new());
                        let resp_head = HttpResponseHead {
                            status: 413,
                            headers: vec![],
                            has_body: true,
                        };
                        if send_head(&mut framed, resp_head).await.is_ok() {
                            let _ = send_chunk(
                                &mut framed,
                                BodyChunk {
                                    bytes: b"request body too large".to_vec(),
                                },
                            )
                            .await;
                            let _ = send_end(&mut framed).await;
                        }
                        return;
                    }
                }
                let framed = Framed::new(stream, FrameCodec::new());
                (head, req_body, framed)
            } else {
                let mut framed = Framed::new(stream, FrameCodec::new());
                let _bp_guard = opentun_core::backpressure::BackpressureGuard::new(
                    ingress.load().stream_limiter.clone(),
                );
                if !_bp_guard.acquired() {
                    // handle 503 below? For simplicity send and return
                    let resp_head = HttpResponseHead {
                        status: 503,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_ok() {
                        let _ = send_chunk(
                            &mut framed,
                            BodyChunk {
                                bytes: b"stream limit exceeded".to_vec(),
                            },
                        )
                        .await;
                        let _ = send_end(&mut framed).await;
                    }
                    return;
                }
                // read request head
                let head: HttpRequestHead = match framed.next().await {
                    Some(Ok(b)) => {
                        let env: Envelope = match opentun_proto::decode(&b) {
                            Ok(e) => e,
                            Err(_) => {
                                send_simple_error(&mut framed, 400, b"bad request").await;
                                return;
                            }
                        };
                        if env.kind != MessageKind::HttpRequestHead {
                            send_simple_error(&mut framed, 400, b"bad request").await;
                            return;
                        }
                        match opentun_proto::decode(&env.payload) {
                            Ok(h) => h,
                            Err(_) => {
                                send_simple_error(&mut framed, 400, b"bad request").await;
                                return;
                            }
                        }
                    }
                    _ => return,
                };
                // collect request body until BodyEnd
                const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
                let mut req_body: Vec<u8> = Vec::new();
                let mut body_too_large = false;
                if head.has_body {
                    let mut body_timed_out = false;
                    let mut body_complete = false;
                    let mut body_failed = false;
                    loop {
                        let frame = match tokio::time::timeout(
                            std::time::Duration::from_secs(30),
                            framed.next(),
                        )
                        .await
                        {
                            Ok(v) => v,
                            Err(_) => {
                                body_timed_out = true;
                                break;
                            }
                        };
                        match frame {
                            Some(Ok(b)) => {
                                let env: Envelope = match opentun_proto::decode(&b) {
                                    Ok(e) => e,
                                    Err(_) => {
                                        body_failed = true;
                                        break;
                                    }
                                };
                                match env.kind {
                                    MessageKind::BodyChunk => {
                                        let c: BodyChunk = match opentun_proto::decode(&env.payload)
                                        {
                                            Ok(x) => x,
                                            Err(_) => {
                                                body_failed = true;
                                                break;
                                            }
                                        };
                                        if req_body.len() + c.bytes.len() > MAX_BODY_BYTES {
                                            body_too_large = true;
                                            body_failed = true;
                                            break;
                                        }
                                        req_body.extend(c.bytes);
                                    }
                                    MessageKind::BodyEnd => {
                                        body_complete = true;
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            Some(Err(_)) | None => {
                                body_failed = true;
                                break;
                            }
                        }
                    }
                    if body_timed_out {
                        send_simple_error(&mut framed, 408, b"request body timeout").await;
                        return;
                    }
                    if body_too_large {
                        send_simple_error(&mut framed, 413, b"request body too large").await;
                        return;
                    }
                    if body_failed || !body_complete {
                        send_simple_error(&mut framed, 400, b"truncated request body").await;
                        return;
                    }
                } else {
                    let drained = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        loop {
                            match framed.next().await {
                                Some(Ok(b)) => {
                                    if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                                        if env.kind == MessageKind::BodyEnd {
                                            break;
                                        }
                                    }
                                }
                                _ => break,
                            }
                        }
                    })
                    .await;
                    if drained.is_err() {
                        tracing::warn!("timed out waiting for trailing BodyEnd");
                    }
                }
                (head, req_body, framed)
            };

            // determine host
            let mut host = String::new();
            for (k, v) in &head.headers {
                if k.eq_ignore_ascii_case("host") && host.is_empty() {
                    host = String::from_utf8_lossy(v).to_string();
                }
            }
            // Keep the raw Host value; ingress matching strips any port.

            // Extract path + query from the (possibly absolute) request URI and recombine,
            // so upstream URLs are never built from a scheme/host or malformed input.
            let full_path = if head.uri == "*" {
                "*".to_string()
            } else if let Ok(u) = head.uri.parse::<hyper::Uri>() {
                let p = u.path();
                let path = if p.is_empty() { "/" } else { p };
                match u.query() {
                    Some(q) if !q.is_empty() => format!("{}?{}", path, q),
                    _ => path.to_string(),
                }
            } else if head.uri.starts_with('/') {
                head.uri.clone()
            } else {
                "/".to_string()
            };
            let full_path = if full_path.starts_with('/') {
                full_path
            } else {
                format!("/{}", full_path)
            };

            let table = ingress.load();
            // table.allowed_targets already includes env overrides via
            // effective_allowed_targets_with_env() at construction time.
            let allowed_targets = table.allowed_targets.clone();
            let rule =
                match table.match_rule_with_method(&host, &full_path, Some(head.method.as_str())) {
                    Some(r) => r,
                    None => {
                        // send 404
                        let resp_head = HttpResponseHead {
                            status: 404,
                            headers: vec![],
                            has_body: true,
                        };
                        if send_head(&mut framed, resp_head).await.is_err() {
                            return;
                        }
                        let chunk = BodyChunk {
                            bytes: b"no ingress rule".to_vec(),
                        };
                        if send_chunk(&mut framed, chunk).await.is_err() {
                            return;
                        }
                        let _ = send_end(&mut framed).await;
                        return;
                    }
                };

            // ---- L7 middleware pipeline ----
            // Collect effective configs from direct fields and middleware chain.
            let mut rate_limits = Vec::new();
            if let Some(c) = &rule.rate_limit {
                rate_limits.push(c.clone());
            }
            if let Some(c) = &rule.rate_limiting {
                rate_limits.push(c.clone());
            }
            if let Some(c) = &rule.rate_limiter {
                rate_limits.push(c.clone());
            }
            if let Some(c) = &rule.ratelimit {
                rate_limits.push(c.clone());
            }
            let mut headers_cfgs = Vec::new();
            if let Some(c) = &rule.headers {
                headers_cfgs.push(c.clone());
            }
            if let Some(c) = &rule.header_rewrite {
                headers_cfgs.push(c.clone());
            }
            if let Some(c) = &rule.headers_rewrite {
                headers_cfgs.push(c.clone());
            }
            if let Some(c) = &rule.header_manipulation {
                headers_cfgs.push(c.clone());
            }
            let mut cors_cfgs = Vec::new();
            if let Some(c) = &rule.cors {
                cors_cfgs.push(c.clone());
            }
            if let Some(c) = &rule.cors_policy {
                cors_cfgs.push(c.clone());
            }
            if let Some(c) = &rule.cors_config {
                cors_cfgs.push(c.clone());
            }
            let mut jwt_cfgs = Vec::new();
            if let Some(c) = &rule.jwt {
                jwt_cfgs.push(c.clone());
            }
            if let Some(c) = &rule.jwt_verification {
                jwt_cfgs.push(c.clone());
            }
            if let Some(c) = &rule.jwt_auth {
                jwt_cfgs.push(c.clone());
            }
            if let Some(c) = &rule.jwt_config {
                jwt_cfgs.push(c.clone());
            }
            for mw in &rule.middleware {
                match mw {
                    opentun_core::config::OriginMiddleware::RateLimit(c)
                    | opentun_core::config::OriginMiddleware::RateLimiting(c) => {
                        rate_limits.push(c.clone())
                    }
                    opentun_core::config::OriginMiddleware::Headers(c)
                    | opentun_core::config::OriginMiddleware::HeaderRewrite(c) => {
                        headers_cfgs.push(c.clone())
                    }
                    opentun_core::config::OriginMiddleware::Cors(c) => cors_cfgs.push(c.clone()),
                    opentun_core::config::OriginMiddleware::Jwt(c)
                    | opentun_core::config::OriginMiddleware::JwtVerification(c) => {
                        jwt_cfgs.push(c.clone())
                    }
                    opentun_core::config::OriginMiddleware::None => {}
                }
            }
            for v in [
                &rule.middlewares,
                &rule.middleware_chain,
                &rule.middleware_pipeline,
                &rule.chain,
            ] {
                for mw in v {
                    match mw {
                        opentun_core::config::OriginMiddleware::RateLimit(c)
                        | opentun_core::config::OriginMiddleware::RateLimiting(c) => {
                            rate_limits.push(c.clone())
                        }
                        opentun_core::config::OriginMiddleware::Headers(c)
                        | opentun_core::config::OriginMiddleware::HeaderRewrite(c) => {
                            headers_cfgs.push(c.clone())
                        }
                        opentun_core::config::OriginMiddleware::Cors(c) => {
                            cors_cfgs.push(c.clone())
                        }
                        opentun_core::config::OriginMiddleware::Jwt(c)
                        | opentun_core::config::OriginMiddleware::JwtVerification(c) => {
                            jwt_cfgs.push(c.clone())
                        }
                        opentun_core::config::OriginMiddleware::None => {}
                    }
                }
            }

            // JWT verification: every configured (required) policy must pass; a single
            // failure rejects the request.
            for cfg in &jwt_cfgs {
                let required = cfg.required;
                // Non-required policies are skipped entirely (no verification performed).
                if !required {
                    continue;
                }
                let secret = cfg.secret.clone().unwrap_or_default();
                let auth_header = head
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                    .and_then(|(_, v)| String::from_utf8(v.clone()).ok())
                    .unwrap_or_default();
                let token = auth_header
                    .strip_prefix("Bearer ")
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let mut ok = false;
                // Require a token and at least one usable credential source:
                // a configured secret (HMAC path) or a JWKS URL. This keeps the
                // empty-secret guard explicit at the call site.
                if !token.is_empty() && (cfg.jwks_url.is_some() || !secret.is_empty()) {
                    // Offload (possibly blocking) JWT/JWKS verification to the
                    // blocking thread pool so the Tokio runtime is not stalled.
                    let cfg = cfg.clone();
                    let secret = secret.clone();
                    let token = token.clone();
                    ok = tokio::task::spawn_blocking(move || verify_jwt(&cfg, &secret, &token))
                        .await
                        .unwrap_or(false);
                }
                if !ok {
                    let resp_head = HttpResponseHead {
                        status: 401,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    let _ = send_chunk(
                        &mut framed,
                        BodyChunk {
                            bytes: b"unauthorized".to_vec(),
                        },
                    )
                    .await;
                    let _ = send_end(&mut framed).await;
                    return;
                }
            }

            // Rate limiting
            for cfg in &rate_limits {
                let (max, window, burst) = effective_rate_limit(cfg);
                if max == 0 {
                    continue;
                }
                let limiter = get_rate_limiter(&rule, max, window, burst, cfg.key.as_deref()).await;
                // Determine the client identity used as the rate-limit key. Prefer the
                // header named by `cfg.key` when configured, falling back to common
                // forwarding headers, so limits apply per client instead of a single
                // global bucket for the whole route.
                let client_id = if let Some(name) = &cfg.key {
                    head.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .and_then(|(_, v)| String::from_utf8(v.clone()).ok())
                        .unwrap_or_else(|| "anonymous".to_string())
                } else {
                    // Do not trust client-supplied forwarding headers by default; they
                    // can be spoofed to obtain a fresh rate-limit bucket. Per-client
                    // limiting requires an explicit cfg.key (or a trusted proxy setup).
                    "anonymous".to_string()
                };
                let rate_key = format!("{}:{}", rule.service_url, client_id);
                if !limiter.check(&rate_key) {
                    let resp_head = HttpResponseHead {
                        status: 429,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    let _ = send_chunk(
                        &mut framed,
                        BodyChunk {
                            bytes: b"rate limit exceeded".to_vec(),
                        },
                    )
                    .await;
                    let _ = send_end(&mut framed).await;
                    return;
                }
            }

            // CORS preflight handling
            let is_preflight = head.method.eq_ignore_ascii_case("OPTIONS")
                && !cors_cfgs.is_empty()
                && head
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("origin"))
                && head
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("access-control-request-method"));
            if is_preflight {
                let mut resp_headers = Vec::new();
                for cfg in &cors_cfgs {
                    for (k, v) in cors_headers_for(&head.headers, cfg, true) {
                        resp_headers.push((k, v));
                    }
                }
                let resp_head = HttpResponseHead {
                    status: 204,
                    headers: resp_headers,
                    has_body: false,
                };
                if send_head(&mut framed, resp_head).await.is_err() {
                    return;
                }
                let _ = send_end(&mut framed).await;
                return;
            }

            // Request header rewrites
            let mut upstream_headers = head.headers.clone();
            for cfg in &headers_cfgs {
                apply_request_headers(&mut upstream_headers, cfg);
            }

            // Built-in / synthetic origin targets.
            let service_url = rule.service_url.clone();
            // Enforce target ACLs on all non-synthetic origin targets (fail-closed,
            // including unix: sockets and non-standard URLs).
            let is_builtin =
                service_url == "hello_world" || service_url.starts_with("http_status:");
            if !is_builtin {
                let allowed = match service_url_target(&service_url) {
                    Some(target) => opentun_core::target_allowed(&target, &allowed_targets),
                    None => allowed_targets
                        .iter()
                        .any(|r| r.trim() == "*" || r.trim() == service_url),
                };
                if !allowed {
                    let resp_head = HttpResponseHead {
                        status: 403,
                        headers: vec![],
                        has_body: false,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    let _ = send_end(&mut framed).await;
                    return;
                }
            }
            if service_url == "hello_world" {
                let mut resp_headers = Vec::new();
                for cfg in &headers_cfgs {
                    apply_response_headers(&mut resp_headers, cfg);
                }
                for cfg in &cors_cfgs {
                    for (k, v) in cors_headers_for(&head.headers, cfg, false) {
                        resp_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
                        resp_headers.push((k, v));
                    }
                }
                let resp_head = HttpResponseHead {
                    status: 200,
                    headers: resp_headers,
                    has_body: true,
                };
                if send_head(&mut framed, resp_head).await.is_err() {
                    return;
                }
                if send_chunk(
                    &mut framed,
                    BodyChunk {
                        bytes: b"Hello World".to_vec(),
                    },
                )
                .await
                .is_err()
                {
                    return;
                }
                let _ = send_end(&mut framed).await;
                return;
            }
            if let Some(code_str) = service_url.strip_prefix("http_status:") {
                let code: u16 = code_str.trim().parse().unwrap_or(404);
                let resp_head = HttpResponseHead {
                    status: code,
                    headers: Vec::new(),
                    has_body: false,
                };
                if send_head(&mut framed, resp_head).await.is_err() {
                    return;
                }
                let _ = send_end(&mut framed).await;
                return;
            }
            #[cfg(unix)]
            if service_url.starts_with("unix:") {
                let sock_path = service_url
                    .trim_start_matches("unix://")
                    .trim_start_matches("unix:")
                    .to_string();
                let sock_path = if sock_path.starts_with('/') {
                    sock_path
                } else {
                    format!("/{}", sock_path)
                };
                forward_unix(
                    &mut framed,
                    &sock_path,
                    &head.method,
                    &full_path,
                    &upstream_headers,
                    &req_body,
                    &headers_cfgs,
                    &cors_cfgs,
                    &head.headers,
                )
                .await;
                return;
            }
            #[cfg(not(unix))]
            if service_url.starts_with("unix:") {
                send_simple_error(
                    &mut framed,
                    502,
                    b"unix sockets are not supported on this platform",
                )
                .await;
                return;
            }
            if service_url.starts_with("ws://") || service_url.starts_with("wss://") {
                forward_ws(
                    framed,
                    &service_url,
                    &head.method,
                    &full_path,
                    &upstream_headers,
                    &req_body,
                    &headers_cfgs,
                    &cors_cfgs,
                    &head.headers,
                )
                .await;
                return;
            }

            // forward to local/upstream service (shared client for connection pooling).
            // The shared client uses a hyper-rustls connector, so both http:// and
            // https:// service_urls are supported; per-rule TLS overrides (custom CA,
            // SNI, no_tls_verify) are handled by upstream_client_for_rule().
            let client = upstream_client_for_rule(&rule);
            let fwd_path = if full_path == "*" {
                "/".to_string()
            } else {
                full_path.clone()
            };
            let url = format!("{}{}", rule.service_url.trim_end_matches('/'), fwd_path);
            let mut builder = hyper::Request::builder()
                .method(head.method.as_str())
                .uri(&url);
            for (k, v) in &upstream_headers {
                if let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) {
                    if let Ok(val) = hyper::header::HeaderValue::from_bytes(v) {
                        builder = builder.header(name, val);
                    }
                }
            }
            let req = match builder.body(Full::new(Bytes::from(req_body))) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(%e, "build upstream request");
                    let resp_head = HttpResponseHead {
                        status: 502,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    if send_chunk(
                        &mut framed,
                        BodyChunk {
                            bytes: e.to_string().into_bytes(),
                        },
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    let _ = send_end(&mut framed).await;
                    return;
                }
            };
            match tokio::time::timeout(std::time::Duration::from_secs(30), client.request(req))
                .await
            {
                Ok(Ok(resp)) => {
                    let status = resp.status().as_u16();
                    let mut resp_headers: Vec<(String, Vec<u8>)> = resp
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
                        .collect();
                    // Response header rewrites
                    for cfg in &headers_cfgs {
                        apply_response_headers(&mut resp_headers, cfg);
                    }
                    // CORS headers on actual response
                    for cfg in &cors_cfgs {
                        for (k, v) in cors_headers_for(&head.headers, cfg, false) {
                            // replace existing
                            resp_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
                            resp_headers.push((k, v));
                        }
                    }
                    let (_parts, body) = resp.into_parts();
                    const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
                    let collected = match tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        body.collect(),
                    )
                    .await
                    {
                        Ok(Ok(c)) => c.to_bytes(),
                        Ok(Err(e)) => {
                            tracing::error!(%e, "collect upstream response body");
                            let resp_head = HttpResponseHead {
                                status: 502,
                                headers: vec![],
                                has_body: true,
                            };
                            if send_head(&mut framed, resp_head).await.is_err() {
                                return;
                            }
                            if send_chunk(
                                &mut framed,
                                BodyChunk {
                                    bytes: e.to_string().into_bytes(),
                                },
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                            let _ = send_end(&mut framed).await;
                            return;
                        }
                        Err(_) => {
                            tracing::warn!("upstream response body collection timeout");
                            let resp_head = HttpResponseHead {
                                status: 504,
                                headers: vec![],
                                has_body: true,
                            };
                            if send_head(&mut framed, resp_head).await.is_err() {
                                return;
                            }
                            let _ = send_chunk(
                                &mut framed,
                                BodyChunk {
                                    bytes: b"upstream timeout".to_vec(),
                                },
                            )
                            .await;
                            let _ = send_end(&mut framed).await;
                            return;
                        }
                    };
                    if collected.len() > MAX_BODY_BYTES {
                        tracing::warn!("upstream response body exceeds size limit");
                        let resp_head = HttpResponseHead {
                            status: 502,
                            headers: vec![],
                            has_body: true,
                        };
                        if send_head(&mut framed, resp_head).await.is_err() {
                            return;
                        }
                        let _ = send_chunk(
                            &mut framed,
                            BodyChunk {
                                bytes: b"response too large".to_vec(),
                            },
                        )
                        .await;
                        let _ = send_end(&mut framed).await;
                        return;
                    }
                    let has_body =
                        !(status == 204 || status == 304 || (100..=199).contains(&status));
                    let resp_head = HttpResponseHead {
                        status,
                        headers: resp_headers,
                        has_body,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    if has_body
                        && send_chunk(
                            &mut framed,
                            BodyChunk {
                                bytes: collected.to_vec(),
                            },
                        )
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = send_end(&mut framed).await;
                }
                Ok(Err(e)) => {
                    let resp_head = HttpResponseHead {
                        status: 502,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    if send_chunk(
                        &mut framed,
                        BodyChunk {
                            bytes: e.to_string().into_bytes(),
                        },
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    let _ = send_end(&mut framed).await;
                }
                Err(_) => {
                    tracing::warn!("upstream request timeout");
                    let resp_head = HttpResponseHead {
                        status: 504,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    let _ = send_chunk(
                        &mut framed,
                        BodyChunk {
                            bytes: b"upstream timeout".to_vec(),
                        },
                    )
                    .await;
                    let _ = send_end(&mut framed).await;
                }
            }
        })
        .await;
}

async fn send_head(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    head: HttpResponseHead,
) -> Result<(), opentun_proto::ProtoError> {
    let payload = opentun_proto::encode(&head)?;
    let env = Envelope::new(MessageKind::HttpResponseHead, payload);
    let frame = opentun_proto::encode(&env)?;
    framed.send(Bytes::from(frame)).await?;
    Ok(())
}
async fn send_chunk(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    chunk: BodyChunk,
) -> Result<(), opentun_proto::ProtoError> {
    if ZERO_COPY.try_get().unwrap_or(false) {
        use tokio::io::AsyncWriteExt;
        let stream = framed.get_mut();
        stream.write_all(&chunk.bytes).await?;
        stream.flush().await?;
        Ok(())
    } else {
        let payload = opentun_proto::encode(&chunk)?;
        let env = Envelope::new(MessageKind::BodyChunk, payload);
        let frame = opentun_proto::encode(&env)?;
        framed.send(Bytes::from(frame)).await?;
        Ok(())
    }
}
async fn send_end(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
) -> Result<(), opentun_proto::ProtoError> {
    if ZERO_COPY.try_get().unwrap_or(false) {
        use tokio::io::AsyncWriteExt;
        let stream = framed.get_mut();
        let _ = stream.flush().await;
        Ok(())
    } else {
        let payload = opentun_proto::encode(&BodyEnd { trailers: vec![] })?;
        let env = Envelope::new(MessageKind::BodyEnd, payload);
        let frame = opentun_proto::encode(&env)?;
        framed.send(Bytes::from(frame)).await?;
        let _ = framed.flush().await;
        Ok(())
    }
}

// run_origin helper
pub async fn run_origin(
    edge_addr: std::net::SocketAddr,
    tunnel_id: [u8; 16],
    ingress: SharedIngress,
    account_tag: String,
) {
    run_origin_with_secret(edge_addr, tunnel_id, ingress, account_tag, None).await;
}

fn resolve_origin_tunnel_secret(tunnel_secret_override: Option<&[u8]>) -> Vec<u8> {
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

type UpstreamClient = Arc<
    Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<Bytes>,
    >,
>;

static HTTP_CLIENT: OnceLock<UpstreamClient> = OnceLock::new();

fn default_upstream_tls_config() -> rustls::ClientConfig {
    opentun_core::tls::install_crypto();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn shared_http_client() -> UpstreamClient {
    HTTP_CLIENT
        .get_or_init(|| {
            let tls_config = default_upstream_tls_config();
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_or_http()
                .enable_http1()
                .build();
            Arc::new(Client::builder(TokioExecutor::new()).build(https))
        })
        .clone()
}

// ---- per-rule TLS upstream clients (custom CA / SNI / no_tls_verify) ----

#[derive(Debug)]
struct NoVerifier;
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_else(|| {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            })
    }
}

fn load_ca_certs_into_store(ca: &str, roots: &mut rustls::RootCertStore) {
    let data = if ca.contains("-----BEGIN CERTIFICATE-----") {
        ca.as_bytes().to_vec()
    } else {
        match std::fs::read(ca) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(%e, ca, "failed to read ca_pool file");
                return;
            }
        }
    };
    let mut reader = std::io::BufReader::new(data.as_slice());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default();
    if certs.is_empty() {
        // Try treating the whole blob as a DER certificate.
        let _ = roots.add(rustls::pki_types::CertificateDer::from(data));
        return;
    }
    for c in certs {
        let _ = roots.add(c);
    }
}

fn build_tls_config_for_rule(rule: &crate::ingress::IngressRule) -> rustls::ClientConfig {
    opentun_core::tls::install_crypto();
    if rule.no_tls_verify {
        return rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier))
            .with_no_client_auth();
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let Some(ca) = &rule.ca_pool {
        load_ca_certs_into_store(ca, &mut roots);
    }
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

static TLS_CLIENT_CACHE: OnceLock<
    std::sync::Mutex<std::collections::BTreeMap<String, UpstreamClient>>,
> = OnceLock::new();

fn tls_client_cache(
) -> &'static std::sync::Mutex<std::collections::BTreeMap<String, UpstreamClient>> {
    TLS_CLIENT_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

fn upstream_client_for_rule(rule: &crate::ingress::IngressRule) -> UpstreamClient {
    // Fast path: no per-rule TLS overrides => use the shared (pooled) client.
    if rule.ca_pool.is_none() && rule.origin_server_name.is_none() && !rule.no_tls_verify {
        return shared_http_client();
    }
    let key = format!(
        "ca={}|sni={}|noverify={}",
        rule.ca_pool.as_deref().unwrap_or(""),
        rule.origin_server_name.as_deref().unwrap_or(""),
        rule.no_tls_verify
    );
    {
        let guard = tls_client_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = guard.get(&key) {
            return c.clone();
        }
    }
    let tls_config = build_tls_config_for_rule(rule);
    let mut builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http();
    if let Some(name) = &rule.origin_server_name {
        if let Ok(sn) = rustls::pki_types::ServerName::try_from(name.clone()) {
            builder =
                builder.with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(sn));
        }
    }
    let https = builder.enable_http1().build();
    let client = Arc::new(Client::builder(TokioExecutor::new()).build(https));
    let mut guard = tls_client_cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.get(&key) {
        return existing.clone();
    }
    if guard.len() >= 256 {
        if let Some(evict) = guard.keys().next().cloned() {
            guard.remove(&evict);
        }
    }
    guard.insert(key, client.clone());
    client
}

async fn send_simple_error(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    status: u16,
    msg: &'static [u8],
) {
    let resp_head = HttpResponseHead {
        status,
        headers: vec![],
        has_body: !msg.is_empty(),
    };
    if send_head(framed, resp_head).await.is_err() {
        return;
    }
    if !msg.is_empty() {
        let _ = send_chunk(
            framed,
            BodyChunk {
                bytes: msg.to_vec(),
            },
        )
        .await;
    }
    let _ = send_end(framed).await;
}

// ---- L7 middleware helpers ----

fn effective_rate_limit(cfg: &opentun_core::config::OriginRateLimitConfig) -> (u32, u64, u32) {
    let max = cfg.max_requests;
    let max = if max > 0 {
        max
    } else if cfg.burst > 0 {
        cfg.burst
    } else {
        0
    };
    let window = if cfg.window_seconds > 0 {
        cfg.window_seconds
    } else {
        60
    };
    let burst = if cfg.burst > 0 { cfg.burst } else { max };
    (max, window, burst)
}

static RATE_LIMITERS: std::sync::OnceLock<
    tokio::sync::Mutex<
        std::collections::BTreeMap<String, std::sync::Arc<opentun_core::auth::RateLimiter>>,
    >,
> = std::sync::OnceLock::new();

fn rate_limiter_map() -> &'static tokio::sync::Mutex<
    std::collections::BTreeMap<String, std::sync::Arc<opentun_core::auth::RateLimiter>>,
> {
    RATE_LIMITERS.get_or_init(|| tokio::sync::Mutex::new(std::collections::BTreeMap::new()))
}

async fn get_rate_limiter(
    rule: &crate::ingress::IngressRule,
    max: u32,
    window: u64,
    burst: u32,
    identity_header: Option<&str>,
) -> std::sync::Arc<opentun_core::auth::RateLimiter> {
    let key = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        rule.hostname,
        rule.path,
        rule.service_url,
        max,
        window,
        burst,
        identity_header.unwrap_or("")
    );
    // Fast path: reuse an existing limiter without holding the lock during
    // construction.
    {
        let guard = rate_limiter_map().lock().await;
        if let Some(existing) = guard.get(&key) {
            return existing.clone();
        }
    }
    let limiter = std::sync::Arc::new(opentun_core::auth::RateLimiter::new(
        burst.max(max).max(1),
        std::time::Duration::from_secs(window.max(1)),
    ));
    let mut guard = rate_limiter_map().lock().await;
    if let Some(existing) = guard.get(&key) {
        return existing.clone();
    }
    // Bound the cache to avoid unbounded growth across config reloads. Evict a
    // single entry rather than clearing the whole map so existing buckets are
    // not reset under load.
    if guard.len() >= 1024 {
        if let Some(evict) = guard.keys().next().cloned() {
            guard.remove(&evict);
        }
    }
    guard.insert(key, limiter.clone());
    limiter
}

pub fn verify_jwt(cfg: &opentun_core::config::OriginJwtConfig, secret: &str, token: &str) -> bool {
    use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};

    // JWKS-based verification.
    if let Some(jwks_url) = &cfg.jwks_url {
        let jwks_text = match fetch_jwks_text(jwks_url) {
            Some(t) => t,
            None => return false,
        };
        // Algorithm enforcement: when configured, require an exact match. When
        // not configured, still decode the header and restrict to a safe
        // asymmetric algorithm set so weak/none algorithms cannot slip through.
        let header = match jsonwebtoken::decode_header(token) {
            Ok(h) => h,
            Err(_) => return false,
        };
        if let Some(alg_str) = &cfg.algorithm {
            let expected = match alg_str.to_uppercase().as_str() {
                "RS256" => Algorithm::RS256,
                "RS384" => Algorithm::RS384,
                "RS512" => Algorithm::RS512,
                "PS256" => Algorithm::PS256,
                "PS384" => Algorithm::PS384,
                "PS512" => Algorithm::PS512,
                "ES256" => Algorithm::ES256,
                "ES384" => Algorithm::ES384,
                "EDDSA" => Algorithm::EdDSA,
                _ => return false,
            };
            if header.alg != expected {
                return false;
            }
        } else {
            // Default safe set for JWKS/OIDC verification (asymmetric only).
            match header.alg {
                Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::PS256
                | Algorithm::PS384
                | Algorithm::PS512
                | Algorithm::ES256
                | Algorithm::ES384
                | Algorithm::EdDSA => {}
                _ => return false,
            }
        }
        return opentun_core::jwt::verify_oidc_id_token(
            token,
            &jwks_text,
            cfg.issuer.as_deref(),
            cfg.audience.as_deref(),
            None,
        )
        .is_ok();
    }

    // HS (HMAC) algorithms.
    let alg_str = cfg.algorithm.clone().unwrap_or_else(|| "HS256".to_string());
    let alg = match alg_str.to_uppercase().as_str() {
        "HS256" => Algorithm::HS256,
        "HS384" => Algorithm::HS384,
        "HS512" => Algorithm::HS512,
        _ => return false,
    };
    let mut validation = Validation::new(alg);
    if let Some(iss) = &cfg.issuer {
        validation.set_issuer(&[iss.as_str()]);
    }
    if let Some(aud) = &cfg.audience {
        validation.set_audience(&[aud.as_str()]);
    }
    if secret.is_empty() {
        return false;
    }
    let key = match DecodingKey::from_secret(secret.as_bytes()) {
        Ok(k) => k,
        Err(_) => return false,
    };
    decode::<serde_json::Value>(token, &key, &validation).is_ok()
}

fn jwks_http_client() -> reqwest::blocking::Client {
    static CLIENT: std::sync::OnceLock<reqwest::blocking::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            match reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .connect_timeout(std::time::Duration::from_secs(5))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(%e, "failed to build jwks http client; using default");
                    reqwest::blocking::Client::default()
                }
            }
        })
        .clone()
}

fn jwks_cache(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, (String, std::time::Instant)>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (String, std::time::Instant)>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

const JWKS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

fn jwks_cache_get(key: &str) -> Option<String> {
    let mut guard = jwks_cache().lock().ok()?;
    let expired = guard
        .get(key)
        .map(|(_, when)| when.elapsed() >= JWKS_CACHE_TTL)
        .unwrap_or(true);
    if expired {
        guard.remove(key);
        return None;
    }
    let entry = guard.get_mut(key)?;
    entry.1 = std::time::Instant::now();
    Some(entry.0.clone())
}

fn jwks_cache_insert(key: &str, text: String) {
    if let Ok(mut guard) = jwks_cache().lock() {
        guard.retain(|_, (_, when)| when.elapsed() < JWKS_CACHE_TTL);
        if guard.len() >= 256 {
            if let Some(evict) = guard
                .iter()
                .min_by_key(|(_, (_, when))| *when)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&evict);
            }
        }
        guard.insert(key.to_string(), (text, std::time::Instant::now()));
    }
}

fn fetch_jwks_text(input: &str) -> Option<String> {
    // Support inline JWKS JSON, http(s) URLs via a shared timeout-configured
    // client, and local file paths (including file://) for tests/offline use.
    let trimmed = input.trim();
    if trimmed.starts_with('{') {
        return Some(trimmed.to_string());
    }
    if trimmed.starts_with("https://") {
        if let Some(text) = jwks_cache_get(trimmed) {
            return Some(text);
        }
        let client = jwks_http_client();
        let resp = client.get(trimmed).send().ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let text = resp.text().ok()?;
        jwks_cache_insert(trimmed, text.clone());
        Some(text)
    } else if trimmed.starts_with("http://") {
        // Allow plaintext HTTP only for loopback endpoints; reject remote http.
        // Parse the URL and compare the host component exactly to avoid
        // prefix-based bypasses such as http://localhost.evil.com.
        let loopback = url::Url::parse(trimmed)
            .ok()
            .filter(|u| u.scheme() == "http")
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .map(|host| host == "localhost" || host == "127.0.0.1" || host == "::1")
            .unwrap_or(false);
        if !loopback {
            tracing::warn!(url = %trimmed, "rejecting non-https (remote) JWKS endpoint");
            return None;
        }
        if let Some(text) = jwks_cache_get(trimmed) {
            return Some(text);
        }
        tracing::warn!(url = %trimmed, "using insecure http:// JWKS endpoint");
        let client = jwks_http_client();
        let resp = client.get(trimmed).send().ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let text = resp.text().ok()?;
        jwks_cache_insert(trimmed, text.clone());
        Some(text)
    } else {
        let path = trimmed.strip_prefix("file://").unwrap_or(trimmed);
        std::fs::read_to_string(path).ok()
    }
}

fn cors_headers_for(
    req_headers: &[(String, Vec<u8>)],
    cfg: &opentun_core::config::OriginCorsConfig,
    preflight: bool,
) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    // origin
    let origin = req_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
        .and_then(|(_, v)| String::from_utf8(v.clone()).ok())
        .unwrap_or_default();
    let allow_origins = cfg.allow_origins.clone();
    let allow_origin = if allow_origins.iter().any(|o| o == "*") {
        // A wildcard origin must not be combined with credentials: reflecting
        // an arbitrary request origin while emitting
        // access-control-allow-credentials would allow credentialed cross-origin
        // requests from any site. In that case do not reflect the origin.
        if cfg.allow_credentials {
            String::new()
        } else if origin.is_empty() {
            "*".to_string()
        } else {
            origin.clone()
        }
    } else if !allow_origins.is_empty() {
        if allow_origins.iter().any(|o| o == &origin) {
            origin.clone()
        } else {
            String::new()
        }
    } else if cfg.allow_credentials {
        // Do not reflect an arbitrary origin when credentials are enabled and
        // no explicit allow-list is configured.
        String::new()
    } else if origin.is_empty() {
        "*".to_string()
    } else {
        origin.clone()
    };
    let has_origin = !allow_origin.is_empty();
    if has_origin {
        out.push((
            "access-control-allow-origin".to_string(),
            allow_origin.into_bytes(),
        ));
    }
    if cfg.allow_credentials && has_origin {
        out.push((
            "access-control-allow-credentials".to_string(),
            b"true".to_vec(),
        ));
    }
    if preflight {
        let allow_methods = cfg.allow_methods.clone();
        let methods = if allow_methods.is_empty() {
            "GET,POST,PUT,DELETE,PATCH,OPTIONS".to_string()
        } else {
            allow_methods.join(",")
        };
        out.push((
            "access-control-allow-methods".to_string(),
            methods.into_bytes(),
        ));
        let allow_headers = cfg.allow_headers.clone();
        let headers = if allow_headers.is_empty() {
            "Content-Type,Authorization".to_string()
        } else {
            allow_headers.join(",")
        };
        out.push((
            "access-control-allow-headers".to_string(),
            headers.into_bytes(),
        ));
        if let Some(max) = cfg.max_age {
            out.push((
                "access-control-max-age".to_string(),
                max.to_string().into_bytes(),
            ));
        }
    } else {
        let expose_headers = cfg.expose_headers.clone();
        if !expose_headers.is_empty() {
            out.push((
                "access-control-expose-headers".to_string(),
                expose_headers.join(",").into_bytes(),
            ));
        }
    }
    out
}

fn apply_request_headers(
    headers: &mut Vec<(String, Vec<u8>)>,
    cfg: &opentun_core::config::OriginHeaderRewriteConfig,
) {
    for name in &cfg.request_remove {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }
    for (name, value) in &cfg.request_set {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.clone(), value.as_bytes().to_vec()));
    }
    for (name, value) in &cfg.request_add {
        headers.push((name.clone(), value.as_bytes().to_vec()));
    }
}

fn apply_response_headers(
    headers: &mut Vec<(String, Vec<u8>)>,
    cfg: &opentun_core::config::OriginHeaderRewriteConfig,
) {
    for name in &cfg.response_remove {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }
    for (name, value) in &cfg.response_set {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.clone(), value.as_bytes().to_vec()));
    }
    for (name, value) in &cfg.response_add {
        headers.push((name.clone(), value.as_bytes().to_vec()));
    }
}

fn validate_http1_head(method: &str, path: &str, headers: &[(String, Vec<u8>)]) -> bool {
    let valid_token = |s: &str| {
        !s.is_empty()
            && !s.bytes().any(|b| {
                b == b'\r' || b == b'\n' || b == b'\0' || b == b':' || b.is_ascii_whitespace()
            })
    };
    // Path/URI must not contain CR, LF, NUL, or ASCII whitespace (spaces, tabs).
    let valid_path = |b: &[u8]| {
        !b.iter()
            .any(|&c| c == b'\r' || c == b'\n' || c == b'\0' || c.is_ascii_whitespace())
    };
    let valid_val = |b: &[u8]| !b.iter().any(|&c| c == b'\r' || c == b'\n' || c == b'\0');
    valid_token(method)
        && !path.is_empty()
        && valid_path(path.as_bytes())
        && headers.iter().all(|(k, v)| valid_token(k) && valid_val(v))
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn forward_unix(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    sock_path: &str,
    method: &str,
    full_path: &str,
    upstream_headers: &[(String, Vec<u8>)],
    req_body: &[u8],
    headers_cfgs: &[opentun_core::config::OriginHeaderRewriteConfig],
    cors_cfgs: &[opentun_core::config::OriginCorsConfig],
    req_headers: &[(String, Vec<u8>)],
) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    let mut stream = match tokio::net::UnixStream::connect(sock_path).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(%e, "unix socket connect");
            let resp_head = HttpResponseHead {
                status: 502,
                headers: vec![],
                has_body: true,
            };
            if send_head(framed, resp_head).await.is_ok() {
                let _ = send_chunk(
                    framed,
                    BodyChunk {
                        bytes: e.to_string().into_bytes(),
                    },
                )
                .await;
                let _ = send_end(framed).await;
            }
            return;
        }
    };

    let fwd_path = if full_path == "*" {
        "/".to_string()
    } else {
        full_path.to_string()
    };

    let mut hdrs: Vec<(String, Vec<u8>)> = upstream_headers.to_vec();
    let has_cl = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !has_cl && !req_body.is_empty() {
        hdrs.push((
            "content-length".to_string(),
            req_body.len().to_string().into_bytes(),
        ));
    }
    let has_conn = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    if !has_conn {
        hdrs.push(("connection".to_string(), b"close".to_vec()));
    }

    if !validate_http1_head(method, &fwd_path, &hdrs) {
        send_simple_error(framed, 400, b"invalid http request").await;
        return;
    }

    let mut req = format!("{} {} HTTP/1.1\r\n", method, fwd_path);
    for (k, v) in &hdrs {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(&String::from_utf8_lossy(v));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    if stream.write_all(req.as_bytes()).await.is_err() {
        send_simple_error(framed, 502, b"unix upstream write error").await;
        return;
    }
    if !req_body.is_empty() && stream.write_all(req_body).await.is_err() {
        send_simple_error(framed, 502, b"unix upstream write error").await;
        return;
    }
    let _ = stream.flush().await;

    let mut reader = tokio::io::BufReader::new(stream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).await.is_err() {
        send_simple_error(framed, 502, b"unix upstream read error").await;
        return;
    }
    let mut status = 502u16;
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() >= 2 {
        status = parts[1].parse().unwrap_or(502);
    }
    let mut resp_headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_hdr_bytes = status_line.len();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(n) => {
                total_hdr_bytes += n;
                if total_hdr_bytes > 65536 {
                    send_simple_error(framed, 502, b"response headers too large").await;
                    return;
                }
                if line == "\r\n" || line == "\n" || line.trim().is_empty() {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if let Some((k, v)) = trimmed.split_once(':') {
                    resp_headers.push((k.trim().to_string(), v.trim().as_bytes().to_vec()));
                }
            }
            Err(_) => break,
        }
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (k, v) in &resp_headers {
        if k.eq_ignore_ascii_case("content-length") {
            content_length = String::from_utf8_lossy(v).trim().parse().ok();
        }
        if k.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("chunked")
        {
            chunked = true;
        }
    }

    const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
    let mut body = Vec::new();
    if !(status == 204 || status == 304 || (100..=199).contains(&status)) {
        if chunked {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            send_simple_error(framed, 502, b"response too large").await;
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        } else if let Some(cl) = content_length {
            if cl > MAX_BODY_BYTES {
                send_simple_error(framed, 502, b"response too large").await;
                return;
            }
            body.resize(cl, 0);
            if reader.read_exact(&mut body).await.is_err() {
                send_simple_error(framed, 502, b"truncated upstream response").await;
                return;
            }
        } else {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            send_simple_error(framed, 502, b"response too large").await;
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        }
    }

    for cfg in headers_cfgs {
        apply_response_headers(&mut resp_headers, cfg);
    }
    for cfg in cors_cfgs {
        for (k, v) in cors_headers_for(req_headers, cfg, false) {
            resp_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            resp_headers.push((k, v));
        }
    }

    let has_body = !(status == 204 || status == 304 || (100..=199).contains(&status));
    let resp_head = HttpResponseHead {
        status,
        headers: resp_headers,
        has_body,
    };
    if send_head(framed, resp_head).await.is_err() {
        return;
    }
    if has_body {
        let _ = send_chunk(framed, BodyChunk { bytes: body }).await;
    }
    let _ = send_end(framed).await;
}

#[allow(clippy::too_many_arguments)]
async fn forward_ws(
    mut framed: Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
    service_url: &str,
    method: &str,
    full_path: &str,
    upstream_headers: &[(String, Vec<u8>)],
    req_body: &[u8],
    headers_cfgs: &[opentun_core::config::OriginHeaderRewriteConfig],
    cors_cfgs: &[opentun_core::config::OriginCorsConfig],
    req_headers: &[(String, Vec<u8>)],
) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    // Parse ws/wss URL.
    let tls = service_url.starts_with("wss://");
    let rest = service_url
        .trim_start_matches("wss://")
        .trim_start_matches("ws://");
    let (hostport, url_path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = hostport.rsplit_once(':') {
        if h.contains(':') && !h.starts_with('[') {
            (hostport.to_string(), if tls { 443 } else { 80 })
        } else {
            (
                h.to_string(),
                p.parse().unwrap_or(if tls { 443 } else { 80 }),
            )
        }
    } else {
        (hostport.to_string(), if tls { 443 } else { 80 })
    };
    // Handle bracketed IPv6 with port.
    let (host, port) = if host.starts_with('[') {
        // already? keep simple
        (host, port)
    } else {
        (host, port)
    };

    let fwd_path = if full_path == "*" {
        "/".to_string()
    } else {
        full_path.to_string()
    };
    // Combine service path with request path.
    let request_path = if url_path.is_empty() || url_path == "/" {
        fwd_path.clone()
    } else {
        format!(
            "{}{}",
            url_path.trim_end_matches('/'),
            if fwd_path.starts_with('/') {
                fwd_path.clone()
            } else {
                format!("/{}", fwd_path)
            }
        )
    };
    let request_path = if request_path.is_empty() {
        "/".to_string()
    } else {
        request_path
    };

    // Connect.
    let tcp = match tokio::net::TcpStream::connect((host.as_str(), port)).await {
        Ok(t) => t,
        Err(e) => {
            send_simple_error(&mut framed, 502, b"ws upstream connect error").await;
            tracing::error!(%e, "ws connect");
            return;
        }
    };

    // TLS if wss.
    let mut upstream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin> = if tls {
        // Build rustls client config.
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let server_name = match rustls::pki_types::ServerName::try_from(host.clone()) {
            Ok(s) => s,
            Err(_) => {
                send_simple_error(&mut framed, 502, b"invalid server name").await;
                return;
            }
        };
        match connector.connect(server_name, tcp).await {
            Ok(t) => Box::new(t),
            Err(e) => {
                tracing::error!(%e, "ws tls connect");
                send_simple_error(&mut framed, 502, b"ws tls connect error").await;
                return;
            }
        }
    } else {
        Box::new(tcp)
    };

    // Write HTTP request.
    let mut hdrs: Vec<(String, Vec<u8>)> = upstream_headers.to_vec();
    let has_host = hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        hdrs.push(("host".to_string(), host.clone().into_bytes()));
    }
    let has_cl = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !has_cl && !req_body.is_empty() {
        hdrs.push((
            "content-length".to_string(),
            req_body.len().to_string().into_bytes(),
        ));
    }
    let has_conn = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    if !has_conn {
        hdrs.push(("connection".to_string(), b"Upgrade".to_vec()));
    }
    let has_upgrade = hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("upgrade"));
    if !has_upgrade {
        hdrs.push(("upgrade".to_string(), b"websocket".to_vec()));
    }
    if !validate_http1_head(method, &request_path, &hdrs) {
        send_simple_error(&mut framed, 400, b"invalid http request").await;
        return;
    }
    let mut req = format!("{} {} HTTP/1.1\r\n", method, request_path);
    for (k, v) in &hdrs {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(&String::from_utf8_lossy(v));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    if upstream.write_all(req.as_bytes()).await.is_err() {
        send_simple_error(&mut framed, 502, b"ws upstream write error").await;
        return;
    }
    if !req_body.is_empty() && upstream.write_all(req_body).await.is_err() {
        send_simple_error(&mut framed, 502, b"ws upstream write error").await;
        return;
    }
    let _ = upstream.flush().await;

    // Read response status + headers.
    let mut reader = BufReader::new(upstream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).await.is_err() {
        send_simple_error(&mut framed, 502, b"ws upstream read error").await;
        return;
    }
    let mut status = 502u16;
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() >= 2 {
        status = parts[1].parse().unwrap_or(502);
    }
    let mut resp_headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_hdr_bytes = status_line.len();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(n) => {
                total_hdr_bytes += n;
                if total_hdr_bytes > 65536 {
                    send_simple_error(&mut framed, 502, b"response headers too large").await;
                    return;
                }
                if line == "\r\n" || line == "\n" || line.trim().is_empty() {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if let Some((k, v)) = trimmed.split_once(':') {
                    resp_headers.push((k.trim().to_string(), v.trim().as_bytes().to_vec()));
                }
            }
            Err(_) => break,
        }
    }

    for cfg in headers_cfgs {
        apply_response_headers(&mut resp_headers, cfg);
    }
    for cfg in cors_cfgs {
        for (k, v) in cors_headers_for(req_headers, cfg, false) {
            resp_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            resp_headers.push((k, v));
        }
    }

    let has_body = !(status == 204 || status == 304 || (100..=199).contains(&status));
    // For 101, has_body false for head.
    let head_has_body = if status == 101 { false } else { has_body };

    let resp_head = HttpResponseHead {
        status,
        headers: resp_headers.clone(),
        has_body: head_has_body,
    };
    if send_head(&mut framed, resp_head).await.is_err() {
        return;
    }

    if status == 101 {
        // Bridge. Need get back the upstream reader/writer. reader owns upstream.
        // Extract inner upstream from BufReader.
        let mut upstream = reader.into_inner();
        let (mut sink, mut stream) = framed.split();
        let mut buf = [0u8; 8192];
        loop {
            // Use tokio select between upstream read and tunnel stream.
            // We'll do sequential-ish: try read upstream with timeout? Better select.
            tokio::select! {
                r = upstream.read(&mut buf) => {
                    match r {
                        Ok(0) => {
                            // send BodyEnd
                            let payload = match opentun_proto::encode(&BodyEnd { trailers: vec![] }) { Ok(p)=>p, Err(_)=>break };
                            let env = Envelope::new(MessageKind::BodyEnd, payload);
                            if let Ok(frame) = opentun_proto::encode(&env) { let _ = sink.send(Bytes::from(frame)).await; }
                            break;
                        }
                        Ok(n) => {
                            let chunk = BodyChunk { bytes: buf[..n].to_vec() };
                            let payload = match opentun_proto::encode(&chunk) { Ok(p)=>p, Err(_)=>break };
                            let env = Envelope::new(MessageKind::BodyChunk, payload);
                            if let Ok(frame) = opentun_proto::encode(&env) {
                                if sink.send(Bytes::from(frame)).await.is_err() { break; }
                            }
                        }
                        Err(_) => break,
                    }
                }
                msg = futures::StreamExt::next(&mut stream) => {
                    match msg {
                        Some(Ok(b)) => {
                            if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                                if env.kind == MessageKind::BodyChunk {
                                    if let Ok(c) = opentun_proto::decode::<BodyChunk>(&env.payload) {
                                        if upstream.write_all(&c.bytes).await.is_err() { break; }
                                        let _ = upstream.flush().await;
                                    }
                                } else if env.kind == MessageKind::BodyEnd {
                                    break;
                                }
                            }
                        }
                        Some(Err(_)) | None => break,
                    }
                }
            }
        }
        let _ = upstream.shutdown().await;
        let _ = sink.flush().await;
        return;
    }

    // Non-101: read body.
    // Reconstruct reader? We already have reader. Need read body from reader.
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (k, v) in &resp_headers {
        if k.eq_ignore_ascii_case("content-length") {
            content_length = String::from_utf8_lossy(v).trim().parse().ok();
        }
        if k.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("chunked")
        {
            chunked = true;
        }
    }
    const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
    let mut body = Vec::new();
    if has_body {
        if chunked {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            send_simple_error(&mut framed, 502, b"response too large").await;
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        } else if let Some(cl) = content_length {
            if cl > MAX_BODY_BYTES {
                send_simple_error(&mut framed, 502, b"response too large").await;
                return;
            }
            body.resize(cl, 0);
            if reader.read_exact(&mut body).await.is_err() {
                send_simple_error(&mut framed, 502, b"truncated upstream response").await;
                return;
            }
        } else {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            send_simple_error(&mut framed, 502, b"response too large").await;
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        }
    }
    if has_body {
        let _ = send_chunk(&mut framed, BodyChunk { bytes: body }).await;
    }
    let _ = send_end(&mut framed).await;
}

#[cfg(test)]
mod tests {
    use super::*;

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
            k == "access-control-allow-origin"
                && v == ["https", "://app.example"].concat().as_bytes()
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
            k == "access-control-allow-origin"
                && v == ["https", "://app.example"].concat().as_bytes()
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

    async fn read_all_response_frames(
        client: tokio::io::DuplexStream,
    ) -> (HttpResponseHead, Vec<u8>) {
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
}
