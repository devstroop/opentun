pub mod middleware;
pub mod runner;
#[cfg(test)]
mod tests;
pub mod upstream;
pub mod ws_unix;

pub use middleware::verify_jwt;
use middleware::*;
pub use runner::{run_origin, run_origin_with_secret};
use upstream::*;
use ws_unix::*;

use crate::ingress::SharedIngress;
use bytes::Bytes;
use futures::StreamExt;
use http_body_util::BodyExt;
use http_body_util::Full;
use opentun_proto::framing::FrameCodec;
use opentun_proto::{self, BodyChunk, Envelope, HttpRequestHead, HttpResponseHead, MessageKind};
use std::sync::Arc;
use tokio_util::codec::Framed;

tokio::task_local! {
    static ZERO_COPY: bool;
}

/// Extract a `host:port` target string from an origin service URL, if it
/// refers to a network endpoint. Returns `None` for built-in/unix targets.
pub(super) fn service_url_target(service_url: &str) -> Option<String> {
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

async fn read_zero_copy_body(
    head: &HttpRequestHead,
    mut stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
) -> Option<(
    Vec<u8>,
    Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
)> {
    use tokio::io::AsyncReadExt;
    let is_upgrade = head.headers.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("connection")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("upgrade"))
            || k.eq_ignore_ascii_case("upgrade")
    });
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
            let mut framed = Framed::new(stream, FrameCodec::new());
            send_simple_error(&mut framed, 413, b"request body too large").await;
            return None;
        }
    }
    Some((req_body, Framed::new(stream, FrameCodec::new())))
}

async fn read_framed_body(
    head: &HttpRequestHead,
    mut framed: Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
) -> Option<(
    Vec<u8>,
    Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
)> {
    const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
    const BODY_TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
    const BODY_FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    let mut req_body: Vec<u8> = Vec::new();
    let mut body_too_large = false;
    if head.has_body {
        let body_deadline = tokio::time::Instant::now() + BODY_TOTAL_TIMEOUT;
        let mut body_timed_out = false;
        let mut body_complete = false;
        let mut body_failed = false;
        loop {
            let remaining = body_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                body_timed_out = true;
                break;
            }
            let frame = match tokio::time::timeout(remaining.min(BODY_FRAME_TIMEOUT), framed.next())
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
                            let c: BodyChunk = match opentun_proto::decode(&env.payload) {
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
            return None;
        }
        if body_too_large {
            send_simple_error(&mut framed, 413, b"request body too large").await;
            return None;
        }
        if body_failed || !body_complete {
            send_simple_error(&mut framed, 400, b"truncated request body").await;
            return None;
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
    Some((req_body, framed))
}

/// Handle a stream whose leading `HttpRequestHead` frame was already decoded by
/// a multiplexed control loop (e.g. `OriginConnection::control_loop` or
/// `client_access_mode`).
pub(crate) async fn handle_predecoded_http_request(
    head: HttpRequestHead,
    stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
    ingress: SharedIngress,
    zero_copy: bool,
) {
    handle_predecoded_http_request_with_table(head, stream, ingress.load_full(), zero_copy).await;
}

pub(crate) async fn handle_predecoded_http_request_with_table(
    head: HttpRequestHead,
    stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
    table: Arc<crate::ingress::IngressTable>,
    zero_copy: bool,
) {
    ZERO_COPY
        .scope(zero_copy, async move {
            let _bp_guard =
                opentun_core::backpressure::BackpressureGuard::new(table.stream_limiter.clone());
            if !_bp_guard.acquired() {
                let mut framed = Framed::new(stream, FrameCodec::new());
                send_simple_error(&mut framed, 503, b"stream limit exceeded").await;
                return;
            }
            let (req_body, framed) = if zero_copy {
                match read_zero_copy_body(&head, stream).await {
                    Some(v) => v,
                    None => return,
                }
            } else {
                let framed = Framed::new(stream, FrameCodec::new());
                match read_framed_body(&head, framed).await {
                    Some(v) => v,
                    None => return,
                }
            };
            dispatch_http_request_with_table(head, req_body, framed, table).await;
        })
        .await;
}

pub async fn handle_data_stream_inner(
    stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
    ingress: SharedIngress,
    zero_copy: bool,
) {
    ZERO_COPY
        .scope(zero_copy, async move {
            let _bp_guard = opentun_core::backpressure::BackpressureGuard::new(
                ingress.load().stream_limiter.clone(),
            );
            if !_bp_guard.acquired() {
                let mut framed = Framed::new(stream, FrameCodec::new());
                send_simple_error(&mut framed, 503, b"stream limit exceeded").await;
                return;
            }
            let (head, req_body, framed) = if zero_copy {
                use tokio::io::AsyncReadExt;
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
                match read_zero_copy_body(&head, stream).await {
                    Some((body, framed)) => (head, body, framed),
                    None => return,
                }
            } else {
                let mut framed = Framed::new(stream, FrameCodec::new());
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
                match read_framed_body(&head, framed).await {
                    Some((body, framed)) => (head, body, framed),
                    None => return,
                }
            };
            dispatch_http_request(head, req_body, framed, ingress).await;
        })
        .await;
}

async fn dispatch_http_request(
    head: HttpRequestHead,
    req_body: Vec<u8>,
    framed: Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
    ingress: SharedIngress,
) {
    dispatch_http_request_with_table(head, req_body, framed, ingress.load_full()).await;
}

async fn dispatch_http_request_with_table(
    head: HttpRequestHead,
    req_body: Vec<u8>,
    mut framed: Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
    table: Arc<crate::ingress::IngressTable>,
) {
    // Reject multiple Host headers per RFC 9112 section 3.2.
    let mut host = String::new();
    let mut host_count = 0usize;
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                send_simple_error(&mut framed, 400, b"multiple Host headers").await;
                return;
            }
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

    // table.allowed_targets already includes env overrides via
    // effective_allowed_targets_with_env() at construction time.
    let allowed_targets = table.allowed_targets.clone();
    let rule = match table.match_rule_with_method(&host, &full_path, Some(head.method.as_str())) {
        Some(r) => r,
        None => {
            send_simple_error(&mut framed, 404, b"no ingress rule").await;
            return;
        }
    };

    // ---- L7 middleware pipeline ----
    let (rate_limits, headers_cfgs, cors_cfgs, jwt_cfgs) = collect_rule_middlewares(&rule);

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
            send_simple_error(&mut framed, 401, b"unauthorized").await;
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
            send_simple_error(&mut framed, 429, b"rate limit exceeded").await;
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
    let is_builtin = service_url == "hello_world" || service_url.starts_with("http_status:");
    if !is_builtin {
        let allowed = match service_url_target(&service_url) {
            Some(target) => opentun_core::target_allowed(&target, &allowed_targets),
            None => allowed_targets
                .iter()
                .any(|r| r.trim() == "*" || r.trim() == service_url),
        };
        if !allowed {
            send_simple_error(&mut framed, 403, b"").await;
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
        send_simple_error(&mut framed, code, b"").await;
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
            &rule,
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
        let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) else {
            tracing::warn!(header = %k, "dropping invalid upstream header name");
            continue;
        };
        let Ok(val) = hyper::header::HeaderValue::from_bytes(v) else {
            tracing::warn!(header = %k, "dropping invalid upstream header value");
            continue;
        };
        builder = builder.header(name, val);
    }
    let req = match builder.body(Full::new(Bytes::from(req_body))) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(%e, "build upstream request");
            send_simple_error(&mut framed, 502, e.to_string().as_bytes()).await;
            return;
        }
    };
    match tokio::time::timeout(std::time::Duration::from_secs(30), client.request(req)).await {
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
                    send_simple_error(&mut framed, 502, e.to_string().as_bytes()).await;
                    return;
                }
                Err(_) => {
                    tracing::warn!("upstream response body collection timeout");
                    send_simple_error(&mut framed, 504, b"upstream timeout").await;
                    return;
                }
            };
            if collected.len() > MAX_BODY_BYTES {
                tracing::warn!("upstream response body exceeds size limit");
                send_simple_error(&mut framed, 502, b"response too large").await;
                return;
            }
            let has_body = !(status == 204 || status == 304 || (100..=199).contains(&status));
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
            send_simple_error(&mut framed, 502, e.to_string().as_bytes()).await;
        }
        Err(_) => {
            tracing::warn!("upstream request timeout");
            send_simple_error(&mut framed, 504, b"upstream timeout").await;
        }
    }
}
