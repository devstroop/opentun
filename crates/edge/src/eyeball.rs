use crate::registry::EdgeState;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as AutoBuilder;
#[cfg(feature = "dev-tls")]
use opentun_core::tls::dev_server_config;
use opentun_proto::framing::FrameCodec;
use opentun_proto::{
    self, BodyChunk, BodyEnd, Envelope, HttpRequestHead, HttpResponseHead, MessageKind,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;

async fn serve_eyeball_stream<S>(stream: S, state: Arc<EdgeState>, proto: &'static str)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_eyeball_stream_for_tunnel(stream, state, proto, None).await;
}

async fn serve_eyeball_stream_for_tunnel<S>(
    stream: S,
    state: Arc<EdgeState>,
    proto: &'static str,
    fixed_tunnel_id: Option<[u8; 16]>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req| {
        let state = state.clone();
        async move { handle_request_for_tunnel(state, req, proto, fixed_tunnel_id).await }
    });
    let _ = AutoBuilder::new(hyper_util::rt::TokioExecutor::new())
        .serve_connection_with_upgrades(io, svc)
        .await;
}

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

fn looks_like_http_request(prefix: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|m| prefix.starts_with(m))
}

fn could_be_http_method_prefix(prefix: &[u8]) -> bool {
    !prefix.is_empty()
        && HTTP_METHODS
            .iter()
            .any(|m| m.len() > prefix.len() && m.starts_with(prefix))
}

async fn classify_public_port_stream_is_http(tcp: &tokio::net::TcpStream) -> bool {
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

async fn serve_public_port_stream(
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
    let Some(conn) = state.connections.get(&tunnel_id).map(|c| c.value().clone()) else {
        return;
    };
    let Ok((stream, _)) = conn.open_bi().await else {
        return;
    };
    let (target_host, target_port) = state
        .public_port_tcp_targets
        .get(&tunnel_id)
        .map(|e| e.value().clone())
        .or_else(|| state.tcp_target.clone())
        .unwrap_or_else(|| ("127.0.0.1".to_string(), 0));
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

/// Serve HTTPS eyeball traffic using the supplied `tls_config`.
pub async fn run_eyeball_listener_with_tls(
    listener: TcpListener,
    state: Arc<EdgeState>,
    tls_config: Arc<rustls::ServerConfig>,
) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let tls = match acceptor.accept(tcp).await {
                Ok(t) => t,
                Err(_) => return,
            };
            serve_eyeball_stream(tls, state, "https").await;
        });
    }
}

/// Serve plain HTTP eyeball traffic (e.g. `:80` / `:8080`).
pub async fn run_eyeball_http_listener(
    listener: TcpListener,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let state = state.clone();
        tokio::spawn(async move {
            serve_eyeball_stream(tcp, state, "http").await;
        });
    }
}

#[cfg(feature = "dev-tls")]
pub async fn run_eyeball_listener(
    listener: TcpListener,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    run_eyeball_listener_with_tls(listener, state, dev_server_config()).await
}

#[cfg(not(feature = "dev-tls"))]
pub async fn run_eyeball_listener(
    _listener: TcpListener,
    state: Arc<EdgeState>,
) -> anyhow::Result<()> {
    let _ = state;
    Err(anyhow::anyhow!(
        "dev-tls feature is required for run_eyeball_listener without configured certificates; use run_eyeball_listener_with_tls"
    ))
}

async fn handle_request_for_tunnel(
    state: Arc<EdgeState>,
    req: Request<hyper::body::Incoming>,
    forwarded_proto: &'static str,
    fixed_tunnel_id: Option<[u8; 16]>,
) -> Result<Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>>, hyper::Error> {
    let start = std::time::Instant::now();
    let _guard = opentun_core::metrics::http_requests_active_guard();
    let res = handle_request_inner(state, req, forwarded_proto, fixed_tunnel_id).await;
    opentun_core::metrics::request_duration_seconds(start.elapsed().as_secs_f64());
    res
}

async fn handle_request_inner(
    state: Arc<EdgeState>,
    mut req: Request<hyper::body::Incoming>,
    forwarded_proto: &'static str,
    fixed_tunnel_id: Option<[u8; 16]>,
) -> Result<Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>>, hyper::Error> {
    let req_headers = req.headers().clone();
    let host_header = req_headers
        .get(hyper::header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();
    let host = opentun_core::strip_port(&host_header).to_string();

    let _bp_guard =
        opentun_core::backpressure::BackpressureGuard::new(state.stream_limiter.clone());
    if !_bp_guard.acquired() {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::SERVICE_UNAVAILABLE,
            &host,
        ));
    }
    if fixed_tunnel_id.is_none() && opentun_proto::validation::validate_hostname(&host).is_err() {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::BAD_REQUEST,
            &host,
        ));
    }

    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    // Optional Always-Use-HTTPS redirect on the HTTP eyeball listener (not on raw/dynamic public ports).
    if fixed_tunnel_id.is_none()
        && state
            .always_use_https
            .load(std::sync::atomic::Ordering::SeqCst)
        && forwarded_proto == "http"
        && !path.starts_with("/.well-known/acme-challenge/")
    {
        // Build the redirect target from the already-validated, port-stripped
        // host and the configured HTTPS eyeball port (omitting default 443) so
        // dev/custom HTTP ports (e.g. :8080) redirect to the HTTPS port instead
        // of bouncing back to the plaintext HTTP port.
        let https_port = state
            .eyeball_https_port
            .load(std::sync::atomic::Ordering::SeqCst);
        let safe_host = https_redirect_authority(&host, https_port);
        let location = if query.is_empty() {
            format!("https://{}{}", safe_host, req.uri().path())
        } else {
            format!("https://{}{}?{}", safe_host, req.uri().path(), query)
        };
        let mut resp = Response::new(
            http_body_util::Full::new(bytes::Bytes::from(""))
                .map_err(|never| match never {})
                .boxed(),
        );
        *resp.status_mut() = StatusCode::MOVED_PERMANENTLY;
        if let Ok(v) = hyper::header::HeaderValue::from_str(&location) {
            resp.headers_mut().insert(hyper::header::LOCATION, v);
        }
        // Preserve forwarded proto hint for downstream consumers.
        if let Ok(v) = hyper::header::HeaderValue::from_str("https") {
            resp.headers_mut().insert("X-Forwarded-Proto", v);
        }
        return Ok(resp);
    }
    if fixed_tunnel_id.is_none() && path == "/cdn-cgi/trace" {
        let pop = state.mesh.local_id();
        let pop_str = pop.as_deref().filter(|s| !s.is_empty()).unwrap_or("local");
        return Ok(crate::ui::status::trace_response(&host, pop_str));
    }
    if path == "/_edge/status" {
        return Ok(crate::ui::status::status_response(
            &req_headers,
            &state,
            &host,
        ));
    }

    // Reject new work when the edge is cordoned.
    if state.is_cordoned() {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::SERVICE_UNAVAILABLE,
            &host,
        ));
    }

    // OIDC interactive login routes (Badger-style).
    if path == "/auth/login" || path == "/oauth2/login" || path == "/oidc/login" {
        return Ok(handle_oidc_login(&state, &req_headers, &host, &query).await);
    }
    if path == "/auth/callback" || path == "/oauth2/callback" || path == "/oidc/callback" {
        return Ok(handle_oidc_callback(&state, &req_headers, &host, &query).await);
    }
    if path == "/auth/logout" || path == "/oauth2/logout" || path == "/oidc/logout" {
        return Ok(handle_oidc_logout(&state, &req_headers, &host));
    }

    // Zero Trust access token enforcement.
    // Fail closed: a poisoned mutex is treated as "enforcement active but no
    // usable hash", denying all traffic rather than silently bypassing.
    let expected_access = match state.access_token_hash_str.lock() {
        Ok(g) => g.clone(),
        Err(_) => {
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::UNAUTHORIZED,
                &host,
            ));
        }
    };
    if let Some(expected) = expected_access {
        let provided = req
            .headers()
            .get(hyper::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        // Offload Argon2id verification (CPU-heavy, sync) off the Tokio
        // hot path. Verification is performed on every request; no result
        // cache is maintained.
        let ok = match provided {
            Some(t) => {
                // Bound admission of concurrent Argon2 verifications to avoid
                // unbounded spawn_blocking under load. Fail closed if saturated.
                // Note: a timed-out verification cannot be cancelled, so this
                // bounds admission rather than execution; abandoned tasks may
                // briefly exceed the cap until they finish.
                static VERIFY_SEM: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
                let permit = match VERIFY_SEM.try_acquire() {
                    Ok(p) => p,
                    Err(_) => {
                        return Ok(error_response_for_req(
                            &state,
                            &req_headers,
                            StatusCode::SERVICE_UNAVAILABLE,
                            &host,
                        ))
                    }
                };
                let t = t.to_string();
                let expected = expected.clone();
                let handle = tokio::task::spawn_blocking(move || {
                    opentun_core::auth::verify_secret_auto(t.as_bytes(), &expected)
                });
                let res =
                    match tokio::time::timeout(std::time::Duration::from_secs(5), handle).await {
                        Ok(Ok(v)) => v,
                        _ => false,
                    };
                drop(permit);
                res
            }
            None => false,
        };
        if !ok {
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::UNAUTHORIZED,
                &host,
            ));
        }
    }

    // Zero-Trust IdP/JWT policy engine (edge eyeball).
    // Extract bearer token (if any) for JWT validation.
    let bearer_token = req
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.to_string());

    // IdP JWT policy (if configured).
    let mut jwt_claims: Option<opentun_core::jwt::JwtClaims> = None;
    let mut state_policy_present = false;
    match state.jwt_policy.lock() {
        Ok(guard) => {
            if let Some(jp) = guard.as_ref() {
                state_policy_present = true;
                match &bearer_token {
                    Some(t) => match jp.validate(t) {
                        Ok(c) => {
                            jwt_claims = Some(c);
                        }
                        Err(_) => {
                            state.audit_log.record(
                                "jwt-policy",
                                "deny",
                                &host,
                                Some("invalid jwt".into()),
                            );
                            return Ok(error_response_for_req(
                                &state,
                                &req_headers,
                                StatusCode::UNAUTHORIZED,
                                &host,
                            ));
                        }
                    },
                    None => {
                        state.audit_log.record(
                            "jwt-policy",
                            "deny",
                            &host,
                            Some("missing bearer token".into()),
                        );
                        return Ok(error_response_for_req(
                            &state,
                            &req_headers,
                            StatusCode::UNAUTHORIZED,
                            &host,
                        ));
                    }
                }
            }
        }
        Err(_) => {
            // Fail closed: a poisoned mutex must not bypass JWT enforcement.
            state.audit_log.record(
                "jwt-policy",
                "deny",
                &host,
                Some("jwt policy lock poisoned".into()),
            );
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::UNAUTHORIZED,
                &host,
            ));
        }
    }

    // Fallback: if no state.jwt_policy is configured, enforce via
    // policy_engine.jwt (if set) so a single JWT policy feeds both paths.
    if !state_policy_present {
        if let Some(jp) = &state.policy_engine.jwt {
            match &bearer_token {
                Some(t) => match jp.validate(t) {
                    Ok(c) => jwt_claims = Some(c),
                    Err(_) => {
                        state.audit_log.record(
                            "jwt-policy",
                            "deny",
                            &host,
                            Some("invalid jwt".into()),
                        );
                        return Ok(error_response_for_req(
                            &state,
                            &req_headers,
                            StatusCode::UNAUTHORIZED,
                            &host,
                        ));
                    }
                },
                None => {
                    state.audit_log.record(
                        "jwt-policy",
                        "deny",
                        &host,
                        Some("missing bearer token".into()),
                    );
                    return Ok(error_response_for_req(
                        &state,
                        &req_headers,
                        StatusCode::UNAUTHORIZED,
                        &host,
                    ));
                }
            }
        }
    }

    // Session cookie extraction (signed).
    if jwt_claims.is_none() {
        let secret = read_secret(&state);
        if let Some(sec) = secret {
            let cookie_name = read_cookie_name(&state);
            let hdrs = headers_from_req(&req);
            if let Some(tok) = opentun_control::policy::parse_session_cookie(&hdrs, &cookie_name)
                .or_else(|| opentun_control::policy::extract_session_cookie(&hdrs))
            {
                if let Ok(c) = opentun_control::policy::verify_session_cookie(&tok, &sec) {
                    jwt_claims = Some(c);
                }
            }
        }
    }

    // RBAC rules from EdgeState (per-hostname/resource).
    {
        let mut rules = Vec::new();
        if let Ok(g) = state.rbac_rules.lock() {
            rules.extend(g.clone());
        }
        if let Ok(g) = state.resource_policies.lock() {
            rules.extend(g.clone());
        }
        for r in rules {
            if r.matches(&host, req.uri().path()) {
                let d = r.evaluate(jwt_claims.as_ref());
                if !d.allow {
                    state
                        .audit_log
                        .record("rbac", "deny", &host, d.reason.clone());
                    return Ok(error_response_for_req(
                        &state,
                        &req_headers,
                        StatusCode::FORBIDDEN,
                        &host,
                    ));
                }
            }
        }
    }

    // Redirect unauthenticated browser requests to OIDC login when configured.
    if jwt_claims.is_none()
        && req.method() == hyper::Method::GET
        && (state
            .oidc_config
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_some()
            || state.oidc.lock().ok().and_then(|g| g.clone()).is_some())
    {
        let redir = format!("/auth/login?redirect={}", percent_encode(req.uri().path()));
        let mut resp = Response::new(
            http_body_util::Full::new(bytes::Bytes::from(""))
                .map_err(|never| match never {})
                .boxed(),
        );
        *resp.status_mut() = StatusCode::FOUND;
        if let Ok(v) = hyper::header::HeaderValue::from_str(&redir) {
            resp.headers_mut().insert(hyper::header::LOCATION, v);
        }
        return Ok(resp);
    }

    // Authorized-app launcher page.
    if path == "/_edge/apps" || path == "/auth/apps" {
        return Ok(handle_app_launcher(&state, jwt_claims.as_ref()));
    }

    // Ephemeral quick-preview interstitial warning for unverified preview hosts.
    if is_ephemeral_preview_host(&host)
        && req.method() == hyper::Method::GET
        && crate::ui::wants_html(&req_headers)
        && !has_preview_ack(&req_headers, &query)
    {
        let proceed_url = if query.is_empty() {
            format!("{path}?opentun_preview_ack=1")
        } else {
            format!("{path}?{query}&opentun_preview_ack=1")
        };
        let pop = state.mesh.local_id();
        let pop_str = pop.as_deref().filter(|s| !s.is_empty()).unwrap_or("local");
        return Ok(crate::ui::errors::quick_preview_warning_response(
            &host,
            &proceed_url,
            pop_str,
        ));
    }

    // Policy hooks.
    {
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let ctx = opentun_control::policy::PolicyContext {
            method: req.method().to_string(),
            host: host.clone(),
            path: req.uri().path().to_string(),
            headers,
            claims: jwt_claims.clone(),
            client_cert_subject: None,
            token: bearer_token.clone(),
        };
        let decision = state.policy_engine.evaluate(&ctx);
        if !decision.allow {
            state
                .audit_log
                .record("policy-engine", "deny", &host, decision.reason.clone());
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::FORBIDDEN,
                &host,
            ));
        }
    }

    let on_upgrade = hyper::upgrade::on(&mut req);
    let (parts, body) = req.into_parts();
    // Reject conflicting duplicate Content-Length headers (request smuggling).
    if parts
        .headers
        .get_all(hyper::header::CONTENT_LENGTH)
        .iter()
        .count()
        > 1
    {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::BAD_REQUEST,
            &host,
        ));
    }
    // Reject comma-containing Content-Length values, which can split into
    // conflicting lengths.
    if parts
        .headers
        .get_all(hyper::header::CONTENT_LENGTH)
        .iter()
        .any(|v| v.to_str().map(|s| s.contains(',')).unwrap_or(true))
    {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::BAD_REQUEST,
            &host,
        ));
    }
    // Reject duplicate Transfer-Encoding headers (request smuggling).
    if parts
        .headers
        .get_all(hyper::header::TRANSFER_ENCODING)
        .iter()
        .count()
        > 1
    {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::BAD_REQUEST,
            &host,
        ));
    }
    // Reject comma-containing Transfer-Encoding values (smuggling).
    if parts
        .headers
        .get_all(hyper::header::TRANSFER_ENCODING)
        .iter()
        .any(|v| v.to_str().map(|s| s.contains(',')).unwrap_or(true))
    {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::BAD_REQUEST,
            &host,
        ));
    }
    // Bound request body size to avoid unbounded buffering.
    const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
    if let Some(cl) = parts
        .headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > MAX_BODY_BYTES {
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::PAYLOAD_TOO_LARGE,
                &host,
            ));
        }
    }
    let collected =
        match tokio::time::timeout(std::time::Duration::from_secs(30), body.collect()).await {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(e)) => {
                tracing::error!(%e, "collect request body");
                return Ok(error_response_for_req(
                    &state,
                    &req_headers,
                    StatusCode::BAD_GATEWAY,
                    &host,
                ));
            }
            Err(_) => {
                tracing::warn!("request body collection timeout");
                return Ok(error_response_for_req(
                    &state,
                    &req_headers,
                    StatusCode::REQUEST_TIMEOUT,
                    &host,
                ));
            }
        };
    if collected.len() > MAX_BODY_BYTES {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::PAYLOAD_TOO_LARGE,
            &host,
        ));
    }
    // Parse Content-Length strictly: a non-numeric or missing value means
    // "no body from Content-Length" (per HTTP spec, malformed values are
    // ignored). Transfer-Encoding or non-empty collected body still implies
    // a body.
    let original_content_length = parts
        .headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());
    let transfer_encoding = parts.headers.get(hyper::header::TRANSFER_ENCODING);
    let mut content_length = original_content_length;
    // Reject ambiguous requests carrying both Content-Length and
    // Transfer-Encoding (request smuggling).
    if original_content_length.is_some() && transfer_encoding.is_some() {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::BAD_REQUEST,
            &host,
        ));
    }
    // HTTP/2 (or malformed HTTP/1.1) requests may carry a body without a
    // valid Content-Length. Synthesize one from the collected bytes so the
    // forwarded HTTP/1.1 headers can frame the body correctly.
    let synthesized =
        content_length.is_none() && transfer_encoding.is_none() && !collected.is_empty();
    if synthesized {
        content_length = Some(collected.len());
    }
    let has_body = content_length.map(|cl| cl > 0).unwrap_or(false)
        || parts.headers.contains_key(hyper::header::TRANSFER_ENCODING)
        || !collected.is_empty();

    let (tunnel_id, conn_opt) = if let Some(tid) = fixed_tunnel_id {
        (tid, state.connections.get(&tid).map(|c| c.value().clone()))
    } else {
        match crate::router::resolve_transport_for_host(&state, &host) {
            Some((t, c)) => (t, c),
            None => {
                return Ok(error_response_for_req(
                    &state,
                    &req_headers,
                    StatusCode::NOT_FOUND,
                    &host,
                ))
            }
        }
    };
    if state.is_tunnel_draining_bytes(tunnel_id) {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::SERVICE_UNAVAILABLE,
            &host,
        ));
    }
    let conn = match conn_opt {
        Some(c) => c,
        None => {
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::BAD_GATEWAY,
                &host,
            ))
        }
    };

    let zero_copy = state
        .conn_capabilities
        .get(&tunnel_id)
        .map(|c| *c.value() & opentun_proto::ZERO_COPY != 0)
        .unwrap_or(false);

    let (stream, _) = match conn.open_bi().await {
        Ok(s) => s,
        Err(_) => {
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::BAD_GATEWAY,
                &host,
            ))
        }
    };
    let mut framed = Framed::new(stream, FrameCodec::new());

    // Sanitize and inject downstream identity / proxy headers.
    let mut headers: Vec<(String, Vec<u8>)> = parts
        .headers
        .iter()
        .filter(|(k, _)| {
            let name = k.as_str().to_ascii_lowercase();
            !name.starts_with("x-opentun-") && name != "x-forwarded-proto"
        })
        .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
        .collect();
    headers.push((
        "X-Forwarded-Proto".into(),
        forwarded_proto.as_bytes().to_vec(),
    ));
    // Strip malformed Content-Length entries in all cases so invalid framing
    // is never forwarded.
    headers.retain(|(k, v)| {
        if k.eq_ignore_ascii_case("content-length") {
            std::str::from_utf8(v)
                .ok()
                .map(|s| s.trim().parse::<usize>().is_ok())
                .unwrap_or(false)
        } else {
            true
        }
    });
    // Ensure a (possibly synthesized) Content-Length is forwarded for framing.
    let need_push_cl = synthesized
        || (content_length.is_some()
            && !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length")));
    if need_push_cl {
        if let Some(cl) = content_length {
            headers.push(("Content-Length".into(), cl.to_string().into_bytes()));
        }
    }
    if let Some(c) = &jwt_claims {
        if let Some(sub) = &c.sub {
            headers.push(("X-Opentun-User".into(), sub.as_bytes().to_vec()));
        }
        let email = opentun_control::policy::RbacRule::claim_strings(c, "email");
        if let Some(e) = email.first() {
            headers.push(("X-Opentun-Email".into(), e.as_bytes().to_vec()));
        }
        let roles = opentun_control::policy::RbacRule::claim_strings(c, "roles");
        if !roles.is_empty() {
            headers.push((
                "X-Opentun-Roles".into(),
                roles.join(",").as_bytes().to_vec(),
            ));
        }
        let groups = opentun_control::policy::RbacRule::claim_strings(c, "groups");
        if !groups.is_empty() {
            headers.push((
                "X-Opentun-Groups".into(),
                groups.join(",").as_bytes().to_vec(),
            ));
        }
    }
    let is_upgrade_request = headers.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("connection")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("upgrade"))
            || k.eq_ignore_ascii_case("upgrade")
    });
    let http_head = HttpRequestHead {
        method: parts.method.to_string(),
        uri: parts.uri.to_string(),
        headers,
        has_body,
        content_length,
    };
    if send_proto(&mut framed, MessageKind::HttpRequestHead, &http_head)
        .await
        .is_err()
    {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::BAD_GATEWAY,
            &host,
        ));
    }
    if zero_copy {
        if has_body {
            use tokio::io::AsyncWriteExt;
            let stream = framed.get_mut();
            if stream.write_all(&collected).await.is_err() {
                return Ok(error_response_for_req(
                    &state,
                    &req_headers,
                    StatusCode::BAD_GATEWAY,
                    &host,
                ));
            }
            let _ = stream.flush().await;
        }
        if !is_upgrade_request {
            use tokio::io::AsyncWriteExt;
            let _ = framed.get_mut().shutdown().await;
        }
    } else {
        if has_body {
            let chunk = BodyChunk {
                bytes: collected.to_vec(),
            };
            if send_proto(&mut framed, MessageKind::BodyChunk, &chunk)
                .await
                .is_err()
            {
                return Ok(error_response_for_req(
                    &state,
                    &req_headers,
                    StatusCode::BAD_GATEWAY,
                    &host,
                ));
            }
        }
        let end = BodyEnd { trailers: vec![] };
        if send_proto(&mut framed, MessageKind::BodyEnd, &end)
            .await
            .is_err()
        {
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::BAD_GATEWAY,
                &host,
            ));
        }
        let _ = framed.flush().await;
    }

    // read response
    let mut status = 502u16;
    let mut resp_headers = HeaderMap::new();
    let mut resp_body: Vec<u8> = Vec::new();
    let mut is_upgrade = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    if zero_copy {
        // read single header frame
        if let Ok(Some(Ok(b))) =
            tokio::time::timeout(std::time::Duration::from_secs(30), framed.next()).await
        {
            if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                if env.kind == MessageKind::HttpResponseHead {
                    if let Ok(h) = opentun_proto::decode::<HttpResponseHead>(&env.payload) {
                        status = h.status;
                        if status == 101 {
                            is_upgrade = true;
                        }
                        for (k, v) in h.headers {
                            if let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) {
                                if let Ok(val) = hyper::header::HeaderValue::from_bytes(&v) {
                                    resp_headers.append(name, val);
                                }
                            }
                        }
                    }
                }
            }
        }
        if is_upgrade {
            let mut resp = Response::new(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            );
            *resp.status_mut() =
                StatusCode::from_u16(101).unwrap_or(StatusCode::SWITCHING_PROTOCOLS);
            *resp.headers_mut() = resp_headers;
            let framed = framed;
            tokio::spawn(async move {
                let upgraded = match on_upgrade.await {
                    Ok(u) => u,
                    Err(_) => return,
                };
                bridge_ws_edge(upgraded, framed).await;
            });
            return Ok(resp);
        }
        {
            use tokio::io::AsyncReadExt;
            let buf = framed.read_buffer_mut();
            let mut body = buf.split().freeze().to_vec();
            let stream = framed.get_mut();
            let mut tmp = vec![0u8; 8192];
            let mut timed_out = false;
            let mut too_large = false;
            const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
            loop {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    stream.read(&mut tmp),
                )
                .await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            too_large = true;
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {
                        timed_out = true;
                        break;
                    }
                }
            }
            if timed_out {
                return Ok(error_response_for_req(
                    &state,
                    &req_headers,
                    StatusCode::GATEWAY_TIMEOUT,
                    &host,
                ));
            }
            if too_large {
                return Ok(error_response_for_req(
                    &state,
                    &req_headers,
                    StatusCode::BAD_GATEWAY,
                    &host,
                ));
            }
            resp_body = body;
        }
    } else {
        loop {
            if tokio::time::Instant::now() > deadline {
                tracing::warn!("edge response exchange deadline exceeded");
                break;
            }
            let bytes =
                match tokio::time::timeout(std::time::Duration::from_secs(30), framed.next()).await
                {
                    Ok(Some(Ok(b))) => b,
                    Ok(Some(Err(e))) => {
                        tracing::warn!(%e, "edge frame read error");
                        break;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        tracing::warn!("edge response read timeout");
                        break;
                    }
                };
            let env: Envelope = match opentun_proto::decode(&bytes) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(%e, "decode edge response envelope");
                    break;
                }
            };
            match env.kind {
                MessageKind::HttpResponseHead => {
                    let h: HttpResponseHead = match opentun_proto::decode(&env.payload) {
                        Ok(x) => x,
                        Err(e) => {
                            tracing::warn!(%e, "decode response head");
                            break;
                        }
                    };
                    status = h.status;
                    if status == 101 {
                        is_upgrade = true;
                    }
                    for (k, v) in h.headers {
                        if let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) {
                            if let Ok(val) = hyper::header::HeaderValue::from_bytes(&v) {
                                resp_headers.append(name, val);
                            }
                        }
                    }
                }
                MessageKind::BodyChunk => {
                    let c: BodyChunk = match opentun_proto::decode(&env.payload) {
                        Ok(x) => x,
                        Err(e) => {
                            tracing::warn!(%e, "decode body chunk");
                            break;
                        }
                    };
                    const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
                    if resp_body.len() + c.bytes.len() > MAX_BODY_BYTES {
                        tracing::warn!("response body exceeds size limit");
                        return Ok(error_response_for_req(
                            &state,
                            &req_headers,
                            StatusCode::BAD_GATEWAY,
                            &host,
                        ));
                    }
                    resp_body.extend(c.bytes);
                }
                MessageKind::BodyEnd => break,
                _ => {}
            }
            if is_upgrade {
                break;
            }
        }
    }

    if is_upgrade {
        // Build 101 response.
        let mut resp = Response::new(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        );
        *resp.status_mut() = StatusCode::from_u16(101).unwrap_or(StatusCode::SWITCHING_PROTOCOLS);
        *resp.headers_mut() = resp_headers;
        // Spawn bridge between upgraded eyeball socket and tunnel framed stream.
        let framed = framed;
        tokio::spawn(async move {
            let upgraded = match on_upgrade.await {
                Ok(u) => u,
                Err(_) => return,
            };
            bridge_ws_edge(upgraded, framed).await;
        });
        return Ok(resp);
    }

    let body = Full::new(Bytes::from(resp_body))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or_else(|_| {
        tracing::warn!(status, "invalid upstream status code; falling back to 502");
        StatusCode::BAD_GATEWAY
    });
    *resp.headers_mut() = resp_headers;
    Ok(resp)
}

fn headers_from_req(req: &Request<hyper::body::Incoming>) -> Vec<(String, String)> {
    req.headers()
        .iter()
        .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
        .collect()
}

fn read_secret(state: &Arc<EdgeState>) -> Option<String> {
    for field in [
        &state.session_secret,
        &state.session_signing_secret,
        &state.cookie_secret,
    ] {
        if let Ok(g) = field.lock() {
            if let Some(s) = g.clone() {
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    state.policy_engine.effective_session_secret()
}

fn read_cookie_name(state: &Arc<EdgeState>) -> String {
    if let Ok(g) = state.oidc_config.lock() {
        if let Some(c) = g.as_ref() {
            if let Some(n) = &c.cookie_name {
                return n.clone();
            }
        }
    }
    if let Ok(g) = state.oidc.lock() {
        if let Some(c) = g.as_ref() {
            if let Some(n) = &c.cookie_name {
                return n.clone();
            }
        }
    }
    "opentun_session".to_string()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

async fn handle_oidc_login(
    state: &Arc<EdgeState>,
    req_headers: &HeaderMap,
    host: &str,
    query: &str,
) -> Response<http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>> {
    // Parse redirect
    let mut redirect = "/".to_string();
    let mut start_flow = false;
    for part in query.split('&') {
        if let Some(v) = part.strip_prefix("redirect=") {
            redirect = safe_redirect(&url_decode(v));
        } else if part == "start=1" {
            start_flow = true;
        }
    }

    let cfg = state
        .oidc_config
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .or_else(|| state.oidc.lock().ok().and_then(|g| g.clone()));
    let Some(cfg) = cfg else {
        return error_response_for_req(state, req_headers, StatusCode::NOT_IMPLEMENTED, host);
    };

    if crate::ui::wants_html(req_headers) && !start_flow {
        let disc_ep = cfg.discovery_endpoint();
        let provider_label =
            crate::ui::auth::safe_provider_label(cfg.issuer.as_deref().or(disc_ep.as_deref()));
        let sso_start_url = format!("/auth/login?start=1&redirect={}", percent_encode(&redirect));
        let pop = state.mesh.local_id();
        let pop_str = pop.as_deref().filter(|s| !s.is_empty()).unwrap_or("local");
        return crate::ui::auth::login_gate_response(
            host,
            &provider_label,
            &sso_start_url,
            pop_str,
        );
    }

    // Discovery
    let disc = if let Some(d) = state.policy_engine.discovery.clone() {
        d
    } else if let Some(url) = cfg.discovery_endpoint() {
        match opentun_control::policy::OidcDiscovery::discover_url(&url).await {
            Ok(d) => d,
            Err(_) => {
                // try issuer
                if let Some(iss) = &cfg.issuer {
                    match opentun_control::policy::OidcDiscovery::discover(iss).await {
                        Ok(d) => d,
                        Err(_) => {
                            return error_response_for_req(
                                state,
                                req_headers,
                                StatusCode::BAD_GATEWAY,
                                host,
                            )
                        }
                    }
                } else {
                    return error_response_for_req(
                        state,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        host,
                    );
                }
            }
        }
    } else {
        return error_response_for_req(state, req_headers, StatusCode::BAD_GATEWAY, host);
    };

    // PKCE
    let state_val = uuid::Uuid::new_v4().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let code_verifier = uuid::Uuid::new_v4().to_string() + &uuid::Uuid::new_v4().to_string();
    let code_challenge = base64_url_sha256(&code_verifier);

    // store (evict expired entries to avoid unbounded growth / stale replay)
    const OIDC_STATE_TTL_SECS: u64 = 600;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Ok(mut g) = state.oidc_auth_states.lock() {
        g.retain(|_, v| {
            v.created_at
                .map(|t| now.saturating_sub(t) < OIDC_STATE_TTL_SECS)
                .unwrap_or(true)
        });
        g.insert(
            state_val.clone(),
            opentun_control::policy::OidcAuthRequest {
                state: state_val.clone(),
                nonce: nonce.clone(),
                code_verifier: code_verifier.clone(),
                redirect: Some(redirect.clone()),
                created_at: Some(now),
            },
        );
    }

    let client_id = cfg.client_id.clone().unwrap_or_default();
    let redirect_uri = cfg.redirect_uri.clone().unwrap_or_default();
    let scope = cfg.scopes_list().join(" ");
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        disc.authorization_endpoint,
        percent_encode(&client_id),
        percent_encode(&redirect_uri),
        percent_encode(&scope),
        percent_encode(&state_val),
        percent_encode(&nonce),
        percent_encode(&code_challenge),
    );
    if let Some(r) = &cfg.redirect_uri {
        let _ = r;
    }

    let mut resp = Response::new(
        http_body_util::Full::new(bytes::Bytes::from(""))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(v) = hyper::header::HeaderValue::from_str(&url) {
        resp.headers_mut().insert(hyper::header::LOCATION, v);
    }
    resp
}

fn oidc_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .connect_timeout(std::time::Duration::from_secs(5))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(%e, "failed to build oidc http client; using default");
                    reqwest::Client::default()
                }
            }
        })
        .clone()
}

async fn handle_oidc_callback(
    state: &Arc<EdgeState>,
    req_headers: &HeaderMap,
    host: &str,
    query: &str,
) -> Response<http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>> {
    // parse code/state/error
    let mut code = String::new();
    let mut st = String::new();
    let mut oauth_error = String::new();
    for part in query.split('&') {
        if let Some(v) = part.strip_prefix("code=") {
            code = url_decode(v);
        } else if let Some(v) = part.strip_prefix("state=") {
            st = url_decode(v);
        } else if let Some(v) = part.strip_prefix("error=") {
            oauth_error = url_decode(v);
        }
    }

    // Surface provider-reported errors and missing authorization codes before
    // attempting a token exchange.
    if !oauth_error.is_empty() {
        tracing::warn!(error = %oauth_error, "oidc callback reported an error");
        return error_response_for_req(state, req_headers, StatusCode::BAD_REQUEST, host);
    }
    if code.is_empty() {
        tracing::warn!("oidc callback missing authorization code");
        return error_response_for_req(state, req_headers, StatusCode::BAD_REQUEST, host);
    }

    let auth_req = state
        .oidc_auth_states
        .lock()
        .ok()
        .and_then(|mut g| g.remove(&st));
    let Some(auth_req) = auth_req else {
        return error_response_for_req(state, req_headers, StatusCode::BAD_REQUEST, host);
    };
    // Reject expired state to prevent stale replay.
    const OIDC_STATE_TTL_SECS: u64 = 600;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Some(created) = auth_req.created_at {
        if now.saturating_sub(created) >= OIDC_STATE_TTL_SECS {
            return error_response_for_req(state, req_headers, StatusCode::BAD_REQUEST, host);
        }
    }

    let cfg = state
        .oidc_config
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .or_else(|| state.oidc.lock().ok().and_then(|g| g.clone()));
    let Some(cfg) = cfg else {
        return error_response_for_req(state, req_headers, StatusCode::NOT_IMPLEMENTED, host);
    };

    // discovery
    let disc = if let Some(url) = cfg.discovery_endpoint() {
        match opentun_control::policy::OidcDiscovery::discover_url(&url).await {
            Ok(d) => d,
            Err(_) => {
                if let Some(iss) = &cfg.issuer {
                    match opentun_control::policy::OidcDiscovery::discover(iss).await {
                        Ok(d) => d,
                        Err(_) => {
                            return error_response_for_req(
                                state,
                                req_headers,
                                StatusCode::BAD_GATEWAY,
                                host,
                            )
                        }
                    }
                } else {
                    return error_response_for_req(
                        state,
                        req_headers,
                        StatusCode::BAD_GATEWAY,
                        host,
                    );
                }
            }
        }
    } else {
        return error_response_for_req(state, req_headers, StatusCode::BAD_GATEWAY, host);
    };

    // token exchange
    let client = oidc_http_client();
    let mut params = HashMap::new();
    params.insert("grant_type", "authorization_code");
    params.insert("code", &code);
    if let Some(ru) = &cfg.redirect_uri {
        params.insert("redirect_uri", ru);
    }
    params.insert("code_verifier", &auth_req.code_verifier);
    if let Some(cid) = &cfg.client_id {
        params.insert("client_id", cid);
    }
    if let Some(sec) = &cfg.client_secret {
        params.insert("client_secret", sec);
    }

    let token_resp = match client.post(&disc.token_endpoint).form(&params).send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(%e, "oidc token exchange request failed");
            return error_response_for_req(state, req_headers, StatusCode::BAD_GATEWAY, host);
        }
    };
    if !token_resp.status().is_success() {
        tracing::warn!(status = %token_resp.status(), "oidc token endpoint returned error status");
        return error_response_for_req(state, req_headers, StatusCode::BAD_GATEWAY, host);
    }
    let token_json: serde_json::Value = match token_resp.json().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(%e, "oidc token response json parse failed");
            return error_response_for_req(state, req_headers, StatusCode::BAD_GATEWAY, host);
        }
    };

    let nonce = auth_req.nonce.clone();

    // Verify ID token against provider JWKS / configured policy before issuing session.
    let mut claims = opentun_core::jwt::JwtClaims::default();
    let mut verified = false;

    if let Some(idt) = token_json.get("id_token").and_then(|v| v.as_str()) {
        // Try JWKS from discovery first.
        let jwks_uri = disc.jwks_uri.clone();
        let issuer = cfg.issuer.clone().or_else(|| Some(disc.issuer.clone()));
        let audience = cfg.client_id.clone().or_else(|| cfg.audience.clone());

        if let Some(url) = jwks_uri {
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(text) = resp.text().await {
                        if let Ok(c) = opentun_core::jwt::verify_oidc_id_token(
                            idt,
                            &text,
                            issuer.as_deref(),
                            audience.as_deref(),
                            Some(&nonce),
                        ) {
                            claims = c;
                            verified = true;
                        }
                    }
                }
                Ok(resp) => {
                    tracing::warn!(status = %resp.status(), "jwks fetch failed");
                }
                Err(e) => {
                    tracing::warn!(%e, "jwks fetch error");
                }
            }
        }

        // Fallback to configured JWT policy (state or policy engine) if JWKS unavailable.
        if !verified {
            let jp = state
                .jwt_policy
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .or_else(|| state.policy_engine.jwt.clone());
            if let Some(jp) = jp {
                if let Ok(c) =
                    opentun_core::jwt::verify_oidc_token_with_policy(idt, &jp, Some(&nonce))
                {
                    claims = c;
                    verified = true;
                }
            }
        }
        // No HMAC fallback for provider tokens: fail closed.
    }

    // If no verified ID token, try access token (must still be verified).
    if !verified {
        if let Some(at) = token_json.get("access_token").and_then(|v| v.as_str()) {
            let jwks_uri = disc.jwks_uri.clone();
            let issuer = cfg.issuer.clone().or_else(|| Some(disc.issuer.clone()));
            let audience = cfg.client_id.clone().or_else(|| cfg.audience.clone());
            if let Some(url) = jwks_uri {
                match client.get(&url).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(text) = resp.text().await {
                            if let Ok(c) = opentun_core::jwt::verify_oidc_id_token(
                                at,
                                &text,
                                issuer.as_deref(),
                                audience.as_deref(),
                                None,
                            ) {
                                claims = c;
                                verified = true;
                            }
                        }
                    }
                    Ok(resp) => {
                        tracing::warn!(status = %resp.status(), "jwks fetch failed");
                    }
                    Err(e) => {
                        tracing::warn!(%e, "jwks fetch error");
                    }
                }
            }
            if !verified {
                let jp = state
                    .jwt_policy
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .or_else(|| state.policy_engine.jwt.clone());
                if let Some(jp) = jp {
                    if let Ok(c) = opentun_core::jwt::verify_oidc_token_with_policy(at, &jp, None) {
                        claims = c;
                        verified = true;
                    }
                }
            }
            // No HMAC fallback for provider tokens: fail closed.
        }
    }

    if !verified {
        tracing::warn!("oidc id/access token verification failed");
        return error_response_for_req(state, req_headers, StatusCode::BAD_REQUEST, host);
    }

    let Some(secret) = read_secret(state) else {
        tracing::error!("oidc callback missing session signing secret");
        return error_response_for_req(state, req_headers, StatusCode::INTERNAL_SERVER_ERROR, host);
    };
    let cookie_val = opentun_control::policy::sign_session_cookie(&claims, &secret);
    if cookie_val.is_empty() {
        tracing::error!("session token encoding failed");
        return error_response_for_req(state, req_headers, StatusCode::INTERNAL_SERVER_ERROR, host);
    }
    let cookie_name = read_cookie_name(state);
    let max_age = cfg.session_max_age.unwrap_or(3600);
    let cookie = format!(
        "{}={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
        cookie_name, cookie_val, max_age
    );

    let redirect = match auth_req.redirect.as_deref() {
        None | Some("/") if !state.hostname_to_tunnel.is_empty() => "/_edge/apps".to_string(),
        Some(r) => safe_redirect(r),
        None => "/".to_string(),
    };
    let mut resp = Response::new(
        http_body_util::Full::new(bytes::Bytes::from(""))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(v) = hyper::header::HeaderValue::from_str(&redirect) {
        resp.headers_mut().insert(hyper::header::LOCATION, v);
    }
    if let Ok(v) = hyper::header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(hyper::header::SET_COOKIE, v);
    }
    resp
}

fn handle_oidc_logout(
    state: &Arc<EdgeState>,
    req_headers: &HeaderMap,
    host: &str,
) -> Response<http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>> {
    let cookie_name = read_cookie_name(state);
    let cookie = format!(
        "{}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        cookie_name
    );
    if crate::ui::wants_html(req_headers) {
        let pop = state.mesh.local_id();
        let pop_str = pop.as_deref().filter(|s| !s.is_empty()).unwrap_or("local");
        return crate::ui::auth::logout_html_response(host, &cookie, pop_str);
    }
    let mut resp = Response::new(
        http_body_util::Full::new(bytes::Bytes::from(""))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(v) = hyper::header::HeaderValue::from_str("/") {
        resp.headers_mut().insert(hyper::header::LOCATION, v);
    }
    if let Ok(v) = hyper::header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(hyper::header::SET_COOKIE, v);
    }
    resp
}

fn base64_url_sha256(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(input.as_bytes());
    base64_url_encode(&hash)
}

fn base64_url_encode(bytes: &[u8]) -> String {
    // simple base64url without padding
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn safe_redirect(input: &str) -> String {
    let r = input.trim();
    if r.starts_with('/')
        && !r.starts_with("//")
        && !r.contains('\\')
        && !r.to_ascii_lowercase().starts_with("/\\")
        && !r.contains("://")
    {
        return r.to_string();
    }
    "/".to_string()
}

fn url_decode(s: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // handle % and +
        if bytes[i] == b'+' {
            out.push(' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(byte as char);
                i += 3;
                continue;
            } else {
                out.push(bytes[i] as char);
                i += 1;
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

async fn send_proto<T: serde::Serialize>(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    kind: MessageKind,
    value: &T,
) -> Result<(), ()> {
    let payload = match opentun_proto::encode(value) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(%e, "encode protocol message");
            return Err(());
        }
    };
    let env = Envelope::new(kind, payload);
    let frame = match opentun_proto::encode(&env) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(%e, "encode envelope");
            return Err(());
        }
    };
    if framed.send(Bytes::from(frame)).await.is_err() {
        return Err(());
    }
    Ok(())
}
fn is_ephemeral_preview_host(host: &str) -> bool {
    let h = opentun_core::strip_port(host.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.ends_with(".tryopentun.dev")
        || h.ends_with(".quick.opentun.dev")
        || h.ends_with(".preview.opentun.dev")
        || h.ends_with(".try.opentun.dev")
    {
        return true;
    }
    if let Some((first_label, rest)) = h.split_once('.') {
        if first_label.len() == 32 && first_label.bytes().all(|b| b.is_ascii_hexdigit()) {
            let first_rest_label = rest.split('.').next().unwrap_or("");
            if rest == "opentun.dev"
                || matches!(first_rest_label, "preview" | "quick" | "try" | "tryopentun")
            {
                return true;
            }
        }
    }
    false
}

fn has_preview_ack(req_headers: &HeaderMap, query: &str) -> bool {
    if query.split('&').any(|p| p == "opentun_preview_ack=1") {
        return true;
    }
    req_headers
        .get_all(hyper::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|c| c.split(';').any(|kv| kv.trim() == "opentun_preview_ack=1"))
}

fn handle_app_launcher(
    state: &EdgeState,
    claims: Option<&opentun_core::jwt::JwtClaims>,
) -> Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>> {
    let user_email = claims
        .and_then(|c| {
            opentun_control::policy::RbacRule::claim_strings(c, "email")
                .into_iter()
                .next()
                .or_else(|| c.sub.clone())
        })
        .unwrap_or_default();
    let mut rules = Vec::new();
    if let Ok(g) = state.rbac_rules.lock() {
        rules.extend(g.clone());
    }
    if let Ok(g) = state.resource_policies.lock() {
        rules.extend(g.clone());
    }
    let mut hostnames: Vec<String> = state
        .hostname_to_tunnel
        .iter()
        .map(|e| e.key().clone())
        .filter(|h| {
            let mut matching = rules.iter().filter(|r| r.matches(h, "/")).peekable();
            matching.peek().is_some() && matching.all(|r| r.evaluate(claims).allow)
        })
        .collect();
    hostnames.sort();
    hostnames.dedup();
    let launch_urls: Vec<String> = hostnames.iter().map(|h| format!("https://{h}/")).collect();
    let apps: Vec<crate::ui::auth::AuthorizedApp<'_>> = hostnames
        .iter()
        .zip(launch_urls.iter())
        .map(|(h, url)| crate::ui::auth::AuthorizedApp {
            name: h.as_str(),
            hostname: h.as_str(),
            kind: "HTTP",
            description: "Published tunnel application",
            launch_url: url.as_str(),
        })
        .collect();
    let pop = state.mesh.local_id();
    let pop_str = pop.as_deref().filter(|s| !s.is_empty()).unwrap_or("local");
    crate::ui::auth::app_launcher_response(&user_email, &apps, "/auth/logout", pop_str)
}

fn error_response_for_req(
    state: &EdgeState,
    req_headers: &HeaderMap,
    status: StatusCode,
    host: &str,
) -> Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>> {
    let pop = state.mesh.local_id();
    let pop_str = pop.as_deref().filter(|s| !s.is_empty()).unwrap_or("local");
    crate::ui::error_response_for(req_headers, status, host, pop_str)
}

// Re-exports for convenience.
pub use opentun_control::policy::*;
pub use opentun_core::jwt::*;

async fn read_upgraded(
    upgraded: &mut hyper::upgrade::Upgraded,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    let mut read_buf = hyper::rt::ReadBuf::new(buf);
    std::future::poll_fn(|cx| {
        match hyper::rt::Read::poll_read(
            std::pin::Pin::new(&mut *upgraded),
            cx,
            read_buf.unfilled(),
        ) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(read_buf.filled().len())),
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

async fn write_all_upgraded(
    upgraded: &mut hyper::upgrade::Upgraded,
    data: &[u8],
) -> std::io::Result<()> {
    let mut pos = 0;
    while pos < data.len() {
        let n = std::future::poll_fn(|cx| {
            hyper::rt::Write::poll_write(std::pin::Pin::new(&mut *upgraded), cx, &data[pos..])
        })
        .await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write zero",
            ));
        }
        pos += n;
    }
    Ok(())
}

async fn flush_upgraded(upgraded: &mut hyper::upgrade::Upgraded) -> std::io::Result<()> {
    std::future::poll_fn(|cx| hyper::rt::Write::poll_flush(std::pin::Pin::new(&mut *upgraded), cx))
        .await
}

async fn shutdown_upgraded(upgraded: &mut hyper::upgrade::Upgraded) -> std::io::Result<()> {
    std::future::poll_fn(|cx| {
        hyper::rt::Write::poll_shutdown(std::pin::Pin::new(&mut *upgraded), cx)
    })
    .await
}

async fn bridge_ws_edge(
    mut upgraded: hyper::upgrade::Upgraded,
    framed: Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
) {
    use futures::StreamExt;
    use opentun_proto::{BodyChunk, BodyEnd, Envelope, MessageKind};
    let (mut sink, mut stream) = framed.split();
    let mut buf = [0u8; 8192];
    loop {
        tokio::select! {
            r = read_upgraded(&mut upgraded, &mut buf) => {
                match r {
                    Ok(0) => {
                        let payload = match opentun_proto::encode(&BodyEnd { trailers: vec![] }) {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let env = Envelope::new(MessageKind::BodyEnd, payload);
                        if let Ok(frame) = opentun_proto::encode(&env) {
                            let _ = sink.send(Bytes::from(frame)).await;
                        }
                        break;
                    }
                    Ok(n) => {
                        let chunk = BodyChunk { bytes: buf[..n].to_vec() };
                        let payload = match opentun_proto::encode(&chunk) {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let env = Envelope::new(MessageKind::BodyChunk, payload);
                        if let Ok(frame) = opentun_proto::encode(&env) {
                            if sink.send(Bytes::from(frame)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            msg = stream.next() => {
                match msg {
                    Some(Ok(b)) => {
                        if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                            if env.kind == MessageKind::BodyChunk {
                                if let Ok(c) = opentun_proto::decode::<BodyChunk>(&env.payload) {
                                    if write_all_upgraded(&mut upgraded, &c.bytes).await.is_err() {
                                        break;
                                    }
                                    let _ = flush_upgraded(&mut upgraded).await;
                                }
                            } else if env.kind == MessageKind::BodyEnd {
                                let _ = shutdown_upgraded(&mut upgraded).await;
                                break;
                            }
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
        }
    }
    let _ = shutdown_upgraded(&mut upgraded).await;
    let _ = sink.flush().await;
}

fn https_redirect_authority(stripped_host: &str, https_port: u16) -> String {
    if https_port == 0 || https_port == 443 {
        stripped_host.to_string()
    } else {
        format!("{stripped_host}:{https_port}")
    }
}

#[cfg(test)]
mod tests {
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
                                    let _ =
                                        send_proto(&mut framed, MessageKind::TcpAck, &ack).await;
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
}
