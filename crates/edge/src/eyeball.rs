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
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req| {
        let state = state.clone();
        async move { handle_request_with_proto(state, req, proto).await }
    });
    let _ = AutoBuilder::new(hyper_util::rt::TokioExecutor::new())
        .serve_connection_with_upgrades(io, svc)
        .await;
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

async fn handle_request_with_proto(
    state: Arc<EdgeState>,
    req: Request<hyper::body::Incoming>,
    forwarded_proto: &'static str,
) -> Result<Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>>, hyper::Error> {
    let start = std::time::Instant::now();
    let _guard = opentun_core::metrics::http_requests_active_guard();
    let res = handle_request_inner(state, req, forwarded_proto).await;
    opentun_core::metrics::request_duration_seconds(start.elapsed().as_secs_f64());
    res
}

async fn handle_request_inner(
    state: Arc<EdgeState>,
    mut req: Request<hyper::body::Incoming>,
    forwarded_proto: &'static str,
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
    if opentun_proto::validation::validate_hostname(&host).is_err() {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::BAD_REQUEST,
            &host,
        ));
    }

    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    // Optional Always-Use-HTTPS redirect on the HTTP eyeball listener.
    if state
        .always_use_https
        .load(std::sync::atomic::Ordering::SeqCst)
        && forwarded_proto == "http"
        && !path.starts_with("/.well-known/acme-challenge/")
    {
        // Build the redirect target from the already-validated, port-stripped
        // host rather than the raw (untrusted) Host header, to avoid
        // host-header injection / open-redirect behavior. A well-formed
        // numeric port from the original Host header is preserved.
        let safe_host = {
            let stripped = host.as_str();
            let mut result = stripped.to_string();
            // Extract a port from the raw Host header without requiring an
            // exact (case/whitespace-sensitive) prefix match, so a valid
            // numeric port is not silently dropped.
            let raw = host_header.trim();
            if let Some(prefix) = raw.get(..stripped.len()) {
                if prefix.eq_ignore_ascii_case(stripped) {
                    let rest = &raw[stripped.len()..];
                if let Some(port) = rest.strip_prefix(':') {
                    if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                        result = format!("{}:{}", stripped, port);
                    }
                }
            }
        }
        result
    };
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
    if path == "/cdn-cgi/trace" {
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

    let (tunnel_id, conn_opt) = match crate::router::resolve_transport_for_host(&state, &host) {
        Some((t, c)) => (t, c),
        None => {
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::NOT_FOUND,
                &host,
            ))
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
}
