pub mod oidc;
pub mod public_ports;
#[cfg(test)]
mod tests;
pub mod websocket;

use oidc::*;
use websocket::{bridge_ws_edge, bridge_ws_raw_stream};

pub(crate) use public_ports::allocate_and_bind_public_port;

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

pub(super) async fn serve_eyeball_stream_for_tunnel<S>(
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

pub(super) async fn handle_request_inner(
    state: Arc<EdgeState>,
    mut req: Request<hyper::body::Incoming>,
    forwarded_proto: &'static str,
    fixed_tunnel_id: Option<[u8; 16]>,
) -> Result<Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>>, hyper::Error> {
    let req_headers = req.headers().clone();
    let host_header = req_headers
        .get(hyper::header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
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

    // RBAC rules from EdgeState (per-hostname/resource); fail closed if poisoned.
    {
        let rules = match read_rbac_rules(&state) {
            Ok(rules) => rules,
            Err(reason) => {
                state
                    .audit_log
                    .record("rbac", "deny", &host, Some(reason.into()));
                return Ok(error_response_for_req(
                    &state,
                    &req_headers,
                    StatusCode::FORBIDDEN,
                    &host,
                ));
            }
        };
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

    // Parse cross-PoP loop/hop guard headers (X-Opentun-Hops / X-Opentun-Visited).
    let mesh_guard = opentun_core::mesh::MeshForwardGuard::from_headers(
        req_headers
            .get(opentun_core::mesh::HEADER_MESH_HOPS)
            .and_then(|v| v.to_str().ok()),
        req_headers
            .get(opentun_core::mesh::HEADER_MESH_VISITED)
            .and_then(|v| v.to_str().ok()),
        state.mesh_max_hops(),
    );
    if (mesh_guard.hops > 0 || !mesh_guard.visited.is_empty())
        && mesh_guard.validate_inbound(&state.pop_location()).is_err()
    {
        return Ok(error_response_for_req(
            &state,
            &req_headers,
            StatusCode::LOOP_DETECTED,
            &host,
        ));
    }

    // Sanitize and inject downstream identity / proxy headers once so both
    // local origin and cross-PoP mesh forwarding share identical headers.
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
    if !host_header.is_empty() && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        headers.push(("Host".into(), host_header.as_bytes().to_vec()));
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

    let resolved_local = if let Some(tid) = fixed_tunnel_id {
        Some((tid, state.connections.get(&tid).map(|c| c.value().clone())))
    } else {
        crate::router::resolve_transport_for_host(&state, &host)
    };
    if let Some((tid, _)) = &resolved_local {
        if state.is_tunnel_draining_bytes(*tid) {
            return Ok(error_response_for_req(
                &state,
                &req_headers,
                StatusCode::SERVICE_UNAVAILABLE,
                &host,
            ));
        }
    }

    // If no local origin connection exists for this tunnel/host, attempt
    // authenticated cross-PoP forwarding via the mesh runtime.
    let (tunnel_id, conn) = match resolved_local {
        Some((tid, Some(c))) => (tid, c),
        other => {
            let tid_hint = other.as_ref().map(|(tid, _)| *tid);
            if let Some(mesh_rt) = state.mesh_runtime() {
                match mesh_rt
                    .forward_http(
                        &state,
                        tid_hint,
                        &host,
                        forwarded_proto,
                        parts.method.as_str(),
                        &parts.uri.to_string(),
                        headers.clone(),
                        collected.to_vec(),
                        is_upgrade_request,
                        &mesh_guard,
                    )
                    .await
                {
                    Ok(crate::mesh::MeshHttpForwardOutcome::Response {
                        status,
                        headers: peer_headers,
                        body: peer_body,
                    }) => {
                        let mut resp_headers = HeaderMap::new();
                        for (k, v) in peer_headers {
                            if let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) {
                                if let Ok(val) = hyper::header::HeaderValue::from_bytes(&v) {
                                    resp_headers.append(name, val);
                                }
                            }
                        }
                        let mut resp = Response::new(
                            Full::new(Bytes::from(peer_body))
                                .map_err(|never| match never {})
                                .boxed(),
                        );
                        *resp.status_mut() =
                            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
                        *resp.headers_mut() = resp_headers;
                        return Ok(resp);
                    }
                    Ok(crate::mesh::MeshHttpForwardOutcome::Upgraded {
                        headers: peer_headers,
                        peer_stream,
                    }) => {
                        let mut resp_headers = HeaderMap::new();
                        for (k, v) in peer_headers {
                            if let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) {
                                if let Ok(val) = hyper::header::HeaderValue::from_bytes(&v) {
                                    resp_headers.append(name, val);
                                }
                            }
                        }
                        let mut resp = Response::new(
                            Full::new(Bytes::new())
                                .map_err(|never| match never {})
                                .boxed(),
                        );
                        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                        *resp.headers_mut() = resp_headers;
                        tokio::spawn(async move {
                            let upgraded = match on_upgrade.await {
                                Ok(u) => u,
                                Err(_) => return,
                            };
                            bridge_ws_raw_stream(upgraded, peer_stream).await;
                        });
                        return Ok(resp);
                    }
                    Err(crate::mesh::MeshForwardError::LoopDetected(_)) => {
                        return Ok(error_response_for_req(
                            &state,
                            &req_headers,
                            StatusCode::LOOP_DETECTED,
                            &host,
                        ));
                    }
                    Err(_) => {}
                }
            }
            let status = if other.is_some() {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::NOT_FOUND
            };
            return Ok(error_response_for_req(&state, &req_headers, status, &host));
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

pub(super) async fn send_proto<T: serde::Serialize>(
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

fn read_rbac_rules(
    state: &EdgeState,
) -> Result<Vec<opentun_control::policy::RbacRule>, &'static str> {
    let mut rules = Vec::new();
    match state.rbac_rules.lock() {
        Ok(g) => rules.extend(g.clone()),
        Err(_) => return Err("rbac rules lock poisoned"),
    }
    match state.resource_policies.lock() {
        Ok(g) => rules.extend(g.clone()),
        Err(_) => return Err("resource policies lock poisoned"),
    }
    Ok(rules)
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
    let rules = match read_rbac_rules(state) {
        Ok(rules) => Some(rules),
        Err(reason) => {
            tracing::warn!(
                reason,
                "app launcher failing closed due to poisoned RBAC lock"
            );
            None
        }
    };
    let mut hostnames: Vec<String> = match rules {
        Some(rules) => state
            .hostname_to_tunnel
            .iter()
            .map(|e| e.key().clone())
            .filter(|h| {
                let mut matching = rules.iter().filter(|r| r.matches(h, "/")).peekable();
                matching.peek().is_some() && matching.all(|r| r.evaluate(claims).allow)
            })
            .collect(),
        None => Vec::new(),
    };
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

pub(super) fn error_response_for_req(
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

pub(super) fn https_redirect_authority(stripped_host: &str, https_port: u16) -> String {
    if https_port == 0 || https_port == 443 {
        stripped_host.to_string()
    } else {
        format!("{stripped_host}:{https_port}")
    }
}
