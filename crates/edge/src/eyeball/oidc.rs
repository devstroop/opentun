use super::error_response_for_req;
use crate::registry::EdgeState;
use http_body_util::BodyExt;
use hyper::{HeaderMap, Request, Response, StatusCode};
use std::collections::HashMap;
use std::sync::Arc;

pub(super) fn headers_from_req(req: &Request<hyper::body::Incoming>) -> Vec<(String, String)> {
    req.headers()
        .iter()
        .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
        .collect()
}

pub(super) fn read_secret(state: &Arc<EdgeState>) -> Option<String> {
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

pub(super) fn read_cookie_name(state: &Arc<EdgeState>) -> String {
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

pub(super) fn percent_encode(s: &str) -> String {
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

pub(super) async fn handle_oidc_login(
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

pub(super) async fn handle_oidc_callback(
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

pub(super) fn handle_oidc_logout(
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

pub(super) fn base64_url_sha256(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(input.as_bytes());
    base64_url_encode(&hash)
}

pub(super) fn base64_url_encode(bytes: &[u8]) -> String {
    opentun_core::encoding::base64url_encode(bytes)
}

pub(super) fn safe_redirect(input: &str) -> String {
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

pub(super) fn url_decode(s: &str) -> String {
    opentun_core::encoding::percent_decode(s)
}
