pub(super) fn collect_rule_middlewares(
    rule: &crate::ingress::IngressRule,
) -> (
    Vec<crate::ingress::RateLimitConfig>,
    Vec<crate::ingress::HeaderRewriteConfig>,
    Vec<crate::ingress::CorsConfig>,
    Vec<crate::ingress::JwtConfig>,
) {
    let mut rate_limits: Vec<_> = [
        &rule.rate_limit,
        &rule.rate_limiting,
        &rule.rate_limiter,
        &rule.ratelimit,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    let mut headers_cfgs: Vec<_> = [
        &rule.headers,
        &rule.header_rewrite,
        &rule.headers_rewrite,
        &rule.header_manipulation,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    let mut cors_cfgs: Vec<_> = [&rule.cors, &rule.cors_policy, &rule.cors_config]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    let mut jwt_cfgs: Vec<_> = [
        &rule.jwt,
        &rule.jwt_verification,
        &rule.jwt_auth,
        &rule.jwt_config,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    for mw in [
        &rule.middleware,
        &rule.middlewares,
        &rule.middleware_chain,
        &rule.middleware_pipeline,
        &rule.chain,
    ]
    .into_iter()
    .flatten()
    {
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
    (rate_limits, headers_cfgs, cors_cfgs, jwt_cfgs)
}

// ---- L7 middleware helpers ----

pub(super) fn effective_rate_limit(
    cfg: &opentun_core::config::OriginRateLimitConfig,
) -> (u32, u64, u32) {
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

pub(super) async fn get_rate_limiter(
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

pub(super) fn jwks_cache_get(key: &str) -> Option<String> {
    let mut guard = match jwks_cache().lock() {
        Ok(g) => g,
        Err(_) => {
            tracing::warn!("jwks cache lock poisoned; skipping cache lookup");
            return None;
        }
    };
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

pub(super) fn jwks_cache_insert(key: &str, text: String) {
    let mut guard = match jwks_cache().lock() {
        Ok(g) => g,
        Err(poisoned) => {
            tracing::warn!("jwks cache lock poisoned; resetting cache");
            let mut g = poisoned.into_inner();
            g.clear();
            g
        }
    };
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

pub(super) fn fetch_jwks_text(input: &str) -> Option<String> {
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

pub(super) fn cors_headers_for(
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

pub(super) fn apply_request_headers(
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

pub(super) fn apply_response_headers(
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

pub(super) fn validate_http1_head(method: &str, path: &str, headers: &[(String, Vec<u8>)]) -> bool {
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
