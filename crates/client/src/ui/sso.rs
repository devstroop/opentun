use super::state::ClientUiState;
use std::sync::{Arc, Mutex};

pub(super) fn sso_jwt_policy_from_env() -> Option<opentun_core::jwt::JwtPolicy> {
    let env_opt = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let secret = env_opt("OPENTUN_SSO_JWT_SECRET");
    let public_key_pem = env_opt("OPENTUN_SSO_JWT_PUBLIC_KEY_PEM");
    if secret.is_none() && public_key_pem.is_none() {
        return None;
    }
    let algorithms = env_opt("OPENTUN_SSO_JWT_ALGORITHMS")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Some(opentun_core::jwt::JwtPolicy::new(
        opentun_core::jwt::JwtConfig {
            issuer: env_opt("OPENTUN_SSO_JWT_ISSUER"),
            audience: env_opt("OPENTUN_SSO_JWT_AUDIENCE"),
            secret,
            public_key_pem,
            algorithms,
            ..Default::default()
        },
    ))
}

pub(super) fn sso_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .connect_timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap_or_default()
        })
        .clone()
}

pub(super) fn json_string_vec(val: Option<&serde_json::Value>) -> Vec<String> {
    match val {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .collect(),
        Some(serde_json::Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

pub(super) async fn exchange_sso_code(
    state: &Arc<Mutex<ClientUiState>>,
    state_tok: &str,
    code: &str,
) -> Result<(), &'static str> {
    let (pending, token_url, client_id, redirect_uri, jwt_policy, dev_mode) = {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let token_url = st
            .effective_sso_token_url()
            .ok_or("SSO token endpoint is not configured.")?;
        let jwt_policy = st.sso_jwt_policy.clone();
        let allow_unverified_dev = cfg!(any(not(feature = "production"), feature = "dev-tls"));
        let dev_mode = st.dev_mode && allow_unverified_dev;
        if st.dev_mode && !allow_unverified_dev {
            tracing::warn!(
                "dev_mode requested in production build; ignoring unverified SSO bypass"
            );
        }
        if jwt_policy.is_none() && !dev_mode {
            return Err("SSO JWT verification policy is not configured (set OPENTUN_SSO_JWT_*).");
        }
        let pending = st
            .take_pending_sso_state(state_tok)
            .ok_or("Invalid or expired SSO state.")?;
        (
            pending,
            token_url,
            st.sso_client_id.clone(),
            st.sso_redirect_uri.clone(),
            jwt_policy,
            dev_mode,
        )
    };

    let mut params = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("code_verifier", pending.verifier),
    ];
    if let Some(cid) = client_id {
        params.push(("client_id", cid));
    }
    if let Some(ru) = redirect_uri {
        params.push(("redirect_uri", ru));
    }

    let resp = sso_http_client()
        .post(&token_url)
        .form(&params)
        .send()
        .await
        .map_err(|_| "SSO token exchange failed.")?;
    if !resp.status().is_success() {
        return Err("SSO token exchange rejected.");
    }
    let token_json: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| "Invalid SSO token response.")?;

    let (user, org, edge_addr, targets) = if let Some(policy) = jwt_policy {
        let tok = token_json
            .get("id_token")
            .or_else(|| token_json.get("access_token"))
            .and_then(|v| v.as_str())
            .ok_or("Missing verified ID token in SSO response.")?;
        let claims =
            opentun_core::jwt::verify_oidc_token_with_policy(tok, &policy, Some(&pending.nonce))
                .map_err(|_| "Invalid SSO ID token signature or claims.")?;
        let user = claims
            .extra
            .get("email")
            .or_else(|| claims.extra.get("preferred_username"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or(claims.sub.clone())
            .unwrap_or_default();
        let org = claims
            .extra
            .get("org")
            .or_else(|| claims.extra.get("org_name"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let edge_addr = claims
            .extra
            .get("edge_addr")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let targets = json_string_vec(claims.extra.get("allowed_targets"));
        (user, org, edge_addr, targets)
    } else if dev_mode && cfg!(any(not(feature = "production"), feature = "dev-tls")) {
        tracing::warn!(
            "dev_mode enabled: accepting unverified SSO token response without JWT validation"
        );
        let user = token_json
            .get("user")
            .or_else(|| token_json.get("email"))
            .or_else(|| token_json.get("sub"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let org = token_json
            .get("org")
            .or_else(|| token_json.get("org_name"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let edge_addr = token_json
            .get("edge_addr")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let targets = json_string_vec(token_json.get("allowed_targets"));
        (user, org, edge_addr, targets)
    } else {
        return Err("SSO JWT verification policy is not configured (set OPENTUN_SSO_JWT_*).");
    };

    if user.trim().is_empty() {
        return Err("SSO response did not include an authenticated user.");
    }

    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    st.apply_verified_sso_identity(&user, org.as_deref(), edge_addr.as_deref(), targets);
    Ok(())
}
