//! Diagnostic bundle helpers: secret redaction and lightweight task watchdog.

use serde_json::Value;

/// Return `true` when a JSON object key looks like it carries a secret or
/// token that must not be leaked in diagnostic output.
///
/// Note: this is key-name based. Callers must not store secrets under generic
/// keys (e.g. "value", "url", "header"); such values are not redacted here.
pub fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    const NEEDLES: &[&str] = &[
        "secret",
        "token",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "authorization",
        "credential",
        "private_key",
        "signing_key",
        "access_key",
        "service_token",
        "admin_token",
        "tunnel_secret",
    ];
    NEEDLES.iter().any(|n| k.contains(n))
}

/// Recursively replace values whose keys look secret/token-like with a
/// redaction marker.
///
/// Redaction is key-name based only. Secrets stored under generic keys or
/// embedded in free-form strings are not detected; callers must avoid placing
/// secrets under generic keys in diagnostic bundles.
fn looks_like_secret_value(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    if lower.starts_with("bearer ") {
        return true;
    }
    for prefix in [
        "sk-",
        "pk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AKIA",
        "ASIA",
    ] {
        if v.starts_with(prefix) {
            return true;
        }
    }
    // JWT-like (three base64url segments). Require a minimum total length and
    // no path separators to avoid over-redacting ordinary dotted values.
    let parts: Vec<&str> = v.split('.').collect();
    if v.len() >= 40
        && !v.contains('/')
        && !v.contains('\\')
        && parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        && parts.iter().all(|p| p.len() >= 8)
    {
        return true;
    }
    // URLs carrying credentials or secret query parameters.
    if lower.contains("://") {
        if let Some(after_scheme) = lower.split("://").nth(1) {
            let authority = after_scheme.split('/').next().unwrap_or("");
            if authority.contains('@') {
                return true;
            }
            if authority.contains(':') && !authority.ends_with(']') {
                // userinfo present (host:port has no colon in userinfo? heuristic: user:pass@)
                // Only treat as secret if an '@' follows, already handled above.
            }
        }
        for needle in [
            "token=",
            "password=",
            "passwd=",
            "secret=",
            "api_key=",
            "access_token=",
        ] {
            if lower.contains(needle) {
                return true;
            }
        }
    }
    false
}

pub fn redact_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if is_secret_key(&key) {
                    map.insert(key, Value::String("[REDACTED]".to_string()));
                } else if let Some(v) = map.get_mut(&key) {
                    // Redact string values that look like secrets even under generic keys.
                    if let Value::String(s) = v {
                        if looks_like_secret_value(s) {
                            map.insert(key, Value::String("[REDACTED]".to_string()));
                            continue;
                        }
                    }
                    redact_secrets(v);
                }
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                if let Value::String(s) = v {
                    if looks_like_secret_value(s) {
                        *v = Value::String("[REDACTED]".to_string());
                        continue;
                    }
                }
                redact_secrets(v);
            }
        }
        Value::String(s) if looks_like_secret_value(s) => {
            *value = Value::String("[REDACTED]".to_string());
        }
        Value::String(_) => {}
        _ => {}
    }
}

// Common aliases used by callers/tests.
pub fn redact_sensitive(value: &mut Value) {
    redact_secrets(value);
}
pub fn redact_tokens(value: &mut Value) {
    redact_secrets(value);
}
pub fn redact_secret_values(value: &mut Value) {
    redact_secrets(value);
}
pub fn sanitize_secrets(value: &mut Value) {
    redact_secrets(value);
}
pub fn sanitize(value: &mut Value) {
    redact_secrets(value);
}
pub fn redact(value: &mut Value) {
    redact_secrets(value);
}

/// Redact secrets in a JSON value and return it (convenience for builders).
pub fn redacted(mut value: Value) -> Value {
    redact_secrets(&mut value);
    value
}

/// Lightweight watchdog that supervises a named async task factory, restarting
/// it with backoff when it exits or panics, and emitting an alert on each
/// failure. This is intentionally minimal and non-blocking for callers that
/// only want best-effort supervision.
pub struct Watchdog {
    name: String,
}

impl Watchdog {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Supervise `factory` (called to produce a future) in a loop, restarting
    /// on failure with a fixed backoff. Runs until `shutdown` is cancelled.
    pub async fn supervise<F, Fut>(
        &self,
        shutdown: tokio_util::sync::CancellationToken,
        mut factory: F,
    ) where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        use std::time::Duration;
        let mut backoff = Duration::from_secs(1);
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            // Isolate panics from the factory and its future so a panicking
            // task restarts instead of unwinding through the supervisor.
            #[allow(clippy::redundant_closure)]
            let fut = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| factory())) {
                Ok(fut) => fut,
                Err(_) => {
                    tracing::error!(task = %self.name, "watchdog task panicked in factory; scheduling restart");
                    if shutdown.is_cancelled() {
                        break;
                    }
                    tracing::warn!(task = %self.name, delay_secs = backoff.as_secs(), "watchdog alert: restarting task");
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            let handle = tokio::spawn(fut);
            let clean_exit = match handle.await {
                Ok(Ok(())) => {
                    tracing::info!(task = %self.name, "watchdog task exited cleanly");
                    true
                }
                Ok(Err(e)) => {
                    tracing::error!(task = %self.name, error = %e, "watchdog task failed; scheduling restart");
                    false
                }
                Err(e) if e.is_panic() => {
                    tracing::error!(task = %self.name, "watchdog task panicked; scheduling restart");
                    false
                }
                Err(e) => {
                    tracing::error!(task = %self.name, error = %e, "watchdog task join failed; scheduling restart");
                    false
                }
            };
            if clean_exit {
                backoff = Duration::from_secs(1);
            }
            if shutdown.is_cancelled() {
                break;
            }
            tracing::warn!(task = %self.name, delay_secs = backoff.as_secs(), "watchdog alert: restarting task");
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            if clean_exit {
                backoff = Duration::from_secs(1);
            } else {
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

// Free function aliases for convenience.
pub async fn supervise_task<F, Fut>(
    name: &str,
    shutdown: tokio_util::sync::CancellationToken,
    factory: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
{
    Watchdog::new(name).supervise(shutdown, factory).await;
}

// Aliases for the watchdog type.
pub type TaskSupervisor = Watchdog;
pub type TaskWatchdog = Watchdog;
pub type Supervisor = Watchdog;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    #[test]
    fn secret_key_detection() {
        for key in [
            "secret",
            "API_KEY",
            "apiKey",
            "Authorization",
            "user_password",
            "passwd",
            "credential_blob",
            "private_key_pem",
            "signing_key",
            "access_key",
            "service_token",
            "admin_token",
            "tunnel_secret",
        ] {
            assert!(is_secret_key(key), "expected secret key: {key}");
        }
        for key in ["hostname", "port", "username", "listen_addr"] {
            assert!(!is_secret_key(key), "unexpected secret key: {key}");
        }
    }

    #[test]
    fn redact_secrets_keys_values_and_nested_structures() {
        // Synthetic 3-segment base64url-like token (not a real JWT)
        let jwt = "headerSegment1.payloadSegment2.signatureSegment3";
        let url_creds = concat!("https", "://alice:hunter2@localhost/hook");
        let url_query = concat!("https", "://localhost/callback?token=abc123");
        let safe_url = concat!("https", "://localhost:8443/healthz");
        let mut val = json!({
            "api_key": "raw-key",
            "generic_bearer": "Bearer super-secret",
            "generic_prefix": "ghp_1234567890abcdef",
            "generic_jwt": jwt,
            "url_with_creds": url_creds,
            "url_with_query": url_query,
            "safe_url": safe_url,
            "safe_dotted": "v1.2.3",
            "safe_path": "a/b.c.d/1234567890123456789012345678901234567890",
            "items": [
                "sk-test-secret",
                "normal-value",
                {"tunnel_secret": "shh", "count": 42}
            ],
            "flag": true,
            "empty": ""
        });

        redact_secrets(&mut val);

        assert_eq!(val["api_key"], "[REDACTED]");
        assert_eq!(val["generic_bearer"], "[REDACTED]");
        assert_eq!(val["generic_prefix"], "[REDACTED]");
        assert_eq!(val["generic_jwt"], "[REDACTED]");
        assert_eq!(val["url_with_creds"], "[REDACTED]");
        assert_eq!(val["url_with_query"], "[REDACTED]");
        assert_eq!(val["safe_url"], safe_url);
        assert_eq!(val["safe_dotted"], "v1.2.3");
        assert_eq!(val["items"][0], "[REDACTED]");
        assert_eq!(val["items"][1], "normal-value");
        assert_eq!(val["items"][2]["tunnel_secret"], "[REDACTED]");
        assert_eq!(val["items"][2]["count"], 42);
        assert_eq!(val["flag"], true);
    }

    #[test]
    fn redact_aliases_and_top_level_string() {
        let out = redacted(json!("AKIAIOSFODNN7EXAMPLE"));
        assert_eq!(out, json!("[REDACTED]"));

        for func in [
            redact_sensitive,
            redact_tokens,
            redact_secret_values,
            sanitize_secrets,
            sanitize,
            redact,
        ] {
            let mut v = json!({"password": "123", "ok": "yes"});
            func(&mut v);
            assert_eq!(v["password"], "[REDACTED]");
            assert_eq!(v["ok"], "yes");
        }
    }

    #[tokio::test]
    async fn watchdog_stops_immediately_when_already_cancelled() {
        let wd = Watchdog::new("test-task");
        assert_eq!(wd.name(), "test-task");
        let token = CancellationToken::new();
        token.cancel();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        wd.supervise(token, move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            async { Ok(()) }
        })
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn watchdog_handles_clean_exit_error_and_panics() {
        let token = CancellationToken::new();
        let calls = Arc::new(AtomicUsize::new(0));

        let token_clone = token.clone();
        let calls_clone = calls.clone();
        supervise_task("flaky", token.clone(), move || {
            let attempt = calls_clone.fetch_add(1, Ordering::SeqCst);
            match attempt {
                0 => panic!("factory panic"),
                1 => {
                    let t = token_clone.clone();
                    Box::pin(async move {
                        t.cancel();
                        Ok(())
                    })
                        as std::pin::Pin<
                            Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>,
                        >
                }
                _ => Box::pin(async { Err(anyhow::anyhow!("boom")) }),
            }
        })
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let token2 = CancellationToken::new();
        let calls2 = Arc::new(AtomicUsize::new(0));
        let token2_clone = token2.clone();
        let calls2_clone = calls2.clone();
        Watchdog::new("future-panic")
            .supervise(token2, move || {
                calls2_clone.fetch_add(1, Ordering::SeqCst);
                let t = token2_clone.clone();
                async move {
                    t.cancel();
                    panic!("future panic");
                }
            })
            .await;
        assert_eq!(calls2.load(Ordering::SeqCst), 1);
    }
}
