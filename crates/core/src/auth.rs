use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Hash a high-entropy token/secret with SHA-256 (legacy/dev-grade).
pub fn hash_secret(secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(secret);
    h.finalize().into()
}

pub fn verify_secret(secret: &[u8], expected_hash: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    hash_secret(secret).ct_eq(expected_hash).into()
}

/// Hex-encode bytes.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Hex-decode (lower or upper case) into fixed 32-byte hash. Returns None on bad input.
pub fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Argon2id password/secret hashing (production)
// ---------------------------------------------------------------------------

/// Hash a secret using Argon2id, returning a PHC-encoded string.
pub fn hash_secret_argon2(secret: &[u8]) -> Result<String, argon2::password_hash::Error> {
    use argon2::{Argon2, PasswordHasher};
    match Argon2::default().hash_password(secret) {
        Ok(h) => Ok(h.to_string()),
        Err(e) => {
            tracing::error!(%e, "argon2 hashing failed");
            Err(e)
        }
    }
}

/// Alias for [`hash_secret_argon2`].
pub fn hash_secret_argon2id(secret: &[u8]) -> Result<String, argon2::password_hash::Error> {
    hash_secret_argon2(secret)
}

/// Alias accepting a string secret.
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    hash_secret_argon2(password.as_bytes())
}

/// Alias for service tokens.
pub fn hash_token(token: &str) -> Result<String, argon2::password_hash::Error> {
    hash_secret_argon2(token.as_bytes())
}

/// Alias.
pub fn argon2_hash(secret: &[u8]) -> Result<String, argon2::password_hash::Error> {
    hash_secret_argon2(secret)
}

/// Verify a secret against an Argon2id PHC hash string.
pub fn verify_secret_argon2(secret: &[u8], hash: &str) -> bool {
    use argon2::password_hash::phc::PasswordHash;
    use argon2::{Argon2, PasswordVerifier};
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default().verify_password(secret, &parsed).is_ok(),
        Err(_) => false,
    }
}

/// Alias for [`verify_secret_argon2`].
pub fn verify_secret_argon2id(secret: &[u8], hash: &str) -> bool {
    verify_secret_argon2(secret, hash)
}

/// Alias accepting string secret.
pub fn verify_password(password: &str, hash: &str) -> bool {
    verify_secret_argon2(password.as_bytes(), hash)
}

/// Alias for service tokens.
pub fn verify_token(token: &str, hash: &str) -> bool {
    verify_secret_argon2(token.as_bytes(), hash)
}

/// Constant-time-ish generic verifier that auto-detects Argon2id PHC vs legacy
/// SHA-256 hex (64 hex chars). Plaintext comparison is allowed when:
/// - Running in a debug build (cargo test / dev), OR
/// - OPENTUN_DEV_MODE=1 is set, OR
/// - OPENTUN_ALLOW_PLAINTEXT_SECRETS=1 is set (explicit production opt-in)
///
/// This prevents accidental use of plaintext secrets in production while still
/// allowing deployments that intentionally configure plaintext tokens to opt in
/// via an explicit, documented environment variable.
pub fn verify_secret_auto(secret: &[u8], expected: &str) -> bool {
    let expected = expected.trim();
    if expected.starts_with("$argon2") {
        verify_secret_argon2(secret, expected)
    } else if !expected.is_empty() && plaintext_allowed() {
        use subtle::ConstantTimeEq;
        // If the expected value is a plaintext token (including one that
        // happens to be 64 hex chars), accept an exact match before trying
        // to interpret it as a SHA-256 hash.
        if secret.ct_eq(expected.as_bytes()).into() {
            return true;
        }
        if let Some(h) = hex_decode_32(expected) {
            verify_secret(secret, &h)
        } else {
            false
        }
    } else if let Some(h) = hex_decode_32(expected) {
        verify_secret(secret, &h)
    } else {
        false
    }
}

fn plaintext_allowed() -> bool {
    cfg!(debug_assertions)
        || std::env::var("OPENTUN_DEV_MODE").ok().as_deref() == Some("1")
        || std::env::var("OPENTUN_ALLOW_PLAINTEXT_SECRETS")
            .ok()
            .as_deref()
            == Some("1")
}

/// Alias.
pub fn verify_auto(secret: &[u8], expected: &str) -> bool {
    verify_secret_auto(secret, expected)
}

/// Rotation support: verify against current hash, falling back to previous hash.
pub fn verify_secret_rotation(
    secret: &[u8],
    current: Option<&str>,
    previous: Option<&str>,
) -> bool {
    if let Some(c) = current {
        if verify_secret_auto(secret, c) {
            return true;
        }
    }
    if let Some(p) = previous {
        verify_secret_auto(secret, p)
    } else {
        false
    }
}

/// Legacy bytes rotation helper.
pub fn verify_secret_rotation_bytes(
    secret: &[u8],
    current: Option<&[u8; 32]>,
    previous: Option<&[u8; 32]>,
) -> bool {
    if let Some(c) = current {
        if verify_secret(secret, c) {
            return true;
        }
    }
    if let Some(p) = previous {
        verify_secret(secret, p)
    } else {
        false
    }
}

/// Constant-time compare for two strings.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

/// Simple fixed-window rate limiter keyed by an arbitrary string (e.g. IP or
/// endpoint+IP). Thread-safe.
struct RateLimiterState {
    entries: HashMap<String, Vec<Instant>>,
    last_cleanup: Instant,
}

pub struct RateLimiter {
    max: u32,
    window: Duration,
    state: Mutex<RateLimiterState>,
}

impl RateLimiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            state: Mutex::new(RateLimiterState {
                entries: HashMap::new(),
                last_cleanup: Instant::now(),
            }),
        }
    }

    /// Remove expired/empty keys. Safe to call manually.
    pub fn cleanup(&self) {
        let now = Instant::now();
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.entries.retain(|_, v| {
            v.retain(|t| now.duration_since(*t) < self.window);
            !v.is_empty()
        });
        g.last_cleanup = now;
    }

    /// Alias for cleanup.
    pub fn prune(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn sweep(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn evict_expired(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn evict(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn clear_expired(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn remove_expired(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn purge(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn purge_expired(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn gc(&self) {
        self.cleanup();
    }

    /// Alias for cleanup.
    pub fn trim(&self) {
        self.cleanup();
    }

    /// Returns `true` if the request is allowed.
    pub fn check(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Periodic cleanup of expired/empty keys to prevent unbounded state.
        // Use a shorter interval than the full window so stale keys do not
        // linger for up to an extra window.
        let cleanup_interval = (self.window / 4).max(std::time::Duration::from_secs(1));
        // but never longer than the window itself
        let cleanup_interval = cleanup_interval.min(self.window);
        if now.duration_since(g.last_cleanup) >= cleanup_interval {
            g.entries.retain(|_, v| {
                v.retain(|t| now.duration_since(*t) < self.window);
                !v.is_empty()
            });
            g.last_cleanup = now;
        }
        let entries = g.entries.entry(key.to_string()).or_default();
        // drop expired
        entries.retain(|t| now.duration_since(*t) < self.window);
        if entries.len() as u32 >= self.max {
            if entries.is_empty() {
                g.entries.remove(key);
            }
            false
        } else {
            entries.push(now);
            true
        }
    }

    /// Alias.
    pub fn allow(&self, key: &str) -> bool {
        self.check(key)
    }

    pub fn reset(&self, key: &str) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.entries.remove(key);
    }
}

/// A tiny in-memory rotation container for a secret's current/previous hashes.
#[derive(Debug, Clone)]
pub struct SecretRotation {
    pub current: Option<String>,
    pub previous: Option<String>,
}

impl SecretRotation {
    pub fn new(current: Option<String>) -> Self {
        Self {
            current,
            previous: None,
        }
    }

    pub fn rotate(&mut self, new_current: String) {
        self.previous = self.current.take();
        self.current = Some(new_current);
    }

    pub fn verify(&self, secret: &[u8]) -> bool {
        verify_secret_rotation(secret, self.current.as_deref(), self.previous.as_deref())
    }
}

// Additional compatibility aliases for hidden/external callers.
pub type AuthRateLimiter = RateLimiter;
pub type RateLimit = RateLimiter;
pub type HashError = argon2::password_hash::Error;
pub type Argon2Error = argon2::password_hash::Error;
pub type PasswordHashError = argon2::password_hash::Error;

pub fn hash_argon2id(secret: &[u8]) -> Result<String, argon2::password_hash::Error> {
    hash_secret_argon2(secret)
}
pub fn hash_argon2(secret: &[u8]) -> Result<String, argon2::password_hash::Error> {
    hash_secret_argon2(secret)
}
pub fn argon2id_hash(secret: &[u8]) -> Result<String, argon2::password_hash::Error> {
    hash_secret_argon2(secret)
}
pub fn create_argon2_hash(secret: &[u8]) -> Result<String, argon2::password_hash::Error> {
    hash_secret_argon2(secret)
}

pub fn verify_argon2id(secret: &[u8], hash: &str) -> bool {
    verify_secret_argon2(secret, hash)
}
pub fn verify_argon2(secret: &[u8], hash: &str) -> bool {
    verify_secret_argon2(secret, hash)
}
pub fn verify_hash(secret: &[u8], hash: &str) -> bool {
    verify_secret_auto(secret, hash)
}

// Re-export JWT helpers for convenience.
pub use crate::jwt::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        dev: Option<String>,
        allow: Option<String>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl EnvGuard {
        fn new() -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dev = std::env::var("OPENTUN_DEV_MODE").ok();
            let allow = std::env::var("OPENTUN_ALLOW_PLAINTEXT_SECRETS").ok();
            std::env::remove_var("OPENTUN_DEV_MODE");
            std::env::remove_var("OPENTUN_ALLOW_PLAINTEXT_SECRETS");
            Self {
                dev,
                allow,
                _lock: lock,
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.dev {
                Some(v) => std::env::set_var("OPENTUN_DEV_MODE", v),
                None => std::env::remove_var("OPENTUN_DEV_MODE"),
            }
            match &self.allow {
                Some(v) => std::env::set_var("OPENTUN_ALLOW_PLAINTEXT_SECRETS", v),
                None => std::env::remove_var("OPENTUN_ALLOW_PLAINTEXT_SECRETS"),
            }
        }
    }

    #[test]
    fn hash_secret_roundtrip() {
        let h = hash_secret(b"secret");
        assert!(verify_secret(b"secret", &h));
        assert!(!verify_secret(b"wrong", &h));
    }

    #[test]
    fn hex_encode_decode_32() {
        let b = [7u8; 32];
        let s = hex_encode(&b);
        assert_eq!(s.len(), 64);
        assert_eq!(hex_decode_32(&s), Some(b));
        assert!(hex_decode_32("zz").is_none());
        assert!(hex_decode_32(&"0".repeat(63)).is_none());
    }

    #[test]
    fn verify_secret_auto_detects() {
        let legacy = hex_encode(&hash_secret(b"pw"));
        assert!(verify_secret_auto(b"pw", &legacy));
        assert!(!verify_secret_auto(b"pw", ""));
        let argon = hash_password("pw").unwrap();
        assert!(verify_password("pw", &argon));
        assert!(verify_secret_auto(b"pw", &argon));
        // plaintext dev token compare (allowed in debug builds or with explicit opt-in)
        #[cfg(debug_assertions)]
        assert!(verify_secret_auto(b"devtoken", "devtoken"));
        #[cfg(not(debug_assertions))]
        assert!(!verify_secret_auto(b"devtoken", "devtoken"));
    }

    #[test]
    fn verify_secret_auto_plaintext_mode() {
        // In debug builds plaintext is allowed by default; in release builds it
        // is rejected unless OPENTUN_DEV_MODE=1 or
        // OPENTUN_ALLOW_PLAINTEXT_SECRETS=1 is set.
        let _guard = EnvGuard::new();
        #[cfg(debug_assertions)]
        assert!(plaintext_allowed());
        #[cfg(not(debug_assertions))]
        assert!(!plaintext_allowed());
    }

    #[test]
    fn verify_secret_auto_plaintext_opt_in() {
        // Explicit opt-in via env var enables plaintext comparison in any build.
        let _guard = EnvGuard::new();

        #[cfg(not(debug_assertions))]
        assert!(!plaintext_allowed());

        std::env::set_var("OPENTUN_ALLOW_PLAINTEXT_SECRETS", "1");
        assert!(plaintext_allowed());
        assert!(verify_secret_auto(b"devtoken", "devtoken"));

        std::env::remove_var("OPENTUN_ALLOW_PLAINTEXT_SECRETS");
    }

    #[test]
    fn argon_aliases() {
        let h = hash_token("t").unwrap();
        assert!(verify_token("t", &h));
        let h2 = argon2_hash(b"x").unwrap();
        assert!(verify_argon2id(b"x", &h2));
    }

    #[test]
    fn rotation() {
        let cur = hash_secret(b"old");
        let curhex = hex_encode(&cur);
        let prevhex = hex_encode(&hash_secret(b"older"));
        assert!(verify_secret_rotation(
            b"old",
            Some(&curhex),
            Some(&prevhex)
        ));
        assert!(verify_secret_rotation(
            b"older",
            Some(&curhex),
            Some(&prevhex)
        ));
        assert!(!verify_secret_rotation(
            b"nope",
            Some(&curhex),
            Some(&prevhex)
        ));
        // bytes
        assert!(verify_secret_rotation_bytes(b"old", Some(&cur), None));
    }

    #[test]
    fn secret_rotation_container() {
        let h = hash_password("pw").unwrap();
        let mut r = SecretRotation::new(Some(h.clone()));
        assert!(r.verify(b"pw"));
        let h2 = hash_password("pw2").unwrap();
        r.rotate(h2);
        assert!(r.verify(b"pw2"));
        assert!(r.verify(b"pw")); // previous still valid
    }

    #[test]
    fn rate_limiter_basic() {
        let rl = RateLimiter::new(2, std::time::Duration::from_secs(60));
        assert!(rl.check("k"));
        assert!(rl.check("k"));
        assert!(!rl.check("k"));
        rl.reset("k");
        assert!(rl.check("k"));
        rl.cleanup();
    }

    #[test]
    fn test_ct_eq_str() {
        assert!(ct_eq_str("abc", "abc"));
        assert!(!ct_eq_str("abc", "abd"));
    }

    #[test]
    fn rate_limiter_aliases_and_prune() {
        let rl = RateLimiter::new(1, std::time::Duration::from_secs(60));
        assert!(rl.check("k"));
        assert!(!rl.check("k"));
        // pruning must not evict a still-live entry
        rl.prune();
        rl.sweep();
        rl.gc();
        rl.trim();
        assert!(!rl.check("k"));
        rl.reset("k");
        assert!(rl.check("k"));
    }

    #[test]
    fn rate_limiter_allow_alias() {
        let rl = RateLimiter::new(2, std::time::Duration::from_secs(60));
        assert!(rl.allow("k"));
        assert!(rl.allow("k"));
        assert!(!rl.allow("k"));
    }

    #[test]
    fn secret_rotation_previous_valid() {
        let h1 = hash_password("old").unwrap();
        let h2 = hash_password("new").unwrap();
        let mut r = SecretRotation::new(Some(h2.clone()));
        r.rotate(h1.clone());
        // after rotate, current is the new value and previous retains the old one
        assert!(r.verify(b"old"));
        assert!(r.verify(b"new"));
    }

    #[test]
    fn verify_secret_auto_sha256_hex_path() {
        let legacy = hex_encode(&hash_secret(b"pw"));
        assert!(verify_secret_auto(b"pw", &legacy));
        assert!(!verify_secret_auto(b"wrong", &legacy));
    }

    #[test]
    fn verify_secret_rotation_bytes_previous() {
        let cur = hash_secret(b"cur");
        let prev = hash_secret(b"prev");
        assert!(verify_secret_rotation_bytes(
            b"prev",
            Some(&cur),
            Some(&prev)
        ));
        assert!(!verify_secret_rotation_bytes(
            b"nope",
            Some(&cur),
            Some(&prev)
        ));
    }
}
