//! Per-app host:port target ACL helpers (Olm-style granular access).

use serde::{Deserialize, Serialize};

/// A single target ACL rule: an app/tunnel identifier plus the list of
/// host:port targets it is permitted to reach.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetAclRule {
    #[serde(default, alias = "app", alias = "name", alias = "id")]
    pub app: String,
    #[serde(
        default,
        alias = "targets",
        alias = "allowed_targets",
        alias = "allow",
        alias = "allowed"
    )]
    pub targets: Vec<String>,
}

/// Container for a set of per-app target ACLs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetAclConfig {
    #[serde(default, alias = "rules", alias = "acls", alias = "entries")]
    pub target_acls: Vec<TargetAclRule>,
}

/// Normalize a target string for matching.
pub fn normalize_target(t: &str) -> String {
    t.trim().to_ascii_lowercase()
}

/// Split a (possibly bracketed) host:port string into (host, port).
fn split_host_port(s: &str) -> (&str, &str) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            let host_end = idx + 2; // include brackets
            let host = &s[..host_end];
            let after = &rest[idx + 1..];
            if let Some(port) = after.strip_prefix(':') {
                return (host, port);
            }
            return (host, "");
        }
    }
    if s.matches(':').count() == 1 {
        let mut it = s.splitn(2, ':');
        let h = it.next().unwrap_or(s);
        let p = it.next().unwrap_or("");
        return (h, p);
    }
    (s, "")
}

fn has_port_separator(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            return rest[idx + 1..].starts_with(':');
        }
        return false;
    }
    s.matches(':').count() == 1
}

/// Collect allowed targets from process environment variables.
pub fn allowed_targets_from_env() -> Vec<String> {
    let mut out = Vec::new();
    for var in [
        "OPENTUN_ALLOWED_TARGETS",
        "OPENTUN_TARGET_ACL",
        "OPENTUN_CLIENT_TARGET_ACL",
        "OPENTUN_TARGET_ALLOWLIST",
    ] {
        if let Ok(v) = std::env::var(var) {
            for part in v.split(',') {
                let t = part.trim();
                if !t.is_empty() && !out.contains(&t.to_string()) {
                    out.push(t.to_string());
                }
            }
        }
    }
    out
}
/// Returns true if `target` is permitted by `allowed`.
///
/// IPv6 literals carrying a port must be bracketed (e.g. `[::1]:80`);
/// unbracketed IPv6 addresses are treated as host-only (no port).
///
/// This check is **fail-closed**: an empty `allowed` list denies every target.
/// To permit all targets explicitly, include an entry such as `*`, `any` or
/// `all` in `allowed`. Entries may be exact `host:port`, `host:*` (any port),
/// `*:port` (any host), `host` (any port for that host) or `*` (allow all).
pub fn target_allowed(target: &str, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return false;
    }
    let t = normalize_target(target);
    for a in allowed {
        let a = normalize_target(a);
        if a == "*" || a == "any" || a == "all" {
            return true;
        }
        if a == t {
            return true;
        }
        if has_port_separator(&a) {
            let (ah, ap) = split_host_port(&a);
            let (th, tp) = split_host_port(&t);
            let host_ok = ah == "*" || ah == th;
            let port_ok = ap == "*" || ap.is_empty() || ap == tp;
            if host_ok && port_ok {
                return true;
            }
        } else {
            // allowed entry without port: match host only
            let (th, _) = split_host_port(&t);
            if a == th {
                return true;
            }
        }
    }
    false
}

/// Alias helpers.
pub fn is_target_allowed(target: &str, allowed: &[String]) -> bool {
    target_allowed(target, allowed)
}
pub fn app_target_allowed(target: &str, allowed: &[String]) -> bool {
    target_allowed(target, allowed)
}
pub fn allowed_target(target: &str, allowed: &[String]) -> bool {
    target_allowed(target, allowed)
}
pub fn target_acl_allows(target: &str, allowed: &[String]) -> bool {
    target_allowed(target, allowed)
}
pub fn acl_allows_target(target: &str, allowed: &[String]) -> bool {
    target_allowed(target, allowed)
}

/// Check a target against a per-app ACL config, looking up the app's allowed
/// targets.
///
/// Fail-closed semantics:
/// - If a rule exists for `app`, its `targets` list is authoritative; an empty
///   list denies all targets for that app (it does **not** fall back to the
///   global list).
/// - If no rule exists for `app`, the global list is consulted (which itself
///   is fail-closed when empty).
pub fn target_allowed_for_app(
    app: &str,
    target: &str,
    rules: &[TargetAclRule],
    global: &[String],
) -> bool {
    let app = normalize_target(app);
    if let Some(rule) = rules.iter().find(|r| normalize_target(&r.app) == app) {
        return target_allowed(target, &rule.targets);
    }
    target_allowed(target, global)
}

/// Convenience: collect allowed targets from many sources.
pub fn collect_allowed(sources: &[&[String]]) -> Vec<String> {
    let mut out = Vec::new();
    for s in sources {
        for t in *s {
            if !out.contains(t) {
                out.push(t.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        let allowed = vec!["127.0.0.1:80".to_string()];
        assert!(target_allowed("127.0.0.1:80", &allowed));
        assert!(!target_allowed("127.0.0.1:90", &allowed));
        assert!(!target_allowed("10.0.0.1:80", &allowed));
    }

    #[test]
    fn empty_denies_all() {
        assert!(!target_allowed("anything:1", &[]));
    }

    #[test]
    fn explicit_allow_all() {
        let allowed = vec!["*".to_string()];
        assert!(target_allowed("anything:1", &allowed));
    }

    #[test]
    fn wildcard() {
        let allowed = vec!["*".to_string()];
        assert!(target_allowed("x:1", &allowed));
        let allowed = vec!["127.0.0.1:*".to_string()];
        assert!(target_allowed("127.0.0.1:99", &allowed));
    }
}
