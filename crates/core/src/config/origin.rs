use crate::config::effective_allowed_targets_from_fields;

// ---------------------------------------------------------------------------
// L7 ingress middleware configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct OriginRateLimitConfig {
    #[serde(
        default,
        alias = "max",
        alias = "limit",
        alias = "rps",
        alias = "requests_per_second"
    )]
    pub max_requests: u32,
    #[serde(default, alias = "window", alias = "window_secs")]
    pub window_seconds: u64,
    #[serde(default, alias = "burst_size")]
    pub burst: u32,
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct OriginHeaderRewriteConfig {
    #[serde(
        default,
        alias = "add_request",
        alias = "request_add_headers",
        alias = "add_request_headers"
    )]
    pub request_add: Vec<(String, String)>,
    #[serde(default, alias = "set_request", alias = "request_set_headers")]
    pub request_set: Vec<(String, String)>,
    #[serde(
        default,
        alias = "remove_request",
        alias = "strip_request",
        alias = "request_remove_headers",
        alias = "request_strip"
    )]
    pub request_remove: Vec<String>,
    #[serde(default, alias = "add_response", alias = "response_add_headers")]
    pub response_add: Vec<(String, String)>,
    #[serde(default, alias = "set_response", alias = "response_set_headers")]
    pub response_set: Vec<(String, String)>,
    #[serde(
        default,
        alias = "remove_response",
        alias = "strip_response",
        alias = "response_remove_headers",
        alias = "response_strip"
    )]
    pub response_remove: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct OriginCorsConfig {
    #[serde(default, alias = "allowed_origins", alias = "origins")]
    pub allow_origins: Vec<String>,
    #[serde(default, alias = "allowed_methods", alias = "methods")]
    pub allow_methods: Vec<String>,
    #[serde(default, alias = "allowed_headers", alias = "headers")]
    pub allow_headers: Vec<String>,
    #[serde(default, alias = "exposed_headers")]
    pub expose_headers: Vec<String>,
    #[serde(default, alias = "credentials")]
    pub allow_credentials: bool,
    #[serde(default, alias = "max_age_seconds", alias = "max_age_secs")]
    pub max_age: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OriginJwtConfig {
    #[serde(default, alias = "secret_key", alias = "signing_secret", alias = "key")]
    pub secret: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default, alias = "jwks", alias = "jwks_uri")]
    pub jwks_url: Option<String>,
    #[serde(default, alias = "algorithms", alias = "alg")]
    pub algorithm: Option<String>,
    #[serde(default = "default_true")]
    pub required: bool,
}

impl Default for OriginJwtConfig {
    fn default() -> Self {
        Self {
            secret: None,
            issuer: None,
            audience: None,
            jwks_url: None,
            algorithm: None,
            required: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OriginMiddleware {
    #[default]
    None,
    RateLimit(OriginRateLimitConfig),
    RateLimiting(OriginRateLimitConfig),
    Headers(OriginHeaderRewriteConfig),
    HeaderRewrite(OriginHeaderRewriteConfig),
    Cors(OriginCorsConfig),
    Jwt(OriginJwtConfig),
    JwtVerification(OriginJwtConfig),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct OriginIngressRule {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub service_url: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default = "default_ingress_weight")]
    pub weight: u32,
    #[serde(default)]
    pub health_check_path: Option<String>,
    // L7 middleware fields
    #[serde(default)]
    pub rate_limit: Option<OriginRateLimitConfig>,
    #[serde(default)]
    pub rate_limiting: Option<OriginRateLimitConfig>,
    #[serde(default)]
    pub rate_limiter: Option<OriginRateLimitConfig>,
    #[serde(default)]
    pub ratelimit: Option<OriginRateLimitConfig>,
    #[serde(default)]
    pub headers: Option<OriginHeaderRewriteConfig>,
    #[serde(default)]
    pub header_rewrite: Option<OriginHeaderRewriteConfig>,
    #[serde(default)]
    pub headers_rewrite: Option<OriginHeaderRewriteConfig>,
    #[serde(default)]
    pub header_manipulation: Option<OriginHeaderRewriteConfig>,
    #[serde(default)]
    pub cors: Option<OriginCorsConfig>,
    #[serde(default)]
    pub cors_policy: Option<OriginCorsConfig>,
    #[serde(default)]
    pub cors_config: Option<OriginCorsConfig>,
    #[serde(default)]
    pub jwt: Option<OriginJwtConfig>,
    #[serde(default)]
    pub jwt_verification: Option<OriginJwtConfig>,
    #[serde(default)]
    pub jwt_auth: Option<OriginJwtConfig>,
    #[serde(default)]
    pub jwt_config: Option<OriginJwtConfig>,
    #[serde(default)]
    pub middleware: Vec<OriginMiddleware>,
    #[serde(default)]
    pub middlewares: Vec<OriginMiddleware>,
    #[serde(default)]
    pub middleware_chain: Vec<OriginMiddleware>,
    #[serde(default)]
    pub middleware_pipeline: Vec<OriginMiddleware>,
    #[serde(default)]
    pub chain: Vec<OriginMiddleware>,
    // TLS upstream options
    #[serde(
        default,
        alias = "caPool",
        alias = "ca-pool",
        alias = "ca_pool_path",
        alias = "caPoolPath"
    )]
    pub ca_pool: Option<String>,
    #[serde(
        default,
        alias = "originServerName",
        alias = "origin-server-name",
        alias = "origin_server_name"
    )]
    pub origin_server_name: Option<String>,
    #[serde(
        default,
        alias = "noTLSVerify",
        alias = "no-tls-verify",
        alias = "no_tls_verify",
        alias = "insecure_skip_verify"
    )]
    pub no_tls_verify: bool,
}

fn default_ingress_weight() -> u32 {
    1
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OriginConfig {
    #[serde(default)]
    pub edge_url: String,
    #[serde(default, alias = "edges", alias = "edge-urls")]
    pub edge_urls: Vec<String>,
    #[serde(default)]
    pub tunnel_id: String,
    #[serde(default)]
    pub account_tag: String,
    #[serde(default)]
    pub tunnel_secret: String,
    #[serde(default = "default_ha")]
    pub ha_connections: u8,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub applied_version: i32,
    #[serde(default)]
    pub remotely_managed: bool,
    #[serde(default)]
    pub local_target: Option<String>,
    #[serde(default)]
    pub allowed_targets: Option<Vec<String>>,
    #[serde(default)]
    pub target_acls: Option<Vec<String>>,
    #[serde(default)]
    pub app_target_acls: Option<Vec<String>>,
    #[serde(default)]
    pub target_acl: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_app_targets: Option<Vec<String>>,
    #[serde(default)]
    pub app_allowed_targets: Option<Vec<String>>,
    #[serde(default)]
    pub target_allowlist: Option<Vec<String>>,
    // Stream/backpressure limits. The shared `max_streams` alias resolves to
    // the per-connection field; `max_streams_per_tunnel` is configured
    // separately via its own keys.
    #[serde(
        default,
        alias = "max_streams",
        alias = "max-streams",
        alias = "max_concurrent_streams",
        alias = "max-concurrent-streams",
        alias = "max_streams_per_connection",
        alias = "max-streams-per-connection",
        alias = "streams_per_connection",
        alias = "streams-per-connection"
    )]
    pub max_streams_per_connection: Option<usize>,
    #[serde(
        default,
        alias = "max_streams_per_tunnel",
        alias = "max-streams-per-tunnel",
        alias = "max_tunnel_streams",
        alias = "max-tunnel-streams",
        alias = "streams_per_tunnel",
        alias = "streams-per-tunnel"
    )]
    pub max_streams_per_tunnel: Option<usize>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub ingress: Vec<OriginIngressRule>,
    /// Runtime L3 activation is currently gated on `OPENTUN_L3_ENABLED=1`
    /// (see origin/client/edge `run` paths); this field is reserved for
    /// config-driven activation.
    #[serde(
        default,
        alias = "icmp_l3",
        alias = "icmp-l3",
        alias = "l3",
        alias = "enable_l3",
        alias = "enable-l3",
        alias = "icmp_l3_enabled"
    )]
    pub l3_enabled: bool,
    #[serde(default, alias = "l3_cidr", alias = "icmp_l3_cidr")]
    pub l3_cidr: Option<String>,
    #[serde(default, alias = "l3_mtu", alias = "icmp_l3_mtu")]
    pub l3_mtu: Option<u16>,
    #[serde(
        default,
        alias = "dev-mode",
        alias = "dev_mode",
        alias = "dev",
        alias = "insecure",
        alias = "allow_unauthenticated",
        alias = "allow-unauthenticated"
    )]
    pub dev_mode: bool,
    // TLS / CA hardening
    #[serde(
        default,
        alias = "cert",
        alias = "tls_cert",
        alias = "certificate",
        alias = "tls_cert_path",
        alias = "tls-certificate"
    )]
    pub cert_path: Option<String>,
    #[serde(
        default,
        alias = "key",
        alias = "tls_key",
        alias = "tls_key_path",
        alias = "private_key"
    )]
    pub key_path: Option<String>,
    #[serde(
        default,
        alias = "certs_dir",
        alias = "cert_dir",
        alias = "tls_certs_dir"
    )]
    pub certs_dir: Option<String>,
    #[serde(
        default,
        alias = "ca",
        alias = "ca_cert",
        alias = "ca_bundle",
        alias = "tls_ca",
        alias = "tls_ca_path",
        alias = "ca_cert_path",
        alias = "root_ca"
    )]
    pub ca_path: Option<String>,
    #[serde(
        default,
        alias = "pin",
        alias = "pinned",
        alias = "pinned_cert",
        alias = "cert_pin",
        alias = "tls_pin",
        alias = "tls_pinned_cert"
    )]
    pub pinned_cert: Option<String>,
    #[serde(
        default,
        alias = "min_tls_version",
        alias = "tls_minimum_version",
        alias = "minimum_tls_version"
    )]
    pub tls_min_version: Option<String>,
}

fn default_ha() -> u8 {
    4
}

impl Default for OriginConfig {
    fn default() -> Self {
        Self {
            edge_url: String::new(),
            edge_urls: Vec::new(),
            tunnel_id: String::new(),
            account_tag: String::new(),
            tunnel_secret: String::new(),
            ha_connections: default_ha(),
            config_path: None,
            applied_version: 0,
            remotely_managed: false,
            local_target: None,
            allowed_targets: None,
            target_acls: None,
            app_target_acls: None,
            target_acl: None,
            allowed_app_targets: None,
            app_allowed_targets: None,
            target_allowlist: None,
            max_streams_per_connection: None,
            max_streams_per_tunnel: None,
            route: None,
            ingress: Vec::new(),
            l3_enabled: false,
            l3_cidr: None,
            l3_mtu: None,
            dev_mode: false,
            cert_path: None,
            key_path: None,
            certs_dir: None,
            ca_path: None,
            pinned_cert: None,
            tls_min_version: None,
        }
    }
}

impl OriginConfig {
    /// Resolve the effective list of edge endpoints combining `edge_urls` and
    /// the backward-compatible `edge_url` field, trimming whitespace and
    /// deduplicating while preserving order.
    pub fn effective_edge_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut push_unique = |raw: &str| {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
                out.push(trimmed.to_string());
            }
        };
        for u in &self.edge_urls {
            push_unique(u);
        }
        push_unique(&self.edge_url);
        out
    }

    /// Resolve the effective stream/backpressure limit from the configured
    /// per-connection and per-tunnel values. Per-connection takes precedence
    /// when both are set; defaults to 4096 when neither is configured.
    pub fn stream_limit(&self) -> usize {
        self.max_streams_per_connection
            .or(self.max_streams_per_tunnel)
            .unwrap_or(4096)
    }

    /// Alias for [`OriginConfig::stream_limit`].
    pub fn resolved_stream_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`OriginConfig::stream_limit`].
    pub fn effective_stream_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`OriginConfig::stream_limit`].
    pub fn max_streams(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`OriginConfig::stream_limit`].
    pub fn max_streams_limit(&self) -> usize {
        self.stream_limit()
    }

    fn acl_fields(&self) -> [&Option<Vec<String>>; 7] {
        [
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ]
    }

    /// Returns `true` if any target ACL field was explicitly configured.
    pub fn has_explicit_allowed_targets(&self) -> bool {
        self.acl_fields().iter().any(|v| v.is_some())
    }

    pub fn effective_allowed_targets(&self) -> Vec<String> {
        effective_allowed_targets_from_fields(&self.acl_fields())
    }

    /// Resolve effective target ACLs combining config fields with
    /// `OPENTUN_ALLOWED_TARGETS` env overrides. When no ACL field is set in
    /// config and the env var is non-empty, env targets replace the default
    /// `"*"` wildcard rather than appending to it.
    pub fn effective_allowed_targets_with_env(&self) -> Vec<String> {
        let env_targets = crate::allowed_targets_from_env();
        if !self.has_explicit_allowed_targets() && !env_targets.is_empty() {
            return env_targets;
        }
        let mut out = self.effective_allowed_targets();
        for t in env_targets {
            if !out.contains(&t) {
                out.push(t);
            }
        }
        out
    }

    pub fn target_allowed(&self, target: &str) -> bool {
        crate::target_allowed(target, &self.effective_allowed_targets())
    }
}
