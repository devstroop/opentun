use arc_swap::ArcSwap;
use serde::Deserialize;
use std::path::Path;
use std::sync::Arc;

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

impl OriginConfig {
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
}

impl Default for OriginConfig {
    fn default() -> Self {
        Self {
            edge_url: String::new(),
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

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TenantQuota {
    #[serde(default, alias = "max_connections", alias = "max-connections")]
    pub max_connections: Option<usize>,
    #[serde(default, alias = "max_tunnels", alias = "max-tunnels")]
    pub max_tunnels: Option<usize>,
    #[serde(default, alias = "max_public_ports", alias = "max-public-ports")]
    pub max_public_ports: Option<usize>,
    #[serde(
        default,
        alias = "requests_per_minute",
        alias = "requests-per-minute",
        alias = "rpm"
    )]
    pub requests_per_minute: Option<u64>,
    #[serde(default, alias = "max_bandwidth", alias = "max-bandwidth")]
    pub max_bandwidth: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TenantConfig {
    #[serde(
        default,
        alias = "id",
        alias = "tenant",
        alias = "account",
        alias = "account_tag"
    )]
    pub tenant_id: String,
    #[serde(default, alias = "name")]
    pub name: Option<String>,
    #[serde(default, alias = "max_connections", alias = "max-connections")]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub quota: Option<TenantQuota>,
    #[serde(default)]
    pub quotas: Option<TenantQuota>,
}

/// TLS routing mode for the edge eyeball/data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsRoutingMode {
    #[default]
    #[serde(
        alias = "terminate",
        alias = "termination",
        alias = "l7",
        alias = "http"
    )]
    Terminate,
    #[serde(
        alias = "passthrough",
        alias = "pass_through",
        alias = "sni_passthrough",
        alias = "sni-passthrough",
        alias = "tcp",
        alias = "raw",
        alias = "l4"
    )]
    Passthrough,
}

impl TlsRoutingMode {
    pub fn is_passthrough(&self) -> bool {
        matches!(self, TlsRoutingMode::Passthrough)
    }
    pub fn is_terminate(&self) -> bool {
        matches!(self, TlsRoutingMode::Terminate)
    }
}

// Back-compat aliases.
pub type TlsMode = TlsRoutingMode;
pub type RoutingMode = TlsRoutingMode;
pub type ProxyMode = TlsRoutingMode;
pub type SniMode = TlsRoutingMode;
pub type EdgeTlsMode = TlsRoutingMode;

/// DNS-01 specific configuration.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Dns01Config {
    #[serde(default, alias = "provider", alias = "dns_provider")]
    pub provider: Option<String>,
    #[serde(default, alias = "provider_type")]
    pub provider_type: Option<String>,
    #[serde(
        default,
        alias = "cloudflare_api_token",
        alias = "cf_api_token",
        alias = "api_token"
    )]
    pub cloudflare_api_token: Option<String>,
    #[serde(
        default,
        alias = "cloudflare_zone_id",
        alias = "cf_zone_id",
        alias = "zone_id"
    )]
    pub cloudflare_zone_id: Option<String>,
    #[serde(default, alias = "zone", alias = "dns_zone")]
    pub zone: Option<String>,
    #[serde(default, alias = "webhook_url")]
    pub webhook_url: Option<String>,
    #[serde(default, alias = "webhook_method")]
    pub webhook_method: Option<String>,
    #[serde(default, alias = "hook_command", alias = "exec_hook")]
    pub hook_command: Option<String>,
    #[serde(
        default,
        alias = "propagation_timeout",
        alias = "propagation_timeout_secs"
    )]
    pub propagation_timeout_secs: Option<u64>,
    #[serde(default, alias = "poll_interval", alias = "poll_interval_secs")]
    pub poll_interval_secs: Option<u64>,
    #[serde(default, alias = "ttl", alias = "dns_ttl")]
    pub dns_ttl: Option<u32>,
}

impl std::fmt::Debug for Dns01Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dns01Config")
            .field("provider", &self.provider)
            .field("provider_type", &self.provider_type)
            .field(
                "cloudflare_api_token",
                &self.cloudflare_api_token.as_ref().map(|_| "[redacted]"),
            )
            .field("cloudflare_zone_id", &self.cloudflare_zone_id)
            .field("zone", &self.zone)
            .field("webhook_url", &self.webhook_url)
            .field("webhook_method", &self.webhook_method)
            .field("hook_command", &self.hook_command)
            .field("propagation_timeout_secs", &self.propagation_timeout_secs)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("dns_ttl", &self.dns_ttl)
            .finish()
    }
}

/// ACME provisioning configuration (optional).
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "email_address", alias = "account_email")]
    pub email: Option<String>,
    #[serde(default, alias = "domains_list", alias = "hostnames")]
    pub domains: Vec<String>,
    #[serde(
        default,
        alias = "challenge_type",
        alias = "challenge_kind",
        alias = "method"
    )]
    pub challenge: String,
    #[serde(default, alias = "directory", alias = "acme_directory", alias = "ca")]
    pub directory_url: Option<String>,
    #[serde(
        default,
        alias = "certs_dir",
        alias = "certificates_dir",
        alias = "storage_dir"
    )]
    pub cert_dir: Option<String>,
    #[serde(default, alias = "certificate_path", alias = "cert")]
    pub cert_path: Option<String>,
    #[serde(default, alias = "key_path", alias = "private_key_path", alias = "key")]
    pub key_path: Option<String>,
    #[serde(default, alias = "renew_days", alias = "renewal_days")]
    pub renew_before_days: Option<u64>,
    #[serde(default, alias = "account_key")]
    pub account_key_path: Option<String>,
    #[serde(default, alias = "accept_terms", alias = "agree_tos")]
    pub accept_tos: bool,
    #[serde(default, alias = "tos_accepted")]
    pub tos_accepted: bool,

    // DNS-01 settings.
    #[serde(
        default,
        alias = "dns_provider",
        alias = "dns01_provider",
        alias = "provider"
    )]
    pub dns_provider: Option<String>,
    #[serde(default, alias = "dns_provider_type", alias = "provider_type")]
    pub dns_provider_type: Option<String>,
    #[serde(
        default,
        alias = "cloudflare_api_token",
        alias = "cf_api_token",
        alias = "api_token"
    )]
    pub cloudflare_api_token: Option<String>,
    #[serde(
        default,
        alias = "cloudflare_zone_id",
        alias = "cf_zone_id",
        alias = "zone_id"
    )]
    pub cloudflare_zone_id: Option<String>,
    #[serde(default, alias = "dns_zone", alias = "zone")]
    pub dns_zone: Option<String>,
    #[serde(default, alias = "webhook_url", alias = "dns_webhook_url")]
    pub webhook_url: Option<String>,
    #[serde(default, alias = "webhook_method", alias = "dns_webhook_method")]
    pub webhook_method: Option<String>,
    #[serde(
        default,
        alias = "hook_command",
        alias = "exec_hook",
        alias = "dns_hook"
    )]
    pub hook_command: Option<String>,
    #[serde(
        default,
        alias = "propagation_timeout",
        alias = "dns_propagation_timeout"
    )]
    pub propagation_timeout_secs: Option<u64>,
    #[serde(default, alias = "poll_interval", alias = "dns_poll_interval")]
    pub poll_interval_secs: Option<u64>,
    #[serde(default, alias = "dns_ttl", alias = "ttl")]
    pub dns_ttl: Option<u32>,
    #[serde(default, alias = "dns01")]
    pub dns01: Option<crate::config::Dns01Config>,
}

impl std::fmt::Debug for AcmeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeConfig")
            .field("enabled", &self.enabled)
            .field("email", &self.email)
            .field("domains", &self.domains)
            .field("challenge", &self.challenge)
            .field("directory_url", &self.directory_url)
            .field("cert_dir", &self.cert_dir)
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("renew_before_days", &self.renew_before_days)
            .field("account_key_path", &self.account_key_path)
            .field("accept_tos", &self.accept_tos)
            .field("tos_accepted", &self.tos_accepted)
            .field("dns_provider", &self.dns_provider)
            .field("dns_provider_type", &self.dns_provider_type)
            .field(
                "cloudflare_api_token",
                &self.cloudflare_api_token.as_ref().map(|_| "[redacted]"),
            )
            .field("cloudflare_zone_id", &self.cloudflare_zone_id)
            .field("dns_zone", &self.dns_zone)
            .field("webhook_url", &self.webhook_url)
            .field("webhook_method", &self.webhook_method)
            .field("hook_command", &self.hook_command)
            .field("propagation_timeout_secs", &self.propagation_timeout_secs)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("dns_ttl", &self.dns_ttl)
            .field("dns01", &self.dns01)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EdgeConfig {
    #[serde(default)]
    pub listen: String,
    #[serde(default, alias = "eyeball-listen", alias = "https_listen")]
    pub eyeball_listen: Option<String>,
    #[serde(
        default,
        alias = "eyeball-http-listen",
        alias = "http_listen",
        alias = "http-listen"
    )]
    pub eyeball_http_listen: Option<String>,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub service_token: Option<String>,
    #[serde(default)]
    pub service_token_hash: Option<String>,
    #[serde(default, alias = "max_connections", alias = "max-connections")]
    pub max_connections: Option<usize>,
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
    // Multi-tenant / per-tenant limits and quotas.
    #[serde(
        default,
        alias = "max_connections_per_tenant",
        alias = "max-connections-per-tenant",
        alias = "per_tenant_max_connections",
        alias = "tenant_max_connections",
        alias = "max_tenant_connections"
    )]
    pub max_connections_per_tenant: Option<usize>,
    #[serde(
        default,
        alias = "default_tenant_max_connections",
        alias = "default-tenant-max-connections",
        alias = "default_tenant_connections"
    )]
    pub default_tenant_max_connections: Option<usize>,
    #[serde(
        default,
        alias = "default_tenant_quota",
        alias = "default-tenant-quota"
    )]
    pub default_tenant_quota: Option<TenantQuota>,
    #[serde(
        default,
        alias = "tenant_quotas",
        alias = "tenant-quotas",
        alias = "quotas"
    )]
    pub tenant_quotas: Option<std::collections::HashMap<String, TenantQuota>>,
    #[serde(
        default,
        alias = "tenants",
        alias = "tenant_configs",
        alias = "tenant-configs"
    )]
    pub tenants: Option<Vec<TenantConfig>>,
    #[serde(default, alias = "tenant_limits", alias = "tenant-limits")]
    pub tenant_limits: Option<std::collections::HashMap<String, usize>>,
    #[serde(default, alias = "access_token", alias = "access-token")]
    pub access_token: Option<String>,
    #[serde(default, alias = "access_token_hash", alias = "access-token-hash")]
    pub access_token_hash: Option<String>,
    // Per-app host:port target ACLs (allowed targets). Empty = allow all.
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
        alias = "allow_unauthenticated",
        alias = "allow-unauthenticated",
        alias = "insecure",
        alias = "dev"
    )]
    pub dev_mode: bool,
    #[serde(
        default,
        alias = "always-use-https",
        alias = "always_use_https",
        alias = "alwaysUseHttps"
    )]
    pub always_use_https: bool,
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
    #[serde(default, alias = "origin_cert", alias = "origin-cert")]
    pub origin_cert_path: Option<String>,
    #[serde(default, alias = "origin_key", alias = "origin-key")]
    pub origin_key_path: Option<String>,
    // ACME optional provisioning.
    #[serde(default, alias = "acme_config", alias = "acme_settings")]
    pub acme: Option<AcmeConfig>,
    #[serde(default, alias = "enable_acme", alias = "acme_enabled")]
    pub acme_enabled: bool,
    #[serde(default, alias = "acme_email", alias = "acme_account_email")]
    pub acme_email: Option<String>,
    #[serde(default, alias = "acme_domains", alias = "acme_hostnames")]
    pub acme_domains: Vec<String>,
    #[serde(default, alias = "acme_challenge", alias = "acme_challenge_type")]
    pub acme_challenge: Option<String>,
    #[serde(default, alias = "acme_directory", alias = "acme_directory_url")]
    pub acme_directory_url: Option<String>,
    #[serde(default, alias = "acme_cert_dir", alias = "acme_certs_dir")]
    pub acme_cert_dir: Option<String>,
    // TLS routing / SNI passthrough.
    #[serde(
        default,
        alias = "routing_mode",
        alias = "tls_mode",
        alias = "proxy_mode",
        alias = "sni_mode",
        alias = "tls_routing"
    )]
    pub tls_routing_mode: TlsRoutingMode,
    #[serde(default)]
    pub sni_passthrough: bool,
    #[serde(default)]
    pub tls_passthrough: bool,
    #[serde(default)]
    pub passthrough: bool,
    #[serde(default)]
    pub passthrough_mode: bool,
    #[serde(default)]
    pub sni_passthrough_enabled: bool,
    #[serde(default)]
    pub passthrough_enabled: bool,
    #[serde(default)]
    pub tls_passthrough_enabled: bool,
    #[serde(default)]
    pub sni_passthrough_hosts: Vec<String>,
    #[serde(default, alias = "passthrough_hosts")]
    pub passthrough_hosts: Vec<String>,
    #[serde(default, alias = "tls_passthrough_hosts")]
    pub tls_passthrough_hosts: Vec<String>,

    // Dynamic public port pool for no-hostname/raw-TCP tunnels.
    #[serde(
        default,
        alias = "public-port-range",
        alias = "public_port_range",
        alias = "public_port_pool",
        alias = "public-port-pool"
    )]
    pub public_port_range: Option<String>,
    #[serde(default, alias = "max_public_ports", alias = "max-public-ports")]
    pub max_public_ports: Option<usize>,
    #[serde(
        default,
        alias = "max_public_ports_per_tenant",
        alias = "max-public-ports-per-tenant"
    )]
    pub max_public_ports_per_tenant: Option<usize>,
    #[serde(
        default,
        alias = "default_public_port_quota",
        alias = "default-public-port-quota"
    )]
    pub default_public_port_quota: Option<usize>,

    // Multi-PoP mesh / anycast gossip.
    #[serde(
        default,
        alias = "peers",
        alias = "peer_list",
        alias = "peer-list",
        alias = "peers_list",
        alias = "pop_peers",
        alias = "pop-peers",
        alias = "mesh_peers",
        alias = "mesh-peers",
        alias = "edge_peers",
        alias = "edge-peers",
        alias = "peer_urls",
        alias = "peer-urls"
    )]
    pub peers: Vec<String>,
    #[serde(
        default,
        alias = "anycast_address",
        alias = "anycast-address",
        alias = "anycast_addr",
        alias = "anycast-addr",
        alias = "anycast",
        alias = "anycast_listen",
        alias = "anycast-listen",
        alias = "anycast_bind",
        alias = "anycast-bind"
    )]
    pub anycast_address: Option<String>,
    #[serde(default, alias = "pop_id", alias = "pop-id", alias = "pop")]
    pub pop_id: Option<String>,
    #[serde(default, alias = "region", alias = "pop_region")]
    pub region: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ClientConfig {
    #[serde(default)]
    pub edge_url: String,
    #[serde(default)]
    pub service_token: String,
    #[serde(default)]
    pub local_listen: String,
    #[serde(default)]
    pub target: String,
    // Per-app host:port target ACLs (allowed targets). Empty = allow all.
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

pub fn load_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&s)?)
}

/// Atomic, lock-free holder for a hot-reloadable config value.
pub type ConfigSwap<T> = ArcSwap<T>;
pub type SharedConfig<T> = Arc<ArcSwap<T>>;

pub fn shared_config<T>(initial: T) -> SharedConfig<T> {
    Arc::new(ArcSwap::from_pointee(initial))
}

pub fn load_shared_config<T>(path: &Path) -> anyhow::Result<SharedConfig<T>>
where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static,
{
    let cfg: T = load_toml(path)?;
    Ok(shared_config(cfg))
}

/// Best-effort hot reload: read + parse, then swap only on success.
///
/// Preservation of `applied_version`/`remotely_managed` only occurs when `T` is
/// exactly `OriginConfig`; other types (or wrappers) skip preservation.
pub fn try_reload<T>(store: &SharedConfig<T>, path: &Path) -> anyhow::Result<()>
where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::any::Any,
{
    let mut cfg: T = load_toml(path)?;
    // Preserve applied remote-config version across file reloads (OriginConfig).
    let old_guard = store.load();
    if let (Some(old), Some(new)) = (
        (&**old_guard as &dyn std::any::Any).downcast_ref::<OriginConfig>(),
        (&mut cfg as &mut dyn std::any::Any).downcast_mut::<OriginConfig>(),
    ) {
        new.applied_version = old.applied_version;
        // Preserve remote-management state across file reloads.
        new.remotely_managed = old.remotely_managed;
    }
    store.store(Arc::new(cfg));
    Ok(())
}

/// Watch a config file and hot-reload into `store`. Runs until `token` is cancelled.
pub async fn watch_config_file<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
) where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    use notify::{Config as NotifyConfig, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let mut watcher: RecommendedWatcher = match RecommendedWatcher::new(tx, NotifyConfig::default())
    {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(error = %e, "failed to create config watcher; SIGHUP/file polling disabled");
            // Fall back to periodic polling.
            loop {
                if token.is_cancelled() {
                    return;
                }
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                }
                if token.is_cancelled() {
                    return;
                }
                let _ = try_reload(&store, &path);
            }
        }
    };
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    if let Err(e) = watcher.watch(parent, RecursiveMode::NonRecursive) {
        tracing::warn!(error = %e, "failed to watch config dir; falling back to polling");
        // Fallback polling loop: no filesystem events will be delivered.
        loop {
            if token.is_cancelled() {
                return;
            }
            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
            if token.is_cancelled() {
                return;
            }
            let _ = try_reload(&store, &path);
        }
    }
    loop {
        if token.is_cancelled() {
            return;
        }
        // Drain notify events with a short debounce.
        let mut changed = false;
        while let Ok(res) = rx.try_recv() {
            if let Ok(event) = res {
                if event.paths.iter().any(|p| {
                    p == &path || (p.parent() == path.parent() && p.file_name() == path.file_name())
                }) {
                    changed = true;
                }
            }
        }
        if changed {
            match try_reload(&store, &path) {
                Ok(()) => tracing::info!(path = %path.display(), "config hot-reloaded"),
                Err(e) => tracing::warn!(error = %e, "config reload failed; keeping previous"),
            }
        }
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
        }
    }
}

// --- Compatibility aliases / wrappers for hot-reload ---

pub type ConfigStore<T> = SharedConfig<T>;
pub type ArcSwapConfig<T> = SharedConfig<T>;
pub type HotConfig<T> = SharedConfig<T>;

pub struct ConfigWatcher<T> {
    pub path: std::path::PathBuf,
    pub store: SharedConfig<T>,
    pub token: tokio_util::sync::CancellationToken,
}

impl<T> ConfigWatcher<T>
where
    T: for<'de> serde::Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    pub fn new(
        path: std::path::PathBuf,
        store: SharedConfig<T>,
        token: tokio_util::sync::CancellationToken,
    ) -> Self {
        Self { path, store, token }
    }
    pub async fn run(self) {
        watch_config_file::<T>(self.path, self.store, self.token).await;
    }
    pub fn reload(&self) -> anyhow::Result<()> {
        try_reload(&self.store, &self.path)
    }
}

impl EdgeConfig {
    /// Resolve the effective stream/backpressure limit from the configured
    /// per-connection and per-tunnel values. Per-connection takes precedence
    /// when both are set; defaults to 4096 when neither is configured.
    pub fn stream_limit(&self) -> usize {
        self.max_streams_per_connection
            .or(self.max_streams_per_tunnel)
            .unwrap_or(4096)
    }

    /// Alias for [`EdgeConfig::stream_limit`].
    pub fn resolved_stream_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`EdgeConfig::stream_limit`].
    pub fn effective_stream_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`EdgeConfig::stream_limit`].
    pub fn max_streams(&self) -> usize {
        self.stream_limit()
    }

    /// Alias for [`EdgeConfig::stream_limit`].
    pub fn max_streams_limit(&self) -> usize {
        self.stream_limit()
    }

    /// Parse the configured dynamic public port range (if any) into inclusive
    /// (start, end) bounds. Returns `None` when unset/empty.
    pub fn public_port_range_bounds(&self) -> Option<(u16, u16)> {
        parse_public_port_range(self.public_port_range.as_deref())
    }

    /// Alias for [`EdgeConfig::public_port_range_bounds`].
    pub fn public_port_range(&self) -> Option<(u16, u16)> {
        self.public_port_range_bounds()
    }

    /// Alias for [`EdgeConfig::public_port_range_bounds`].
    pub fn public_port_pool(&self) -> Option<(u16, u16)> {
        self.public_port_range_bounds()
    }

    /// Validate the configured dynamic public port range.
    pub fn validate_public_port_range(&self) -> Result<(), String> {
        validate_public_port_range(self.public_port_range.as_deref())
    }

    /// Whether dynamic public port provisioning is enabled.
    pub fn public_ports_enabled(&self) -> bool {
        self.public_port_range_bounds().is_some()
    }
}

pub async fn watch_config<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
) where
    T: for<'de> serde::Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    watch_config_file::<T>(path, store, token).await;
}

pub fn reload_config<T>(store: &SharedConfig<T>, path: &std::path::Path) -> anyhow::Result<()>
where
    T: for<'de> serde::Deserialize<'de> + Send + Sync + 'static + std::any::Any,
{
    try_reload(store, path)
}

/// Variant of [`watch_config_file`] that notifies `notify` after a successful
/// (or attempted) reload, enabling event-driven consumers.
pub async fn watch_config_with_notify<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
    notify: std::sync::Arc<tokio::sync::Notify>,
) where
    T: for<'de> serde::Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    use notify::{Config as NotifyConfig, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let mut watcher: RecommendedWatcher = match RecommendedWatcher::new(tx, NotifyConfig::default())
    {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(error = %e, "failed to create config watcher; falling back to polling");
            loop {
                if token.is_cancelled() {
                    return;
                }
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                }
                if token.is_cancelled() {
                    return;
                }
                let _ = try_reload(&store, &path);
                notify.notify_waiters();
            }
        }
    };
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    if let Err(e) = watcher.watch(parent, RecursiveMode::NonRecursive) {
        tracing::warn!(error = %e, "failed to watch config dir; falling back to polling");
        loop {
            if token.is_cancelled() {
                return;
            }
            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
            if token.is_cancelled() {
                return;
            }
            let _ = try_reload(&store, &path);
            notify.notify_waiters();
        }
    }
    loop {
        if token.is_cancelled() {
            return;
        }
        let mut changed = false;
        while let Ok(res) = rx.try_recv() {
            if let Ok(event) = res {
                if event.paths.iter().any(|p| {
                    p == &path || (p.parent() == path.parent() && p.file_name() == path.file_name())
                }) {
                    changed = true;
                }
            }
        }
        if changed {
            match try_reload(&store, &path) {
                Ok(()) => tracing::info!(path = %path.display(), "config hot-reloaded"),
                Err(e) => tracing::warn!(error = %e, "config reload failed; keeping previous"),
            }
            notify.notify_waiters();
        }
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
        }
    }
}

impl ClientConfig {
    pub fn effective_allowed_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut specified = false;
        for vec in [
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ]
        .into_iter()
        .flatten()
        {
            specified = true;
            for t in vec {
                let normalized = crate::normalize_ipv6_target(t);
                if !out.contains(&normalized) {
                    out.push(normalized);
                }
            }
        }
        // Unspecified ACL (all fields absent) preserves backwards-compatible
        // allow-all. An explicitly empty allowlist (Some([])) stays empty and
        // denies all targets under fail-closed semantics.
        if !specified {
            out.push("*".to_string());
        }
        out
    }
    pub fn target_allowed(&self, target: &str) -> bool {
        crate::target_allowed(target, &self.effective_allowed_targets())
    }
}

impl EdgeConfig {
    pub fn effective_allowed_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut specified = false;
        for vec in [
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ]
        .into_iter()
        .flatten()
        {
            specified = true;
            for t in vec {
                let normalized = crate::normalize_ipv6_target(t);
                if !out.contains(&normalized) {
                    out.push(normalized);
                }
            }
        }
        if !specified {
            out.push("*".to_string());
        }
        out
    }
    pub fn target_allowed(&self, target: &str) -> bool {
        crate::target_allowed(target, &self.effective_allowed_targets())
    }
}

impl OriginConfig {
    /// Returns `true` if any target ACL field was explicitly configured.
    pub fn has_explicit_allowed_targets(&self) -> bool {
        [
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ]
        .iter()
        .any(|v| v.is_some())
    }

    pub fn effective_allowed_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut specified = false;
        for vec in [
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ]
        .into_iter()
        .flatten()
        {
            specified = true;
            for t in vec {
                let normalized = crate::normalize_ipv6_target(t);
                if !out.contains(&normalized) {
                    out.push(normalized);
                }
            }
        }
        if !specified {
            out.push("*".to_string());
        }
        out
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

#[cfg(test)]
mod tests_target_acl {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn has_explicit_allowed_targets_default_false() {
        let cfg = OriginConfig::default();
        assert!(!cfg.has_explicit_allowed_targets());
    }

    #[test]
    fn effective_allowed_targets_with_env_fallback() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("OPENTUN_ALLOWED_TARGETS", "10.0.0.1:80");
        let cfg = OriginConfig::default();
        let out = cfg.effective_allowed_targets_with_env();
        assert!(out.contains(&"10.0.0.1:80".to_string()));
        std::env::remove_var("OPENTUN_ALLOWED_TARGETS");
    }

    #[test]
    fn client_config_normalizes() {
        let cfg = ClientConfig {
            allowed_targets: Some(vec!["::1:80".to_string()]),
            ..Default::default()
        };
        let out = cfg.effective_allowed_targets();
        assert!(out.contains(&"[::1]:80".to_string()));
    }

    #[test]
    fn origin_config_normalizes() {
        let cfg = OriginConfig {
            allowed_targets: Some(vec!["::1:80".to_string()]),
            ..Default::default()
        };
        let out = cfg.effective_allowed_targets();
        assert!(out.contains(&"[::1]:80".to_string()));
    }

    #[test]
    fn stream_limits_and_tls_routing_mode() {
        let mut origin = OriginConfig::default();
        assert_eq!(origin.stream_limit(), 4096);
        origin.max_streams_per_tunnel = Some(1024);
        assert_eq!(origin.resolved_stream_limit(), 1024);
        origin.max_streams_per_connection = Some(512);
        assert_eq!(origin.effective_stream_limit(), 512);
        assert_eq!(origin.max_streams(), 512);
        assert_eq!(origin.max_streams_limit(), 512);

        let mut edge = EdgeConfig::default();
        assert_eq!(edge.stream_limit(), 4096);
        edge.max_streams_per_tunnel = Some(2048);
        assert_eq!(edge.resolved_stream_limit(), 2048);
        edge.max_streams_per_connection = Some(256);
        assert_eq!(edge.effective_stream_limit(), 256);
        assert_eq!(edge.max_streams(), 256);
        assert_eq!(edge.max_streams_limit(), 256);

        assert!(TlsRoutingMode::default().is_terminate());
        assert!(!TlsRoutingMode::default().is_passthrough());
        assert!(TlsRoutingMode::Passthrough.is_passthrough());
        assert!(!TlsRoutingMode::Passthrough.is_terminate());
    }

    #[test]
    fn target_acl_allow_all_fail_closed_and_dedup() {
        let default_client = ClientConfig::default();
        assert_eq!(default_client.effective_allowed_targets(), vec!["*"]);
        assert!(default_client.target_allowed("10.0.0.1:80"));

        let fail_closed_edge = EdgeConfig {
            allowed_targets: Some(vec![]),
            ..Default::default()
        };
        assert!(fail_closed_edge.effective_allowed_targets().is_empty());
        assert!(!fail_closed_edge.target_allowed("10.0.0.1:80"));

        let dedup_origin = OriginConfig {
            allowed_targets: Some(vec!["10.0.0.1:80".into()]),
            target_allowlist: Some(vec!["10.0.0.1:80".into(), "10.0.0.2:443".into()]),
            ..Default::default()
        };
        assert!(dedup_origin.has_explicit_allowed_targets());
        assert_eq!(
            dedup_origin.effective_allowed_targets(),
            vec!["10.0.0.1:80", "10.0.0.2:443"]
        );
        assert!(dedup_origin.target_allowed("10.0.0.2:443"));
        assert!(!dedup_origin.target_allowed("10.0.0.3:80"));
    }

    #[test]
    fn toml_load_shared_config_and_try_reload_preserves_remote_state() {
        let dir = std::env::temp_dir().join(format!(
            "opentun-config-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("origin.toml");
        std::fs::write(
            &path,
            "edge_url = \"https://edge.local\"\ntunnel_id = \"t1\"\nmax_streams = 128\n",
        )
        .unwrap();

        let shared: SharedConfig<OriginConfig> = load_shared_config(&path).unwrap();
        assert_eq!(shared.load().edge_url, "https://edge.local");
        assert_eq!(shared.load().stream_limit(), 128);

        // Simulate remote config application before file reload.
        let mut current = (*shared.load_full()).clone();
        current.applied_version = 7;
        current.remotely_managed = true;
        shared.store(Arc::new(current));

        std::fs::write(
            &path,
            "edge_url = \"https://edge2.local\"\ntunnel_id = \"t1\"\n",
        )
        .unwrap();
        let watcher = ConfigWatcher::new(
            path.clone(),
            shared.clone(),
            tokio_util::sync::CancellationToken::new(),
        );
        watcher.reload().unwrap();
        assert_eq!(shared.load().edge_url, "https://edge2.local");
        assert_eq!(shared.load().applied_version, 7);
        assert!(shared.load().remotely_managed);

        // Invalid TOML leaves previous config intact.
        std::fs::write(&path, "edge_url = [unclosed").unwrap();
        assert!(reload_config(&shared, &path).is_err());
        assert_eq!(shared.load().edge_url, "https://edge2.local");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Parse a `"<start>-<end>"` public port range string.
#[allow(clippy::items_after_test_module)]
pub fn parse_public_port_range(s: Option<&str>) -> Option<(u16, u16)> {
    let s = s?.trim();
    if s.is_empty() {
        return None;
    }
    if s.eq_ignore_ascii_case("true")
        || s.eq_ignore_ascii_case("enabled")
        || s.eq_ignore_ascii_case("on")
        || s.eq_ignore_ascii_case("default")
    {
        return Some((22000, 22999));
    }
    let (a, b) = s.split_once('-')?;
    let start: u16 = a.trim().parse().ok()?;
    let end: u16 = b.trim().parse().ok()?;
    if start == 0 || start > end {
        return None;
    }
    Some((start, end))
}

/// Validate a public port range string, returning an error message on failure.
#[allow(clippy::items_after_test_module)]
pub fn validate_public_port_range(s: Option<&str>) -> Result<(), String> {
    let s = match s {
        None => return Ok(()),
        Some(s) => s.trim(),
    };
    if s.is_empty() {
        return Ok(());
    }
    if s.eq_ignore_ascii_case("true")
        || s.eq_ignore_ascii_case("enabled")
        || s.eq_ignore_ascii_case("on")
        || s.eq_ignore_ascii_case("default")
    {
        return Ok(());
    }
    let (a, b) = s
        .split_once('-')
        .ok_or_else(|| "expected <start>-<end>".to_string())?;
    let start: u16 = a
        .trim()
        .parse()
        .map_err(|_| "invalid start port".to_string())?;
    let end: u16 = b
        .trim()
        .parse()
        .map_err(|_| "invalid end port".to_string())?;
    if start == 0 {
        return Err("start port must be > 0".to_string());
    }
    if start > end {
        return Err("start port must be <= end port".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod public_port_and_dns01_config_tests {
    use super::*;

    #[test]
    fn edge_config_public_port_helpers_and_dns01_debug() {
        let dns_cfg = Dns01Config {
            cloudflare_api_token: Some("secret-token".into()),
            zone: Some("example.com".into()),
            ..Default::default()
        };
        let dbg = format!("{dns_cfg:?}");
        assert!(dbg.contains("[redacted]"));
        assert!(!dbg.contains("secret-token"));

        let empty_edge = EdgeConfig::default();
        assert_eq!(empty_edge.public_port_range_bounds(), None);
        assert_eq!(empty_edge.public_port_range(), None);
        assert_eq!(empty_edge.public_port_pool(), None);
        assert!(!empty_edge.public_ports_enabled());
        assert!(empty_edge.validate_public_port_range().is_ok());

        let toml_cfg: EdgeConfig = toml::from_str(
            r#"
            public-port-range = "22000-22099"
            max-public-ports = 50
            max-public-ports-per-tenant = 5
            default-public-port-quota = 3
            "#,
        )
        .unwrap();
        assert_eq!(toml_cfg.public_port_range_bounds(), Some((22000, 22099)));
        assert_eq!(toml_cfg.public_port_range(), Some((22000, 22099)));
        assert_eq!(toml_cfg.public_port_pool(), Some((22000, 22099)));
        assert!(toml_cfg.public_ports_enabled());
        assert!(toml_cfg.validate_public_port_range().is_ok());
        assert_eq!(toml_cfg.max_public_ports, Some(50));
        assert_eq!(toml_cfg.max_public_ports_per_tenant, Some(5));
        assert_eq!(toml_cfg.default_public_port_quota, Some(3));

        let bad_edge = EdgeConfig {
            public_port_range: Some("0-10".into()),
            ..Default::default()
        };
        assert!(bad_edge.validate_public_port_range().is_err());
    }
}
