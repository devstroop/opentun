use crate::config::acme::AcmeConfig;
use crate::config::effective_allowed_targets_from_fields;
use serde::Deserialize;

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
    #[serde(
        default,
        alias = "mesh-listen",
        alias = "mesh_addr",
        alias = "mesh-addr",
        alias = "mesh_bind",
        alias = "mesh-bind"
    )]
    pub mesh_listen: Option<String>,
    #[serde(
        default,
        alias = "mesh-token",
        alias = "peer_token",
        alias = "peer-token"
    )]
    pub mesh_token: Option<String>,
    #[serde(
        default,
        alias = "mesh-token-hash",
        alias = "peer_token_hash",
        alias = "peer-token-hash"
    )]
    pub mesh_token_hash: Option<String>,
    #[serde(default, alias = "mesh-ca", alias = "mesh_ca", alias = "mesh-ca-path")]
    pub mesh_ca_path: Option<String>,
    #[serde(
        default,
        alias = "mesh-cert",
        alias = "mesh_cert",
        alias = "mesh-cert-path"
    )]
    pub mesh_cert_path: Option<String>,
    #[serde(
        default,
        alias = "mesh-key",
        alias = "mesh_key",
        alias = "mesh-key-path"
    )]
    pub mesh_key_path: Option<String>,
    #[serde(
        default,
        alias = "mesh-max-hops",
        alias = "max_hops",
        alias = "max-hops"
    )]
    pub mesh_max_hops: Option<u8>,
    #[serde(default, alias = "mesh-probe-interval-ms", alias = "probe_interval_ms")]
    pub mesh_probe_interval_ms: Option<u64>,
}

impl EdgeConfig {
    /// Resolve the effective cross-PoP forwarding hop limit (`None` or `Some(0)` uses `DEFAULT_MAX_HOPS`).
    pub fn resolved_mesh_max_hops(&self) -> u8 {
        crate::mesh::normalize_max_hops(self.mesh_max_hops.unwrap_or(0))
    }

    /// Validate mesh configuration fields (`0` / `None` mean use default; values above
    /// `MAX_ALLOWED_HOPS` are rejected).
    pub fn validate_mesh_config(&self) -> Result<(), String> {
        if let Some(hops) = self.mesh_max_hops {
            if hops > crate::mesh::MAX_ALLOWED_HOPS {
                return Err(format!(
                    "mesh_max_hops ({hops}) exceeds maximum allowed ({})",
                    crate::mesh::MAX_ALLOWED_HOPS
                ));
            }
        }
        Ok(())
    }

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
    /// `(start, end)` bounds. Returns `None` when unset/empty.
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

    pub fn effective_allowed_targets(&self) -> Vec<String> {
        effective_allowed_targets_from_fields(&[
            &self.allowed_targets,
            &self.target_acls,
            &self.app_target_acls,
            &self.target_acl,
            &self.allowed_app_targets,
            &self.app_allowed_targets,
            &self.target_allowlist,
        ])
    }

    pub fn target_allowed(&self, target: &str) -> bool {
        crate::target_allowed(target, &self.effective_allowed_targets())
    }
}

/// Parse a `"<start>-<end>"` public port range string.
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
