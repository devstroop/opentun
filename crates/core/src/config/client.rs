use crate::config::effective_allowed_targets_from_fields;
use serde::Deserialize;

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

impl ClientConfig {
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
