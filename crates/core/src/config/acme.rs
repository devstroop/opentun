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
    pub dns01: Option<Dns01Config>,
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
