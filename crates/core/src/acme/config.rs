use crate::acme::{AcmeChallenge, DnsProvider};
use std::path::PathBuf;
use std::sync::Arc;

/// ACME provisioner configuration (convenience mirror of config::AcmeConfig).
#[derive(Clone)]
pub struct AcmeConfig {
    pub enabled: bool,
    pub email: Option<String>,
    pub domains: Vec<String>,
    pub challenge: AcmeChallenge,
    pub directory_url: Option<String>,
    pub cert_dir: Option<PathBuf>,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub renew_before_days: u64,
    pub account_key_path: Option<PathBuf>,
    pub accept_tos: bool,
    // DNS-01 settings.
    pub dns_provider: Option<String>,
    pub dns_provider_type: Option<String>,
    pub cloudflare_api_token: Option<String>,
    pub cloudflare_zone_id: Option<String>,
    pub dns_zone: Option<String>,
    pub zone: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_method: Option<String>,
    pub hook_command: Option<String>,
    pub exec_hook: Option<String>,
    pub propagation_timeout_secs: u64,
    pub poll_interval_secs: u64,
    pub dns_ttl: u32,
    pub dns01_provider: Option<Arc<dyn DnsProvider>>,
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
            .field("dns_provider", &self.dns_provider)
            .field("dns_provider_type", &self.dns_provider_type)
            .field(
                "cloudflare_api_token",
                &self.cloudflare_api_token.as_ref().map(|_| "[redacted]"),
            )
            .field("cloudflare_zone_id", &self.cloudflare_zone_id)
            .field("dns_zone", &self.dns_zone)
            .field("zone", &self.zone)
            .field("webhook_url", &self.webhook_url)
            .field("webhook_method", &self.webhook_method)
            .field("hook_command", &self.hook_command)
            .field("exec_hook", &self.exec_hook)
            .field("propagation_timeout_secs", &self.propagation_timeout_secs)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("dns_ttl", &self.dns_ttl)
            .field(
                "dns01_provider",
                &self.dns01_provider.as_ref().map(|_| "[redacted-provider]"),
            )
            .finish()
    }
}

impl AcmeConfig {
    pub fn new() -> Self {
        Self {
            enabled: false,
            email: None,
            domains: Vec::new(),
            challenge: AcmeChallenge::Http01,
            directory_url: None,
            cert_dir: None,
            cert_path: None,
            key_path: None,
            renew_before_days: 30,
            account_key_path: None,
            accept_tos: false,
            dns_provider: None,
            dns_provider_type: None,
            cloudflare_api_token: None,
            cloudflare_zone_id: None,
            dns_zone: None,
            zone: None,
            webhook_url: None,
            webhook_method: None,
            hook_command: None,
            exec_hook: None,
            propagation_timeout_secs: 120,
            poll_interval_secs: 5,
            dns_ttl: 120,
            dns01_provider: None,
        }
    }

    pub fn http01() -> Self {
        let mut c = Self::new();
        c.challenge = AcmeChallenge::Http01;
        c
    }

    pub fn tls_alpn01() -> Self {
        let mut c = Self::new();
        c.challenge = AcmeChallenge::TlsAlpn01;
        c
    }

    pub fn dns01() -> Self {
        let mut c = Self::new();
        c.challenge = AcmeChallenge::Dns01;
        c
    }
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self::new()
    }
}
