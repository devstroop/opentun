use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::tls::CertResolver;

/// ACME challenge type.
/// ACME challenge type (canonical).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AcmeChallenge {
    #[default]
    #[serde(
        alias = "http01",
        alias = "http-01",
        alias = "HTTP-01",
        alias = "http_01"
    )]
    Http01,
    #[serde(
        alias = "tlsalpn01",
        alias = "tls-alpn-01",
        alias = "tls_alpn_01",
        alias = "TLS-ALPN-01",
        alias = "tlsalpn-01"
    )]
    TlsAlpn01,
    #[serde(alias = "dns01", alias = "dns-01", alias = "dns_01", alias = "DNS-01")]
    Dns01,
}

impl AcmeChallenge {
    pub fn as_str(&self) -> &'static str {
        match self {
            AcmeChallenge::Http01 => "http-01",
            AcmeChallenge::TlsAlpn01 => "tls-alpn-01",
            AcmeChallenge::Dns01 => "dns-01",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        let v = s.trim().to_ascii_lowercase();
        if v.contains("dns") {
            AcmeChallenge::Dns01
        } else if v.contains("tls") || v.contains("alpn") {
            AcmeChallenge::TlsAlpn01
        } else {
            AcmeChallenge::Http01
        }
    }
}

impl std::str::FromStr for AcmeChallenge {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(AcmeChallenge::from_str(s))
    }
}

// Back-compat aliases for challenge type naming.
pub type AcmeChallengeType = AcmeChallenge;
pub type ChallengeType = AcmeChallenge;
pub type AcmeChallengeKind = AcmeChallenge;
pub type ChallengeKind = AcmeChallenge;
pub type AcmeChallengeMode = AcmeChallenge;

// DNS-01 provider error.
#[derive(Debug, Clone)]
pub struct DnsError(pub String);

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dns error: {}", self.0)
    }
}
impl std::error::Error for DnsError {}

pub type AcmeDnsError = DnsError;
pub type Dns01Error = DnsError;

// DNS-01 provider trait.
#[async_trait::async_trait]
pub trait DnsProvider: Send + Sync {
    async fn create_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError>;

    async fn delete_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError>;

    // Aliases for create.
    async fn create_txt(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.create_txt_record(domain, name, value).await
    }
    async fn create_record(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.create_txt_record(domain, name, value).await
    }
    async fn upsert_txt(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.create_txt_record(domain, name, value).await
    }
    async fn set_txt(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.create_txt_record(domain, name, value).await
    }
    async fn set_record(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.create_txt_record(domain, name, value).await
    }

    // Aliases for delete.
    async fn delete_txt(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.delete_txt_record(domain, name, value).await
    }
    async fn delete_record(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.delete_txt_record(domain, name, value).await
    }
    async fn remove_txt(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.delete_txt_record(domain, name, value).await
    }
    async fn remove_record(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.delete_txt_record(domain, name, value).await
    }
    async fn cleanup_txt(&self, domain: &str, name: &str, value: &str) -> Result<(), DnsError> {
        self.delete_txt_record(domain, name, value).await
    }

    // Propagation check (default: assume the record needs time to propagate).
    async fn check_propagation(
        &self,
        _domain: &str,
        _name: &str,
        _value: &str,
    ) -> Result<bool, DnsError> {
        // Avoid telling ACME to validate before DNS has had a chance to propagate.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        Ok(true)
    }
    async fn verify_txt(&self, domain: &str, name: &str, value: &str) -> Result<bool, DnsError> {
        self.check_propagation(domain, name, value).await
    }
    async fn is_propagated(&self, domain: &str, name: &str, value: &str) -> Result<bool, DnsError> {
        self.check_propagation(domain, name, value).await
    }
}

// Trait aliases via re-export names.
pub use DnsProvider as Dns01Provider;
pub use DnsProvider as AcmeDnsProvider;
pub use DnsProvider as Dns01DnsProvider;
pub use DnsProvider as TxtDnsProvider;
pub use DnsProvider as DnsTxtProvider;

/// DNS provider type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DnsProviderType {
    #[default]
    Mock,
    Cloudflare,
    Webhook,
    Hook,
    Exec,
    Generic,
}

pub type Dns01ProviderType = DnsProviderType;
pub type AcmeDnsProviderType = DnsProviderType;

// Mock DNS provider.
//
// Note: state is guarded by `std::sync::Mutex`, but every lock is acquired and
// released within a short, synchronous scope and is never held across an
// `.await` point, so it does not block the async runtime.
#[derive(Default)]
pub struct MockDnsProvider {
    pub records: Arc<Mutex<Vec<(String, String, String)>>>,
    pub create_calls: Arc<Mutex<usize>>,
    pub delete_calls: Arc<Mutex<usize>>,
    pub fail_create: Arc<Mutex<bool>>,
    pub fail_delete: Arc<Mutex<bool>>,
    pub propagated: Arc<Mutex<bool>>,
}

impl MockDnsProvider {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_failure(fail_create: bool, fail_delete: bool) -> Self {
        let p = Self::new();
        *p.fail_create.lock().unwrap() = fail_create;
        *p.fail_delete.lock().unwrap() = fail_delete;
        p
    }
    pub fn set_propagated(&self, v: bool) {
        *self.propagated.lock().unwrap() = v;
    }
    pub fn records(&self) -> Vec<(String, String, String)> {
        self.records.lock().unwrap().clone()
    }
    pub fn create_count(&self) -> usize {
        *self.create_calls.lock().unwrap()
    }
    pub fn delete_count(&self) -> usize {
        *self.delete_calls.lock().unwrap()
    }
}

#[async_trait::async_trait]
impl DnsProvider for MockDnsProvider {
    async fn create_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        let mut c = self.create_calls.lock().unwrap();
        *c = c.saturating_add(1);
        if *self.fail_create.lock().unwrap() {
            return Err(DnsError("mock create failure".into()));
        }
        self.records.lock().unwrap().push((
            domain.to_string(),
            name.to_string(),
            value.to_string(),
        ));
        Ok(())
    }
    async fn delete_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        let mut c = self.delete_calls.lock().unwrap();
        *c = c.saturating_add(1);
        if *self.fail_delete.lock().unwrap() {
            return Err(DnsError("mock delete failure".into()));
        }
        self.records
            .lock()
            .unwrap()
            .retain(|r| !(r.0 == domain && r.1 == name && r.2 == value));
        Ok(())
    }
    async fn check_propagation(
        &self,
        _domain: &str,
        _name: &str,
        _value: &str,
    ) -> Result<bool, DnsError> {
        Ok(*self.propagated.lock().unwrap())
    }
}

// Aliases for mock.
pub type MockDns01Provider = MockDnsProvider;
pub type MockDns = MockDnsProvider;

// Cloudflare DNS provider (config holder + optional HTTP).
/// Normalize a DNS-01 record TTL in seconds (`0` is treated as unset and
/// preserves `current`; `1` is preserved when `allow_auto` is true for
/// Cloudflare automatic TTL; otherwise clamped to `min_explicit..=86400`).
fn normalize_dns_ttl(ttl: u32, current: u32, min_explicit: u32, allow_auto: bool) -> u32 {
    debug_assert!(min_explicit <= 86400);
    if ttl == 0 {
        current
    } else if allow_auto && ttl == 1 {
        1
    } else {
        ttl.clamp(min_explicit, 86400)
    }
}

#[derive(Clone)]
pub struct CloudflareDnsProvider {
    pub api_token: String,
    pub zone_id: Option<String>,
    pub base_url: String,
    pub ttl: u32,
    // Reusable HTTP client with a timeout.
    pub client: reqwest::Client,
}

impl CloudflareDnsProvider {
    pub fn new(api_token: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            api_token: api_token.into(),
            zone_id: None,
            base_url: "https://api.cloudflare.com/client/v4".to_string(),
            ttl: 120,
            client,
        }
    }
    pub fn with_zone_id(mut self, zone_id: impl Into<String>) -> Self {
        self.zone_id = Some(zone_id.into());
        self
    }
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }
    /// Set the DNS record TTL in seconds (`0` preserves the current value;
    /// `1` selects Cloudflare automatic TTL; other values clamp to `60..=86400`).
    pub fn with_ttl(mut self, ttl: u32) -> Self {
        self.ttl = normalize_dns_ttl(ttl, self.ttl, 60, true);
        self
    }
}

#[async_trait::async_trait]
impl DnsProvider for CloudflareDnsProvider {
    async fn create_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        // Best-effort HTTP call; ignore response body but propagate errors.
        let zone = self
            .zone_id
            .clone()
            .ok_or_else(|| DnsError("cloudflare zone_id not configured".into()))?;
        let url = format!(
            "{}/zones/{}/dns_records",
            self.base_url.trim_end_matches('/'),
            zone
        );
        let client = self.client.clone();
        let body = serde_json::json!({
            "type": "TXT",
            "name": name,
            "content": value,
            "ttl": self.ttl,
        });
        let resp = client
            .post(&url)
            .bearer_auth(&self.api_token)
            .json(&body)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| DnsError(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DnsError(format!(
                "cloudflare create failed: {}",
                resp.status()
            )));
        }
        if let Ok(json) = resp.json::<serde_json::Value>().await {
            if let Some(success) = json.get("success").and_then(|v| v.as_bool()) {
                if !success {
                    let errors = json
                        .get("errors")
                        .map(|e| e.to_string())
                        .unwrap_or_default();
                    return Err(DnsError(format!("cloudflare create failed: {}", errors)));
                }
            }
        }
        let _ = domain;
        Ok(())
    }
    async fn delete_txt_record(
        &self,
        _domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        // List then delete is complex; perform a best-effort delete by name/value query.
        let zone = self
            .zone_id
            .clone()
            .ok_or_else(|| DnsError("cloudflare zone_id not configured".into()))?;
        let encoded_name = percent_encode_query(name);
        let url = format!(
            "{}/zones/{}/dns_records?type=TXT&name={}",
            self.base_url.trim_end_matches('/'),
            zone,
            encoded_name
        );
        let client = self.client.clone();
        let resp = client
            .get(&url)
            .bearer_auth(&self.api_token)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| DnsError(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DnsError(format!(
                "cloudflare list failed: {}",
                resp.status()
            )));
        }
        let json: serde_json::Value = resp.json().await.map_err(|e| DnsError(e.to_string()))?;
        if let Some(success) = json.get("success").and_then(|v| v.as_bool()) {
            if !success {
                let errors = json
                    .get("errors")
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                return Err(DnsError(format!("cloudflare list failed: {}", errors)));
            }
        }
        let mut deleted = false;
        if let Some(records) = json.get("result").and_then(|r| r.as_array()) {
            for rec in records {
                if rec.get("content").and_then(|c| c.as_str()) == Some(value) {
                    if let Some(id) = rec.get("id").and_then(|i| i.as_str()) {
                        let del_url = format!(
                            "{}/zones/{}/dns_records/{}",
                            self.base_url.trim_end_matches('/'),
                            zone,
                            id
                        );
                        let d = client
                            .delete(&del_url)
                            .bearer_auth(&self.api_token)
                            .timeout(std::time::Duration::from_secs(30))
                            .send()
                            .await
                            .map_err(|e| DnsError(e.to_string()))?;
                        if !d.status().is_success() {
                            return Err(DnsError(format!(
                                "cloudflare delete failed: {}",
                                d.status()
                            )));
                        }
                        if let Ok(dj) = d.json::<serde_json::Value>().await {
                            if let Some(success) = dj.get("success").and_then(|v| v.as_bool()) {
                                if !success {
                                    let errors =
                                        dj.get("errors").map(|e| e.to_string()).unwrap_or_default();
                                    return Err(DnsError(format!(
                                        "cloudflare delete failed: {}",
                                        errors
                                    )));
                                }
                            }
                        }
                        deleted = true;
                    }
                }
            }
        }
        // Treat an already-absent record as success so cleanup/retries are
        // idempotent; only hard failures (HTTP/API errors) propagate.
        let _ = deleted;
        Ok(())
    }
}

// Generic webhook provider.
#[derive(Clone)]
pub struct WebhookDnsProvider {
    pub url: String,
    pub method: String,
    pub ttl: u32,
    pub client: reqwest::Client,
}

impl WebhookDnsProvider {
    pub fn new(url: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            url: url.into(),
            method: "POST".to_string(),
            ttl: 120,
            client,
        }
    }
    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into();
        self
    }
    /// Set the DNS record TTL in seconds (`0` preserves the current value;
    /// other values clamp to `1..=86400`).
    pub fn with_ttl(mut self, ttl: u32) -> Self {
        self.ttl = normalize_dns_ttl(ttl, self.ttl, 1, false);
        self
    }
}

#[async_trait::async_trait]
impl DnsProvider for WebhookDnsProvider {
    async fn create_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        let client = self.client.clone();
        let body = serde_json::json!({
            "action": "create",
            "domain": domain,
            "name": name,
            "value": value,
            "type": "TXT",
            "ttl": self.ttl,
        });
        let method = reqwest::Method::from_bytes(self.method.to_uppercase().as_bytes())
            .unwrap_or(reqwest::Method::POST);
        let resp = client
            .request(method, &self.url)
            .json(&body)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| DnsError(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DnsError(format!(
                "webhook create failed: {}",
                resp.status()
            )));
        }
        Ok(())
    }
    async fn delete_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        let client = self.client.clone();
        let body = serde_json::json!({
            "action": "delete",
            "domain": domain,
            "name": name,
            "value": value,
            "type": "TXT",
        });
        let method = reqwest::Method::from_bytes(self.method.to_uppercase().as_bytes())
            .unwrap_or(reqwest::Method::POST);
        let resp = client
            .request(method, &self.url)
            .json(&body)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| DnsError(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DnsError(format!(
                "webhook delete failed: {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

// Hook/exec provider.
//
// Security note: `command` is executed via `sh -c` verbatim. This feature is
// intended for trusted operators only; do not source the command from
// untrusted configuration.
#[derive(Clone)]
pub struct HookDnsProvider {
    pub command: String,
}

impl HookDnsProvider {
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
        }
    }
}

#[async_trait::async_trait]
impl DnsProvider for HookDnsProvider {
    async fn create_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        run_hook(&self.command, "create", domain, name, value).await
    }
    async fn delete_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        run_hook(&self.command, "delete", domain, name, value).await
    }
}

pub type ExecDnsProvider = HookDnsProvider;
pub type ExecHookDnsProvider = HookDnsProvider;

async fn run_hook(
    command: &str,
    action: &str,
    domain: &str,
    name: &str,
    value: &str,
) -> Result<(), DnsError> {
    use tokio::process::Command;
    let status = Command::new("sh")
        .arg("-c")
        .arg(command)
        .env("ACME_DNS_ACTION", action)
        .env("ACME_DNS_DOMAIN", domain)
        .env("ACME_DNS_NAME", name)
        .env("ACME_DNS_VALUE", value)
        .status()
        .await
        .map_err(|e| DnsError(e.to_string()))?;
    if !status.success() {
        return Err(DnsError(format!("hook failed: {}", status)));
    }
    Ok(())
}

// Blanket delegations for common wrappers.
#[async_trait::async_trait]
impl DnsProvider for Arc<dyn DnsProvider> {
    async fn create_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        self.as_ref().create_txt_record(domain, name, value).await
    }
    async fn delete_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        self.as_ref().delete_txt_record(domain, name, value).await
    }
    async fn check_propagation(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<bool, DnsError> {
        self.as_ref().check_propagation(domain, name, value).await
    }
}

#[async_trait::async_trait]
impl DnsProvider for Box<dyn DnsProvider> {
    async fn create_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        self.as_ref().create_txt_record(domain, name, value).await
    }
    async fn delete_txt_record(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<(), DnsError> {
        self.as_ref().delete_txt_record(domain, name, value).await
    }
    async fn check_propagation(
        &self,
        domain: &str,
        name: &str,
        value: &str,
    ) -> Result<bool, DnsError> {
        self.as_ref().check_propagation(domain, name, value).await
    }
}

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

/// State for an in-flight HTTP-01 challenge.
#[derive(Debug, Clone)]
pub struct Http01Challenge {
    pub token: String,
    pub key_authorization: String,
    pub domain: String,
}

/// State for an in-flight TLS-ALPN-01 challenge.
#[derive(Debug, Clone)]
pub struct TlsAlpn01Challenge {
    pub domain: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// State for an in-flight DNS-01 challenge.
#[derive(Debug, Clone)]
pub struct Dns01Challenge {
    pub domain: String,
    pub token: String,
    pub key_authorization: String,
    pub txt_name: String,
    pub txt_value: String,
}

// Aliases.
pub type DnsChallenge = Dns01Challenge;
pub type AcmeDns01Challenge = Dns01Challenge;
pub type Dns01TxtChallenge = Dns01Challenge;

/// ACME provisioner feeding a [`CertResolver`] with hot-reload.
pub struct AcmeProvisioner {
    config: AcmeConfig,
    resolver: Arc<CertResolver>,
    http01: Arc<Mutex<HashMap<String, Http01Challenge>>>,
    tls_alpn01: Arc<Mutex<HashMap<String, TlsAlpn01Challenge>>>,
    dns01: Arc<Mutex<HashMap<String, Dns01Challenge>>>,
    dns_provider: Arc<Mutex<Option<Arc<dyn DnsProvider>>>>,
}

impl AcmeProvisioner {
    pub fn new(config: AcmeConfig, resolver: Arc<CertResolver>) -> Self {
        let provider = config.dns01_provider.clone();
        Self {
            config,
            resolver,
            http01: Arc::new(Mutex::new(HashMap::new())),
            tls_alpn01: Arc::new(Mutex::new(HashMap::new())),
            dns01: Arc::new(Mutex::new(HashMap::new())),
            dns_provider: Arc::new(Mutex::new(provider)),
        }
    }

    pub fn new_with_dns_provider(
        config: AcmeConfig,
        resolver: Arc<CertResolver>,
        provider: Arc<dyn DnsProvider>,
    ) -> Self {
        let p = Self::new(config, resolver);
        // need mutability for field? dns_provider is Arc<Mutex>, set via lock
        *p.dns_provider.lock().unwrap_or_else(|e| e.into_inner()) = Some(provider);
        p
    }

    pub fn with_dns_provider(
        config: AcmeConfig,
        resolver: Arc<CertResolver>,
        provider: Arc<dyn DnsProvider>,
    ) -> Self {
        Self::new_with_dns_provider(config, resolver, provider)
    }

    pub fn from_config(config: AcmeConfig, resolver: Arc<CertResolver>) -> Self {
        Self::new(config, resolver)
    }

    pub fn with_resolver(config: AcmeConfig, resolver: Arc<CertResolver>) -> Self {
        Self::new(config, resolver)
    }

    pub fn config(&self) -> &AcmeConfig {
        &self.config
    }

    pub fn resolver(&self) -> Arc<CertResolver> {
        self.resolver.clone()
    }

    pub fn challenge_type(&self) -> AcmeChallenge {
        self.config.challenge
    }

    pub fn dns_provider(&self) -> Option<Arc<dyn DnsProvider>> {
        self.dns_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_dns_provider(&self, provider: Arc<dyn DnsProvider>) {
        *self.dns_provider.lock().unwrap_or_else(|e| e.into_inner()) = Some(provider);
    }

    pub fn has_dns_provider(&self) -> bool {
        self.dns_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Generate a random token for an HTTP-01 challenge.
    pub fn http01_token(&self, domain: &str) -> String {
        let t = format!("opentun-{}-{}", domain.replace('.', "-"), rand_token());
        t
    }

    /// Register an HTTP-01 challenge and return its key authorization.
    pub fn add_http01_challenge(&self, domain: &str, token: &str) -> Http01Challenge {
        let key_authorization = format!("{}.{}", token, "thumbprint");
        let ch = Http01Challenge {
            token: token.to_string(),
            key_authorization: key_authorization.clone(),
            domain: domain.to_string(),
        };
        self.http01
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.to_string(), ch.clone());
        ch
    }

    /// Remove a completed/failed HTTP-01 challenge.
    pub fn remove_http01_challenge(&self, token: &str) {
        self.http01
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(token);
    }

    /// Look up the key authorization for a given token.
    pub fn http01_key_authorization(&self, token: &str) -> Option<String> {
        self.http01
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(token)
            .map(|c| c.key_authorization.clone())
    }

    /// Serve the ACME HTTP-01 challenge response body.
    pub fn http01_response(&self, token: &str) -> Option<String> {
        self.http01_key_authorization(token)
    }

    /// Handle a request path of the form `/.well-known/acme-challenge/{token}`.
    pub fn handle_http01_path(&self, path: &str) -> Option<String> {
        let prefix = "/.well-known/acme-challenge/";
        if let Some(tok) = path.strip_prefix(prefix) {
            let tok = tok.trim_end_matches('/');
            return self.http01_response(tok);
        }
        None
    }

    /// Create a TLS-ALPN-01 challenge certificate (best-effort self-signed).
    pub fn create_tls_alpn01_cert(&self, domain: &str) -> anyhow::Result<TlsAlpn01Challenge> {
        let cert = rcgen::generate_simple_self_signed(vec![domain.to_string()])
            .map_err(|e| anyhow::anyhow!(e))?;
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let ch = TlsAlpn01Challenge {
            domain: domain.to_string(),
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
        };
        self.tls_alpn01
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(domain.to_string(), ch.clone());
        Ok(ch)
    }

    // DNS-01 helpers.

    pub fn dns01_token(&self, domain: &str) -> String {
        format!(
            "opentun-dns01-{}-{}",
            domain.replace(['.', '*'], "-"),
            rand_token()
        )
    }

    pub fn dns01_txt_name(domain: &str) -> String {
        let base = domain.trim().trim_start_matches("*.").to_string();
        format!("_acme-challenge.{}", base)
    }

    pub fn txt_name_for_domain(domain: &str) -> String {
        Self::dns01_txt_name(domain)
    }

    pub fn challenge_txt_name(domain: &str) -> String {
        Self::dns01_txt_name(domain)
    }

    pub fn dns01_txt_value(key_authorization: &str) -> String {
        dns01_txt_value(key_authorization)
    }

    pub fn add_dns01_challenge(&self, domain: &str, token: &str) -> Dns01Challenge {
        self.add_dns01_challenge_with_key_authorization(
            domain,
            &format!("{}.{}", token, "thumbprint"),
        )
    }

    pub fn add_dns01_challenge_with_key_authorization(
        &self,
        domain: &str,
        key_authorization: &str,
    ) -> Dns01Challenge {
        let txt_name = Self::dns01_txt_name(domain);
        let txt_value = dns01_txt_value(key_authorization);
        let ch = Dns01Challenge {
            domain: domain.to_string(),
            token: token_from_key_authorization(key_authorization),
            key_authorization: key_authorization.to_string(),
            txt_name: txt_name.clone(),
            txt_value: txt_value.clone(),
        };
        self.dns01
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(domain.to_string(), ch.clone());
        ch
    }

    pub fn register_dns01_challenge(
        &self,
        domain: &str,
        key_authorization: &str,
    ) -> Dns01Challenge {
        self.add_dns01_challenge_with_key_authorization(domain, key_authorization)
    }

    pub fn create_dns01_challenge(&self, domain: &str, token: &str) -> Dns01Challenge {
        self.add_dns01_challenge(domain, token)
    }

    pub fn remove_dns01_challenge(&self, domain: &str) {
        self.dns01
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(domain);
    }

    pub fn remove_dns01_challenge_by_domain(&self, domain: &str) {
        self.remove_dns01_challenge(domain);
    }

    pub fn remove_dns01_challenge_by_token(&self, token: &str) {
        let mut map = self.dns01.lock().unwrap_or_else(|e| e.into_inner());
        let key = map
            .iter()
            .find(|(_, v)| v.token == token)
            .map(|(k, _)| k.clone());
        if let Some(k) = key {
            map.remove(&k);
        }
    }

    pub fn dns01_challenge(&self, domain: &str) -> Option<Dns01Challenge> {
        self.dns01
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(domain)
            .cloned()
    }

    pub fn get_dns01_challenge(&self, domain: &str) -> Option<Dns01Challenge> {
        self.dns01_challenge(domain)
    }

    pub fn dns01_key_authorization(&self, domain: &str) -> Option<String> {
        self.dns01_challenge(domain).map(|c| c.key_authorization)
    }

    pub fn dns01_txt_value_for_domain(&self, domain: &str) -> Option<String> {
        self.dns01_challenge(domain).map(|c| c.txt_value)
    }

    pub fn dns01_txt_name_for_domain(&self, domain: &str) -> Option<String> {
        self.dns01_challenge(domain).map(|c| c.txt_name)
    }

    pub async fn create_dns01_txt_record(
        &self,
        domain: &str,
        provider: Option<Arc<dyn DnsProvider>>,
    ) -> anyhow::Result<Dns01Challenge> {
        let provider = provider
            .or_else(|| self.dns_provider())
            .ok_or_else(|| anyhow::anyhow!("no dns provider configured"))?;
        let token = self.dns01_token(domain);
        let ch = self.add_dns01_challenge(domain, &token);
        if let Err(e) = provider
            .create_txt_record(domain, &ch.txt_name, &ch.txt_value)
            .await
        {
            self.remove_dns01_challenge(domain);
            return Err(anyhow::anyhow!(e));
        }
        Ok(ch)
    }

    pub async fn provision_dns01_txt(
        &self,
        domain: &str,
        provider: Option<Arc<dyn DnsProvider>>,
    ) -> anyhow::Result<Dns01Challenge> {
        self.create_dns01_txt_record(domain, provider).await
    }

    pub async fn create_dns01_record(
        &self,
        domain: &str,
        provider: Option<Arc<dyn DnsProvider>>,
    ) -> anyhow::Result<Dns01Challenge> {
        self.create_dns01_txt_record(domain, provider).await
    }

    pub async fn provision_dns01(
        &self,
        domain: &str,
        provider: Option<Arc<dyn DnsProvider>>,
        propagation_timeout_secs: Option<u64>,
        poll_interval_secs: Option<u64>,
    ) -> anyhow::Result<Dns01Challenge> {
        let provider = provider
            .or_else(|| self.dns_provider())
            .ok_or_else(|| anyhow::anyhow!("no dns provider configured"))?;
        let timeout = propagation_timeout_secs
            .unwrap_or(self.config.propagation_timeout_secs)
            .max(1);
        let interval = poll_interval_secs
            .unwrap_or(self.config.poll_interval_secs)
            .max(1);
        let ch = self
            .create_dns01_txt_record(domain, Some(provider.clone()))
            .await?;
        if let Err(e) = self
            .wait_for_dns_propagation(&ch, &provider, timeout, interval)
            .await
        {
            // cleanup on failure; propagate cleanup errors too
            if let Err(ce) = provider
                .delete_txt_record(domain, &ch.txt_name, &ch.txt_value)
                .await
            {
                self.remove_dns01_challenge(domain);
                return Err(anyhow::anyhow!(
                    "propagation failed: {}; cleanup failed: {}",
                    e,
                    ce
                ));
            }
            self.remove_dns01_challenge(domain);
            return Err(e);
        }
        Ok(ch)
    }

    pub async fn wait_for_propagation<P: ?Sized + DnsProvider>(
        &self,
        challenge: &Dns01Challenge,
        provider: &P,
        timeout_secs: u64,
        poll_interval_secs: u64,
    ) -> anyhow::Result<()> {
        self.wait_for_dns_propagation(challenge, provider, timeout_secs, poll_interval_secs)
            .await
    }

    pub async fn wait_for_dns_propagation<P: ?Sized + DnsProvider>(
        &self,
        challenge: &Dns01Challenge,
        provider: &P,
        timeout_secs: u64,
        poll_interval_secs: u64,
    ) -> anyhow::Result<()> {
        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(timeout_secs.max(1));
        let interval = std::time::Duration::from_secs(poll_interval_secs.max(1));
        loop {
            match provider
                .check_propagation(&challenge.domain, &challenge.txt_name, &challenge.txt_value)
                .await
            {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => return Err(anyhow::anyhow!(e)),
            }
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return Err(anyhow::anyhow!("dns propagation timed out"));
            }
            let remaining = timeout - elapsed;
            let sleep_for = interval
                .min(remaining)
                .max(std::time::Duration::from_millis(10));
            tokio::time::sleep(sleep_for).await;
        }
    }

    pub async fn cleanup_dns01_txt(
        &self,
        domain: &str,
        provider: Option<Arc<dyn DnsProvider>>,
    ) -> anyhow::Result<()> {
        let provider = provider
            .or_else(|| self.dns_provider())
            .ok_or_else(|| anyhow::anyhow!("no dns provider configured"))?;
        if let Some(ch) = self.dns01_challenge(domain) {
            provider
                .delete_txt_record(domain, &ch.txt_name, &ch.txt_value)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
        }
        self.remove_dns01_challenge(domain);
        Ok(())
    }

    pub async fn cleanup_dns01(
        &self,
        domain: &str,
        provider: Option<Arc<dyn DnsProvider>>,
    ) -> anyhow::Result<()> {
        self.cleanup_dns01_txt(domain, provider).await
    }

    pub async fn delete_dns01_txt_record(
        &self,
        domain: &str,
        provider: Option<Arc<dyn DnsProvider>>,
    ) -> anyhow::Result<()> {
        self.cleanup_dns01_txt(domain, provider).await
    }

    pub async fn remove_dns01_txt_record(
        &self,
        domain: &str,
        provider: Option<Arc<dyn DnsProvider>>,
    ) -> anyhow::Result<()> {
        self.cleanup_dns01_txt(domain, provider).await
    }

    /// Install a certificate (PEM) into the underlying resolver (hot-reload).
    pub fn install_cert(
        &self,
        cert_pem: &str,
        key_pem: &str,
        names: &[String],
    ) -> anyhow::Result<()> {
        self.resolver.load_cert_pem(cert_pem, key_pem, names)
    }

    /// Alias for install_cert.
    pub fn provision_cert(
        &self,
        cert_pem: &str,
        key_pem: &str,
        names: &[String],
    ) -> anyhow::Result<()> {
        self.install_cert(cert_pem, key_pem, names)
    }

    /// Feed a certificate from disk into the resolver.
    pub fn load_cert(
        &self,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
        names: &[String],
    ) -> anyhow::Result<()> {
        self.resolver.load_cert(cert_path, key_path, names)
    }

    /// Hot-reload the resolver from its configured directory.
    pub fn reload(&self) -> anyhow::Result<usize> {
        self.resolver.reload()
    }

    /// Run a background renewal/reload loop.
    ///
    /// When `cert_dir` is configured, reloads on-disk certificates periodically.
    /// When `enabled`, `challenge == Dns01`, `directory_url`, and `domains` are
    /// configured, orchestrates native RFC 8555 DNS-01 certificate issuance and
    /// renewal via the configured [`DnsProvider`].
    pub async fn run(&self) {
        let dns01_active = self.config.enabled
            && self.config.challenge == AcmeChallenge::Dns01
            && self.config.directory_url.is_some()
            && !self.config.domains.is_empty();
        // Poll at least every 5 minutes when hot-reloading `cert_dir` or actively
        // managing a DNS-01 certificate lifecycle so renewals start promptly upon
        // entering the `renew_before_days` window even without `cert_dir`.
        let interval = if self.config.cert_dir.is_some() || dns01_active {
            std::time::Duration::from_secs(300)
        } else {
            std::time::Duration::from_secs(3600)
        };
        loop {
            if self.config.cert_dir.is_some() {
                let _ = self.resolver.reload();
            }
            if dns01_active && self.cert_needs_renewal() {
                if let Err(e) = self.issue_dns01_certificate().await {
                    tracing::warn!(%e, "ACME DNS-01 issuance/renewal failed");
                }
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Return whether a new certificate should be issued/renewed from ACME.
    pub fn cert_needs_renewal(&self) -> bool {
        let Some((cert_path, key_path)) = self.output_cert_key_paths() else {
            return true;
        };
        if !cert_path.exists() || !key_path.exists() {
            return true;
        }
        let sans = crate::tls::extract_cert_dns_names_from_path(&cert_path);
        for d in &self.config.domains {
            let norm = d.trim().to_ascii_lowercase();
            if !norm.is_empty() && !sans.iter().any(|s| s.eq_ignore_ascii_case(&norm)) {
                return true;
            }
        }
        let Ok(pem) = std::fs::read(&cert_path) else {
            return true;
        };
        let mut reader = std::io::BufReader::new(pem.as_slice());
        let Ok(certs) = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>() else {
            return true;
        };
        let Some(leaf) = certs.first() else {
            return true;
        };
        let Some(not_after) = parse_cert_not_after_unix(leaf.as_ref()) else {
            return true;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let renew_window_secs = i64::try_from(self.config.renew_before_days)
            .unwrap_or(i64::MAX)
            .saturating_mul(86400);
        not_after <= now.saturating_add(renew_window_secs)
    }

    fn output_cert_key_paths(&self) -> Option<(PathBuf, PathBuf)> {
        if let (Some(c), Some(k)) = (&self.config.cert_path, &self.config.key_path) {
            return Some((PathBuf::from(c), PathBuf::from(k)));
        }
        if let Some(dir) = &self.config.cert_dir {
            let primary = self.config.domains.first()?.trim();
            if primary.is_empty() {
                return None;
            }
            let stem = primary
                .trim_start_matches("*.")
                .replace(['*', '/', '\\', ':'], "_");
            let stem = if primary.starts_with("*.") {
                format!("wildcard.{stem}")
            } else {
                stem
            };
            return Some((
                PathBuf::from(dir).join(format!("{stem}.crt")),
                PathBuf::from(dir).join(format!("{stem}.key")),
            ));
        }
        None
    }

    /// Execute a full RFC 8555 ACME DNS-01 order, clean up TXT records, persist
    /// the issued certificate/key if paths are configured, and install it into
    /// the underlying [`CertResolver`].
    pub async fn issue_dns01_certificate(&self) -> anyhow::Result<()> {
        let cert_key =
            rcgen::KeyPair::generate().map_err(|e| anyhow::anyhow!("generate cert key: {e}"))?;
        self.issue_dns01_certificate_with_key(&cert_key).await
    }

    pub(crate) async fn issue_dns01_certificate_with_key(
        &self,
        cert_key: &rcgen::KeyPair,
    ) -> anyhow::Result<()> {
        if !self.config.enabled {
            anyhow::bail!("ACME is not enabled");
        }
        if self.config.challenge != AcmeChallenge::Dns01 {
            anyhow::bail!("issue_dns01_certificate requires DNS-01 challenge");
        }
        if !self.config.accept_tos {
            anyhow::bail!("ACME terms of service must be accepted (accept_tos = true)");
        }
        let domains: Vec<String> = self
            .config
            .domains
            .iter()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .collect();
        if domains.is_empty() {
            anyhow::bail!("ACME domains list is empty");
        }
        let directory_url = self
            .config
            .directory_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("ACME directory_url is not configured"))?;
        let provider = self
            .dns_provider()
            .ok_or_else(|| anyhow::anyhow!("no DNS-01 provider configured"))?;

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;

        #[derive(serde::Deserialize)]
        struct AcmeDirectory {
            #[serde(rename = "newNonce")]
            new_nonce: String,
            #[serde(rename = "newAccount")]
            new_account: String,
            #[serde(rename = "newOrder")]
            new_order: String,
        }
        let dir: AcmeDirectory = client
            .get(directory_url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let account_key = load_or_create_acme_account_key(self.config.account_key_path.as_deref())?;
        let thumbprint = acme_jwk_thumbprint(&account_key)?;
        let mut nonce = fetch_acme_nonce(&client, &dir.new_nonce).await?;

        // 1. Register / look up account.
        let mut acct_body = serde_json::json!({
            "termsOfServiceAgreed": true,
        });
        if let Some(email) = self
            .config
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let contact = if email.starts_with("mailto:") {
                email.to_string()
            } else {
                format!("mailto:{email}")
            };
            acct_body["contact"] = serde_json::json!([contact]);
        }
        let acct_resp = acme_signed_post(
            &client,
            &dir.new_account,
            &dir.new_nonce,
            &account_key,
            None,
            Some(&acct_body),
            &mut nonce,
        )
        .await?;
        let account_kid = acct_resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("ACME newAccount response missing Location header"))?;

        // 2. Create order.
        let identifiers: Vec<serde_json::Value> = domains
            .iter()
            .map(|d| serde_json::json!({ "type": "dns", "value": d }))
            .collect();
        let order_body = serde_json::json!({ "identifiers": identifiers });
        let order_resp = acme_signed_post(
            &client,
            &dir.new_order,
            &dir.new_nonce,
            &account_key,
            Some(&account_kid),
            Some(&order_body),
            &mut nonce,
        )
        .await?;
        let order_url = order_resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        #[derive(serde::Deserialize)]
        struct OrderResponse {
            status: String,
            #[serde(default)]
            authorizations: Vec<String>,
            finalize: String,
            #[serde(default)]
            certificate: Option<String>,
        }
        let mut order: OrderResponse = order_resp.json().await?;

        #[derive(serde::Deserialize)]
        struct AuthzChallenge {
            #[serde(rename = "type")]
            kind: String,
            url: String,
            token: String,
            status: String,
        }
        #[derive(serde::Deserialize)]
        struct AuthzIdentifier {
            value: String,
        }
        #[derive(serde::Deserialize)]
        struct AuthzResponse {
            status: String,
            identifier: AuthzIdentifier,
            #[serde(default)]
            challenges: Vec<AuthzChallenge>,
        }

        // Track created TXT records so every exit path cleans them up.
        let mut created_records: Vec<(String, String, String)> = Vec::new();
        let authz_res: anyhow::Result<()> = async {
            let timeout = self.config.propagation_timeout_secs.max(1);
            let interval = self.config.poll_interval_secs.max(1);
            for authz_url in &order.authorizations {
                let authz: AuthzResponse = acme_signed_post(
                    &client,
                    authz_url,
                    &dir.new_nonce,
                    &account_key,
                    Some(&account_kid),
                    None,
                    &mut nonce,
                )
                .await?
                .json()
                .await?;
                if authz.status == "valid" {
                    continue;
                }
                let dns_ch = authz
                    .challenges
                    .into_iter()
                    .find(|c| c.kind == "dns-01")
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "authorization for {} has no dns-01 challenge",
                            authz.identifier.value
                        )
                    })?;
                if dns_ch.status != "valid" {
                    let key_auth = format!("{}.{}", dns_ch.token, thumbprint);
                    let ch = self.add_dns01_challenge_with_key_authorization(
                        &authz.identifier.value,
                        &key_auth,
                    );
                    provider
                        .create_txt_record(&ch.domain, &ch.txt_name, &ch.txt_value)
                        .await
                        .map_err(|e| anyhow::anyhow!(e))?;
                    created_records.push((
                        ch.domain.clone(),
                        ch.txt_name.clone(),
                        ch.txt_value.clone(),
                    ));
                    self.wait_for_dns_propagation(&ch, provider.as_ref(), timeout, interval)
                        .await?;
                    acme_signed_post(
                        &client,
                        &dns_ch.url,
                        &dir.new_nonce,
                        &account_key,
                        Some(&account_kid),
                        Some(&serde_json::json!({})),
                        &mut nonce,
                    )
                    .await?;
                }
                for _ in 0..60 {
                    let cur: AuthzResponse = acme_signed_post(
                        &client,
                        authz_url,
                        &dir.new_nonce,
                        &account_key,
                        Some(&account_kid),
                        None,
                        &mut nonce,
                    )
                    .await?
                    .json()
                    .await?;
                    match cur.status.as_str() {
                        "valid" => break,
                        "invalid" => anyhow::bail!(
                            "ACME dns-01 authorization failed for {}",
                            authz.identifier.value
                        ),
                        _ => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
                    }
                }
            }
            Ok(())
        }
        .await;

        for (domain, name, val) in &created_records {
            let mut last_err = None;
            for attempt in 0..3 {
                match provider.delete_txt_record(domain, name, val).await {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        if attempt < 2 {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                250 * (1u64 << attempt),
                            ))
                            .await;
                        }
                    }
                }
            }
            if let Some(e) = last_err {
                tracing::warn!(%domain, %e, "failed to clean up ACME dns-01 TXT record after retries");
            }
            self.remove_dns01_challenge(domain);
        }
        authz_res?;

        // 3. Finalize order with a CSR for `cert_key`.
        let mut cert_params = rcgen::CertificateParams::new(domains.clone())
            .map_err(|e| anyhow::anyhow!("build CSR params: {e}"))?;
        cert_params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = cert_params
            .serialize_request(cert_key)
            .map_err(|e| anyhow::anyhow!("serialize CSR: {e}"))?;
        let finalize_body = serde_json::json!({ "csr": base64url_encode(csr.der()) });
        order = acme_signed_post(
            &client,
            &order.finalize,
            &dir.new_nonce,
            &account_key,
            Some(&account_kid),
            Some(&finalize_body),
            &mut nonce,
        )
        .await?
        .json()
        .await?;

        if order.status != "valid" || order.certificate.is_none() {
            if let Some(url) = order_url.as_deref() {
                for _ in 0..60 {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    order = acme_signed_post(
                        &client,
                        url,
                        &dir.new_nonce,
                        &account_key,
                        Some(&account_kid),
                        None,
                        &mut nonce,
                    )
                    .await?
                    .json()
                    .await?;
                    if order.status == "valid" && order.certificate.is_some() {
                        break;
                    }
                    if order.status == "invalid" {
                        anyhow::bail!("ACME order became invalid during finalization");
                    }
                }
            }
        }
        let cert_url = order
            .certificate
            .ok_or_else(|| anyhow::anyhow!("ACME order completed without certificate URL"))?;
        let cert_pem = acme_signed_post(
            &client,
            &cert_url,
            &dir.new_nonce,
            &account_key,
            Some(&account_kid),
            None,
            &mut nonce,
        )
        .await?
        .text()
        .await?;
        let key_pem = cert_key.serialize_pem();

        if let Some((cert_out, key_out)) = self.output_cert_key_paths() {
            if let Some(parent) = cert_out.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| {
                    anyhow::anyhow!(
                        "create ACME certificate directory {}: {e}",
                        parent.display()
                    )
                })?;
            }
            if let Some(parent) = key_out.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| {
                    anyhow::anyhow!("create ACME key directory {}: {e}", parent.display())
                })?;
            }
            std::fs::write(&cert_out, cert_pem.as_bytes())?;
            write_private_file(&key_out, key_pem.as_bytes())?;
        }
        self.install_cert(&cert_pem, &key_pem, &domains)?;
        tracing::info!(?domains, "ACME DNS-01 certificate issued and installed");
        Ok(())
    }

    /// Spawn the provisioner loop.
    pub async fn run_loop(&self) {
        self.run().await
    }
}

// Free helpers.

pub fn dns01_txt_value(key_authorization: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(key_authorization.as_bytes());
    base64url_encode(&hash)
}

pub fn dns01_digest(key_authorization: &str) -> String {
    dns01_txt_value(key_authorization)
}

pub fn txt_value_for_key_authorization(key_authorization: &str) -> String {
    dns01_txt_value(key_authorization)
}

pub fn compute_dns01_txt_value(key_authorization: &str) -> String {
    dns01_txt_value(key_authorization)
}

pub fn key_authorization_to_txt_value(key_authorization: &str) -> String {
    dns01_txt_value(key_authorization)
}

pub fn base64url_sha256(key_authorization: &str) -> String {
    dns01_txt_value(key_authorization)
}

fn token_from_key_authorization(key_authorization: &str) -> String {
    key_authorization
        .split('.')
        .next()
        .unwrap_or(key_authorization)
        .to_string()
}

fn base64url_encode(input: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(CHARS[((n >> 18) & 63) as usize] as char);
        out.push(CHARS[((n >> 12) & 63) as usize] as char);
        out.push(CHARS[((n >> 6) & 63) as usize] as char);
        out.push(CHARS[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(CHARS[((n >> 18) & 63) as usize] as char);
        out.push(CHARS[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(CHARS[((n >> 18) & 63) as usize] as char);
        out.push(CHARS[((n >> 12) & 63) as usize] as char);
        out.push(CHARS[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn percent_encode_query(input: &str) -> String {
    // Minimal percent-encoding for query parameter values.
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn rand_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    hex_encode(&buf)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// Back-compat aliases.
pub type Acme = AcmeProvisioner;
pub type AcmeProvider = AcmeProvisioner;
pub type AcmeClient = AcmeProvisioner;
pub type AcmeManager = AcmeProvisioner;
pub type CertProvisioner = AcmeProvisioner;
pub type Provisioner = AcmeProvisioner;

// Challenge aliases already exported above.

// Conversion from core config AcmeConfig (config module) if present.
impl AcmeProvisioner {
    pub fn from_core_config(cfg: &crate::config::AcmeConfig, resolver: Arc<CertResolver>) -> Self {
        let mut c = AcmeConfig::new();
        c.enabled = cfg.enabled;
        c.email = cfg.email.clone();
        c.domains = cfg.domains.clone();
        c.challenge = AcmeChallenge::from_str(&cfg.challenge);
        c.directory_url = cfg.directory_url.clone();
        c.cert_dir = cfg.cert_dir.as_ref().map(PathBuf::from);
        c.cert_path = cfg.cert_path.as_ref().map(PathBuf::from);
        c.key_path = cfg.key_path.as_ref().map(PathBuf::from);
        c.renew_before_days = cfg.renew_before_days.unwrap_or(30);
        c.account_key_path = cfg.account_key_path.as_ref().map(PathBuf::from);
        c.accept_tos = cfg.accept_tos || cfg.tos_accepted;
        c.dns_provider = cfg
            .dns_provider
            .clone()
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.provider.clone()));
        c.dns_provider_type = cfg
            .dns_provider_type
            .clone()
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.provider_type.clone()));
        c.cloudflare_api_token = cfg.cloudflare_api_token.clone().or_else(|| {
            cfg.dns01
                .as_ref()
                .and_then(|d| d.cloudflare_api_token.clone())
        });
        c.cloudflare_zone_id = cfg.cloudflare_zone_id.clone().or_else(|| {
            cfg.dns01
                .as_ref()
                .and_then(|d| d.cloudflare_zone_id.clone())
        });
        c.dns_zone = cfg
            .dns_zone
            .clone()
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.zone.clone()));
        c.zone = c.dns_zone.clone();
        c.webhook_url = cfg
            .webhook_url
            .clone()
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.webhook_url.clone()));
        c.webhook_method = cfg
            .webhook_method
            .clone()
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.webhook_method.clone()));
        c.hook_command = cfg
            .hook_command
            .clone()
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.hook_command.clone()));
        c.exec_hook = c.hook_command.clone();
        c.propagation_timeout_secs = cfg
            .propagation_timeout_secs
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.propagation_timeout_secs))
            .unwrap_or(120);
        c.poll_interval_secs = cfg
            .poll_interval_secs
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.poll_interval_secs))
            .unwrap_or(5);
        c.dns_ttl = cfg
            .dns_ttl
            .or_else(|| cfg.dns01.as_ref().and_then(|d| d.dns_ttl))
            .unwrap_or(120);
        Self::new(c, resolver)
    }
}

fn load_or_create_acme_account_key(
    account_key_path: Option<&std::path::Path>,
) -> anyhow::Result<aws_lc_rs::signature::EcdsaKeyPair> {
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    if let Some(path) = account_key_path {
        if path.exists() {
            let pem = std::fs::read(path)?;
            let mut reader = std::io::BufReader::new(pem.as_slice());
            match rustls_pemfile::private_key(&mut reader)? {
                Some(rustls::pki_types::PrivateKeyDer::Pkcs8(der)) => {
                    return EcdsaKeyPair::from_pkcs8(
                        &ECDSA_P256_SHA256_FIXED_SIGNING,
                        der.secret_pkcs8_der(),
                    )
                    .map_err(|e| anyhow::anyhow!("load ACME account key: {e:?}"));
                }
                Some(rustls::pki_types::PrivateKeyDer::Sec1(sec1)) => {
                    let pkcs8 = wrap_sec1_p256_to_pkcs8(sec1.secret_sec1_der());
                    return EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
                        .map_err(|e| anyhow::anyhow!("load SEC1 P-256 ACME account key: {e:?}"));
                }
                Some(_) => {
                    anyhow::bail!(
                        "existing ACME account key {} uses an unsupported key format; refusing to overwrite",
                        path.display()
                    );
                }
                None => {
                    anyhow::bail!(
                        "existing ACME account key {} contains no private key; refusing to overwrite",
                        path.display()
                    );
                }
            }
        }
    }
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|e| anyhow::anyhow!("generate ACME account key: {e:?}"))?;
    if let Some(path) = account_key_path {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                anyhow::anyhow!(
                    "create ACME account key directory {}: {e}",
                    parent.display()
                )
            })?;
        }
        let pem = encode_pem_block("PRIVATE KEY", pkcs8.as_ref());
        write_private_file(path, pem.as_bytes())?;
    }
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .map_err(|e| anyhow::anyhow!("parse generated ACME account key: {e:?}"))
}

fn wrap_sec1_p256_to_pkcs8(sec1_der: &[u8]) -> Vec<u8> {
    fn push_der_tlv(buf: &mut Vec<u8>, tag: u8, content: &[u8]) {
        buf.push(tag);
        let len = content.len();
        if len < 0x80 {
            buf.push(len as u8);
        } else if len <= 0xff {
            buf.push(0x81);
            buf.push(len as u8);
        } else {
            buf.push(0x82);
            buf.push((len >> 8) as u8);
            buf.push((len & 0xff) as u8);
        }
        buf.extend_from_slice(content);
    }

    // PKCS#8 PrivateKeyInfo for EC P-256:
    // version INTEGER 0 || AlgorithmIdentifier (id-ecPublicKey + prime256v1) || OCTET STRING(sec1_der)
    const VERSION_0: &[u8] = &[0x02, 0x01, 0x00];
    const P256_ALG_ID: &[u8] = &[
        0x30, 0x13, // SEQUENCE (19)
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
    ];
    let mut inner = Vec::with_capacity(VERSION_0.len() + P256_ALG_ID.len() + 4 + sec1_der.len());
    inner.extend_from_slice(VERSION_0);
    inner.extend_from_slice(P256_ALG_ID);
    push_der_tlv(&mut inner, 0x04, sec1_der);

    let mut pkcs8 = Vec::with_capacity(4 + inner.len());
    push_der_tlv(&mut pkcs8, 0x30, &inner);
    pkcs8
}

fn acme_jwk(key: &aws_lc_rs::signature::EcdsaKeyPair) -> anyhow::Result<serde_json::Value> {
    use aws_lc_rs::signature::KeyPair as _;
    let raw = key.public_key().as_ref();
    if raw.len() != 65 || raw[0] != 0x04 {
        anyhow::bail!("unexpected P-256 public key encoding");
    }
    let x = base64url_encode(&raw[1..33]);
    let y = base64url_encode(&raw[33..65]);
    Ok(serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y,
    }))
}

fn acme_jwk_thumbprint(key: &aws_lc_rs::signature::EcdsaKeyPair) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    let jwk = acme_jwk(key)?;
    let crv = jwk["crv"].as_str().unwrap_or("");
    let kty = jwk["kty"].as_str().unwrap_or("");
    let x = jwk["x"].as_str().unwrap_or("");
    let y = jwk["y"].as_str().unwrap_or("");
    let canonical = format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}","y":"{y}"}}"#);
    Ok(base64url_encode(&Sha256::digest(canonical.as_bytes())))
}

async fn fetch_acme_nonce(client: &reqwest::Client, new_nonce_url: &str) -> anyhow::Result<String> {
    let resp = client
        .head(new_nonce_url)
        .send()
        .await?
        .error_for_status()?;
    resp.headers()
        .get("replay-nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("ACME newNonce missing Replay-Nonce header"))
}

async fn acme_signed_post(
    client: &reqwest::Client,
    url: &str,
    new_nonce_url: &str,
    key: &aws_lc_rs::signature::EcdsaKeyPair,
    kid: Option<&str>,
    payload: Option<&serde_json::Value>,
    nonce: &mut String,
) -> anyhow::Result<reqwest::Response> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let payload_b64 = match payload {
        Some(v) => base64url_encode(&serde_json::to_vec(v)?),
        None => String::new(),
    };
    for attempt in 0..2 {
        let mut protected = serde_json::json!({
            "alg": "ES256",
            "nonce": nonce.as_str(),
            "url": url,
        });
        if let Some(k) = kid {
            protected["kid"] = serde_json::json!(k);
        } else {
            protected["jwk"] = acme_jwk(key)?;
        }
        let protected_b64 = base64url_encode(&serde_json::to_vec(&protected)?);
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig = key
            .sign(&rng, signing_input.as_bytes())
            .map_err(|e| anyhow::anyhow!("sign ACME JWS: {e:?}"))?;
        anyhow::ensure!(
            sig.as_ref().len() == 64,
            "unexpected ACME ES256 signature length: {}",
            sig.as_ref().len()
        );
        let body = serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": base64url_encode(sig.as_ref()),
        });
        let resp = client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
            .json(&body)
            .send()
            .await?;
        if let Some(next_nonce) = resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
        {
            *nonce = next_nonce.to_string();
        }
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if attempt == 0 && text.contains("badNonce") {
            *nonce = fetch_acme_nonce(client, new_nonce_url).await?;
            continue;
        }
        anyhow::bail!("ACME request {url} failed ({status}): {text}");
    }
    anyhow::bail!("ACME request {url} exhausted nonce retries")
}

fn encode_pem_block(label: &str, der: &[u8]) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= der.len() {
        let n = ((der[i] as u32) << 16) | ((der[i + 1] as u32) << 8) | (der[i + 2] as u32);
        b64.push(B64[((n >> 18) & 63) as usize] as char);
        b64.push(B64[((n >> 12) & 63) as usize] as char);
        b64.push(B64[((n >> 6) & 63) as usize] as char);
        b64.push(B64[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = der.len() - i;
    if rem == 1 {
        let n = (der[i] as u32) << 16;
        b64.push(B64[((n >> 18) & 63) as usize] as char);
        b64.push(B64[((n >> 12) & 63) as usize] as char);
        b64.push('=');
        b64.push('=');
    } else if rem == 2 {
        let n = ((der[i] as u32) << 16) | ((der[i + 1] as u32) << 8);
        b64.push(B64[((n >> 18) & 63) as usize] as char);
        b64.push(B64[((n >> 12) & 63) as usize] as char);
        b64.push(B64[((n >> 6) & 63) as usize] as char);
        b64.push('=');
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn write_private_file(path: &std::path::Path, data: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        f.flush()?;
        // Ensure permissions are tightened even when overwriting an existing file.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)?;
        Ok(())
    }
}

fn parse_cert_not_after_unix(cert_der: &[u8]) -> Option<i64> {
    fn tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
        if data.is_empty() {
            return None;
        }
        let tag = data[0];
        let b1 = *data.get(1)?;
        let (len, hlen) = if b1 & 0x80 == 0 {
            (b1 as usize, 1usize)
        } else {
            let num = (b1 & 0x7f) as usize;
            if num == 0 || num > std::mem::size_of::<usize>() || data.len() < 2 + num {
                return None;
            }
            let mut l = 0usize;
            for i in 0..num {
                l = (l << 8) | (*data.get(2 + i)? as usize);
            }
            (l, 1 + num)
        };
        let start = 1usize.checked_add(hlen)?;
        let end = start.checked_add(len)?;
        Some((tag, data.get(start..end)?, end))
    }
    let (tag, outer, _) = tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs, _) = tlv(outer)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    let mut seq_idx = 0usize;
    while pos < tbs.len() {
        let (t, c, total) = tlv(&tbs[pos..])?;
        pos += total;
        if t == 0x30 {
            seq_idx += 1;
            // TBSCertificate SEQUENCE children: [algorithmId, issuer, validity, ...]
            // Verify child tags are UTCTime (0x17) / GeneralizedTime (0x18).
            if seq_idx >= 3 {
                if let Some((t1, _, p1)) = tlv(c) {
                    if matches!(t1, 0x17 | 0x18) {
                        if let Some((t2, not_after_bytes, _)) = tlv(&c[p1..]) {
                            return parse_asn1_time(t2, not_after_bytes);
                        }
                    }
                }
            }
        }
    }
    None
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let (year, rest): (i32, &str) = match tag {
        0x17 if s.len() >= 13 => {
            let yy: i32 = s[..2].parse().ok()?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, &s[2..])
        }
        0x18 if s.len() >= 15 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let month: u8 = rest.get(0..2)?.parse().ok()?;
    let day: u8 = rest.get(2..4)?.parse().ok()?;
    let hour: u8 = rest.get(4..6)?.parse().ok()?;
    let min: u8 = rest.get(6..8)?.parse().ok()?;
    let sec: u8 = rest.get(8..10)?.parse().ok()?;
    let date =
        time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let dt = date.with_hms(hour, min, sec).ok()?.assume_utc();
    Some(dt.unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_parse() {
        assert_eq!(AcmeChallenge::from_str("http-01"), AcmeChallenge::Http01);
        assert_eq!(
            AcmeChallenge::from_str("tls-alpn-01"),
            AcmeChallenge::TlsAlpn01
        );
        assert_eq!(AcmeChallenge::Http01.as_str(), "http-01");
        let c: AcmeChallenge = "foo".parse().unwrap();
        assert_eq!(c, AcmeChallenge::Http01);
    }

    #[test]
    fn config_defaults() {
        let c = AcmeConfig::new();
        assert!(!c.enabled);
        assert_eq!(c.renew_before_days, 30);
        assert_eq!(c.challenge, AcmeChallenge::Http01);
        let c2 = AcmeConfig::tls_alpn01();
        assert_eq!(c2.challenge, AcmeChallenge::TlsAlpn01);
    }

    #[test]
    fn http01_challenge_flow() {
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new(AcmeConfig::new(), resolver);
        let ch = p.add_http01_challenge("example.com", "tok123");
        assert_eq!(ch.domain, "example.com");
        let ka = ch.key_authorization.clone();
        assert_eq!(p.http01_key_authorization("tok123"), Some(ka.clone()));
        assert_eq!(p.http01_response("tok123"), Some(ka.clone()));
        assert_eq!(
            p.handle_http01_path("/.well-known/acme-challenge/tok123"),
            Some(ka)
        );
        assert!(p.handle_http01_path("/other").is_none());
        p.remove_http01_challenge("tok123");
        assert!(p.http01_key_authorization("tok123").is_none());
    }

    #[test]
    fn tls_alpn_cert_and_install() {
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new(AcmeConfig::new(), resolver.clone());
        let ch = p.create_tls_alpn01_cert("example.com").unwrap();
        assert!(ch.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(ch.key_pem.contains("PRIVATE KEY"));
        // install with generated rcgen cert
        let cert = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        p.install_cert(
            &cert.cert.pem(),
            &cert.key_pair.serialize_pem(),
            &["example.com".to_string()],
        )
        .unwrap();
        assert!(resolver.reload().is_ok());
    }

    #[tokio::test]
    async fn provisioner_accessors() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig {
            enabled: true,
            ..AcmeConfig::new()
        };
        let p = AcmeProvisioner::from_config(cfg, resolver.clone());
        assert!(p.is_enabled());
        assert_eq!(p.challenge_type(), AcmeChallenge::Http01);
        let t = p.http01_token("example.com");
        assert!(t.starts_with("opentun-example-com-"));
    }

    #[test]
    fn acme_aliases_and_accessors() {
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new(AcmeConfig::new(), resolver.clone());
        assert!(!p.is_enabled());
        assert_eq!(p.config().challenge, AcmeChallenge::Http01);
        let r = p.resolver();
        assert!(Arc::ptr_eq(&r, &resolver));
        let _ = p.challenge_type();
        let _ = p.http01_token("a.b");
    }

    #[test]
    fn acme_provision_cert_alias() {
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new(AcmeConfig::new(), resolver.clone());
        let cert = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        p.provision_cert(
            &cert.cert.pem(),
            &cert.key_pair.serialize_pem(),
            &["example.com".to_string()],
        )
        .unwrap();
        assert!(resolver.reload().is_ok());
    }

    #[test]
    fn acme_tls_alpn_stores_challenge() {
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new(AcmeConfig::new(), resolver);
        let ch = p.create_tls_alpn01_cert("example.com").unwrap();
        assert_eq!(ch.domain, "example.com");
        assert!(ch.cert_pem.contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn acme_challenge_parse_tls_alpn() {
        assert_eq!(
            AcmeChallenge::from_str("tls-alpn-01"),
            AcmeChallenge::TlsAlpn01
        );
        assert_eq!(AcmeChallenge::TlsAlpn01.as_str(), "tls-alpn-01");
    }

    #[test]
    fn acme_from_core_config() {
        let cfg = crate::config::AcmeConfig {
            enabled: true,
            ..Default::default()
        };
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::from_core_config(&cfg, resolver);
        assert!(p.is_enabled());
    }

    #[test]
    fn acme_type_aliases_compile() {
        let _ = std::mem::size_of::<Acme>();
        let _ = std::mem::size_of::<AcmeProvider>();
        let _ = std::mem::size_of::<AcmeClient>();
        let _ = std::mem::size_of::<AcmeManager>();
        let _ = std::mem::size_of::<CertProvisioner>();
        let _ = std::mem::size_of::<Provisioner>();
    }

    #[test]
    fn dns01_challenge_parse() {
        assert_eq!(AcmeChallenge::from_str("dns-01"), AcmeChallenge::Dns01);
        assert_eq!(AcmeChallenge::from_str("dns01"), AcmeChallenge::Dns01);
        assert_eq!(AcmeChallenge::Dns01.as_str(), "dns-01");
    }

    #[test]
    fn dns01_txt_value_deterministic() {
        let v1 = dns01_txt_value("token.thumbprint");
        let v2 = dns01_txt_value("token.thumbprint");
        assert_eq!(v1, v2);
        assert_eq!(v1.len(), 43);
        // base64url no padding
        assert!(!v1.contains('='));
        assert!(!v1.contains('+'));
        assert!(!v1.contains('/'));
    }

    #[test]
    fn dns01_txt_name() {
        assert_eq!(
            AcmeProvisioner::dns01_txt_name("example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            AcmeProvisioner::dns01_txt_name("*.example.com"),
            "_acme-challenge.example.com"
        );
    }

    #[tokio::test]
    async fn dns01_create_propagate_cleanup() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let provider = Arc::new(MockDnsProvider::new());
        provider.set_propagated(true);
        let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
        let ch = p
            .create_dns01_txt_record("example.com", None)
            .await
            .unwrap();
        assert_eq!(ch.domain, "example.com");
        assert!(ch.txt_name.starts_with("_acme-challenge."));
        assert_eq!(provider.create_count(), 1);
        assert_eq!(provider.records().len(), 1);

        p.wait_for_dns_propagation(&ch, provider.as_ref(), 1, 1)
            .await
            .unwrap();

        p.cleanup_dns01_txt("example.com", None).await.unwrap();
        assert_eq!(provider.delete_count(), 1);
        assert!(provider.records().is_empty());
        assert!(p.dns01_challenge("example.com").is_none());
    }

    #[tokio::test]
    async fn dns01_create_failure() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let provider = Arc::new(MockDnsProvider::with_failure(true, false));
        let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
        let res = p.create_dns01_txt_record("example.com", None).await;
        assert!(res.is_err());
        assert_eq!(provider.create_count(), 1);
        assert!(provider.records().is_empty());
        assert!(p.dns01_challenge("example.com").is_none());
    }

    #[tokio::test]
    async fn dns01_cleanup_failure() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let provider = Arc::new(MockDnsProvider::with_failure(false, true));
        provider.set_propagated(true);
        let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
        let _ch = p
            .create_dns01_txt_record("example.com", None)
            .await
            .unwrap();
        let res = p.cleanup_dns01_txt("example.com", None).await;
        assert!(res.is_err());
        // challenge removed? cleanup failure returns before remove? Our cleanup calls delete then remove only on success.
        // Should still have record in map because delete failed.
        assert!(p.dns01_challenge("example.com").is_some());
    }

    #[tokio::test]
    async fn dns01_provision_failure_cleanup() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let provider = Arc::new(MockDnsProvider::new());
        provider.set_propagated(false);
        let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
        let res = p
            .provision_dns01("example.com", Some(provider.clone()), Some(1), Some(1))
            .await;
        assert!(res.is_err());
        assert_eq!(provider.delete_count(), 1);
        assert!(provider.records().is_empty());
    }

    #[tokio::test]
    async fn dns01_hot_reload_cert() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let p = AcmeProvisioner::new(cfg, resolver.clone());
        let cert = rcgen::generate_simple_self_signed(vec!["*.example.com".to_string()]).unwrap();
        p.install_cert(
            &cert.cert.pem(),
            &cert.key_pair.serialize_pem(),
            &["*.example.com".to_string()],
        )
        .unwrap();
        assert!(resolver.reload().is_ok());
    }

    #[test]
    fn dns_provider_mock_counts() {
        let m = MockDnsProvider::new();
        let _ = m;
    }

    #[test]
    fn dns01_provider_types_and_aliases() {
        let _ = DnsProviderType::default();
        let p = CloudflareDnsProvider::new("token")
            .with_zone_id("zone")
            .with_base_url("http://example");
        assert_eq!(p.api_token, "token");
        assert_eq!(p.zone_id.as_deref(), Some("zone"));
        let w = WebhookDnsProvider::new("http://hook").with_method("PUT");
        assert_eq!(w.method, "PUT");
        let h = HookDnsProvider::new("echo hi");
        assert_eq!(h.command, "echo hi");
        let _ = ExecDnsProvider::new("x");
        let _ = MockDns01Provider::new();
    }

    #[test]
    fn dns01_challenge_accessors() {
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new(AcmeConfig::dns01(), resolver);
        let ch = p.add_dns01_challenge_with_key_authorization("example.com", "tok.thumbprint");
        assert_eq!(
            p.dns01_challenge("example.com").unwrap().txt_value,
            ch.txt_value
        );
        assert_eq!(
            p.get_dns01_challenge("example.com").unwrap().txt_value,
            ch.txt_value
        );
        assert_eq!(
            p.dns01_key_authorization("example.com"),
            Some("tok.thumbprint".to_string())
        );
        assert_eq!(
            p.dns01_txt_value_for_domain("example.com"),
            Some(ch.txt_value.clone())
        );
        assert_eq!(
            p.dns01_txt_name_for_domain("example.com"),
            Some(ch.txt_name.clone())
        );
        let token = p.dns01_token("example.com");
        assert!(token.starts_with("opentun-dns01-"));
        assert_eq!(
            AcmeProvisioner::txt_name_for_domain("example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            AcmeProvisioner::challenge_txt_name("example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            AcmeProvisioner::dns01_txt_value("ka"),
            dns01_txt_value("ka")
        );
    }

    #[test]
    fn dns01_remove_by_token() {
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new(AcmeConfig::dns01(), resolver);
        let ch = p.add_dns01_challenge("example.com", "tok");
        p.remove_dns01_challenge_by_token(&ch.token);
        assert!(p.dns01_challenge("example.com").is_none());
    }

    #[tokio::test]
    async fn dns01_no_provider_errors() {
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new(AcmeConfig::dns01(), resolver);
        assert!(p
            .create_dns01_txt_record("example.com", None)
            .await
            .is_err());
        assert!(p.cleanup_dns01_txt("example.com", None).await.is_err());
        assert!(p
            .provision_dns01("example.com", None, Some(1), Some(1))
            .await
            .is_err());
        assert!(p.create_dns01_record("example.com", None).await.is_err());
        assert!(p.provision_dns01_txt("example.com", None).await.is_err());
        assert!(p
            .delete_dns01_txt_record("example.com", None)
            .await
            .is_err());
        assert!(p
            .remove_dns01_txt_record("example.com", None)
            .await
            .is_err());
        assert!(p.cleanup_dns01("example.com", None).await.is_err());
    }

    #[tokio::test]
    async fn dns01_wait_propagation_generic() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let provider = Arc::new(MockDnsProvider::new());
        provider.set_propagated(true);
        let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
        let ch = p.add_dns01_challenge("example.com", "tok");
        p.wait_for_dns_propagation(&ch, provider.as_ref(), 1, 1)
            .await
            .unwrap();
        // alias
        p.wait_for_propagation(&ch, provider.as_ref(), 1, 1)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dns01_create_with_provider_arg() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let provider = Arc::new(MockDnsProvider::new());
        let p = AcmeProvisioner::new(cfg, resolver);
        let _ch = p
            .create_dns01_txt_record("example.com", Some(provider.clone()))
            .await
            .unwrap();
        assert_eq!(provider.create_count(), 1);
        // cleanup via alias provider arg
        p.cleanup_dns01("example.com", Some(provider.clone()))
            .await
            .unwrap();
        assert_eq!(provider.delete_count(), 1);
        assert!(p.dns01_challenge("example.com").is_none());
    }

    #[tokio::test]
    async fn dns01_provision_success() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let provider = Arc::new(MockDnsProvider::new());
        provider.set_propagated(true);
        let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
        let ch = p
            .provision_dns01("example.com", Some(provider.clone()), Some(1), Some(1))
            .await
            .unwrap();
        assert_eq!(ch.domain, "example.com");
        assert_eq!(provider.create_count(), 1);
    }

    #[test]
    fn acme_from_core_config_dns01() {
        let cfg = crate::config::AcmeConfig {
            enabled: true,
            challenge: "dns-01".to_string(),
            cloudflare_api_token: Some("secret".to_string()),
            cloudflare_zone_id: Some("zone".to_string()),
            propagation_timeout_secs: Some(10),
            poll_interval_secs: Some(2),
            ..Default::default()
        };
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::from_core_config(&cfg, resolver);
        assert!(p.is_enabled());
        assert_eq!(p.config().challenge, AcmeChallenge::Dns01);
        assert_eq!(p.config().cloudflare_api_token.as_deref(), Some("secret"));
        assert_eq!(p.config().propagation_timeout_secs, 10);
        assert_eq!(p.config().poll_interval_secs, 2);
    }

    #[test]
    fn acme_config_debug_redacts() {
        let cfg = crate::config::AcmeConfig {
            cloudflare_api_token: Some("secret".to_string()),
            ..Default::default()
        };
        let dbg = format!("{:?}", cfg);
        assert!(!dbg.contains("secret"));
        assert!(dbg.contains("redacted"));
    }

    #[tokio::test]
    async fn dns01_runtime_acme_order_issues_installs_and_cleans_up() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_spki = leaf_key.public_key_der();
        let leaf_params = rcgen::CertificateParams::new(vec!["*.example.com".into()]).unwrap();
        let expected_cert_pem = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .unwrap()
            .pem();
        let mut issued_cert_pem = String::new();

        let challenge_triggered = Arc::new(AtomicBool::new(false));
        let challenge_flag = challenge_triggered.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let base_srv = base.clone();

        let srv_handle = tokio::spawn(async move {
            for idx in 0..16 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let nonce = format!("nonce-{idx}");
                let (status, content_type, extra_hdr, body) = match (method, path) {
                    ("GET", "/directory") => (
                        "200 OK",
                        "application/json",
                        String::new(),
                        serde_json::json!({
                            "newNonce": format!("{base_srv}/new-nonce"),
                            "newAccount": format!("{base_srv}/new-acct"),
                            "newOrder": format!("{base_srv}/new-order"),
                        })
                        .to_string(),
                    ),
                    ("HEAD", "/new-nonce") => {
                        ("200 OK", "text/plain", String::new(), String::new())
                    }
                    ("POST", "/new-acct") => {
                        // Verify JWS uses raw fixed-width 64-byte ES256 (r||s), not ASN.1 DER.
                        let req_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let jws: serde_json::Value = serde_json::from_str(req_body).unwrap();
                        let protected_b64 = jws["protected"].as_str().unwrap();
                        let payload_b64 = jws["payload"].as_str().unwrap();
                        let sig_bytes = base64url_decode_test(jws["signature"].as_str().unwrap());
                        assert_eq!(sig_bytes.len(), 64, "ES256 JWS signature must be raw r||s");
                        let prot_json: serde_json::Value =
                            serde_json::from_slice(&base64url_decode_test(protected_b64)).unwrap();
                        assert_eq!(prot_json["alg"], "ES256");
                        let x = base64url_decode_test(prot_json["jwk"]["x"].as_str().unwrap());
                        let y = base64url_decode_test(prot_json["jwk"]["y"].as_str().unwrap());
                        let mut pub_bytes = Vec::with_capacity(65);
                        pub_bytes.push(0x04);
                        pub_bytes.extend_from_slice(&x);
                        pub_bytes.extend_from_slice(&y);
                        let signing_input = format!("{protected_b64}.{payload_b64}");
                        aws_lc_rs::signature::UnparsedPublicKey::new(
                            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
                            &pub_bytes,
                        )
                        .verify(signing_input.as_bytes(), &sig_bytes)
                        .expect("ACME JWS ES256 raw r||s signature must verify");
                        (
                            "201 Created",
                            "application/json",
                            format!("Location: {base_srv}/acct/1\r\n"),
                            serde_json::json!({ "status": "valid" }).to_string(),
                        )
                    }
                    ("POST", "/new-order") => (
                        "201 Created",
                        "application/json",
                        format!("Location: {base_srv}/order/1\r\n"),
                        serde_json::json!({
                            "status": "pending",
                            "authorizations": [format!("{base_srv}/authz/1")],
                            "finalize": format!("{base_srv}/order/1/finalize"),
                        })
                        .to_string(),
                    ),
                    ("POST", "/authz/1") => {
                        let status = if challenge_flag.load(Ordering::SeqCst) {
                            "valid"
                        } else {
                            "pending"
                        };
                        (
                            "200 OK",
                            "application/json",
                            String::new(),
                            serde_json::json!({
                                "status": status,
                                "identifier": { "type": "dns", "value": "*.example.com" },
                                "challenges": [{
                                    "type": "dns-01",
                                    "url": format!("{base_srv}/chall/1"),
                                    "token": "acme-tok-123",
                                    "status": status,
                                }]
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/chall/1") => {
                        challenge_flag.store(true, Ordering::SeqCst);
                        (
                            "200 OK",
                            "application/json",
                            String::new(),
                            serde_json::json!({
                                "type": "dns-01",
                                "url": format!("{base_srv}/chall/1"),
                                "token": "acme-tok-123",
                                "status": "valid"
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/order/1/finalize") => {
                        let req_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let jws: serde_json::Value = serde_json::from_str(req_body).unwrap();
                        let payload_b64 = jws["payload"].as_str().unwrap();
                        let payload_bytes = base64url_decode_test(payload_b64);
                        let finalize_json: serde_json::Value =
                            serde_json::from_slice(&payload_bytes).unwrap();
                        let csr_der = base64url_decode_test(finalize_json["csr"].as_str().unwrap());
                        let spki_der = extract_csr_spki_der(&csr_der).expect("CSR SPKI DER");
                        assert_eq!(spki_der, leaf_spki.as_slice());
                        issued_cert_pem = expected_cert_pem.clone();
                        (
                            "200 OK",
                            "application/json",
                            String::new(),
                            serde_json::json!({
                                "status": "valid",
                                "authorizations": [format!("{base_srv}/authz/1")],
                                "finalize": format!("{base_srv}/order/1/finalize"),
                                "certificate": format!("{base_srv}/cert/1"),
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/cert/1") => (
                        "200 OK",
                        "application/pem-certificate-chain",
                        String::new(),
                        issued_cert_pem.clone(),
                    ),
                    _ => (
                        "404 Not Found",
                        "text/plain",
                        String::new(),
                        "not found".into(),
                    ),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nReplay-Nonce: {nonce}\r\nContent-Type: {content_type}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "opentun-acme-rt-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut cfg = AcmeConfig::dns01();
        cfg.enabled = true;
        cfg.accept_tos = true;
        cfg.domains = vec!["*.example.com".into()];
        cfg.directory_url = Some(format!("{base}/directory"));
        cfg.account_key_path = Some(dir.join("account.key"));
        cfg.cert_path = Some(dir.join("wild.crt"));
        cfg.key_path = Some(dir.join("wild.key"));
        cfg.propagation_timeout_secs = 2;
        cfg.poll_interval_secs = 1;

        let provider = Arc::new(MockDnsProvider::new());
        provider.set_propagated(true);
        let resolver = Arc::new(CertResolver::new());
        let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver.clone(), provider.clone());

        assert!(p.cert_needs_renewal());
        p.issue_dns01_certificate_with_key(&leaf_key).await.unwrap();

        assert_eq!(provider.create_count(), 1);
        assert_eq!(provider.delete_count(), 1);
        assert!(provider.records().is_empty());
        assert!(dir.join("account.key").exists());
        assert!(dir.join("wild.crt").exists());
        assert!(dir.join("wild.key").exists());
        assert!(resolver
            .registered_hosts()
            .iter()
            .any(|h| h == "*.example.com"));
        assert!(!p.cert_needs_renewal());

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_key_loader_supports_sec1_and_refuses_to_overwrite_invalid() {
        let dir = std::env::temp_dir().join(format!(
            "opentun-acme-key-guard-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Valid P-256 SEC1 EC PRIVATE KEY (RFC 5915) should load cleanly without overwriting.
        // Build a synthetic SEC1 DER wrapping a valid P-256 scalar (0x01..=0x20) + version 1.
        let mut sec1_der = vec![
            0x30, 0x26, // SEQUENCE (38)
            0x02, 0x01, 0x01, // version = 1
            0x04, 0x20, // privateKey OCTET STRING (32)
        ];
        sec1_der.extend(1u8..=32u8);
        sec1_der.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        // Adjust outer SEQUENCE length cleanly:
        let sec1_body_len = sec1_der.len() - 2;
        sec1_der[1] = sec1_body_len as u8;
        let sec1_pem = encode_pem_block("EC PRIVATE KEY", &sec1_der);
        let sec1_path = dir.join("sec1.key");
        std::fs::write(&sec1_path, &sec1_pem).unwrap();
        let sec1_loaded = load_or_create_acme_account_key(Some(&sec1_path)).unwrap();
        assert_eq!(std::fs::read_to_string(&sec1_path).unwrap(), sec1_pem);
        {
            use aws_lc_rs::signature::{KeyPair as _, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let msg = b"sec1-pkcs8-roundtrip";
            let sig = sec1_loaded.sign(&rng, msg).unwrap();
            assert_eq!(sig.as_ref().len(), 64);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, sec1_loaded.public_key().as_ref())
                .verify(msg, sig.as_ref())
                .unwrap();
        }

        // Unsupported PKCS#1 RSA key must fail without being overwritten.
        let rsa_path = dir.join("rsa.key");
        let rsa_pem = encode_pem_block("RSA PRIVATE KEY", &[0x30, 0x03, 0x02, 0x01, 0x00]);
        std::fs::write(&rsa_path, &rsa_pem).unwrap();
        assert!(load_or_create_acme_account_key(Some(&rsa_path)).is_err());
        assert_eq!(std::fs::read_to_string(&rsa_path).unwrap(), rsa_pem);

        // Corrupt/empty key file must also fail without being overwritten.
        let bad_path = dir.join("empty.key");
        std::fs::write(&bad_path, "not-a-pem").unwrap();
        assert!(load_or_create_acme_account_key(Some(&bad_path)).is_err());
        assert_eq!(std::fs::read_to_string(&bad_path).unwrap(), "not-a-pem");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn extract_csr_spki_der(csr_der: &[u8]) -> Option<&[u8]> {
        fn tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
            let tag = *data.first()?;
            let b1 = *data.get(1)?;
            let (len, hlen) = if b1 & 0x80 == 0 {
                (b1 as usize, 1usize)
            } else {
                let n = (b1 & 0x7f) as usize;
                let mut l = 0usize;
                for i in 0..n {
                    l = (l << 8) | (*data.get(2 + i)? as usize);
                }
                (l, 1 + n)
            };
            let start = 1 + hlen;
            let end = start + len;
            Some((tag, data.get(start..end)?, end))
        }
        let (_, outer, _) = tlv(csr_der)?;
        let (_, info, _) = tlv(outer)?;
        let (_, _, p1) = tlv(info)?; // version
        let (_, _, p2) = tlv(&info[p1..])?; // subject
        let (_, _, p3) = tlv(&info[p1 + p2..])?; // subjectPKInfo
        info.get(p1 + p2..p1 + p2 + p3)
    }

    fn base64url_decode_test(input: &str) -> Vec<u8> {
        let mut val: u32 = 0;
        let mut valb: i32 = -8;
        let mut out = Vec::new();
        for b in input.bytes() {
            let d = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'-' | b'+' => 62,
                b'_' | b'/' => 63,
                b'=' => break,
                _ => continue,
            };
            val = (val << 6) | (d as u32);
            valb += 6;
            if valb >= 0 {
                out.push(((val >> valb) & 0xff) as u8);
                valb -= 8;
            }
        }
        out
    }

    #[tokio::test]
    async fn dns_provider_aliases_hook_and_config_debug_coverage() {
        let err = DnsError("boom".into());
        assert_eq!(err.to_string(), "dns error: boom");

        let mock = MockDnsProvider::new();
        mock.set_propagated(true);
        mock.create_txt("ex.com", "_acme.ex.com", "v1")
            .await
            .unwrap();
        mock.create_record("ex.com", "_acme.ex.com", "v2")
            .await
            .unwrap();
        mock.upsert_txt("ex.com", "_acme.ex.com", "v3")
            .await
            .unwrap();
        mock.set_txt("ex.com", "_acme.ex.com", "v4").await.unwrap();
        mock.set_record("ex.com", "_acme.ex.com", "v5")
            .await
            .unwrap();
        assert_eq!(mock.create_count(), 5);
        assert!(mock
            .verify_txt("ex.com", "_acme.ex.com", "v1")
            .await
            .unwrap());
        assert!(mock
            .is_propagated("ex.com", "_acme.ex.com", "v1")
            .await
            .unwrap());

        mock.delete_txt("ex.com", "_acme.ex.com", "v1")
            .await
            .unwrap();
        mock.delete_record("ex.com", "_acme.ex.com", "v2")
            .await
            .unwrap();
        mock.remove_txt("ex.com", "_acme.ex.com", "v3")
            .await
            .unwrap();
        mock.remove_record("ex.com", "_acme.ex.com", "v4")
            .await
            .unwrap();
        mock.cleanup_txt("ex.com", "_acme.ex.com", "v5")
            .await
            .unwrap();
        assert_eq!(mock.delete_count(), 5);
        assert!(mock.records().is_empty());

        let arc_p: Arc<dyn DnsProvider> = Arc::new(MockDnsProvider::new());
        arc_p
            .create_txt_record("ex.com", "_acme.ex.com", "va")
            .await
            .unwrap();
        assert!(!arc_p
            .check_propagation("ex.com", "_acme.ex.com", "va")
            .await
            .unwrap());
        arc_p
            .delete_txt_record("ex.com", "_acme.ex.com", "va")
            .await
            .unwrap();

        let hook_ok = HookDnsProvider::new("true");
        hook_ok
            .create_txt_record("ex.com", "_acme.ex.com", "vh")
            .await
            .unwrap();
        hook_ok
            .delete_txt_record("ex.com", "_acme.ex.com", "vh")
            .await
            .unwrap();
        let hook_fail = HookDnsProvider::new("false");
        assert!(hook_fail
            .create_txt_record("ex.com", "_acme.ex.com", "vh")
            .await
            .is_err());

        let cf = CloudflareDnsProvider::new("tok")
            .with_zone_id("zone1")
            .with_ttl(60)
            .with_base_url("://missing-scheme");
        assert_eq!(cf.zone_id.as_deref(), Some("zone1"));
        assert_eq!(cf.ttl, 60);
        assert!(cf
            .create_txt_record("ex.com", "_acme.ex.com", "vc")
            .await
            .is_err());

        let cfg = AcmeConfig {
            cloudflare_api_token: Some("secret".into()),
            dns01_provider: Some(arc_p),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[redacted]"));
        assert!(dbg.contains("[redacted-provider]"));
    }
}
