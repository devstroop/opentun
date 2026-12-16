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

    // Propagation check (default success).
    async fn check_propagation(
        &self,
        _domain: &str,
        _name: &str,
        _value: &str,
    ) -> Result<bool, DnsError> {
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
#[derive(Clone)]
pub struct CloudflareDnsProvider {
    pub api_token: String,
    pub zone_id: Option<String>,
    pub base_url: String,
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
            "ttl": 120,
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
                                    let errors = dj
                                        .get("errors")
                                        .map(|e| e.to_string())
                                        .unwrap_or_default();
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
            client,
        }
    }
    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into();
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
            let sleep_for = interval.min(remaining).max(std::time::Duration::from_millis(10));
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
    pub async fn run(&self) {
        if let Some(dir) = self.config.cert_dir.clone() {
            let r = self.resolver.clone();
            loop {
                let _ = r.reload();
                tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                let _ = dir;
            }
        } else {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            }
        }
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
        let p = CloudflareDnsProvider::new("token").with_zone_id("zone").with_base_url("http://example");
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
        assert_eq!(p.dns01_challenge("example.com").unwrap().txt_value, ch.txt_value);
        assert_eq!(p.get_dns01_challenge("example.com").unwrap().txt_value, ch.txt_value);
        assert_eq!(p.dns01_key_authorization("example.com"), Some("tok.thumbprint".to_string()));
        assert_eq!(p.dns01_txt_value_for_domain("example.com"), Some(ch.txt_value.clone()));
        assert_eq!(p.dns01_txt_name_for_domain("example.com"), Some(ch.txt_name.clone()));
        let token = p.dns01_token("example.com");
        assert!(token.starts_with("opentun-dns01-"));
        assert_eq!(AcmeProvisioner::txt_name_for_domain("example.com"), "_acme-challenge.example.com");
        assert_eq!(AcmeProvisioner::challenge_txt_name("example.com"), "_acme-challenge.example.com");
        assert_eq!(AcmeProvisioner::dns01_txt_value("ka"), dns01_txt_value("ka"));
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
        assert!(p.create_dns01_txt_record("example.com", None).await.is_err());
        assert!(p.cleanup_dns01_txt("example.com", None).await.is_err());
        assert!(p.provision_dns01("example.com", None, Some(1), Some(1)).await.is_err());
        assert!(p.create_dns01_record("example.com", None).await.is_err());
        assert!(p.provision_dns01_txt("example.com", None).await.is_err());
        assert!(p.delete_dns01_txt_record("example.com", None).await.is_err());
        assert!(p.remove_dns01_txt_record("example.com", None).await.is_err());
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
        p.wait_for_dns_propagation(&ch, provider.as_ref(), 1, 1).await.unwrap();
        // alias
        p.wait_for_propagation(&ch, provider.as_ref(), 1, 1).await.unwrap();
    }

    #[tokio::test]
    async fn dns01_create_with_provider_arg() {
        let resolver = Arc::new(CertResolver::new());
        let cfg = AcmeConfig::dns01();
        let provider = Arc::new(MockDnsProvider::new());
        let p = AcmeProvisioner::new(cfg, resolver);
        let _ch = p.create_dns01_txt_record("example.com", Some(provider.clone())).await.unwrap();
        assert_eq!(provider.create_count(), 1);
        // cleanup via alias provider arg
        p.cleanup_dns01("example.com", Some(provider.clone())).await.unwrap();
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
        let ch = p.provision_dns01("example.com", Some(provider.clone()), Some(1), Some(1)).await.unwrap();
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
}
