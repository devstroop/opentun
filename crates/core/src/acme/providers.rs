use crate::encoding::percent_encode;
use std::sync::{Arc, Mutex};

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
        let encoded_name = percent_encode(name);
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
