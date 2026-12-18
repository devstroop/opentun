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

    /// Create or update a DNS record (e.g. `CNAME`, `A`, `AAAA`, `TXT`) for
    /// control-plane route lifecycle management.
    async fn upsert_dns_record(
        &self,
        _record_type: &str,
        _name: &str,
        _content: &str,
        _ttl: u32,
    ) -> Result<(), DnsError> {
        Err(DnsError(
            "upsert_dns_record is not supported by this DNS provider".into(),
        ))
    }

    /// Delete a DNS record (optionally filtering by `content`) for
    /// control-plane route lifecycle cleanup.
    async fn delete_dns_record(
        &self,
        _record_type: &str,
        _name: &str,
        _content: Option<&str>,
    ) -> Result<(), DnsError> {
        Err(DnsError(
            "delete_dns_record is not supported by this DNS provider".into(),
        ))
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
pub type MockDnsRecord = (String, String, String, u32);

#[derive(Default)]
pub struct MockDnsProvider {
    pub records: Arc<Mutex<Vec<(String, String, String)>>>,
    pub dns_records: Arc<Mutex<Vec<MockDnsRecord>>>,
    pub create_calls: Arc<Mutex<usize>>,
    pub delete_calls: Arc<Mutex<usize>>,
    pub upsert_calls: Arc<Mutex<usize>>,
    pub delete_record_calls: Arc<Mutex<usize>>,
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
    pub fn dns_records(&self) -> Vec<(String, String, String, u32)> {
        self.dns_records.lock().unwrap().clone()
    }
    pub fn create_count(&self) -> usize {
        *self.create_calls.lock().unwrap()
    }
    pub fn delete_count(&self) -> usize {
        *self.delete_calls.lock().unwrap()
    }
    pub fn upsert_count(&self) -> usize {
        *self.upsert_calls.lock().unwrap()
    }
    pub fn delete_record_count(&self) -> usize {
        *self.delete_record_calls.lock().unwrap()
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
    async fn upsert_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: &str,
        ttl: u32,
    ) -> Result<(), DnsError> {
        let mut c = self.upsert_calls.lock().unwrap();
        *c = c.saturating_add(1);
        if *self.fail_create.lock().unwrap() {
            return Err(DnsError("mock upsert failure".into()));
        }
        let rtype = record_type.trim().to_ascii_uppercase();
        let norm_name = name.trim().to_ascii_lowercase();
        let mut guard = self.dns_records.lock().unwrap();
        if let Some(existing) = guard
            .iter_mut()
            .find(|r| r.0.eq_ignore_ascii_case(&rtype) && r.1.eq_ignore_ascii_case(&norm_name))
        {
            existing.2 = content.to_string();
            existing.3 = ttl;
        } else {
            guard.push((rtype, norm_name, content.to_string(), ttl));
        }
        Ok(())
    }
    async fn delete_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: Option<&str>,
    ) -> Result<(), DnsError> {
        let mut c = self.delete_record_calls.lock().unwrap();
        *c = c.saturating_add(1);
        if *self.fail_delete.lock().unwrap() {
            return Err(DnsError("mock delete record failure".into()));
        }
        let rtype = record_type.trim().to_ascii_uppercase();
        let norm_name = name.trim().to_ascii_lowercase();
        self.dns_records.lock().unwrap().retain(|r| {
            let same_key = r.0.eq_ignore_ascii_case(&rtype) && r.1.eq_ignore_ascii_case(&norm_name);
            if !same_key {
                return true;
            }
            match content {
                Some(val) => r.2 != val,
                None => false,
            }
        });
        Ok(())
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

const CLOUDFLARE_MANAGED_COMMENT: &str = "managed-by:opentun-control";

#[derive(Clone)]
pub struct CloudflareDnsProvider {
    pub api_token: String,
    pub zone_id: Option<String>,
    pub zone_map: std::collections::HashMap<String, String>,
    pub base_url: String,
    pub ttl: u32,
    // Reusable HTTP client with a timeout.
    pub client: reqwest::Client,
    zone_cache: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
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
            zone_map: std::collections::HashMap::new(),
            base_url: "https://api.cloudflare.com/client/v4".to_string(),
            ttl: 120,
            client,
            zone_cache: std::sync::Arc::new(
                std::sync::Mutex::new(std::collections::HashMap::new()),
            ),
        }
    }
    pub fn with_zone_id(mut self, zone_id: impl Into<String>) -> Self {
        self.zone_id = Some(zone_id.into());
        self
    }
    pub fn with_zone_map(mut self, zone_map: std::collections::HashMap<String, String>) -> Self {
        self.zone_map = zone_map
            .into_iter()
            .map(|(k, v)| {
                (
                    k.trim()
                        .trim_start_matches("*.")
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                    v,
                )
            })
            .filter(|(k, v)| !k.is_empty() && !v.trim().is_empty())
            .collect();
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

    fn domain_candidates(raw: &str) -> Vec<String> {
        let mut norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(rest) = norm.strip_prefix("_acme-challenge.") {
            norm = rest.to_string();
        }
        if let Some(rest) = norm.strip_prefix("*.") {
            norm = rest.to_string();
        }
        let labels: Vec<&str> = norm.split('.').filter(|s| !s.is_empty()).collect();
        if labels.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in 0..labels.len() {
            let suffix = labels[i..].join(".");
            if labels.len() - i >= 2 || labels.len() == 1 {
                out.push(suffix);
            }
        }
        out
    }

    async fn resolve_zone_id(&self, domain_or_name: &str) -> Result<String, DnsError> {
        let candidates = Self::domain_candidates(domain_or_name);
        for c in &candidates {
            if let Some(z) = self.zone_map.get(c) {
                return Ok(z.clone());
            }
        }
        {
            let cache = self.zone_cache.lock().unwrap_or_else(|e| e.into_inner());
            for c in &candidates {
                if let Some(z) = cache.get(c) {
                    return Ok(z.clone());
                }
            }
        }
        let base = self.base_url.trim_end_matches('/');
        let mut last_transport_err: Option<String> = None;
        for c in &candidates {
            let encoded = percent_encode(c);
            let url = format!("{base}/zones?name={encoded}&status=active");
            let resp = match self
                .client
                .get(&url)
                .bearer_auth(&self.api_token)
                .timeout(std::time::Duration::from_secs(30))
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    last_transport_err = Some(e.to_string());
                    continue;
                }
            };
            if !resp.status().is_success() {
                continue;
            }
            let Ok(json) = resp.json::<serde_json::Value>().await else {
                continue;
            };
            if json.get("success").and_then(|v| v.as_bool()) == Some(false) {
                continue;
            }
            if let Some(id) = json
                .get("result")
                .and_then(|r| r.as_array())
                .and_then(|arr| arr.first())
                .and_then(|z| z.get("id"))
                .and_then(|id| id.as_str())
            {
                let zone_id = id.to_string();
                let mut cache = self.zone_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(c.clone(), zone_id.clone());
                return Ok(zone_id);
            }
        }
        if let Some(z) = &self.zone_id {
            return Ok(z.clone());
        }
        if let Some(err) = last_transport_err {
            return Err(DnsError(err));
        }
        Err(DnsError("cloudflare zone_id not configured".into()))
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
        let zone = self.resolve_zone_id(name).await?;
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
        let zone = self.resolve_zone_id(name).await?;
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

    async fn upsert_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: &str,
        ttl: u32,
    ) -> Result<(), DnsError> {
        let zone = self.resolve_zone_id(name).await?;
        let rtype = record_type.trim().to_ascii_uppercase();
        let encoded_type = percent_encode(&rtype);
        let encoded_name = percent_encode(name);
        let base = self.base_url.trim_end_matches('/');
        let list_url =
            format!("{base}/zones/{zone}/dns_records?type={encoded_type}&name={encoded_name}");
        let client = self.client.clone();
        let list_resp = client
            .get(&list_url)
            .bearer_auth(&self.api_token)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| DnsError(e.to_string()))?;
        if !list_resp.status().is_success() {
            return Err(DnsError(format!(
                "cloudflare list failed: {}",
                list_resp.status()
            )));
        }
        let list_json: serde_json::Value = list_resp
            .json()
            .await
            .map_err(|e| DnsError(e.to_string()))?;
        if let Some(false) = list_json.get("success").and_then(|v| v.as_bool()) {
            let errors = list_json
                .get("errors")
                .map(|e| e.to_string())
                .unwrap_or_default();
            return Err(DnsError(format!("cloudflare list failed: {}", errors)));
        }
        let effective_ttl = normalize_dns_ttl(ttl, self.ttl, 60, true);
        let body = serde_json::json!({
            "type": rtype,
            "name": name,
            "content": content,
            "ttl": effective_ttl,
            "comment": CLOUDFLARE_MANAGED_COMMENT,
        });
        let records = list_json
            .get("result")
            .and_then(|r| r.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let owned_record = records.iter().find(|rec| {
            rec.get("comment").and_then(|c| c.as_str()) == Some(CLOUDFLARE_MANAGED_COMMENT)
        });
        if !records.is_empty() && owned_record.is_none() {
            return Err(DnsError(format!(
                "existing {rtype} record for {name} is not managed by opentun-control; refusing to overwrite"
            )));
        }
        let existing_id = owned_record
            .and_then(|rec| rec.get("id"))
            .and_then(|id| id.as_str())
            .map(str::to_string);
        let resp = if let Some(id) = existing_id {
            let put_url = format!("{base}/zones/{zone}/dns_records/{id}");
            client
                .put(&put_url)
                .bearer_auth(&self.api_token)
                .json(&body)
                .timeout(std::time::Duration::from_secs(30))
                .send()
                .await
                .map_err(|e| DnsError(e.to_string()))?
        } else {
            let post_url = format!("{base}/zones/{zone}/dns_records");
            client
                .post(&post_url)
                .bearer_auth(&self.api_token)
                .json(&body)
                .timeout(std::time::Duration::from_secs(30))
                .send()
                .await
                .map_err(|e| DnsError(e.to_string()))?
        };
        if !resp.status().is_success() {
            return Err(DnsError(format!(
                "cloudflare upsert failed: {}",
                resp.status()
            )));
        }
        if let Ok(json) = resp.json::<serde_json::Value>().await {
            if let Some(false) = json.get("success").and_then(|v| v.as_bool()) {
                let errors = json
                    .get("errors")
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                return Err(DnsError(format!("cloudflare upsert failed: {}", errors)));
            }
        }
        Ok(())
    }

    async fn delete_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: Option<&str>,
    ) -> Result<(), DnsError> {
        let zone = self.resolve_zone_id(name).await?;
        let rtype = record_type.trim().to_ascii_uppercase();
        let encoded_type = percent_encode(&rtype);
        let encoded_name = percent_encode(name);
        let base = self.base_url.trim_end_matches('/');
        let list_url =
            format!("{base}/zones/{zone}/dns_records?type={encoded_type}&name={encoded_name}");
        let client = self.client.clone();
        let resp = client
            .get(&list_url)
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
        if let Some(false) = json.get("success").and_then(|v| v.as_bool()) {
            let errors = json
                .get("errors")
                .map(|e| e.to_string())
                .unwrap_or_default();
            return Err(DnsError(format!("cloudflare list failed: {}", errors)));
        }
        if let Some(records) = json.get("result").and_then(|r| r.as_array()) {
            for rec in records {
                let owned_by_marker =
                    rec.get("comment").and_then(|c| c.as_str()) == Some(CLOUDFLARE_MANAGED_COMMENT);
                if !owned_by_marker {
                    continue;
                }
                let content_matches = match content {
                    Some(expected) => rec.get("content").and_then(|c| c.as_str()) == Some(expected),
                    None => true,
                };
                if !content_matches {
                    continue;
                }
                if let Some(id) = rec.get("id").and_then(|i| i.as_str()) {
                    let del_url = format!("{base}/zones/{zone}/dns_records/{id}");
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
                        if let Some(false) = dj.get("success").and_then(|v| v.as_bool()) {
                            let errors =
                                dj.get("errors").map(|e| e.to_string()).unwrap_or_default();
                            return Err(DnsError(format!("cloudflare delete failed: {}", errors)));
                        }
                    }
                }
            }
        }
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

    async fn upsert_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: &str,
        ttl: u32,
    ) -> Result<(), DnsError> {
        let effective_ttl = normalize_dns_ttl(ttl, self.ttl, 1, false);
        let body = serde_json::json!({
            "action": "upsert",
            "type": record_type.trim().to_ascii_uppercase(),
            "name": name,
            "value": content,
            "content": content,
            "ttl": effective_ttl,
        });
        let method = reqwest::Method::from_bytes(self.method.to_uppercase().as_bytes())
            .unwrap_or(reqwest::Method::POST);
        let resp = self
            .client
            .request(method, &self.url)
            .json(&body)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| DnsError(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DnsError(format!(
                "webhook upsert failed: {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn delete_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: Option<&str>,
    ) -> Result<(), DnsError> {
        let body = serde_json::json!({
            "action": "delete",
            "type": record_type.trim().to_ascii_uppercase(),
            "name": name,
            "value": content.unwrap_or(""),
            "content": content.unwrap_or(""),
        });
        let method = reqwest::Method::from_bytes(self.method.to_uppercase().as_bytes())
            .unwrap_or(reqwest::Method::POST);
        let resp = self
            .client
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
    async fn upsert_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: &str,
        ttl: u32,
    ) -> Result<(), DnsError> {
        run_dns_record_hook(&self.command, "upsert", record_type, name, content, ttl).await
    }
    async fn delete_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: Option<&str>,
    ) -> Result<(), DnsError> {
        run_dns_record_hook(
            &self.command,
            "delete",
            record_type,
            name,
            content.unwrap_or(""),
            0,
        )
        .await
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

async fn run_dns_record_hook(
    command: &str,
    action: &str,
    record_type: &str,
    name: &str,
    value: &str,
    ttl: u32,
) -> Result<(), DnsError> {
    use tokio::process::Command;
    let rtype = record_type.trim().to_ascii_uppercase();
    let ttl_str = ttl.to_string();
    let status = Command::new("sh")
        .arg("-c")
        .arg(command)
        .env("OPENTUN_DNS_ACTION", action)
        .env("OPENTUN_DNS_TYPE", &rtype)
        .env("OPENTUN_DNS_NAME", name)
        .env("OPENTUN_DNS_VALUE", value)
        .env("OPENTUN_DNS_TTL", &ttl_str)
        .env("ACME_DNS_ACTION", action)
        .env("ACME_DNS_DOMAIN", name)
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

/// Build a [`DnsProvider`] from a core [`crate::config::AcmeConfig`].
pub fn build_dns_provider_from_config(
    acme_cfg: &crate::config::AcmeConfig,
) -> Option<Arc<dyn DnsProvider>> {
    let provider_type = acme_cfg
        .dns_provider_type
        .clone()
        .or_else(|| {
            acme_cfg
                .dns01
                .as_ref()
                .and_then(|d| d.provider_type.clone())
        })
        .or(acme_cfg.dns_provider.clone())
        .or_else(|| acme_cfg.dns01.as_ref().and_then(|d| d.provider.clone()))
        .unwrap_or_default();
    let token = acme_cfg.cloudflare_api_token.clone().or_else(|| {
        acme_cfg
            .dns01
            .as_ref()
            .and_then(|d| d.cloudflare_api_token.clone())
    });
    let zone = acme_cfg
        .cloudflare_zone_id
        .clone()
        .or_else(|| acme_cfg.dns_zone.clone())
        .or_else(|| acme_cfg.dns01.as_ref().and_then(|d| d.zone.clone()))
        .or_else(|| {
            acme_cfg
                .dns01
                .as_ref()
                .and_then(|d| d.cloudflare_zone_id.clone())
        });
    let webhook_url = acme_cfg
        .webhook_url
        .clone()
        .or_else(|| acme_cfg.dns01.as_ref().and_then(|d| d.webhook_url.clone()));
    let webhook_method = acme_cfg.webhook_method.clone().or_else(|| {
        acme_cfg
            .dns01
            .as_ref()
            .and_then(|d| d.webhook_method.clone())
    });
    let hook_command = acme_cfg
        .hook_command
        .clone()
        .or_else(|| acme_cfg.dns01.as_ref().and_then(|d| d.hook_command.clone()));
    // Top-level `acme.dns_ttl` takes precedence over `acme.dns01.dns_ttl`; both require > 0.
    let dns_ttl = acme_cfg.dns_ttl.filter(|&t| t > 0).or_else(|| {
        acme_cfg
            .dns01
            .as_ref()
            .and_then(|d| d.dns_ttl)
            .filter(|&t| t > 0)
    });

    if !provider_type.is_empty() {
        return match provider_type.to_ascii_lowercase().as_str() {
            "cloudflare" => {
                if token.is_none() {
                    tracing::warn!(
                        "acme.dns_provider_type='cloudflare' but cloudflare_api_token is missing"
                    );
                }
                token.map(|t| {
                    let mut p = CloudflareDnsProvider::new(t);
                    if let Some(z) = zone {
                        p = p.with_zone_id(z);
                    }
                    if let Some(ttl) = dns_ttl {
                        p = p.with_ttl(ttl);
                    }
                    Arc::new(p) as Arc<dyn DnsProvider>
                })
            }
            "webhook" => {
                if webhook_url.is_none() {
                    tracing::warn!("acme.dns_provider_type='webhook' but webhook_url is missing");
                }
                webhook_url.map(|u| {
                    let mut p = WebhookDnsProvider::new(u);
                    if let Some(m) = webhook_method {
                        p = p.with_method(m);
                    }
                    if let Some(ttl) = dns_ttl {
                        p = p.with_ttl(ttl);
                    }
                    Arc::new(p) as Arc<dyn DnsProvider>
                })
            }
            "hook" | "exec" => {
                if hook_command.is_none() {
                    tracing::warn!("acme.dns_provider_type='hook' but hook_command is missing");
                }
                hook_command.map(|c| Arc::new(HookDnsProvider::new(c)) as Arc<dyn DnsProvider>)
            }
            "mock" => Some(Arc::new(MockDnsProvider::new()) as Arc<dyn DnsProvider>),
            other => {
                tracing::warn!(provider = other, "unknown ACME dns_provider_type");
                None
            }
        };
    }

    // When `dns_provider_type` is unset, infer a provider: Cloudflare token
    // only when neither `webhook_url` nor `hook_command` is set; otherwise
    // `webhook_url` takes precedence over `hook_command`.
    if let Some(t) = token.filter(|_| webhook_url.is_none() && hook_command.is_none()) {
        let mut p = CloudflareDnsProvider::new(t);
        if let Some(z) = zone {
            p = p.with_zone_id(z);
        }
        if let Some(ttl) = dns_ttl {
            p = p.with_ttl(ttl);
        }
        Some(Arc::new(p) as Arc<dyn DnsProvider>)
    } else if let Some(u) = webhook_url {
        let mut p = WebhookDnsProvider::new(u);
        if let Some(m) = webhook_method {
            p = p.with_method(m);
        }
        if let Some(ttl) = dns_ttl {
            p = p.with_ttl(ttl);
        }
        Some(Arc::new(p) as Arc<dyn DnsProvider>)
    } else {
        hook_command.map(|c| Arc::new(HookDnsProvider::new(c)) as Arc<dyn DnsProvider>)
    }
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
    async fn upsert_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: &str,
        ttl: u32,
    ) -> Result<(), DnsError> {
        self.as_ref()
            .upsert_dns_record(record_type, name, content, ttl)
            .await
    }
    async fn delete_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: Option<&str>,
    ) -> Result<(), DnsError> {
        self.as_ref()
            .delete_dns_record(record_type, name, content)
            .await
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
    async fn upsert_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: &str,
        ttl: u32,
    ) -> Result<(), DnsError> {
        self.as_ref()
            .upsert_dns_record(record_type, name, content, ttl)
            .await
    }
    async fn delete_dns_record(
        &self,
        record_type: &str,
        name: &str,
        content: Option<&str>,
    ) -> Result<(), DnsError> {
        self.as_ref()
            .delete_dns_record(record_type, name, content)
            .await
    }
}
