//! Control-plane DNS record reconciliation, centralized ACME provisioning,
//! and `EdgeSnapshot.certs` (`CertBundle`) management.

use serde::{Deserialize, Serialize};
#[cfg(feature = "acme")]
use std::collections::BTreeSet;
use std::net::IpAddr;
#[cfg(feature = "acme")]
use std::sync::Arc;
use std::sync::Mutex;

#[cfg(feature = "acme")]
use opentun_core::acme::{AcmeProvisioner, DnsError, DnsProvider};

/// Record type used when reconciling hostname mappings into DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ControlDnsRecordType {
    /// Automatically choose `A` for IPv4 targets, `AAAA` for IPv6 targets,
    /// and `CNAME` for hostname targets.
    #[default]
    Auto,
    A,
    Aaaa,
    Cname,
}

impl ControlDnsRecordType {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "a" => Self::A,
            "aaaa" => Self::Aaaa,
            "cname" => Self::Cname,
            _ => Self::Auto,
        }
    }

    pub fn resolve_for_target(&self, target: &str) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Auto => match target.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => "A",
                Ok(IpAddr::V6(_)) => "AAAA",
                Err(_) => "CNAME",
            },
        }
    }
}

/// Default DNS TTL (seconds) applied when `ttl == 0` in control DNS config.
pub const DEFAULT_CONTROL_DNS_TTL: u32 = 120;

#[inline]
pub fn effective_control_dns_ttl(ttl: u32) -> u32 {
    if ttl == 0 {
        DEFAULT_CONTROL_DNS_TTL
    } else {
        ttl
    }
}

/// Configuration for control-plane DNS record management.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ControlDnsConfig {
    pub provider: Option<String>,
    pub edge_target: String,
    pub record_type: ControlDnsRecordType,
    pub ttl: u32,
    pub cloudflare_api_token: Option<String>,
    pub cloudflare_zone_id: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_method: Option<String>,
    pub hook_command: Option<String>,
    /// Optional zone suffix filter (e.g. `example.com`). When set, only
    /// hostnames equal to or ending with `.<suffix>` are reconciled in DNS.
    pub managed_zone_suffix: Option<String>,
}

impl std::fmt::Debug for ControlDnsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlDnsConfig")
            .field("provider", &self.provider)
            .field("edge_target", &self.edge_target)
            .field("record_type", &self.record_type)
            .field("ttl", &self.ttl)
            .field(
                "cloudflare_api_token",
                &self.cloudflare_api_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("cloudflare_zone_id", &self.cloudflare_zone_id)
            .field("webhook_url", &self.webhook_url)
            .field("webhook_method", &self.webhook_method)
            .field("hook_command", &self.hook_command)
            .field("managed_zone_suffix", &self.managed_zone_suffix)
            .finish()
    }
}

impl ControlDnsConfig {
    #[cfg(feature = "acme")]
    pub fn to_acme_config(&self) -> opentun_core::config::AcmeConfig {
        opentun_core::config::AcmeConfig {
            dns_provider_type: self.provider.clone(),
            cloudflare_api_token: self.cloudflare_api_token.clone(),
            cloudflare_zone_id: self.cloudflare_zone_id.clone(),
            webhook_url: self.webhook_url.clone(),
            webhook_method: self.webhook_method.clone(),
            hook_command: self.hook_command.clone(),
            dns_ttl: Some(effective_control_dns_ttl(self.ttl)),
            ..Default::default()
        }
    }
}

/// Summary of a DNS reconciliation pass triggered by hostname mapping changes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsReconcileReport {
    pub upserted: Vec<String>,
    pub deleted: Vec<String>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
}

/// Reconciles control-plane hostname mappings into DNS records (`CNAME`/`A`/`AAAA`)
/// via a configured [`DnsProvider`].
#[cfg(feature = "acme")]
#[derive(Clone)]
pub struct ControlDnsManager {
    provider: Arc<dyn DnsProvider>,
    edge_target: String,
    record_type: ControlDnsRecordType,
    ttl: u32,
    managed_zone_suffix: Option<String>,
}

#[cfg(feature = "acme")]
impl ControlDnsManager {
    pub fn new(
        provider: Arc<dyn DnsProvider>,
        edge_target: impl Into<String>,
        record_type: ControlDnsRecordType,
        ttl: u32,
    ) -> Self {
        Self {
            provider,
            edge_target: normalize_edge_target(&edge_target.into()),
            record_type,
            ttl: effective_control_dns_ttl(ttl),
            managed_zone_suffix: None,
        }
    }

    pub fn with_managed_zone_suffix(mut self, suffix: Option<String>) -> Self {
        self.managed_zone_suffix = suffix
            .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn from_config(cfg: &ControlDnsConfig) -> Option<Self> {
        let target = normalize_edge_target(&cfg.edge_target);
        if target.is_empty() {
            tracing::warn!("control DNS config has empty edge_target; DNS reconciliation disabled");
            return None;
        }
        let acme_cfg = cfg.to_acme_config();
        let provider = opentun_core::acme::build_dns_provider_from_config(&acme_cfg)?;
        Some(
            Self::new(provider, target, cfg.record_type, cfg.ttl)
                .with_managed_zone_suffix(cfg.managed_zone_suffix.clone()),
        )
    }

    pub fn provider(&self) -> Arc<dyn DnsProvider> {
        self.provider.clone()
    }

    pub fn edge_target(&self) -> &str {
        &self.edge_target
    }

    pub fn resolved_record_type(&self) -> &'static str {
        self.record_type.resolve_for_target(&self.edge_target)
    }

    pub fn is_eligible_hostname(&self, host: &str) -> bool {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() || norm == "*" || norm.starts_with("*.") {
            return false;
        }
        if norm.parse::<IpAddr>().is_ok() {
            return false;
        }
        if opentun_proto::validation::validate_hostname(&norm).is_err() {
            return false;
        }
        if let Some(suffix) = &self.managed_zone_suffix {
            let dot_suffix = format!(".{suffix}");
            if norm != *suffix && !norm.ends_with(&dot_suffix) {
                return false;
            }
        }
        true
    }

    pub async fn upsert_hostname(&self, host: &str) -> Result<(), DnsError> {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if !self.is_eligible_hostname(&norm) {
            return Err(DnsError(format!(
                "hostname '{norm}' is not eligible for control-plane DNS management"
            )));
        }
        let rtype = self.resolved_record_type();
        self.provider
            .upsert_dns_record(rtype, &norm, &self.edge_target, self.ttl)
            .await
    }

    pub async fn delete_hostname(&self, host: &str) -> Result<(), DnsError> {
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if !self.is_eligible_hostname(&norm) {
            return Err(DnsError(format!(
                "hostname '{norm}' is not eligible for control-plane DNS management"
            )));
        }
        let rtype = self.resolved_record_type();
        self.provider
            .delete_dns_record(rtype, &norm, Some(&self.edge_target))
            .await
    }

    /// Reconcile a batch of added/updated (`upserted`) and removed (`removed`) hostnames.
    ///
    /// Precedence: if a hostname appears in both `upserted` and `removed` in the same
    /// batch, `upserted` wins (the hostname remains active and its DNS record is
    /// upserted rather than deleted).
    pub async fn reconcile_hostname_changes(
        &self,
        upserted: &[String],
        removed: &[String],
    ) -> DnsReconcileReport {
        let mut report = DnsReconcileReport::default();
        let upserted_set: BTreeSet<String> = upserted
            .iter()
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let removed_set: BTreeSet<String> = removed
            .iter()
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty() && !upserted_set.contains(h))
            .collect();

        for host in upserted_set {
            if !self.is_eligible_hostname(&host) {
                report.skipped.push(host);
                continue;
            }
            match self.upsert_hostname(&host).await {
                Ok(()) => {
                    tracing::info!(
                        host = %host,
                        record_type = %self.resolved_record_type(),
                        target = %self.edge_target,
                        "reconciled DNS record for hostname mapping"
                    );
                    report.upserted.push(host);
                }
                Err(e) => {
                    tracing::warn!(host = %host, %e, "failed to upsert DNS record");
                    report.errors.push(format!("upsert {host}: {e}"));
                }
            }
        }

        for host in removed_set {
            if !self.is_eligible_hostname(&host) {
                report.skipped.push(host);
                continue;
            }
            match self.delete_hostname(&host).await {
                Ok(()) => {
                    tracing::info!(
                        host = %host,
                        record_type = %self.resolved_record_type(),
                        target = %self.edge_target,
                        "deleted DNS record for removed hostname mapping"
                    );
                    report.deleted.push(host);
                }
                Err(e) => {
                    tracing::warn!(host = %host, %e, "failed to delete DNS record");
                    report.errors.push(format!("delete {host}: {e}"));
                }
            }
        }

        report
    }
}

/// Normalize an edge target address (stripping scheme, port, brackets, and trailing dot).
pub fn normalize_edge_target(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return trimmed.to_string();
    }
    let host = opentun_core::extract_edge_host(trimmed);
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string()
}

/// A single certificate + private key entry encoded inside `CertBundle.certs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlCertEntry {
    #[serde(default)]
    pub domains: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Default)]
struct ControlCertStoreInner {
    entries: Vec<ControlCertEntry>,
    primary_domains: Option<Vec<String>>,
    ca_pem: Option<String>,
}

fn normalize_domains(domains: Vec<String>) -> Vec<String> {
    let mut norm: Vec<String> = domains
        .into_iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    norm.sort();
    norm.dedup();
    norm
}

/// Thread-safe store of control-plane managed TLS certificates distributed to
/// Edge PoPs via `EdgeSnapshot.certs` (`opentun_proto::CertBundle`).
#[derive(Default)]
pub struct ControlCertStore {
    inner: Mutex<ControlCertStoreInner>,
}

impl ControlCertStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a certificate + private key pair for `domains`.
    ///
    /// Any previously stored entry whose domain set matches or overlaps
    /// `domains` is retired so renewed certificates with an updated SAN list
    /// do not leave stale entries behind.
    pub fn set_cert(
        &self,
        domains: Vec<String>,
        cert_pem: impl Into<String>,
        key_pem: impl Into<String>,
    ) {
        let norm_domains = normalize_domains(domains);
        let entry = ControlCertEntry {
            domains: norm_domains.clone(),
            cert_pem: cert_pem.into(),
            key_pem: key_pem.into(),
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.entries.retain(|e| {
            if norm_domains.is_empty() {
                !e.domains.is_empty()
            } else {
                !e.domains.iter().any(|d| norm_domains.contains(d))
            }
        });
        if let Some(pd) = &g.primary_domains {
            if norm_domains.is_empty() {
                g.primary_domains = None;
            } else if pd.iter().any(|d| norm_domains.contains(d)) {
                g.primary_domains = Some(norm_domains);
            }
        }
        g.entries.push(entry);
    }

    /// Retire all stored certificates whose domain list matches or overlaps
    /// `domains`. Returns the number of entries removed.
    pub fn remove_cert(&self, domains: &[String]) -> usize {
        let norm_domains = normalize_domains(domains.to_vec());
        if norm_domains.is_empty() {
            return 0;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = g.entries.len();
        g.entries
            .retain(|e| !e.domains.iter().any(|d| norm_domains.contains(d)));
        if let Some(pd) = &g.primary_domains {
            if pd.iter().any(|d| norm_domains.contains(d)) {
                g.primary_domains = None;
            }
        }
        before - g.entries.len()
    }

    /// Retire all stored certificates.
    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.entries.clear();
        g.primary_domains = None;
    }

    /// Explicitly designate the certificate for `domains` as the primary
    /// fallback certificate carried in `CertBundle.cert` / `CertBundle.key`.
    pub fn set_primary_domains(&self, domains: Vec<String>) {
        let norm = normalize_domains(domains);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.primary_domains = if norm.is_empty() { None } else { Some(norm) };
    }

    /// Optional CA bundle PEM to attach to `CertBundle.ca`.
    pub fn set_ca(&self, ca_pem: impl Into<String>) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let s = ca_pem.into();
        g.ca_pem = if s.trim().is_empty() { None } else { Some(s) };
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Materialize all stored certificates into an [`opentun_proto::CertBundle`].
    ///
    /// - `cert` + `key` carry the primary PEM pair for single-cert backward
    ///   compatibility, selected deterministically regardless of insertion
    ///   order: explicit `primary_domains` if set and present, otherwise the
    ///   lexicographically first wildcard certificate, otherwise the
    ///   lexicographically first certificate.
    /// - `certs` carries JSON-serialized [`ControlCertEntry`] records for every
    ///   managed certificate so multi-domain / multi-cert bundles distribute
    ///   losslessly without changing the wire schema.
    pub fn to_cert_bundle(&self) -> opentun_proto::CertBundle {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut bundle = opentun_proto::CertBundle::default();
        let primary = g
            .primary_domains
            .as_ref()
            .and_then(|pd| g.entries.iter().find(|e| &e.domains == pd))
            .or_else(|| {
                g.entries.iter().min_by(|a, b| {
                    let a_wild = a.domains.iter().any(|d| d.starts_with("*."));
                    let b_wild = b.domains.iter().any(|d| d.starts_with("*."));
                    b_wild.cmp(&a_wild).then_with(|| a.domains.cmp(&b.domains))
                })
            });
        if let Some(primary) = primary {
            bundle.cert = primary.cert_pem.as_bytes().to_vec();
            bundle.key = primary.key_pem.as_bytes().to_vec();
        }
        for entry in &g.entries {
            if let Ok(encoded) = serde_json::to_vec(entry) {
                bundle.certs.push(encoded);
            }
        }
        if let Some(ca) = &g.ca_pem {
            bundle.ca = ca.as_bytes().to_vec();
        }
        bundle
    }
}

/// Build a centralized control-plane [`AcmeProvisioner`] wired to `cert_store`
/// and `sync_notify` so newly issued/renewed certificates are immediately
/// pushed to connected Edge PoPs via `EdgeSnapshot.certs`.
#[cfg(feature = "acme")]
pub fn build_control_acme_provisioner(
    acme_cfg: &opentun_core::config::AcmeConfig,
    provider: Option<Arc<dyn DnsProvider>>,
    cert_store: Arc<ControlCertStore>,
    sync_notify: Arc<tokio::sync::Notify>,
) -> AcmeProvisioner {
    let resolver = Arc::new(opentun_core::tls::CertResolver::new());
    let provisioner = AcmeProvisioner::from_core_config(acme_cfg, resolver);
    if let Some(p) =
        provider.or_else(|| opentun_core::acme::build_dns_provider_from_config(acme_cfg))
    {
        provisioner.set_dns_provider(p);
    }
    provisioner.set_on_cert_issued(move |cert_pem, key_pem, names| {
        cert_store.set_cert(names.to_vec(), cert_pem, key_pem);
        sync_notify.notify_one();
    });
    provisioner
}

#[cfg(all(test, feature = "acme"))]
mod tests {
    use super::*;
    use opentun_core::acme::MockDnsProvider;

    #[test]
    fn record_type_auto_detects_ipv4_ipv6_and_hostname() {
        assert_eq!(
            ControlDnsRecordType::Auto.resolve_for_target("203.0.113.10"),
            "A"
        );
        assert_eq!(
            ControlDnsRecordType::Auto.resolve_for_target("2001:db8::1"),
            "AAAA"
        );
        assert_eq!(
            ControlDnsRecordType::Auto.resolve_for_target("edge.example.com"),
            "CNAME"
        );
        assert_eq!(
            ControlDnsRecordType::Cname.resolve_for_target("203.0.113.10"),
            "CNAME"
        );
    }

    #[test]
    fn normalize_edge_target_strips_port_and_scheme() {
        assert_eq!(
            normalize_edge_target("https://edge.example.com:7844"),
            "edge.example.com"
        );
        assert_eq!(normalize_edge_target("203.0.113.5:7844"), "203.0.113.5");
        assert_eq!(normalize_edge_target("[2001:db8::1]:7844"), "2001:db8::1");
    }

    #[tokio::test]
    async fn control_dns_manager_reconciles_upserts_and_deletes() {
        let mock = Arc::new(MockDnsProvider::new());
        let mgr = ControlDnsManager::new(
            mock.clone(),
            "edge.example.com:7844",
            ControlDnsRecordType::Auto,
            120,
        )
        .with_managed_zone_suffix(Some("example.com".to_string()));

        let report = mgr
            .reconcile_hostname_changes(
                &[
                    "app.example.com".to_string(),
                    "api.example.com".to_string(),
                    "other.test".to_string(),
                ],
                &[],
            )
            .await;
        assert_eq!(report.upserted, vec!["api.example.com", "app.example.com"]);
        assert_eq!(report.skipped, vec!["other.test"]);
        assert!(report.errors.is_empty());
        assert_eq!(mock.dns_records().len(), 2);
        assert!(mock.dns_records().contains(&(
            "CNAME".into(),
            "app.example.com".into(),
            "edge.example.com".into(),
            120
        )));

        let del_report = mgr
            .reconcile_hostname_changes(&[], &["app.example.com".to_string()])
            .await;
        assert_eq!(del_report.deleted, vec!["app.example.com"]);
        assert_eq!(mock.dns_records().len(), 1);
        assert_eq!(mock.dns_records()[0].1, "api.example.com");
    }

    #[test]
    fn control_dns_ttl_zero_is_consistent_across_config_and_manager() {
        let cfg = ControlDnsConfig {
            provider: Some("mock".into()),
            edge_target: "edge.example.com".into(),
            ttl: 0,
            ..Default::default()
        };
        assert_eq!(cfg.to_acme_config().dns_ttl, Some(DEFAULT_CONTROL_DNS_TTL));
        let mgr = ControlDnsManager::from_config(&cfg).unwrap();
        assert_eq!(mgr.ttl, DEFAULT_CONTROL_DNS_TTL);
    }

    #[tokio::test]
    async fn direct_upsert_and_delete_enforce_eligibility_and_reconcile_upsert_wins() {
        let mock = Arc::new(MockDnsProvider::new());
        let mgr = ControlDnsManager::new(
            mock.clone(),
            "edge.example.com",
            ControlDnsRecordType::Auto,
            0,
        )
        .with_managed_zone_suffix(Some("example.com".into()));

        assert!(mgr.upsert_hostname("*.example.com").await.is_err());
        assert!(mgr.upsert_hostname("203.0.113.1").await.is_err());
        assert!(mgr.upsert_hostname("other.internal").await.is_err());
        assert!(mgr.delete_hostname("other.internal").await.is_err());
        assert!(mock.dns_records().is_empty());

        // When the same hostname appears in both upserted and removed, upsert wins.
        let report = mgr
            .reconcile_hostname_changes(
                &["app.example.com".to_string()],
                &["app.example.com".to_string()],
            )
            .await;
        assert_eq!(report.upserted, vec!["app.example.com"]);
        assert!(report.deleted.is_empty());
        assert_eq!(mock.dns_records().len(), 1);
        assert_eq!(mock.dns_records()[0].3, DEFAULT_CONTROL_DNS_TTL);
    }

    #[test]
    fn control_cert_store_builds_cert_bundle_deterministically_regardless_of_order() {
        let store = ControlCertStore::new();
        assert!(store.is_empty());

        // Insert wildcard first, then exact domain — wildcard still wins deterministically.
        store.set_cert(vec!["*.example.com".into()], "CERT-2", "KEY-2");
        store.set_cert(vec!["app.example.com".into()], "CERT-1", "KEY-1");
        store.set_cert(
            vec!["app.example.com".into()],
            "CERT-1-RENEWED",
            "KEY-1-RENEWED",
        );

        assert_eq!(store.len(), 2);
        let bundle = store.to_cert_bundle();
        assert_eq!(bundle.cert, b"CERT-2");
        assert_eq!(bundle.key, b"KEY-2");
        assert_eq!(bundle.certs.len(), 2);
        let decoded: Vec<ControlCertEntry> = bundle
            .certs
            .iter()
            .map(|b| serde_json::from_slice(b).unwrap())
            .collect();
        assert_eq!(decoded[0].cert_pem, "CERT-2");
        assert_eq!(decoded[1].cert_pem, "CERT-1-RENEWED");

        // Explicit primary override takes precedence over wildcard.
        store.set_primary_domains(vec!["app.example.com".into()]);
        let overridden = store.to_cert_bundle();
        assert_eq!(overridden.cert, b"CERT-1-RENEWED");
        assert_eq!(overridden.key, b"KEY-1-RENEWED");

        // Renewing with an expanded SAN list retires the overlapping old entry and updates primary_domains.
        store.set_cert(
            vec!["app.example.com".into(), "www.example.com".into()],
            "CERT-1-MULTI",
            "KEY-1-MULTI",
        );
        assert_eq!(store.len(), 2);
        let overridden_multi = store.to_cert_bundle();
        assert_eq!(overridden_multi.cert, b"CERT-1-MULTI");
        assert_eq!(store.remove_cert(&["www.example.com".into()]), 1);
        assert_eq!(store.len(), 1);
        store.clear();
        assert!(store.is_empty());
    }

    #[test]
    fn control_dns_config_debug_redacts_api_token() {
        let cfg = ControlDnsConfig {
            provider: Some("cloudflare".into()),
            edge_target: "edge.example.com".into(),
            cloudflare_api_token: Some("cf-super-secret-token".into()),
            cloudflare_zone_id: Some("zone-123".into()),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("cf-super-secret-token"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("zone-123"));
    }
}
