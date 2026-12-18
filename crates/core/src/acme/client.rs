use crate::acme::pem_asn1::{
    acme_jwk_thumbprint, acme_signed_post, fetch_acme_nonce, load_or_create_acme_account_key,
    parse_cert_not_after_unix, write_private_file,
};
use crate::acme::{
    AcmeChallenge, AcmeConfig, Dns01Challenge, DnsProvider, Http01Challenge, TlsAlpn01Challenge,
};
use crate::encoding::{base64url_encode, hex_encode};
use crate::tls::CertResolver;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

type CertIssuedCallback = Arc<dyn Fn(&str, &str, &[String]) + Send + Sync>;
type IssuedCertPem = (String, String, Vec<String>);

/// ACME provisioner feeding a [`CertResolver`] with hot-reload.
pub struct AcmeProvisioner {
    config: AcmeConfig,
    resolver: Arc<CertResolver>,
    http01: Arc<Mutex<HashMap<String, Http01Challenge>>>,
    tls_alpn01: Arc<Mutex<HashMap<String, TlsAlpn01Challenge>>>,
    dns01: Arc<Mutex<HashMap<String, Dns01Challenge>>>,
    dns_provider: Arc<Mutex<Option<Arc<dyn DnsProvider>>>>,
    account_thumbprint: Mutex<Option<String>>,
    last_issued_pem: Arc<Mutex<Option<IssuedCertPem>>>,
    on_cert_issued: Arc<Mutex<Option<CertIssuedCallback>>>,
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
            account_thumbprint: Mutex::new(None),
            last_issued_pem: Arc::new(Mutex::new(None)),
            on_cert_issued: Arc::new(Mutex::new(None)),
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

    /// Register a callback invoked whenever a certificate is installed via
    /// [`AcmeProvisioner::install_cert`] (including after ACME DNS-01 issuance).
    pub fn set_on_cert_issued<F>(&self, cb: F)
    where
        F: Fn(&str, &str, &[String]) + Send + Sync + 'static,
    {
        *self
            .on_cert_issued
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(cb));
    }

    /// Return the most recently installed PEM certificate, private key, and domain names.
    pub fn last_issued_cert_pem(&self) -> Option<(String, String, Vec<String>)> {
        self.last_issued_pem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    fn account_thumbprint(&self) -> anyhow::Result<String> {
        let mut guard = self
            .account_thumbprint
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(tp) = guard.as_ref() {
            return Ok(tp.clone());
        }
        let key = load_or_create_acme_account_key(self.config.account_key_path.as_deref())?;
        let tp = acme_jwk_thumbprint(&key)?;
        *guard = Some(tp.clone());
        Ok(tp)
    }

    fn key_authorization_for_token(&self, token: &str) -> anyhow::Result<String> {
        let tp = self.account_thumbprint()?;
        if tp.is_empty() {
            anyhow::bail!("ACME JWK thumbprint is empty");
        }
        Ok(format!("{token}.{tp}"))
    }

    /// Generate a random token for an HTTP-01 challenge.
    pub fn http01_token(&self, domain: &str) -> String {
        let t = format!("opentun-{}-{}", domain.replace('.', "-"), rand_token());
        t
    }

    /// Register an HTTP-01 challenge and return its key authorization, failing
    /// closed if the ACME account JWK thumbprint cannot be derived.
    pub fn try_add_http01_challenge(
        &self,
        domain: &str,
        token: &str,
    ) -> anyhow::Result<Http01Challenge> {
        let key_authorization = self.key_authorization_for_token(token)?;
        let ch = Http01Challenge {
            token: token.to_string(),
            key_authorization,
            domain: domain.to_string(),
        };
        self.http01
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.to_string(), ch.clone());
        Ok(ch)
    }

    /// Register an HTTP-01 challenge and return its key authorization.
    pub fn add_http01_challenge(&self, domain: &str, token: &str) -> Http01Challenge {
        self.try_add_http01_challenge(domain, token)
            .expect("ACME account key must be valid to compute key authorization")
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

    /// Register a DNS-01 challenge and return its TXT challenge metadata,
    /// failing closed if the ACME account JWK thumbprint cannot be derived.
    pub fn try_add_dns01_challenge(
        &self,
        domain: &str,
        token: &str,
    ) -> anyhow::Result<Dns01Challenge> {
        let key_auth = self.key_authorization_for_token(token)?;
        Ok(self.add_dns01_challenge_with_key_authorization(domain, &key_auth))
    }

    pub fn add_dns01_challenge(&self, domain: &str, token: &str) -> Dns01Challenge {
        self.try_add_dns01_challenge(domain, token)
            .expect("ACME account key must be valid to compute key authorization")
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
        self.resolver.load_cert_pem(cert_pem, key_pem, names)?;
        *self
            .last_issued_pem
            .lock()
            .unwrap_or_else(|e| e.into_inner()) =
            Some((cert_pem.to_string(), key_pem.to_string(), names.to_vec()));
        let cb = self
            .on_cert_issued
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = cb {
            cb(cert_pem, key_pem, names);
        }
        Ok(())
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

    fn pem_needs_renewal(&self, pem: &[u8], fallback_names: &[String]) -> bool {
        let mut reader = std::io::BufReader::new(pem);
        let Ok(certs) = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>() else {
            return true;
        };
        let Some(leaf) = certs.first() else {
            return true;
        };
        let mut sans = crate::tls::extract_cert_dns_names(leaf.as_ref());
        if sans.is_empty() {
            sans = fallback_names.to_vec();
        }
        for d in &self.config.domains {
            let norm = d.trim().to_ascii_lowercase();
            if !norm.is_empty() && !sans.iter().any(|s| s.eq_ignore_ascii_case(&norm)) {
                return true;
            }
        }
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

    /// Return whether a new certificate should be issued/renewed from ACME.
    pub fn cert_needs_renewal(&self) -> bool {
        if let Some((cert_pem, _key_pem, names)) = self.last_issued_cert_pem() {
            if !self.pem_needs_renewal(cert_pem.as_bytes(), &names) {
                return false;
            }
        }
        if let Some((cert_path, key_path)) = self.output_cert_key_paths() {
            if cert_path.exists() && key_path.exists() {
                if let Ok(pem) = std::fs::read(&cert_path) {
                    return self.pem_needs_renewal(&pem, &[]);
                }
            }
        }
        true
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

pub(super) fn token_from_key_authorization(key_authorization: &str) -> String {
    key_authorization
        .split('.')
        .next()
        .unwrap_or(key_authorization)
        .to_string()
}

fn rand_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    hex_encode(&buf)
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
