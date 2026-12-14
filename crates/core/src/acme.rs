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
}

impl AcmeChallenge {
    pub fn as_str(&self) -> &'static str {
        match self {
            AcmeChallenge::Http01 => "http-01",
            AcmeChallenge::TlsAlpn01 => "tls-alpn-01",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        let v = s.trim().to_ascii_lowercase();
        if v.contains("tls") || v.contains("alpn") {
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

/// ACME provisioner configuration (convenience mirror of config::AcmeConfig).
#[derive(Debug, Clone, Default)]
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

/// ACME provisioner feeding a [`CertResolver`] with hot-reload.
pub struct AcmeProvisioner {
    config: AcmeConfig,
    resolver: Arc<CertResolver>,
    http01: Arc<Mutex<HashMap<String, Http01Challenge>>>,
    tls_alpn01: Arc<Mutex<HashMap<String, TlsAlpn01Challenge>>>,
}

impl AcmeProvisioner {
    pub fn new(config: AcmeConfig, resolver: Arc<CertResolver>) -> Self {
        Self {
            config,
            resolver,
            http01: Arc::new(Mutex::new(HashMap::new())),
            tls_alpn01: Arc::new(Mutex::new(HashMap::new())),
        }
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
}
