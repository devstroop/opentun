pub mod client;
pub mod config;
pub mod pem_asn1;
pub mod providers;
#[cfg(test)]
mod tests;

pub use client::*;
pub use config::*;
pub use providers::*;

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
