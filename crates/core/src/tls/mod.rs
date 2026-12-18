pub mod mtls;
pub mod sni;
pub mod x509;

#[cfg(test)]
mod tests;

pub use mtls::*;
pub use sni::*;
pub use x509::*;

use rustls::pki_types::CertificateDer;
use rustls::ClientConfig;
#[cfg(feature = "dev-tls")]
use rustls::ServerConfig;
use std::sync::Arc;

#[cfg(feature = "dev-tls")]
pub fn dev_client_config() -> Arc<ClientConfig> {
    install_crypto();
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"opentun/1".to_vec()];
    Arc::new(cfg)
}

#[cfg(feature = "dev-tls")]
pub fn dev_http2_client_config() -> Arc<ClientConfig> {
    install_crypto();
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

#[cfg(feature = "dev-tls")]
#[derive(Debug)]
struct NoVerifier;

#[cfg(feature = "dev-tls")]
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(feature = "dev-tls")]
pub fn dev_self_signed_pem() -> anyhow::Result<(String, String)> {
    install_crypto();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .map_err(|e| anyhow::anyhow!("generate dev self-signed certificate: {e}"))?;
    Ok((cert.cert.pem(), cert.key_pair.serialize_pem()))
}

#[cfg(feature = "dev-tls")]
pub fn dev_server_config() -> Arc<ServerConfig> {
    install_crypto();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .expect("generate dev self-signed certificate");
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .expect("build dev server TLS config");
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"opentun/1".to_vec()];
    Arc::new(cfg)
}

#[cfg(not(feature = "dev-tls"))]
pub fn dev_client_config() -> Arc<ClientConfig> {
    install_crypto();
    client_config(None, None).unwrap_or_else(|_| {
        panic!("dev-tls disabled: no CA roots available; provide a ca_path or enable webpki-roots")
    })
}

#[cfg(not(feature = "dev-tls"))]
pub fn dev_http2_client_config() -> Arc<ClientConfig> {
    install_crypto();
    let roots = load_root_store(None).unwrap_or_else(|_| {
        panic!("dev-tls disabled: no CA roots available; provide a ca_path or enable webpki-roots")
    });
    let versions = supported_versions(None);
    let mut cfg = ClientConfig::builder_with_protocol_versions(&versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

// ---------------------------------------------------------------------------
// TLS version & root store helpers
// ---------------------------------------------------------------------------

pub fn install_crypto() {
    // Attempt to select aws-lc-rs; this is a no-op (AlreadyInstalled) when
    // another provider was installed earlier by an embedding process.
    let install_result = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Only inspect an externally installed provider; a successful install
    // above guarantees aws-lc-rs (which carries ML-KEM) is active.
    if install_result.is_err() {
        if let Some(existing) = rustls::crypto::CryptoProvider::get_default() {
            let has_mlkem = existing
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768);
            if !has_mlkem {
                tracing::warn!(
                    "crypto provider already installed without ML-KEM support; aws-lc-rs features may be unavailable"
                );
            }
        } else if let Err(err) = install_result {
            tracing::warn!(?err, "failed to install aws-lc-rs crypto provider");
        }
    }
}

pub fn supported_versions(min: Option<&str>) -> Vec<&'static rustls::SupportedProtocolVersion> {
    install_crypto();
    match min.map(|s| s.trim()) {
        Some("1.3") | Some("TLS1.3") | Some("tls1.3") => vec![&rustls::version::TLS13],
        Some("1.2") | Some("TLS1.2") | Some("tls1.2") | None => {
            vec![&rustls::version::TLS12, &rustls::version::TLS13]
        }
        _ => vec![&rustls::version::TLS12, &rustls::version::TLS13],
    }
}

pub(crate) fn load_root_store(
    ca_path: Option<&std::path::Path>,
) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();

    if let Some(p) = ca_path {
        let data = std::fs::read(p)?;
        let mut reader = std::io::BufReader::new(data.as_slice());
        let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
        for c in certs {
            roots.add(c)?;
        }
    } else {
        #[cfg(feature = "webpki-roots")]
        {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }
    if roots.is_empty() {
        return Err(anyhow::anyhow!(
            "no CA roots configured: provide a ca_path or enable the webpki-roots feature"
        ));
    }
    Ok(roots)
}

// ---------------------------------------------------------------------------
// Client (origin/client) production config: verify against CA bundle or pinned cert
// ---------------------------------------------------------------------------

pub fn client_config_with_ca(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    install_crypto();
    let roots = load_root_store(ca_path)?;
    let versions = supported_versions(min_version);
    let mut cfg = ClientConfig::builder_with_protocol_versions(&versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"opentun/1".to_vec()];
    Ok(Arc::new(cfg))
}

pub fn client_config_pinned(
    pinned_cert_der: &[u8],
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    install_crypto();
    let mut roots = rustls::RootCertStore::empty();
    let cert = CertificateDer::from(pinned_cert_der.to_vec());
    roots.add(cert)?;
    let versions = supported_versions(min_version);
    let mut cfg = ClientConfig::builder_with_protocol_versions(&versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"opentun/1".to_vec()];
    Ok(Arc::new(cfg))
}

pub fn client_config_with_ca_or_pinned(
    ca_path: Option<&std::path::Path>,
    pinned_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    if let Some(p) = pinned_path {
        let data = std::fs::read(p)?;
        // accept PEM or DER: try PEM first
        if let Ok(mut reader) = Ok::<_, std::io::Error>(std::io::BufReader::new(data.as_slice())) {
            let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>();
            if let Ok(certs) = certs {
                if let Some(c) = certs.into_iter().next() {
                    return client_config_pinned(c.as_ref(), min_version);
                }
            }
        }
        return client_config_pinned(&data, min_version);
    }
    client_config_with_ca(ca_path, min_version)
}

// Aliases
pub fn prod_client_config(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_ca(ca_path, min_version)
}

pub fn client_config(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_ca(ca_path, min_version)
}

pub fn build_client_config(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_ca(ca_path, min_version)
}

pub fn make_client_config(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_ca(ca_path, min_version)
}
