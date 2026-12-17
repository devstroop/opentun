use crate::tls::{install_crypto, load_certified_key, load_root_store, supported_versions};
use anyhow::Result;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, ServerConfig};
use std::io::Cursor;
use std::sync::{Arc, RwLock as TlsRwLock};

/// A dynamically reloadable client-certificate resolver for mTLS.
#[derive(Default)]
pub struct ClientCertResolver {
    inner: TlsRwLock<Option<Arc<rustls::sign::CertifiedKey>>>,
    cert_path: TlsRwLock<Option<std::path::PathBuf>>,
    key_path: TlsRwLock<Option<std::path::PathBuf>>,
}

impl std::fmt::Debug for ClientCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCertResolver").finish()
    }
}

impl ClientCertResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_paths(cert_path: std::path::PathBuf, key_path: std::path::PathBuf) -> Self {
        let r = Self::new();
        *r.cert_path.write().unwrap_or_else(|e| e.into_inner()) = Some(cert_path);
        *r.key_path.write().unwrap_or_else(|e| e.into_inner()) = Some(key_path);
        r
    }

    pub fn set_paths(&self, cert_path: std::path::PathBuf, key_path: std::path::PathBuf) {
        *self.cert_path.write().unwrap_or_else(|e| e.into_inner()) = Some(cert_path);
        *self.key_path.write().unwrap_or_else(|e| e.into_inner()) = Some(key_path);
    }

    pub fn cert_path(&self) -> Option<std::path::PathBuf> {
        self.cert_path
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn key_path(&self) -> Option<std::path::PathBuf> {
        self.key_path
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn load(
        &self,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> anyhow::Result<()> {
        let key = load_certified_key(cert_path, key_path)?;
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = Some(key);
        *self.cert_path.write().unwrap_or_else(|e| e.into_inner()) = Some(cert_path.to_path_buf());
        *self.key_path.write().unwrap_or_else(|e| e.into_inner()) = Some(key_path.to_path_buf());
        Ok(())
    }

    pub fn load_cert(
        &self,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> anyhow::Result<()> {
        self.load(cert_path, key_path)
    }

    pub fn reload(&self) -> anyhow::Result<usize> {
        let (cp, kp) = {
            let c = self
                .cert_path
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let k = self
                .key_path
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            (c, k)
        };
        if let (Some(c), Some(k)) = (cp, kp) {
            let key = load_certified_key(&c, &k)?;
            *self.inner.write().unwrap_or_else(|e| e.into_inner()) = Some(key);
            Ok(1)
        } else {
            Ok(0)
        }
    }

    pub fn rotate(
        &self,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> anyhow::Result<()> {
        self.load(cert_path, key_path)
    }

    pub fn rotate_cert(
        &self,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> anyhow::Result<()> {
        self.load(cert_path, key_path)
    }

    pub fn set_cert(&self, key: Arc<rustls::sign::CertifiedKey>) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = Some(key);
    }

    pub fn current(&self) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn has_certs(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }
}

impl ResolvesClientCert for ClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let cert = self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        if !sigschemes.is_empty() && cert.key.choose_scheme(sigschemes).is_none() {
            return None;
        }
        Some(cert)
    }

    fn has_certs(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }
}

// Aliases for resolver
pub type MtlsClientCertResolver = ClientCertResolver;
pub type ClientCertificateResolver = ClientCertResolver;
pub type RotatableClientCertResolver = ClientCertResolver;
pub type ReloadableClientCertResolver = ClientCertResolver;

/// Build a client config that presents a client certificate (mTLS) to the server.
pub fn client_config_with_mtls(
    ca_path: Option<&std::path::Path>,
    client_cert_path: &std::path::Path,
    client_key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_client_cert(ca_path, client_cert_path, client_key_path, min_version)
}

pub fn client_config_with_client_cert(
    ca_path: Option<&std::path::Path>,
    client_cert_path: &std::path::Path,
    client_key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    install_crypto();
    let roots = load_root_store(ca_path)?;
    // read client cert chain + key
    let cert_file = std::fs::File::open(client_cert_path)?;
    let mut reader = std::io::BufReader::new(cert_file);
    let cert_chain: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    let key_file = std::fs::File::open(client_key_path)?;
    let mut reader = std::io::BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found"))?;
    let versions = supported_versions(min_version);
    let mut cfg = ClientConfig::builder_with_protocol_versions(&versions)
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, key)
        .map_err(|e| anyhow::anyhow!("client auth cert: {e}"))?;
    cfg.alpn_protocols = vec![b"opentun/1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Dynamic (rotatable) client config using a [`ClientCertResolver`].
pub fn client_config_with_cert_resolver(
    ca_path: Option<&std::path::Path>,
    resolver: Arc<ClientCertResolver>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    install_crypto();
    let roots = load_root_store(ca_path)?;
    let versions = supported_versions(min_version);
    let mut cfg = ClientConfig::builder_with_protocol_versions(&versions)
        .with_root_certificates(roots)
        .with_client_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"opentun/1".to_vec()];
    Ok(Arc::new(cfg))
}

// Aliases
pub fn mtls_client_config(
    ca_path: Option<&std::path::Path>,
    client_cert_path: &std::path::Path,
    client_key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_mtls(ca_path, client_cert_path, client_key_path, min_version)
}
pub fn client_config_mtls(
    ca_path: Option<&std::path::Path>,
    client_cert_path: &std::path::Path,
    client_key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_mtls(ca_path, client_cert_path, client_key_path, min_version)
}
pub fn client_config_with_cert(
    ca_path: Option<&std::path::Path>,
    client_cert_path: &std::path::Path,
    client_key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_mtls(ca_path, client_cert_path, client_key_path, min_version)
}
pub fn prod_client_config_with_mtls(
    ca_path: Option<&std::path::Path>,
    client_cert_path: &std::path::Path,
    client_key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_mtls(ca_path, client_cert_path, client_key_path, min_version)
}
pub fn build_client_config_with_mtls(
    ca_path: Option<&std::path::Path>,
    client_cert_path: &std::path::Path,
    client_key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_mtls(ca_path, client_cert_path, client_key_path, min_version)
}
pub fn make_client_config_with_mtls(
    ca_path: Option<&std::path::Path>,
    client_cert_path: &std::path::Path,
    client_key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_mtls(ca_path, client_cert_path, client_key_path, min_version)
}

// Rotation helpers
pub fn reload_client_cert(resolver: &ClientCertResolver) -> anyhow::Result<usize> {
    resolver.reload()
}
pub fn rotate_client_cert(
    resolver: &ClientCertResolver,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> anyhow::Result<()> {
    resolver.rotate(cert_path, key_path)
}

// ---------------------------------------------------------------------------
// mTLS helpers for control-sync
// ---------------------------------------------------------------------------

pub fn mtls_client_config_pem(
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>> {
    install_crypto();
    let mut ca_reader = Cursor::new(ca_cert_pem.as_bytes());
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("ca cert parse: {e}"))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in ca_certs {
        roots.add(c).map_err(|e| anyhow::anyhow!("add root: {e}"))?;
    }
    let mut cert_reader = Cursor::new(client_cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("client cert parse: {e}"))?;
    let mut key_reader = Cursor::new(client_key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| anyhow::anyhow!("client key parse: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("no private key found"))?;
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("client auth: {e}"))?;
    Ok(Arc::new(cfg))
}

pub fn mtls_server_config_pem(
    ca_cert_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<Arc<ServerConfig>> {
    install_crypto();
    let mut ca_reader = Cursor::new(ca_cert_pem.as_bytes());
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("ca cert parse: {e}"))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in ca_certs {
        roots.add(c).map_err(|e| anyhow::anyhow!("add root: {e}"))?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| anyhow::anyhow!("client verifier: {e}"))?;
    let mut cert_reader = Cursor::new(server_cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("server cert parse: {e}"))?;
    let mut key_reader = Cursor::new(server_key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| anyhow::anyhow!("server key parse: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("no private key found"))?;
    let cfg = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("server cert: {e}"))?;
    Ok(Arc::new(cfg))
}

// Aliases
pub fn mtls_client_config_from_pem(
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>> {
    mtls_client_config_pem(ca_cert_pem, client_cert_pem, client_key_pem)
}
pub fn mtls_server_config_from_pem(
    ca_cert_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<Arc<ServerConfig>> {
    mtls_server_config_pem(ca_cert_pem, server_cert_pem, server_key_pem)
}
pub fn control_sync_client_config(
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>> {
    mtls_client_config_pem(ca_cert_pem, client_cert_pem, client_key_pem)
}
pub fn control_sync_server_config(
    ca_cert_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<Arc<ServerConfig>> {
    mtls_server_config_pem(ca_cert_pem, server_cert_pem, server_key_pem)
}

// Additional control-sync mTLS aliases
pub fn mtls_client_config_from_pem_str(
    ca: &str,
    cert: &str,
    key: &str,
) -> Result<Arc<ClientConfig>> {
    mtls_client_config_pem(ca, cert, key)
}
pub fn mtls_server_config_from_pem_str(
    ca: &str,
    cert: &str,
    key: &str,
) -> Result<Arc<ServerConfig>> {
    mtls_server_config_pem(ca, cert, key)
}
pub fn control_sync_mtls_client_config(
    ca: &str,
    cert: &str,
    key: &str,
) -> Result<Arc<ClientConfig>> {
    mtls_client_config_pem(ca, cert, key)
}
pub fn control_sync_mtls_server_config(
    ca: &str,
    cert: &str,
    key: &str,
) -> Result<Arc<ServerConfig>> {
    mtls_server_config_pem(ca, cert, key)
}
