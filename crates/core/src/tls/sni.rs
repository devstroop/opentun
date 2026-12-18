use crate::tls::x509::{extract_cert_dns_names, extract_cert_dns_names_from_path};
use crate::tls::{install_crypto, supported_versions};
use rustls::pki_types::CertificateDer;
use rustls::server::ResolvesServerCert;
use rustls::ServerConfig;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

pub struct SniCertResolver {
    inner: RwLock<CertState>,
    dir: RwLock<Option<std::path::PathBuf>>,
}

struct CertState {
    hosts: BTreeMap<String, Arc<rustls::sign::CertifiedKey>>,
    default: Option<Arc<rustls::sign::CertifiedKey>>,
}

impl SniCertResolver {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(CertState {
                hosts: BTreeMap::new(),
                default: None,
            }),
            dir: RwLock::new(None),
        }
    }

    pub fn set_dir(&self, dir: std::path::PathBuf) {
        *self.dir.write().unwrap_or_else(|e| e.into_inner()) = Some(dir);
    }

    pub fn registered_hosts(&self) -> Vec<String> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .hosts
            .keys()
            .cloned()
            .collect()
    }

    pub fn insert(&self, names: &[String], key: Arc<rustls::sign::CertifiedKey>) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        for n in names {
            g.hosts.insert(n.to_lowercase(), key.clone());
        }
        if g.default.is_none() {
            g.default = Some(key);
        }
    }

    pub fn load_cert(
        &self,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
        names: &[String],
    ) -> anyhow::Result<()> {
        let key = load_certified_key(cert_path, key_path)?;
        let mut all_names: Vec<String> = names.to_vec();
        for n in extract_cert_dns_names_from_path(cert_path) {
            if !all_names.iter().any(|x| x.eq_ignore_ascii_case(&n)) {
                all_names.push(n);
            }
        }
        if all_names.is_empty() {
            // Fall back to a sane default so the resolver still has an entry.
            all_names.push("localhost".to_string());
        }
        self.insert(&all_names, key);
        Ok(())
    }

    /// Parse PEM cert/key and return the resolved SAN/explicit DNS names plus
    /// the [`rustls::sign::CertifiedKey`] without mutating the resolver.
    pub fn parse_pem_with_names(
        cert_pem: &str,
        key_pem: &str,
        names: &[String],
    ) -> anyhow::Result<(Vec<String>, Arc<rustls::sign::CertifiedKey>)> {
        let (certs, certified) = parse_certified_key_pem(cert_pem, key_pem)?;
        let mut all_names: Vec<String> = names.to_vec();
        // Extract SAN dNSName entries strictly from the leaf certificate so
        // intermediate/root CAs in a fullchain never register their SANs.
        if let Some(leaf) = certs.first() {
            for n in extract_cert_dns_names(leaf.as_ref()) {
                if !all_names.iter().any(|x| x.eq_ignore_ascii_case(&n)) {
                    all_names.push(n);
                }
            }
        }
        if all_names.is_empty() {
            tracing::warn!("no SAN dNSNames extracted from certificate; falling back to localhost");
            all_names.push("localhost".to_string());
        }
        Ok((all_names, certified))
    }

    pub fn load_cert_pem(
        &self,
        cert_pem: &str,
        key_pem: &str,
        names: &[String],
    ) -> anyhow::Result<()> {
        let (all_names, certified) = Self::parse_pem_with_names(cert_pem, key_pem, names)?;
        self.insert(&all_names, certified);
        Ok(())
    }

    /// Atomically remove `remove_names`, insert `entries`, and update the
    /// fallback default certificate under a single write lock so concurrent TLS
    /// handshakes never observe a partially-cleared certificate map.
    pub fn replace_hosts_and_default(
        &self,
        remove_names: &[String],
        entries: Vec<(Vec<String>, Arc<rustls::sign::CertifiedKey>)>,
        default_key: Option<Arc<rustls::sign::CertifiedKey>>,
        clear_default_if_none: bool,
    ) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        for name in remove_names {
            g.hosts.remove(&name.to_lowercase());
        }
        for (names, key) in entries {
            for n in names {
                g.hosts.insert(n.to_lowercase(), key.clone());
            }
            if g.default.is_none() {
                g.default = Some(key);
            }
        }
        if let Some(dk) = default_key {
            g.default = Some(dk);
        } else if clear_default_if_none {
            g.default = None;
        }
    }

    /// Unconditionally replace the fallback default certificate served when a
    /// client sends no SNI or an unmatched hostname.
    pub fn set_default_key(&self, key: Arc<rustls::sign::CertifiedKey>) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        g.default = Some(key);
    }

    /// Parse PEM cert/key and unconditionally set it as the fallback default.
    pub fn set_default_pem(&self, cert_pem: &str, key_pem: &str) -> anyhow::Result<()> {
        let (_, certified) = parse_certified_key_pem(cert_pem, key_pem)?;
        self.set_default_key(certified);
        Ok(())
    }

    // Aliases for hot-reload / provisioning.
    pub fn load_pem(&self, cert_pem: &str, key_pem: &str, names: &[String]) -> anyhow::Result<()> {
        self.load_cert_pem(cert_pem, key_pem, names)
    }
    pub fn insert_pem(
        &self,
        cert_pem: &str,
        key_pem: &str,
        names: &[String],
    ) -> anyhow::Result<()> {
        self.load_cert_pem(cert_pem, key_pem, names)
    }
    pub fn install_cert(
        &self,
        cert_pem: &str,
        key_pem: &str,
        names: &[String],
    ) -> anyhow::Result<()> {
        self.load_cert_pem(cert_pem, key_pem, names)
    }
    pub fn provision_cert(
        &self,
        cert_pem: &str,
        key_pem: &str,
        names: &[String],
    ) -> anyhow::Result<()> {
        self.load_cert_pem(cert_pem, key_pem, names)
    }

    pub fn load_dir(&self, dir: &std::path::Path) -> anyhow::Result<usize> {
        self.set_dir(dir.to_path_buf());
        // load all cert/key pairs: *.crt/*.key or *.pem
        let mut count = 0;
        if let Ok(entries) = std::fs::read_dir(dir) {
            // collect cert files
            let mut cert_files: Vec<std::path::PathBuf> = entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| {
                            e.eq_ignore_ascii_case("crt")
                                || e.eq_ignore_ascii_case("pem")
                                || e.eq_ignore_ascii_case("cer")
                        })
                        .unwrap_or(false)
                })
                .collect();
            cert_files.sort();
            for cf in cert_files {
                let stem = cf
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                // Look up companion private key using distinct naming conventions.
                let key_candidates = [
                    dir.join(format!("{}.key", stem)),
                    dir.join(format!("{}.pem.key", stem)),
                    dir.join(format!("{}-key.pem", stem)),
                ];
                let kf = key_candidates.into_iter().find(|p| p.exists());
                let kf = match kf {
                    Some(k) => k,
                    None => continue,
                };
                // Prefer X.509 SAN dNSName entries extracted directly from the
                // certificate so multi-SAN wildcard certs register all names
                // regardless of filename. Fall back to filename stem, then
                // localhost.
                let extracted = extract_cert_dns_names_from_path(&cf);
                let names = if !extracted.is_empty() {
                    extracted
                } else if stem.contains('.') || stem.starts_with('*') {
                    vec![stem.clone()]
                } else {
                    vec!["localhost".to_string()]
                };
                match self.load_cert(&cf, &kf, &names) {
                    Ok(()) => count += 1,
                    Err(e) => {
                        tracing::warn!(path = %cf.display(), error = %e, "skipping certificate that failed to load");
                    }
                }
            }
        }
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if g.default.is_none() {
            #[cfg(feature = "dev-tls")]
            {
                // no-op here; dev server config path separate
            }
        }
        Ok(count)
    }

    pub fn reload(&self) -> anyhow::Result<usize> {
        let dir = self.dir.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(d) = dir {
            // reset
            {
                let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
                g.hosts.clear();
                g.default = None;
            }
            self.load_dir(&d)
        } else {
            Ok(0)
        }
    }

    // Hot-reload aliases (ACME / file watcher friendly).
    pub fn reload_certificates(&self) -> anyhow::Result<usize> {
        self.reload()
    }
    pub fn reload_from_dir(&self, dir: &std::path::Path) -> anyhow::Result<usize> {
        self.set_dir(dir.to_path_buf());
        self.reload()
    }
    pub fn hot_reload(&self) -> anyhow::Result<usize> {
        self.reload()
    }
    pub fn refresh(&self) -> anyhow::Result<usize> {
        self.reload()
    }
    pub fn reload_certs(&self) -> anyhow::Result<usize> {
        self.reload()
    }

    pub fn default_key(&self, key: Arc<rustls::sign::CertifiedKey>) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if g.default.is_none() {
            g.default = Some(key);
        }
    }
}

impl std::fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniCertResolver").finish()
    }
}

impl Default for SniCertResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SniCertResolver {
    pub fn resolve_for_host(&self, server_name: &str) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let host = server_name.to_lowercase();
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = g.hosts.get(&host) {
            return Some(k.clone());
        }
        // Wildcard: registered pattern "*.suffix" matches a single leftmost
        // label only (RFC 6125). `*.example.com` matches `app.example.com`
        // but NOT `a.b.example.com` or `.example.com`.
        if let Some(pos) = host.find('.') {
            if pos > 0 {
                let wildcard = format!("*.{}", &host[pos + 1..]);
                if let Some(k) = g.hosts.get(&wildcard) {
                    return Some(k.clone());
                }
            }
        }
        g.default.clone()
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.resolve_for_host(client_hello.server_name().unwrap_or_default())
    }
}

fn parse_certified_key_pem(
    cert_pem: &str,
    key_pem: &str,
) -> anyhow::Result<(
    Vec<CertificateDer<'static>>,
    Arc<rustls::sign::CertifiedKey>,
)> {
    install_crypto();
    let mut cert_reader = std::io::BufReader::new(cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<Vec<_>, _>>()?;
    let mut key_reader = std::io::BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found"))?;
    let provider = match rustls::crypto::CryptoProvider::get_default().cloned() {
        Some(p) => p,
        None => {
            install_crypto();
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no crypto provider"))?
        }
    };
    let certified = rustls::sign::CertifiedKey::from_der(certs.clone(), key, &provider)?;
    Ok((certs, Arc::new(certified)))
}

pub fn load_certified_key(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> anyhow::Result<Arc<rustls::sign::CertifiedKey>> {
    install_crypto();
    let cert_file = std::fs::File::open(cert_path)?;
    let mut reader = std::io::BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    let key_file = std::fs::File::open(key_path)?;
    let mut reader = std::io::BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found"))?;
    // Reuse the provider installed by install_crypto() above so that key
    // parsing cannot diverge from the active crypto provider.
    let provider = match rustls::crypto::CryptoProvider::get_default().cloned() {
        Some(p) => p,
        None => {
            install_crypto();
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no crypto provider could be installed"))?
        }
    };
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)?;
    Ok(Arc::new(certified))
}

pub fn server_config_with_resolver_and_alpn(
    resolver: Arc<SniCertResolver>,
    min_version: Option<&str>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Arc<ServerConfig> {
    install_crypto();
    let versions = supported_versions(min_version);
    let mut cfg = ServerConfig::builder_with_protocol_versions(&versions)
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = alpn_protocols;
    Arc::new(cfg)
}

pub fn server_config_with_resolver(
    resolver: Arc<SniCertResolver>,
    min_version: Option<&str>,
) -> Arc<ServerConfig> {
    server_config_with_resolver_and_alpn(
        resolver,
        min_version,
        vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"opentun/1".to_vec()],
    )
}

pub fn tunnel_server_config_with_resolver(
    resolver: Arc<SniCertResolver>,
    min_version: Option<&str>,
) -> Arc<ServerConfig> {
    server_config_with_resolver_and_alpn(
        resolver,
        min_version,
        vec![b"h2".to_vec(), b"opentun/1".to_vec()],
    )
}

pub fn prod_server_config(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ServerConfig>> {
    let resolver = Arc::new(SniCertResolver::new());
    let key = load_certified_key(cert_path, key_path)?;
    let mut names = extract_cert_dns_names_from_path(cert_path);
    if names.is_empty() {
        tracing::warn!(cert = %cert_path.display(), "no SAN dNSNames extracted from certificate; falling back to localhost");
        names = vec!["localhost".to_string()];
    }
    resolver.insert(&names, key);
    Ok(server_config_with_resolver(resolver, min_version))
}

// Aliases
pub fn server_config(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ServerConfig>> {
    prod_server_config(cert_path, key_path, min_version)
}

pub fn make_server_config(
    resolver: Arc<SniCertResolver>,
    min_version: Option<&str>,
) -> Arc<ServerConfig> {
    server_config_with_resolver(resolver, min_version)
}

// Type aliases
pub type CertResolver = SniCertResolver;
pub type CertStore = SniCertResolver;
pub type TlsCertResolver = SniCertResolver;
pub type SniResolver = SniCertResolver;
pub type SniCertStore = SniCertResolver;

/// Extract the SNI server name from a raw TLS ClientHello byte buffer.
pub fn parse_sni_from_client_hello(bytes: &[u8]) -> Option<String> {
    // TLS record header
    if bytes.len() < 5 || bytes[0] != 0x16 {
        return None;
    }
    let _version = u16::from_be_bytes([bytes[1], bytes[2]]);
    let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    if bytes.len() < 5 + record_len {
        return None;
    }
    let mut pos = 5usize;
    // handshake header
    if pos + 4 > bytes.len() || bytes[pos] != 0x01 {
        return None;
    }
    let hs_len = u24(bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]) as usize;
    pos += 4;
    let end = (pos + hs_len).min(bytes.len());
    // client version
    if pos + 2 > end {
        return None;
    }
    pos += 2;
    // random
    if pos + 32 > end {
        return None;
    }
    pos += 32;
    // session id
    if pos + 1 > end {
        return None;
    }
    let sid_len = bytes[pos] as usize;
    pos += 1 + sid_len;
    // cipher suites
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
    pos += 2 + cs_len;
    // compression methods
    if pos + 1 > end {
        return None;
    }
    let comp_len = bytes[pos] as usize;
    pos += 1 + comp_len;
    // extensions
    if pos + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(end);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let ext_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // SNI
            if ext_len >= 2 {
                let mut epos = pos;
                let list_len = u16::from_be_bytes([bytes[epos], bytes[epos + 1]]) as usize;
                epos += 2;
                let list_end = (epos + list_len).min(pos + ext_len);
                while epos + 3 <= list_end {
                    let name_type = bytes[epos];
                    let name_len = u16::from_be_bytes([bytes[epos + 1], bytes[epos + 2]]) as usize;
                    epos += 3;
                    if epos + name_len > list_end {
                        break;
                    }
                    if name_type == 0 {
                        if let Ok(name) = std::str::from_utf8(&bytes[epos..epos + name_len]) {
                            return Some(name.to_string());
                        }
                    }
                    epos += name_len;
                }
            }
        }
        pos += ext_len;
    }
    None
}

fn u24(a: u8, b: u8, c: u8) -> u32 {
    ((a as u32) << 16) | ((b as u32) << 8) | (c as u32)
}

pub fn extract_sni(bytes: &[u8]) -> Option<String> {
    parse_sni_from_client_hello(bytes)
}
pub fn sni_from_client_hello(bytes: &[u8]) -> Option<String> {
    parse_sni_from_client_hello(bytes)
}
pub fn client_hello_sni(bytes: &[u8]) -> Option<String> {
    parse_sni_from_client_hello(bytes)
}
pub fn parse_sni(data: &[u8]) -> Option<String> {
    parse_sni_from_client_hello(data)
}
pub fn sni_from_bytes(data: &[u8]) -> Option<String> {
    parse_sni_from_client_hello(data)
}
pub fn peek_sni(data: &[u8]) -> Option<String> {
    parse_sni_from_client_hello(data)
}
