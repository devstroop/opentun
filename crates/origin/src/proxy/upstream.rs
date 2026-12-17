use super::ZERO_COPY;
use bytes::Bytes;
use futures::SinkExt;
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use opentun_proto::framing::FrameCodec;
use opentun_proto::{self, BodyChunk, BodyEnd, Envelope, HttpResponseHead, MessageKind};
use std::sync::{Arc, OnceLock};
use tokio_util::codec::Framed;

pub(super) async fn send_head(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    head: HttpResponseHead,
) -> Result<(), opentun_proto::ProtoError> {
    let payload = opentun_proto::encode(&head)?;
    let env = Envelope::new(MessageKind::HttpResponseHead, payload);
    let frame = opentun_proto::encode(&env)?;
    framed.send(Bytes::from(frame)).await?;
    Ok(())
}
pub(super) async fn send_chunk(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    chunk: BodyChunk,
) -> Result<(), opentun_proto::ProtoError> {
    if ZERO_COPY.try_get().unwrap_or(false) {
        use tokio::io::AsyncWriteExt;
        let stream = framed.get_mut();
        stream.write_all(&chunk.bytes).await?;
        stream.flush().await?;
        Ok(())
    } else {
        let payload = opentun_proto::encode(&chunk)?;
        let env = Envelope::new(MessageKind::BodyChunk, payload);
        let frame = opentun_proto::encode(&env)?;
        framed.send(Bytes::from(frame)).await?;
        Ok(())
    }
}
pub(super) async fn send_end(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
) -> Result<(), opentun_proto::ProtoError> {
    if ZERO_COPY.try_get().unwrap_or(false) {
        use tokio::io::AsyncWriteExt;
        let stream = framed.get_mut();
        let _ = stream.flush().await;
        Ok(())
    } else {
        let payload = opentun_proto::encode(&BodyEnd { trailers: vec![] })?;
        let env = Envelope::new(MessageKind::BodyEnd, payload);
        let frame = opentun_proto::encode(&env)?;
        framed.send(Bytes::from(frame)).await?;
        let _ = framed.flush().await;
        Ok(())
    }
}

type UpstreamClient = Arc<
    Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<Bytes>,
    >,
>;

static HTTP_CLIENT: OnceLock<UpstreamClient> = OnceLock::new();

fn default_upstream_tls_config() -> rustls::ClientConfig {
    opentun_core::tls::install_crypto();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn shared_http_client() -> UpstreamClient {
    HTTP_CLIENT
        .get_or_init(|| {
            let tls_config = default_upstream_tls_config();
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_or_http()
                .enable_http1()
                .build();
            Arc::new(Client::builder(TokioExecutor::new()).build(https))
        })
        .clone()
}

// ---- per-rule TLS upstream clients (custom CA / SNI / no_tls_verify) ----

#[derive(Debug)]
struct NoVerifier;
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_else(|| {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            })
    }
}

fn load_ca_certs_into_store(ca: &str, roots: &mut rustls::RootCertStore) {
    let data = if ca.contains("-----BEGIN CERTIFICATE-----") {
        ca.as_bytes().to_vec()
    } else {
        match std::fs::read(ca) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(%e, ca, "failed to read ca_pool file");
                return;
            }
        }
    };
    let mut reader = std::io::BufReader::new(data.as_slice());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default();
    if certs.is_empty() {
        // Try treating the whole blob as a DER certificate.
        let _ = roots.add(rustls::pki_types::CertificateDer::from(data));
        return;
    }
    for c in certs {
        let _ = roots.add(c);
    }
}

pub(super) fn build_tls_config_for_rule(
    rule: &crate::ingress::IngressRule,
) -> rustls::ClientConfig {
    opentun_core::tls::install_crypto();
    if rule.no_tls_verify {
        tracing::warn!(
            service = %rule.service_url,
            "upstream TLS certificate verification disabled via no_tls_verify"
        );
        return rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier))
            .with_no_client_auth();
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let Some(ca) = &rule.ca_pool {
        load_ca_certs_into_store(ca, &mut roots);
    }
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

static TLS_CLIENT_CACHE: OnceLock<
    std::sync::Mutex<std::collections::BTreeMap<String, UpstreamClient>>,
> = OnceLock::new();

fn tls_client_cache(
) -> &'static std::sync::Mutex<std::collections::BTreeMap<String, UpstreamClient>> {
    TLS_CLIENT_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

pub(super) fn upstream_client_for_rule(rule: &crate::ingress::IngressRule) -> UpstreamClient {
    // Fast path: no per-rule TLS overrides => use the shared (pooled) client.
    if rule.ca_pool.is_none() && rule.origin_server_name.is_none() && !rule.no_tls_verify {
        return shared_http_client();
    }
    let key = format!(
        "ca={}|sni={}|noverify={}",
        rule.ca_pool.as_deref().unwrap_or(""),
        rule.origin_server_name.as_deref().unwrap_or(""),
        rule.no_tls_verify
    );
    {
        let guard = tls_client_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = guard.get(&key) {
            return c.clone();
        }
    }
    let tls_config = build_tls_config_for_rule(rule);
    let mut builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http();
    if let Some(name) = &rule.origin_server_name {
        if let Ok(sn) = rustls::pki_types::ServerName::try_from(name.clone()) {
            builder =
                builder.with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(sn));
        }
    }
    let https = builder.enable_http1().build();
    let client = Arc::new(Client::builder(TokioExecutor::new()).build(https));
    let mut guard = tls_client_cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.get(&key) {
        return existing.clone();
    }
    if guard.len() >= 256 {
        if let Some(evict) = guard.keys().next().cloned() {
            guard.remove(&evict);
        }
    }
    guard.insert(key, client.clone());
    client
}

pub(super) async fn send_simple_error(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    status: u16,
    msg: &[u8],
) {
    let resp_head = HttpResponseHead {
        status,
        headers: vec![],
        has_body: !msg.is_empty(),
    };
    if send_head(framed, resp_head).await.is_err() {
        return;
    }
    if !msg.is_empty() {
        let _ = send_chunk(
            framed,
            BodyChunk {
                bytes: msg.to_vec(),
            },
        )
        .await;
    }
    let _ = send_end(framed).await;
}
