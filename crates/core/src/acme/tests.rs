use super::pem_asn1::{encode_pem_block, load_or_create_acme_account_key};
use super::*;
use crate::tls::CertResolver;
use std::sync::Arc;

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
    let p = AcmeProvisioner::new(AcmeConfig::new(), resolver.clone());
    let ch = p.add_http01_challenge("example.com", "tok123");
    assert_eq!(ch.domain, "example.com");
    assert!(ch.key_authorization.starts_with("tok123."));
    assert!(!ch.key_authorization.ends_with(".thumbprint"));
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

    let mut bad_cfg = AcmeConfig::new();
    // Pass a directory path as account_key_path to force a read error.
    bad_cfg.account_key_path = Some(std::env::temp_dir());
    let bad_p = AcmeProvisioner::new(bad_cfg, resolver);
    assert!(bad_p
        .try_add_http01_challenge("example.com", "tok")
        .is_err());
    assert!(bad_p.try_add_dns01_challenge("example.com", "tok").is_err());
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
    let p = AcmeProvisioner::new(AcmeConfig::new(), resolver.clone());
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

#[test]
fn dns01_challenge_parse() {
    assert_eq!(AcmeChallenge::from_str("dns-01"), AcmeChallenge::Dns01);
    assert_eq!(AcmeChallenge::from_str("dns01"), AcmeChallenge::Dns01);
    assert_eq!(AcmeChallenge::Dns01.as_str(), "dns-01");
}

#[test]
fn dns01_txt_value_deterministic() {
    let v1 = dns01_txt_value("token.thumbprint");
    let v2 = dns01_txt_value("token.thumbprint");
    assert_eq!(v1, v2);
    assert_eq!(v1.len(), 43);
    // base64url no padding
    assert!(!v1.contains('='));
    assert!(!v1.contains('+'));
    assert!(!v1.contains('/'));
}

#[test]
fn dns01_txt_name() {
    assert_eq!(
        AcmeProvisioner::dns01_txt_name("example.com"),
        "_acme-challenge.example.com"
    );
    assert_eq!(
        AcmeProvisioner::dns01_txt_name("*.example.com"),
        "_acme-challenge.example.com"
    );
}

#[tokio::test]
async fn dns01_create_propagate_cleanup() {
    let resolver = Arc::new(CertResolver::new());
    let cfg = AcmeConfig::dns01();
    let provider = Arc::new(MockDnsProvider::new());
    provider.set_propagated(true);
    let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
    let ch = p
        .create_dns01_txt_record("example.com", None)
        .await
        .unwrap();
    assert_eq!(ch.domain, "example.com");
    assert!(ch.txt_name.starts_with("_acme-challenge."));
    assert_eq!(provider.create_count(), 1);
    assert_eq!(provider.records().len(), 1);

    p.wait_for_dns_propagation(&ch, provider.as_ref(), 1, 1)
        .await
        .unwrap();

    p.cleanup_dns01_txt("example.com", None).await.unwrap();
    assert_eq!(provider.delete_count(), 1);
    assert!(provider.records().is_empty());
    assert!(p.dns01_challenge("example.com").is_none());
}

#[tokio::test]
async fn dns01_create_failure() {
    let resolver = Arc::new(CertResolver::new());
    let cfg = AcmeConfig::dns01();
    let provider = Arc::new(MockDnsProvider::with_failure(true, false));
    let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
    let res = p.create_dns01_txt_record("example.com", None).await;
    assert!(res.is_err());
    assert_eq!(provider.create_count(), 1);
    assert!(provider.records().is_empty());
    assert!(p.dns01_challenge("example.com").is_none());
}

#[tokio::test]
async fn dns01_cleanup_failure() {
    let resolver = Arc::new(CertResolver::new());
    let cfg = AcmeConfig::dns01();
    let provider = Arc::new(MockDnsProvider::with_failure(false, true));
    provider.set_propagated(true);
    let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
    let _ch = p
        .create_dns01_txt_record("example.com", None)
        .await
        .unwrap();
    let res = p.cleanup_dns01_txt("example.com", None).await;
    assert!(res.is_err());
    // challenge removed? cleanup failure returns before remove? Our cleanup calls delete then remove only on success.
    // Should still have record in map because delete failed.
    assert!(p.dns01_challenge("example.com").is_some());
}

#[tokio::test]
async fn dns01_provision_failure_cleanup() {
    let resolver = Arc::new(CertResolver::new());
    let cfg = AcmeConfig::dns01();
    let provider = Arc::new(MockDnsProvider::new());
    provider.set_propagated(false);
    let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
    let res = p
        .provision_dns01("example.com", Some(provider.clone()), Some(1), Some(1))
        .await;
    assert!(res.is_err());
    assert_eq!(provider.delete_count(), 1);
    assert!(provider.records().is_empty());
}

#[tokio::test]
async fn dns01_hot_reload_cert() {
    let resolver = Arc::new(CertResolver::new());
    let cfg = AcmeConfig::dns01();
    let p = AcmeProvisioner::new(cfg, resolver.clone());
    let cert = rcgen::generate_simple_self_signed(vec!["*.example.com".to_string()]).unwrap();
    p.install_cert(
        &cert.cert.pem(),
        &cert.key_pair.serialize_pem(),
        &["*.example.com".to_string()],
    )
    .unwrap();
    assert!(resolver.reload().is_ok());
}

#[test]
fn dns_provider_mock_counts() {
    let m = MockDnsProvider::new();
    let _ = m;
}

#[test]
fn dns01_provider_types_and_aliases() {
    let _ = DnsProviderType::default();
    let p = CloudflareDnsProvider::new("token")
        .with_zone_id("zone")
        .with_base_url("http://example");
    assert_eq!(p.api_token, "token");
    assert_eq!(p.zone_id.as_deref(), Some("zone"));
    let w = WebhookDnsProvider::new("http://hook").with_method("PUT");
    assert_eq!(w.method, "PUT");
    let h = HookDnsProvider::new("echo hi");
    assert_eq!(h.command, "echo hi");
    let _ = ExecDnsProvider::new("x");
    let _ = MockDns01Provider::new();
}

#[test]
fn dns01_challenge_accessors() {
    let resolver = Arc::new(CertResolver::new());
    let p = AcmeProvisioner::new(AcmeConfig::dns01(), resolver);
    let ch = p.add_dns01_challenge_with_key_authorization("example.com", "tok.thumbprint");
    assert_eq!(
        p.dns01_challenge("example.com").unwrap().txt_value,
        ch.txt_value
    );
    assert_eq!(
        p.get_dns01_challenge("example.com").unwrap().txt_value,
        ch.txt_value
    );
    assert_eq!(
        p.dns01_key_authorization("example.com"),
        Some("tok.thumbprint".to_string())
    );
    assert_eq!(
        p.dns01_txt_value_for_domain("example.com"),
        Some(ch.txt_value.clone())
    );
    assert_eq!(
        p.dns01_txt_name_for_domain("example.com"),
        Some(ch.txt_name.clone())
    );
    let token = p.dns01_token("example.com");
    assert!(token.starts_with("opentun-dns01-"));
    assert_eq!(
        AcmeProvisioner::txt_name_for_domain("example.com"),
        "_acme-challenge.example.com"
    );
    assert_eq!(
        AcmeProvisioner::challenge_txt_name("example.com"),
        "_acme-challenge.example.com"
    );
    assert_eq!(
        AcmeProvisioner::dns01_txt_value("ka"),
        dns01_txt_value("ka")
    );
}

#[test]
fn dns01_remove_by_token() {
    let resolver = Arc::new(CertResolver::new());
    let p = AcmeProvisioner::new(AcmeConfig::dns01(), resolver);
    let ch = p.add_dns01_challenge("example.com", "tok");
    p.remove_dns01_challenge_by_token(&ch.token);
    assert!(p.dns01_challenge("example.com").is_none());
}

#[tokio::test]
async fn dns01_no_provider_errors() {
    let resolver = Arc::new(CertResolver::new());
    let p = AcmeProvisioner::new(AcmeConfig::dns01(), resolver);
    assert!(p
        .create_dns01_txt_record("example.com", None)
        .await
        .is_err());
    assert!(p.cleanup_dns01_txt("example.com", None).await.is_err());
    assert!(p
        .provision_dns01("example.com", None, Some(1), Some(1))
        .await
        .is_err());
    assert!(p.create_dns01_record("example.com", None).await.is_err());
    assert!(p.provision_dns01_txt("example.com", None).await.is_err());
    assert!(p
        .delete_dns01_txt_record("example.com", None)
        .await
        .is_err());
    assert!(p
        .remove_dns01_txt_record("example.com", None)
        .await
        .is_err());
    assert!(p.cleanup_dns01("example.com", None).await.is_err());
}

#[tokio::test]
async fn dns01_wait_propagation_generic() {
    let resolver = Arc::new(CertResolver::new());
    let cfg = AcmeConfig::dns01();
    let provider = Arc::new(MockDnsProvider::new());
    provider.set_propagated(true);
    let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
    let ch = p.add_dns01_challenge("example.com", "tok");
    p.wait_for_dns_propagation(&ch, provider.as_ref(), 1, 1)
        .await
        .unwrap();
    // alias
    p.wait_for_propagation(&ch, provider.as_ref(), 1, 1)
        .await
        .unwrap();
}

#[tokio::test]
async fn dns01_create_with_provider_arg() {
    let resolver = Arc::new(CertResolver::new());
    let cfg = AcmeConfig::dns01();
    let provider = Arc::new(MockDnsProvider::new());
    let p = AcmeProvisioner::new(cfg, resolver);
    let _ch = p
        .create_dns01_txt_record("example.com", Some(provider.clone()))
        .await
        .unwrap();
    assert_eq!(provider.create_count(), 1);
    // cleanup via alias provider arg
    p.cleanup_dns01("example.com", Some(provider.clone()))
        .await
        .unwrap();
    assert_eq!(provider.delete_count(), 1);
    assert!(p.dns01_challenge("example.com").is_none());
}

#[tokio::test]
async fn dns01_provision_success() {
    let resolver = Arc::new(CertResolver::new());
    let cfg = AcmeConfig::dns01();
    let provider = Arc::new(MockDnsProvider::new());
    provider.set_propagated(true);
    let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver, provider.clone());
    let ch = p
        .provision_dns01("example.com", Some(provider.clone()), Some(1), Some(1))
        .await
        .unwrap();
    assert_eq!(ch.domain, "example.com");
    assert_eq!(provider.create_count(), 1);
}

#[test]
fn acme_from_core_config_dns01() {
    let cfg = crate::config::AcmeConfig {
        enabled: true,
        challenge: "dns-01".to_string(),
        cloudflare_api_token: Some("secret".to_string()),
        cloudflare_zone_id: Some("zone".to_string()),
        propagation_timeout_secs: Some(10),
        poll_interval_secs: Some(2),
        ..Default::default()
    };
    let resolver = Arc::new(CertResolver::new());
    let p = AcmeProvisioner::from_core_config(&cfg, resolver);
    assert!(p.is_enabled());
    assert_eq!(p.config().challenge, AcmeChallenge::Dns01);
    assert_eq!(p.config().cloudflare_api_token.as_deref(), Some("secret"));
    assert_eq!(p.config().propagation_timeout_secs, 10);
    assert_eq!(p.config().poll_interval_secs, 2);
}

#[test]
fn acme_config_debug_redacts() {
    let cfg = crate::config::AcmeConfig {
        cloudflare_api_token: Some("secret".to_string()),
        ..Default::default()
    };
    let dbg = format!("{:?}", cfg);
    assert!(!dbg.contains("secret"));
    assert!(dbg.contains("redacted"));
}

#[tokio::test]
async fn dns01_runtime_acme_order_issues_installs_and_cleans_up() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_spki = leaf_key.public_key_der();
    let leaf_params = rcgen::CertificateParams::new(vec!["*.example.com".into()]).unwrap();
    let expected_cert_pem = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .unwrap()
        .pem();
    let mut issued_cert_pem = String::new();

    let challenge_triggered = Arc::new(AtomicBool::new(false));
    let challenge_flag = challenge_triggered.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let base_srv = base.clone();

    let srv_handle = tokio::spawn(async move {
        for idx in 0..16 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 16384];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");

            let nonce = format!("nonce-{idx}");
            let (status, content_type, extra_hdr, body) = match (method, path) {
                ("GET", "/directory") => (
                    "200 OK",
                    "application/json",
                    String::new(),
                    serde_json::json!({
                        "newNonce": format!("{base_srv}/new-nonce"),
                        "newAccount": format!("{base_srv}/new-acct"),
                        "newOrder": format!("{base_srv}/new-order"),
                    })
                    .to_string(),
                ),
                ("HEAD", "/new-nonce") => ("200 OK", "text/plain", String::new(), String::new()),
                ("POST", "/new-acct") => {
                    // Verify JWS uses raw fixed-width 64-byte ES256 (r||s), not ASN.1 DER.
                    let req_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                    let jws: serde_json::Value = serde_json::from_str(req_body).unwrap();
                    let protected_b64 = jws["protected"].as_str().unwrap();
                    let payload_b64 = jws["payload"].as_str().unwrap();
                    let sig_bytes = base64url_decode_test(jws["signature"].as_str().unwrap());
                    assert_eq!(sig_bytes.len(), 64, "ES256 JWS signature must be raw r||s");
                    let prot_json: serde_json::Value =
                        serde_json::from_slice(&base64url_decode_test(protected_b64)).unwrap();
                    assert_eq!(prot_json["alg"], "ES256");
                    let x = base64url_decode_test(prot_json["jwk"]["x"].as_str().unwrap());
                    let y = base64url_decode_test(prot_json["jwk"]["y"].as_str().unwrap());
                    let mut pub_bytes = Vec::with_capacity(65);
                    pub_bytes.push(0x04);
                    pub_bytes.extend_from_slice(&x);
                    pub_bytes.extend_from_slice(&y);
                    let signing_input = format!("{protected_b64}.{payload_b64}");
                    aws_lc_rs::signature::UnparsedPublicKey::new(
                        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
                        &pub_bytes,
                    )
                    .verify(signing_input.as_bytes(), &sig_bytes)
                    .expect("ACME JWS ES256 raw r||s signature must verify");
                    (
                        "201 Created",
                        "application/json",
                        format!("Location: {base_srv}/acct/1\r\n"),
                        serde_json::json!({ "status": "valid" }).to_string(),
                    )
                }
                ("POST", "/new-order") => (
                    "201 Created",
                    "application/json",
                    format!("Location: {base_srv}/order/1\r\n"),
                    serde_json::json!({
                        "status": "pending",
                        "authorizations": [format!("{base_srv}/authz/1")],
                        "finalize": format!("{base_srv}/order/1/finalize"),
                    })
                    .to_string(),
                ),
                ("POST", "/authz/1") => {
                    let status = if challenge_flag.load(Ordering::SeqCst) {
                        "valid"
                    } else {
                        "pending"
                    };
                    (
                        "200 OK",
                        "application/json",
                        String::new(),
                        serde_json::json!({
                            "status": status,
                            "identifier": { "type": "dns", "value": "*.example.com" },
                            "challenges": [{
                                "type": "dns-01",
                                "url": format!("{base_srv}/chall/1"),
                                "token": "acme-tok-123",
                                "status": status,
                            }]
                        })
                        .to_string(),
                    )
                }
                ("POST", "/chall/1") => {
                    challenge_flag.store(true, Ordering::SeqCst);
                    (
                        "200 OK",
                        "application/json",
                        String::new(),
                        serde_json::json!({
                            "type": "dns-01",
                            "url": format!("{base_srv}/chall/1"),
                            "token": "acme-tok-123",
                            "status": "valid"
                        })
                        .to_string(),
                    )
                }
                ("POST", "/order/1/finalize") => {
                    let req_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                    let jws: serde_json::Value = serde_json::from_str(req_body).unwrap();
                    let payload_b64 = jws["payload"].as_str().unwrap();
                    let payload_bytes = base64url_decode_test(payload_b64);
                    let finalize_json: serde_json::Value =
                        serde_json::from_slice(&payload_bytes).unwrap();
                    let csr_der = base64url_decode_test(finalize_json["csr"].as_str().unwrap());
                    let spki_der = extract_csr_spki_der(&csr_der).expect("CSR SPKI DER");
                    assert_eq!(spki_der, leaf_spki.as_slice());
                    issued_cert_pem = expected_cert_pem.clone();
                    (
                        "200 OK",
                        "application/json",
                        String::new(),
                        serde_json::json!({
                            "status": "valid",
                            "authorizations": [format!("{base_srv}/authz/1")],
                            "finalize": format!("{base_srv}/order/1/finalize"),
                            "certificate": format!("{base_srv}/cert/1"),
                        })
                        .to_string(),
                    )
                }
                ("POST", "/cert/1") => (
                    "200 OK",
                    "application/pem-certificate-chain",
                    String::new(),
                    issued_cert_pem.clone(),
                ),
                _ => (
                    "404 Not Found",
                    "text/plain",
                    String::new(),
                    "not found".into(),
                ),
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nReplay-Nonce: {nonce}\r\nContent-Type: {content_type}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "opentun-acme-rt-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = AcmeConfig::dns01();
    cfg.enabled = true;
    cfg.accept_tos = true;
    cfg.domains = vec!["*.example.com".into()];
    cfg.directory_url = Some(format!("{base}/directory"));
    cfg.account_key_path = Some(dir.join("account.key"));
    cfg.cert_path = Some(dir.join("wild.crt"));
    cfg.key_path = Some(dir.join("wild.key"));
    cfg.propagation_timeout_secs = 2;
    cfg.poll_interval_secs = 1;

    let provider = Arc::new(MockDnsProvider::new());
    provider.set_propagated(true);
    let resolver = Arc::new(CertResolver::new());
    let p = AcmeProvisioner::new_with_dns_provider(cfg, resolver.clone(), provider.clone());

    assert!(p.cert_needs_renewal());
    p.issue_dns01_certificate_with_key(&leaf_key).await.unwrap();

    assert_eq!(provider.create_count(), 1);
    assert_eq!(provider.delete_count(), 1);
    assert!(provider.records().is_empty());
    assert!(dir.join("account.key").exists());
    assert!(dir.join("wild.crt").exists());
    assert!(dir.join("wild.key").exists());
    assert!(resolver
        .registered_hosts()
        .iter()
        .any(|h| h == "*.example.com"));
    assert!(!p.cert_needs_renewal());

    srv_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn account_key_loader_supports_sec1_and_refuses_to_overwrite_invalid() {
    let dir = std::env::temp_dir().join(format!(
        "opentun-acme-key-guard-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Valid P-256 SEC1 EC PRIVATE KEY (RFC 5915) should load cleanly without overwriting.
    // Build a synthetic SEC1 DER wrapping a valid P-256 scalar (0x01..=0x20) + version 1.
    let mut sec1_der = vec![
        0x30, 0x26, // SEQUENCE (38)
        0x02, 0x01, 0x01, // version = 1
        0x04, 0x20, // privateKey OCTET STRING (32)
    ];
    sec1_der.extend(1u8..=32u8);
    sec1_der.extend_from_slice(&[
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    // Adjust outer SEQUENCE length cleanly:
    let sec1_body_len = sec1_der.len() - 2;
    sec1_der[1] = sec1_body_len as u8;
    let sec1_pem = encode_pem_block("EC PRIVATE KEY", &sec1_der);
    let sec1_path = dir.join("sec1.key");
    std::fs::write(&sec1_path, &sec1_pem).unwrap();
    let sec1_loaded = load_or_create_acme_account_key(Some(&sec1_path)).unwrap();
    assert_eq!(std::fs::read_to_string(&sec1_path).unwrap(), sec1_pem);
    {
        use aws_lc_rs::signature::{KeyPair as _, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let msg = b"sec1-pkcs8-roundtrip";
        let sig = sec1_loaded.sign(&rng, msg).unwrap();
        assert_eq!(sig.as_ref().len(), 64);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, sec1_loaded.public_key().as_ref())
            .verify(msg, sig.as_ref())
            .unwrap();
    }

    // Unsupported PKCS#1 RSA key must fail without being overwritten.
    let rsa_path = dir.join("rsa.key");
    let rsa_pem = encode_pem_block("RSA PRIVATE KEY", &[0x30, 0x03, 0x02, 0x01, 0x00]);
    std::fs::write(&rsa_path, &rsa_pem).unwrap();
    assert!(load_or_create_acme_account_key(Some(&rsa_path)).is_err());
    assert_eq!(std::fs::read_to_string(&rsa_path).unwrap(), rsa_pem);

    // Corrupt/empty key file must also fail without being overwritten.
    let bad_path = dir.join("empty.key");
    std::fs::write(&bad_path, "not-a-pem").unwrap();
    assert!(load_or_create_acme_account_key(Some(&bad_path)).is_err());
    assert_eq!(std::fs::read_to_string(&bad_path).unwrap(), "not-a-pem");

    let _ = std::fs::remove_dir_all(&dir);
}

fn extract_csr_spki_der(csr_der: &[u8]) -> Option<&[u8]> {
    fn tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
        let tag = *data.first()?;
        let b1 = *data.get(1)?;
        let (len, hlen) = if b1 & 0x80 == 0 {
            (b1 as usize, 1usize)
        } else {
            let n = (b1 & 0x7f) as usize;
            let mut l = 0usize;
            for i in 0..n {
                l = (l << 8) | (*data.get(2 + i)? as usize);
            }
            (l, 1 + n)
        };
        let start = 1 + hlen;
        let end = start + len;
        Some((tag, data.get(start..end)?, end))
    }
    let (_, outer, _) = tlv(csr_der)?;
    let (_, info, _) = tlv(outer)?;
    let (_, _, p1) = tlv(info)?; // version
    let (_, _, p2) = tlv(&info[p1..])?; // subject
    let (_, _, p3) = tlv(&info[p1 + p2..])?; // subjectPKInfo
    info.get(p1 + p2..p1 + p2 + p3)
}

fn base64url_decode_test(input: &str) -> Vec<u8> {
    let mut val: u32 = 0;
    let mut valb: i32 = -8;
    let mut out = Vec::new();
    for b in input.bytes() {
        let d = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => continue,
        };
        val = (val << 6) | (d as u32);
        valb += 6;
        if valb >= 0 {
            out.push(((val >> valb) & 0xff) as u8);
            valb -= 8;
        }
    }
    out
}

#[tokio::test]
async fn dns_provider_aliases_hook_and_config_debug_coverage() {
    let err = DnsError("boom".into());
    assert_eq!(err.to_string(), "dns error: boom");

    let mock = MockDnsProvider::new();
    mock.set_propagated(true);
    mock.create_txt("ex.com", "_acme.ex.com", "v1")
        .await
        .unwrap();
    mock.create_record("ex.com", "_acme.ex.com", "v2")
        .await
        .unwrap();
    mock.upsert_txt("ex.com", "_acme.ex.com", "v3")
        .await
        .unwrap();
    mock.set_txt("ex.com", "_acme.ex.com", "v4").await.unwrap();
    mock.set_record("ex.com", "_acme.ex.com", "v5")
        .await
        .unwrap();
    assert_eq!(mock.create_count(), 5);
    assert!(mock
        .verify_txt("ex.com", "_acme.ex.com", "v1")
        .await
        .unwrap());
    assert!(mock
        .is_propagated("ex.com", "_acme.ex.com", "v1")
        .await
        .unwrap());

    mock.delete_txt("ex.com", "_acme.ex.com", "v1")
        .await
        .unwrap();
    mock.delete_record("ex.com", "_acme.ex.com", "v2")
        .await
        .unwrap();
    mock.remove_txt("ex.com", "_acme.ex.com", "v3")
        .await
        .unwrap();
    mock.remove_record("ex.com", "_acme.ex.com", "v4")
        .await
        .unwrap();
    mock.cleanup_txt("ex.com", "_acme.ex.com", "v5")
        .await
        .unwrap();
    assert_eq!(mock.delete_count(), 5);
    assert!(mock.records().is_empty());

    let arc_p: Arc<dyn DnsProvider> = Arc::new(MockDnsProvider::new());
    arc_p
        .create_txt_record("ex.com", "_acme.ex.com", "va")
        .await
        .unwrap();
    assert!(!arc_p
        .check_propagation("ex.com", "_acme.ex.com", "va")
        .await
        .unwrap());
    arc_p
        .delete_txt_record("ex.com", "_acme.ex.com", "va")
        .await
        .unwrap();

    let hook_ok = HookDnsProvider::new("true");
    hook_ok
        .create_txt_record("ex.com", "_acme.ex.com", "vh")
        .await
        .unwrap();
    hook_ok
        .delete_txt_record("ex.com", "_acme.ex.com", "vh")
        .await
        .unwrap();
    let hook_fail = HookDnsProvider::new("false");
    assert!(hook_fail
        .create_txt_record("ex.com", "_acme.ex.com", "vh")
        .await
        .is_err());

    let cf = CloudflareDnsProvider::new("tok")
        .with_zone_id("zone1")
        .with_ttl(60)
        .with_base_url("://missing-scheme");
    assert_eq!(cf.zone_id.as_deref(), Some("zone1"));
    assert_eq!(cf.ttl, 60);
    assert!(cf
        .create_txt_record("ex.com", "_acme.ex.com", "vc")
        .await
        .is_err());

    let cfg = AcmeConfig {
        cloudflare_api_token: Some("secret".into()),
        dns01_provider: Some(arc_p),
        ..Default::default()
    };
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[redacted]"));
    assert!(dbg.contains("[redacted-provider]"));
}

#[tokio::test]
async fn dns_provider_upsert_and_delete_record_mock_cloudflare_webhook_and_hook() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. MockDnsProvider upsert / update / delete
    let mock = MockDnsProvider::new();
    mock.upsert_dns_record("CNAME", "app.opentun.local", "edge.opentun.local", 120)
        .await
        .unwrap();
    assert_eq!(mock.upsert_count(), 1);
    assert_eq!(
        mock.dns_records(),
        vec![(
            "CNAME".to_string(),
            "app.opentun.local".to_string(),
            "edge.opentun.local".to_string(),
            120
        )]
    );
    mock.upsert_dns_record("CNAME", "app.opentun.local", "edge2.opentun.local", 60)
        .await
        .unwrap();
    assert_eq!(mock.upsert_count(), 2);
    assert_eq!(
        mock.dns_records(),
        vec![(
            "CNAME".to_string(),
            "app.opentun.local".to_string(),
            "edge2.opentun.local".to_string(),
            60
        )]
    );
    mock.delete_dns_record("CNAME", "app.opentun.local", Some("edge2.opentun.local"))
        .await
        .unwrap();
    assert_eq!(mock.delete_record_count(), 1);
    assert!(mock.dns_records().is_empty());

    // 2. CloudflareDnsProvider against mock HTTP server (create -> update -> delete)
    let cf_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = cf_listener.local_addr().unwrap();
    let cf_requests = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let cf_reqs_srv = cf_requests.clone();
    let cf_srv = tokio::spawn(async move {
        let mut created = false;
        for _ in 0..16 {
            let Ok((mut sock, _)) = cf_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            if !path.starts_with("/zones?") {
                cf_reqs_srv
                    .lock()
                    .unwrap()
                    .push((method.clone(), path.clone()));
            }

            let body = if method == "GET" && path.starts_with("/zones?") {
                serde_json::json!({"success": true, "result": []}).to_string()
            } else {
                match method.as_str() {
                    "GET" => {
                        if created {
                            serde_json::json!({
                                "success": true,
                                "result": [{
                                    "id": "rec-42",
                                    "type": "CNAME",
                                    "name": "app.opentun.local",
                                    "content": "edge.opentun.local",
                                    "comment": "managed-by:opentun-control"
                                }]
                            })
                            .to_string()
                        } else {
                            serde_json::json!({"success": true, "result": []}).to_string()
                        }
                    }
                    "POST" => {
                        created = true;
                        serde_json::json!({"success": true, "result": {"id": "rec-42"}}).to_string()
                    }
                    "PUT" => {
                        serde_json::json!({"success": true, "result": {"id": "rec-42"}}).to_string()
                    }
                    "DELETE" => {
                        created = false;
                        serde_json::json!({"success": true, "result": {"id": "rec-42"}}).to_string()
                    }
                    _ => serde_json::json!({"success": false}).to_string(),
                }
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let cf = CloudflareDnsProvider::new("cf-tok")
        .with_zone_id("zone-1")
        .with_base_url(format!("http://{cf_addr}"));
    cf.upsert_dns_record("CNAME", "app.opentun.local", "edge.opentun.local", 120)
        .await
        .unwrap();
    cf.upsert_dns_record("CNAME", "app.opentun.local", "edge2.opentun.local", 60)
        .await
        .unwrap();
    // Deleting with mismatched content must not delete the managed record.
    cf.delete_dns_record("CNAME", "app.opentun.local", Some("other.opentun.local"))
        .await
        .unwrap();
    cf.delete_dns_record("CNAME", "app.opentun.local", Some("edge.opentun.local"))
        .await
        .unwrap();
    cf_srv.abort();
    let methods: Vec<String> = cf_requests
        .lock()
        .unwrap()
        .iter()
        .map(|(m, _)| m.clone())
        .collect();
    assert_eq!(
        methods,
        vec!["GET", "POST", "GET", "PUT", "GET", "GET", "DELETE"]
    );

    // 3. WebhookDnsProvider upsert + delete
    let wh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    let wh_bodies = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let wh_bodies_srv = wh_bodies.clone();
    let wh_srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = wh_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            if let Some((_, body)) = req.split_once("\r\n\r\n") {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
                    wh_bodies_srv.lock().unwrap().push(val);
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    let wh = WebhookDnsProvider::new(format!("http://{wh_addr}/dns"));
    wh.upsert_dns_record("A", "api.opentun.local", "203.0.113.10", 300)
        .await
        .unwrap();
    wh.delete_dns_record("A", "api.opentun.local", Some("203.0.113.10"))
        .await
        .unwrap();
    wh_srv.abort();
    {
        let recorded = wh_bodies.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0]["action"], "upsert");
        assert_eq!(recorded[0]["type"], "A");
        assert_eq!(recorded[0]["name"], "api.opentun.local");
        assert_eq!(recorded[0]["value"], "203.0.113.10");
        assert_eq!(recorded[0]["ttl"], 300);
        assert_eq!(recorded[1]["action"], "delete");
        assert_eq!(recorded[1]["name"], "api.opentun.local");
    }

    // 4. HookDnsProvider env vars
    let hook = HookDnsProvider::new(
        r#"test "$OPENTUN_DNS_ACTION" = "upsert" && test "$OPENTUN_DNS_TYPE" = "CNAME" && test "$OPENTUN_DNS_NAME" = "web.opentun.local" && test "$OPENTUN_DNS_VALUE" = "edge.opentun.local" && test "$OPENTUN_DNS_TTL" = "120""#,
    );
    hook.upsert_dns_record("CNAME", "web.opentun.local", "edge.opentun.local", 120)
        .await
        .unwrap();
    let hook_del = HookDnsProvider::new(
        r#"test "$OPENTUN_DNS_ACTION" = "delete" && test "$OPENTUN_DNS_TYPE" = "CNAME" && test "$OPENTUN_DNS_NAME" = "web.opentun.local""#,
    );
    hook_del
        .delete_dns_record("CNAME", "web.opentun.local", None)
        .await
        .unwrap();
}

#[test]
fn acme_provisioner_in_memory_callback_and_renewal_check() {
    let resolver = Arc::new(CertResolver::new());
    let p = AcmeProvisioner::new(AcmeConfig::dns01(), resolver.clone());
    assert!(p.cert_needs_renewal());
    assert!(p.last_issued_cert_pem().is_none());

    let seen = Arc::new(std::sync::Mutex::new(
        Vec::<(String, String, Vec<String>)>::new(),
    ));
    let seen_cb = seen.clone();
    p.set_on_cert_issued(move |cert_pem, key_pem, domains| {
        seen_cb
            .lock()
            .unwrap()
            .push((cert_pem.to_string(), key_pem.to_string(), domains.to_vec()));
    });

    let cert = rcgen::generate_simple_self_signed(vec!["*.opentun.local".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    p.install_cert(&cert_pem, &key_pem, &["*.opentun.local".to_string()])
        .unwrap();

    assert_eq!(
        p.last_issued_cert_pem(),
        Some((
            cert_pem.clone(),
            key_pem.clone(),
            vec!["*.opentun.local".to_string()]
        ))
    );
    assert!(!p.cert_needs_renewal());
    let calls = seen.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, cert_pem);
    assert_eq!(calls[0].1, key_pem);
    assert_eq!(calls[0].2, vec!["*.opentun.local".to_string()]);

    // Even when disk cert_path/key_path are configured but absent, an in-memory
    // installed certificate satisfies cert_needs_renewal() without redundant renewal.
    let mut disk_cfg = AcmeConfig::dns01();
    disk_cfg.domains = vec!["*.opentun.local".to_string()];
    disk_cfg.cert_path = Some(std::env::temp_dir().join("opentun-missing-cert.pem"));
    disk_cfg.key_path = Some(std::env::temp_dir().join("opentun-missing-key.pem"));
    let p_disk = AcmeProvisioner::new(disk_cfg, Arc::new(CertResolver::new()));
    assert!(p_disk.cert_needs_renewal());
    p_disk
        .install_cert(&cert_pem, &key_pem, &["*.opentun.local".to_string()])
        .unwrap();
    assert!(!p_disk.cert_needs_renewal());

    // A valid in-memory certificate installed via install_cert must not be
    // shadowed by stale/invalid files remaining on disk.
    let stale_dir = std::env::temp_dir().join(format!(
        "opentun-acme-stale-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&stale_dir).unwrap();
    let stale_cert = stale_dir.join("stale.crt");
    let stale_key = stale_dir.join("stale.key");
    std::fs::write(&stale_cert, "not-a-valid-cert").unwrap();
    std::fs::write(&stale_key, "not-a-valid-key").unwrap();
    let mut stale_cfg = AcmeConfig::dns01();
    stale_cfg.domains = vec!["*.opentun.local".to_string()];
    stale_cfg.cert_path = Some(stale_cert);
    stale_cfg.key_path = Some(stale_key);
    let p_stale = AcmeProvisioner::new(stale_cfg, Arc::new(CertResolver::new()));
    assert!(p_stale.cert_needs_renewal());
    p_stale
        .install_cert(&cert_pem, &key_pem, &["*.opentun.local".to_string()])
        .unwrap();
    assert!(!p_stale.cert_needs_renewal());
    let _ = std::fs::remove_dir_all(&stale_dir);
}

#[tokio::test]
async fn cloudflare_ownership_guard_and_multi_zone_resolution() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let seen_srv = seen.clone();

    let srv = tokio::spawn(async move {
        for _ in 0..18 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            seen_srv
                .lock()
                .unwrap()
                .push((method.clone(), path.clone()));

            let body = if method == "GET" && path.starts_with("/zones?name=alpha.test") {
                serde_json::json!({ "success": true, "result": [{ "id": "zone-alpha" }] })
                    .to_string()
            } else if method == "GET" && path.starts_with("/zones?name=") {
                serde_json::json!({ "success": true, "result": [] }).to_string()
            } else if method == "GET" && path.contains("name=unmanaged.alpha.test") {
                serde_json::json!({
                    "success": true,
                    "result": [{
                        "id": "rec-ext",
                        "type": "CNAME",
                        "name": "unmanaged.alpha.test",
                        "content": "external.other.net"
                    }]
                })
                .to_string()
            } else if method == "GET" && path.contains("name=samecontent.alpha.test") {
                serde_json::json!({
                    "success": true,
                    "result": [{
                        "id": "rec-same",
                        "type": "CNAME",
                        "name": "samecontent.alpha.test",
                        "content": "edge.opentun.local"
                    }]
                })
                .to_string()
            } else if method == "GET" {
                serde_json::json!({ "success": true, "result": [] }).to_string()
            } else {
                serde_json::json!({ "success": true, "result": { "id": "rec-new" } }).to_string()
            };

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // 1. Static zone_map routes different domains to their respective zones.
    let mut zone_map = std::collections::HashMap::new();
    zone_map.insert("beta.test".to_string(), "zone-beta".to_string());
    let cf_mapped = CloudflareDnsProvider::new("tok")
        .with_zone_map(zone_map)
        .with_base_url(format!("http://{addr}"));
    cf_mapped
        .upsert_dns_record("CNAME", "app.beta.test", "edge.opentun.local", 120)
        .await
        .unwrap();

    // 2. Dynamic GET /zones lookup resolves zone-alpha even when a fallback zone_id is configured, and caches it.
    let cf_dynamic = CloudflareDnsProvider::new("tok")
        .with_zone_id("zone-default")
        .with_base_url(format!("http://{addr}"));
    cf_dynamic
        .upsert_dns_record("CNAME", "app.alpha.test", "edge.opentun.local", 120)
        .await
        .unwrap();
    // Unmatched zones still fall back to configured zone_id.
    cf_dynamic
        .upsert_dns_record("CNAME", "app.fallback.test", "edge.opentun.local", 120)
        .await
        .unwrap();

    // 3. Ownership guard refuses to overwrite unmanaged records (both different and identical content).
    let err = cf_dynamic
        .upsert_dns_record("CNAME", "unmanaged.alpha.test", "edge.opentun.local", 120)
        .await
        .unwrap_err();
    assert!(err.0.contains("not managed by opentun-control"));

    let err_same = cf_dynamic
        .upsert_dns_record("CNAME", "samecontent.alpha.test", "edge.opentun.local", 120)
        .await
        .unwrap_err();
    assert!(err_same.0.contains("not managed by opentun-control"));

    srv.abort();
    let reqs = seen.lock().unwrap();
    assert!(reqs
        .iter()
        .any(|(m, p)| m == "POST" && p == "/zones/zone-beta/dns_records"));
    assert!(reqs
        .iter()
        .any(|(m, p)| m == "POST" && p == "/zones/zone-alpha/dns_records"));
    assert!(reqs
        .iter()
        .any(|(m, p)| m == "POST" && p == "/zones/zone-default/dns_records"));
    assert!(!reqs.iter().any(|(m, _)| m == "PUT"));
    // /zones lookup for alpha.test happened only once (cached on the second call).
    assert_eq!(
        reqs.iter()
            .filter(|(m, p)| m == "GET" && p.starts_with("/zones?name=alpha.test"))
            .count(),
        1
    );
}
