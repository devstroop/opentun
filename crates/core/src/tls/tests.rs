use super::*;

#[cfg(test)]
mod mtls_tests {
    use super::*;
    #[test]
    fn resolver_reload_no_paths() {
        let r = ClientCertResolver::new();
        assert!(!r.has_certs());
        assert_eq!(r.reload().unwrap(), 0);
    }
}

#[cfg(test)]
mod install_crypto_tests {
    use super::*;

    #[test]
    fn install_crypto_runs() {
        install_crypto();
        // Calling again is a no-op and must not panic.
        install_crypto();
    }
}

#[cfg(test)]
mod cert_reload_tests {
    use super::*;

    #[test]
    fn reload_from_dir_loads_certs() {
        let dir = std::env::temp_dir().join("opentun-cert-reload-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cert = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        std::fs::write(dir.join("example.com.crt"), cert_pem).unwrap();
        std::fs::write(dir.join("example.com.key"), key_pem).unwrap();

        let resolver = SniCertResolver::new();
        let n = resolver.load_dir(&dir).unwrap();
        assert!(n >= 1);

        // hot-reload alias
        let n2 = resolver.reload().unwrap();
        assert!(n2 >= 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod comprehensive_tls_tests {
    use super::*;
    use rustls::pki_types::ServerName;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "opentun-tls-test-{name}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(feature = "dev-tls")]
    #[test]
    fn dev_configs_set_expected_alpn() {
        let c1 = dev_client_config();
        assert_eq!(c1.alpn_protocols, vec![b"opentun/1".to_vec()]);
        let c2 = dev_http2_client_config();
        assert_eq!(c2.alpn_protocols, vec![b"h2".to_vec()]);
        let s = dev_server_config();
        assert_eq!(
            s.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"opentun/1".to_vec()]
        );
    }

    #[test]
    fn resolver_server_configs_separate_eyeball_and_tunnel_alpn() {
        let resolver = Arc::new(SniCertResolver::new());
        let eyeball = server_config_with_resolver(resolver.clone(), None);
        assert_eq!(
            eyeball.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"opentun/1".to_vec()]
        );
        let tunnel = tunnel_server_config_with_resolver(resolver, Some("1.3"));
        assert_eq!(
            tunnel.alpn_protocols,
            vec![b"h2".to_vec(), b"opentun/1".to_vec()]
        );
    }

    #[test]
    fn supported_versions_parses_variants() {
        assert_eq!(supported_versions(Some("1.3")).len(), 1);
        assert_eq!(supported_versions(Some("TLS1.3")).len(), 1);
        assert_eq!(supported_versions(Some(" tls1.3 ")).len(), 1);
        assert_eq!(supported_versions(Some("1.2")).len(), 2);
        assert_eq!(supported_versions(Some("TLS1.2")).len(), 2);
        assert_eq!(supported_versions(None).len(), 2);
        assert_eq!(supported_versions(Some("unknown")).len(), 2);
    }

    #[test]
    fn client_configs_ca_pinned_and_aliases() {
        let dir = temp_dir("ca-pinned");
        let cert = rcgen::generate_simple_self_signed(vec!["svc.local".into()]).unwrap();
        let pem_path = dir.join("ca.pem");
        let der_path = dir.join("pinned.der");
        std::fs::write(&pem_path, cert.cert.pem()).unwrap();
        std::fs::write(&der_path, cert.cert.der().as_ref()).unwrap();

        assert!(client_config_with_ca(Some(&dir.join("missing.pem")), None).is_err());
        assert!(client_config_with_ca(Some(&pem_path), Some("1.3")).is_ok());
        assert!(prod_client_config(Some(&pem_path), None).is_ok());
        assert!(client_config(Some(&pem_path), None).is_ok());
        assert!(build_client_config(Some(&pem_path), None).is_ok());
        assert!(make_client_config(Some(&pem_path), None).is_ok());

        assert!(client_config_pinned(cert.cert.der().as_ref(), Some("1.3")).is_ok());
        assert!(client_config_with_ca_or_pinned(None, Some(&pem_path), None).is_ok());
        assert!(client_config_with_ca_or_pinned(None, Some(&der_path), None).is_ok());
        assert!(client_config_with_ca_or_pinned(Some(&pem_path), None, None).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sni_resolver_pem_aliases_and_client_hello_parsing() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "app.example.com".into(),
            "*.wild.example.com".into(),
        ])
        .unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        let resolver = Arc::new(SniCertResolver::new());
        assert_eq!(resolver.reload().unwrap(), 0);
        resolver
            .load_pem(&cert_pem, &key_pem, &["app.example.com".into()])
            .unwrap();
        resolver
            .insert_pem(&cert_pem, &key_pem, &["*.wild.example.com".into()])
            .unwrap();
        resolver
            .install_cert(&cert_pem, &key_pem, &["other.example.com".into()])
            .unwrap();
        resolver
            .provision_cert(&cert_pem, &key_pem, &["prov.example.com".into()])
            .unwrap();

        let srv_cfg = make_server_config(resolver.clone(), Some("1.3"));
        let cli_cfg = client_config_pinned(cert.cert.der().as_ref(), Some("1.3")).unwrap();

        let sni = ServerName::try_from("app.example.com".to_string()).unwrap();
        let mut client = rustls::ClientConnection::new(cli_cfg, sni).unwrap();
        let mut server = rustls::ServerConnection::new(srv_cfg).unwrap();

        let mut hello_bytes = Vec::new();
        client.write_tls(&mut hello_bytes).unwrap();

        assert_eq!(
            parse_sni_from_client_hello(&hello_bytes).as_deref(),
            Some("app.example.com")
        );
        assert_eq!(
            extract_sni(&hello_bytes).as_deref(),
            Some("app.example.com")
        );
        assert_eq!(
            sni_from_client_hello(&hello_bytes).as_deref(),
            Some("app.example.com")
        );
        assert_eq!(
            client_hello_sni(&hello_bytes).as_deref(),
            Some("app.example.com")
        );
        assert_eq!(parse_sni(&hello_bytes).as_deref(), Some("app.example.com"));
        assert_eq!(
            sni_from_bytes(&hello_bytes).as_deref(),
            Some("app.example.com")
        );
        assert_eq!(peek_sni(&hello_bytes).as_deref(), Some("app.example.com"));

        assert!(parse_sni_from_client_hello(&[]).is_none());
        assert!(parse_sni_from_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]).is_none());
        assert!(parse_sni_from_client_hello(&hello_bytes[..10]).is_none());

        let mut c_to_s = hello_bytes;
        let mut s_to_c = Vec::new();
        for _ in 0..8 {
            if !c_to_s.is_empty() {
                let mut cur = std::io::Cursor::new(&c_to_s);
                server.read_tls(&mut cur).unwrap();
                server.process_new_packets().unwrap();
                c_to_s.clear();
            }
            server.write_tls(&mut s_to_c).unwrap();
            if !s_to_c.is_empty() {
                let mut cur = std::io::Cursor::new(&s_to_c);
                client.read_tls(&mut cur).unwrap();
                client.process_new_packets().unwrap();
                s_to_c.clear();
            }
            client.write_tls(&mut c_to_s).unwrap();
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
    }

    #[test]
    fn mtls_client_resolver_rotation_and_pem_helpers() {
        let dir = temp_dir("mtls");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let cert_path = dir.join("client.crt");
        let key_path = dir.join("client.key");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        let resolver = Arc::new(ClientCertResolver::with_paths(
            cert_path.clone(),
            key_path.clone(),
        ));
        assert_eq!(resolver.cert_path().as_deref(), Some(cert_path.as_path()));
        assert_eq!(resolver.key_path().as_deref(), Some(key_path.as_path()));
        assert_eq!(reload_client_cert(&resolver).unwrap(), 1);
        assert!(resolver.has_certs());
        assert!(resolver.current().is_some());

        rotate_client_cert(&resolver, &cert_path, &key_path).unwrap();
        resolver.rotate_cert(&cert_path, &key_path).unwrap();
        resolver.load_cert(&cert_path, &key_path).unwrap();
        resolver.set_paths(cert_path.clone(), key_path.clone());

        assert!(client_config_with_cert_resolver(Some(&cert_path), resolver, Some("1.3")).is_ok());
        assert!(mtls_client_config(Some(&cert_path), &cert_path, &key_path, None).is_ok());
        assert!(client_config_mtls(Some(&cert_path), &cert_path, &key_path, None).is_ok());
        assert!(client_config_with_cert(Some(&cert_path), &cert_path, &key_path, None).is_ok());
        assert!(
            prod_client_config_with_mtls(Some(&cert_path), &cert_path, &key_path, None).is_ok()
        );
        assert!(
            build_client_config_with_mtls(Some(&cert_path), &cert_path, &key_path, None).is_ok()
        );
        assert!(
            make_client_config_with_mtls(Some(&cert_path), &cert_path, &key_path, None).is_ok()
        );

        assert!(prod_server_config(&cert_path, &key_path, Some("1.3")).is_ok());
        assert!(server_config(&cert_path, &key_path, None).is_ok());

        assert!(mtls_client_config_from_pem(&cert_pem, &cert_pem, &key_pem).is_ok());
        assert!(mtls_server_config_from_pem(&cert_pem, &cert_pem, &key_pem).is_ok());
        assert!(control_sync_client_config(&cert_pem, &cert_pem, &key_pem).is_ok());
        assert!(control_sync_server_config(&cert_pem, &cert_pem, &key_pem).is_ok());
        assert!(mtls_client_config_from_pem_str(&cert_pem, &cert_pem, &key_pem).is_ok());
        assert!(mtls_server_config_from_pem_str(&cert_pem, &cert_pem, &key_pem).is_ok());
        assert!(control_sync_mtls_client_config(&cert_pem, &cert_pem, &key_pem).is_ok());
        assert!(control_sync_mtls_server_config(&cert_pem, &cert_pem, &key_pem).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn der_length_rejects_overflow_and_pem_chain_only_reads_leaf_sans() {
        assert!(x509::read_der_tlv(&[0x30, 0x80]).is_none());
        assert!(x509::read_der_tlv(&[0x30, 0xff, 1, 2, 3, 4, 5]).is_none());
        assert!(
            x509::read_der_tlv(&[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
                .is_none()
        );

        let leaf = rcgen::generate_simple_self_signed(vec!["leaf.example.com".into()]).unwrap();
        let inter = rcgen::generate_simple_self_signed(vec!["inter.example.com".into()]).unwrap();
        let chain_pem = format!("{}\n{}", leaf.cert.pem(), inter.cert.pem());
        let key_pem = leaf.key_pair.serialize_pem();

        let dir = std::env::temp_dir().join(format!(
            "opentun-tls-leaf-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let chain_path = dir.join("fullchain.pem");
        std::fs::write(&chain_path, &chain_pem).unwrap();

        let names = extract_cert_dns_names_from_path(&chain_path);
        assert!(names.iter().any(|n| n == "leaf.example.com"));
        assert!(!names.iter().any(|n| n == "inter.example.com"));

        let resolver = SniCertResolver::new();
        resolver.load_cert_pem(&chain_pem, &key_pem, &[]).unwrap();
        let hosts = resolver.registered_hosts();
        assert!(hosts.iter().any(|h| h == "leaf.example.com"));
        assert!(!hosts.iter().any(|h| h == "inter.example.com"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_dir_supports_pem_key_candidate_and_single_label_wildcards() {
        let dir = temp_dir("pem-key-candidate");
        let def_kp = rcgen::KeyPair::generate().unwrap();
        let def_cert = rcgen::CertificateParams::new(vec!["default.test".to_string()])
            .unwrap()
            .self_signed(&def_kp)
            .unwrap();
        std::fs::write(dir.join("00-default.pem"), def_cert.pem()).unwrap();
        std::fs::write(dir.join("00-default.key"), def_kp.serialize_pem()).unwrap();

        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["*.wild.test".to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        std::fs::write(dir.join("wild.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("wild.pem.key"), kp.serialize_pem()).unwrap();

        let resolver = SniCertResolver::new();
        assert_eq!(resolver.load_dir(&dir).unwrap(), 2);
        let def_resolved = resolver.resolve_for_host("default.test").unwrap();
        let api_resolved = resolver.resolve_for_host("api.wild.test").unwrap();
        assert!(!Arc::ptr_eq(&def_resolved, &api_resolved));
        assert!(Arc::ptr_eq(
            &resolver.resolve_for_host("a.b.wild.test").unwrap(),
            &def_resolved
        ));
        assert!(Arc::ptr_eq(
            &resolver.resolve_for_host(".wild.test").unwrap(),
            &def_resolved
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod wildcard_and_san_edge_tests {
    use super::*;

    #[test]
    fn cert_resolver_wildcard_and_san_edge_cases() {
        install_crypto();
        static NEXT_TLS_TEST_DIR: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "opentun-tls-wildcard-{}-{}-{}",
            std::process::id(),
            NEXT_TLS_TEST_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("wild.crt");
        let key_path = dir.join("wild.key");
        let mut params = rcgen::CertificateParams::new(vec![
            "*.example.com".to_string(),
            "exact.example.com".to_string(),
        ])
        .unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, kp.serialize_pem()).unwrap();

        let resolver = CertResolver::new();
        resolver.load_cert(&cert_path, &key_path, &[]).unwrap();
        let hosts = resolver.registered_hosts();
        assert!(hosts.iter().any(|h| h == "*.example.com"));
        assert!(hosts.iter().any(|h| h == "exact.example.com"));

        // SAN extraction edge cases: DER path, PEM path, missing path, malformed DER.
        let der_path = dir.join("wild.der");
        std::fs::write(&der_path, cert.der().as_ref()).unwrap();
        let sans_der = extract_cert_dns_names_from_path(&der_path);
        assert!(sans_der.iter().any(|s| s == "*.example.com"));
        assert_eq!(extract_sans(cert.der().as_ref()), sans_der);
        assert_eq!(san_dns_names(cert.der().as_ref()), sans_der);
        assert_eq!(cert_dns_names(cert.der().as_ref()), sans_der);
        assert_eq!(extract_san_names(cert.der().as_ref()), sans_der);
        assert_eq!(cert_san_dns_names(&der_path), sans_der);
        assert_eq!(extract_dns_names(&der_path), sans_der);
        assert!(extract_cert_dns_names_from_path(&dir.join("missing.pem")).is_empty());
        assert!(extract_cert_dns_names(b"").is_empty());
        assert!(extract_cert_dns_names(b"\x04\x01\x00").is_empty());
        assert!(extract_cert_dns_names(b"\x30\x03\x04\x01\x00").is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
