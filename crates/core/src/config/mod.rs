pub mod acme;
pub mod client;
pub mod edge;
pub mod origin;
pub mod watcher;

pub use acme::*;
pub use client::*;
pub use edge::*;
pub use origin::*;
pub use watcher::*;

/// Flatten target ACL allowlist aliases, normalizing IPv6 entries and preserving
/// fail-closed empty allowlists when explicitly provided.
pub(crate) fn effective_allowed_targets_from_fields(
    fields: &[&Option<Vec<String>>; 7],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut specified = false;
    for vec in fields.iter().copied().flatten() {
        specified = true;
        for t in vec {
            let normalized = crate::normalize_ipv6_target(t);
            if !out.contains(&normalized) {
                out.push(normalized);
            }
        }
    }
    // Unspecified ACL (all fields absent) preserves backwards-compatible
    // allow-all. An explicitly empty allowlist (Some([])) stays empty and
    // denies all targets under fail-closed semantics.
    if !specified {
        out.push("*".to_string());
    }
    out
}

#[cfg(test)]
mod tests_target_acl {
    use super::*;
    use std::sync::Arc;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn has_explicit_allowed_targets_default_false() {
        let cfg = OriginConfig::default();
        assert!(!cfg.has_explicit_allowed_targets());
    }

    #[test]
    fn effective_allowed_targets_with_env_fallback() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("OPENTUN_ALLOWED_TARGETS", "10.0.0.1:80");
        let cfg = OriginConfig::default();
        let out = cfg.effective_allowed_targets_with_env();
        assert!(out.contains(&"10.0.0.1:80".to_string()));
        std::env::remove_var("OPENTUN_ALLOWED_TARGETS");
    }

    #[test]
    fn client_config_normalizes() {
        let cfg = ClientConfig {
            allowed_targets: Some(vec!["::1:80".to_string()]),
            ..Default::default()
        };
        let out = cfg.effective_allowed_targets();
        assert!(out.contains(&"[::1]:80".to_string()));
    }

    #[test]
    fn origin_config_normalizes() {
        let cfg = OriginConfig {
            allowed_targets: Some(vec!["::1:80".to_string()]),
            ..Default::default()
        };
        let out = cfg.effective_allowed_targets();
        assert!(out.contains(&"[::1]:80".to_string()));
    }

    #[test]
    fn stream_limits_and_tls_routing_mode() {
        let mut origin = OriginConfig::default();
        assert_eq!(origin.stream_limit(), 4096);
        origin.max_streams_per_tunnel = Some(1024);
        assert_eq!(origin.resolved_stream_limit(), 1024);
        origin.max_streams_per_connection = Some(512);
        assert_eq!(origin.effective_stream_limit(), 512);
        assert_eq!(origin.max_streams(), 512);
        assert_eq!(origin.max_streams_limit(), 512);

        let mut edge = EdgeConfig::default();
        assert_eq!(edge.stream_limit(), 4096);
        edge.max_streams_per_tunnel = Some(2048);
        assert_eq!(edge.resolved_stream_limit(), 2048);
        edge.max_streams_per_connection = Some(256);
        assert_eq!(edge.effective_stream_limit(), 256);
        assert_eq!(edge.max_streams(), 256);
        assert_eq!(edge.max_streams_limit(), 256);

        assert!(TlsRoutingMode::default().is_terminate());
        assert!(!TlsRoutingMode::default().is_passthrough());
        assert!(TlsRoutingMode::Passthrough.is_passthrough());
        assert!(!TlsRoutingMode::Passthrough.is_terminate());
    }

    #[test]
    fn target_acl_allow_all_fail_closed_and_dedup() {
        let default_client = ClientConfig::default();
        assert_eq!(default_client.effective_allowed_targets(), vec!["*"]);
        assert!(default_client.target_allowed("10.0.0.1:80"));

        let fail_closed_edge = EdgeConfig {
            allowed_targets: Some(vec![]),
            ..Default::default()
        };
        assert!(fail_closed_edge.effective_allowed_targets().is_empty());
        assert!(!fail_closed_edge.target_allowed("10.0.0.1:80"));

        let dedup_origin = OriginConfig {
            allowed_targets: Some(vec!["10.0.0.1:80".into()]),
            target_allowlist: Some(vec!["10.0.0.1:80".into(), "10.0.0.2:443".into()]),
            ..Default::default()
        };
        assert!(dedup_origin.has_explicit_allowed_targets());
        assert_eq!(
            dedup_origin.effective_allowed_targets(),
            vec!["10.0.0.1:80", "10.0.0.2:443"]
        );
        assert!(dedup_origin.target_allowed("10.0.0.2:443"));
        assert!(!dedup_origin.target_allowed("10.0.0.3:80"));
    }

    #[test]
    fn toml_load_shared_config_and_try_reload_preserves_remote_state() {
        let dir = std::env::temp_dir().join(format!(
            "opentun-config-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("origin.toml");
        std::fs::write(
            &path,
            "edge_url = \"https://edge.local\"\ntunnel_id = \"t1\"\nmax_streams = 128\n",
        )
        .unwrap();

        let shared: SharedConfig<OriginConfig> = load_shared_config(&path).unwrap();
        assert_eq!(shared.load().edge_url, "https://edge.local");
        assert_eq!(shared.load().stream_limit(), 128);

        // Simulate remote config application before file reload.
        let mut current = (*shared.load_full()).clone();
        current.applied_version = 7;
        current.remotely_managed = true;
        shared.store(Arc::new(current));

        std::fs::write(
            &path,
            "edge_url = \"https://edge2.local\"\ntunnel_id = \"t1\"\n",
        )
        .unwrap();
        let watcher = ConfigWatcher::new(
            path.clone(),
            shared.clone(),
            tokio_util::sync::CancellationToken::new(),
        );
        watcher.reload().unwrap();
        assert_eq!(shared.load().edge_url, "https://edge2.local");
        assert_eq!(shared.load().applied_version, 7);
        assert!(shared.load().remotely_managed);

        // Invalid TOML leaves previous config intact.
        std::fs::write(&path, "edge_url = [unclosed").unwrap();
        assert!(reload_config(&shared, &path).is_err());
        assert_eq!(shared.load().edge_url, "https://edge2.local");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod public_port_and_dns01_config_tests {
    use super::*;

    #[test]
    fn edge_config_public_port_helpers_and_dns01_debug() {
        let dns_cfg = Dns01Config {
            cloudflare_api_token: Some("secret-token".into()),
            zone: Some("example.com".into()),
            ..Default::default()
        };
        let dbg = format!("{dns_cfg:?}");
        assert!(dbg.contains("[redacted]"));
        assert!(!dbg.contains("secret-token"));

        let empty_edge = EdgeConfig::default();
        assert_eq!(empty_edge.public_port_range_bounds(), None);
        assert_eq!(empty_edge.public_port_range(), None);
        assert_eq!(empty_edge.public_port_pool(), None);
        assert!(!empty_edge.public_ports_enabled());
        assert!(empty_edge.validate_public_port_range().is_ok());

        let toml_cfg: EdgeConfig = toml::from_str(
            r#"
            public-port-range = "22000-22099"
            max-public-ports = 50
            max-public-ports-per-tenant = 5
            default-public-port-quota = 3
            "#,
        )
        .unwrap();
        assert_eq!(toml_cfg.public_port_range_bounds(), Some((22000, 22099)));
        assert_eq!(toml_cfg.public_port_range(), Some((22000, 22099)));
        assert_eq!(toml_cfg.public_port_pool(), Some((22000, 22099)));
        assert!(toml_cfg.public_ports_enabled());
        assert!(toml_cfg.validate_public_port_range().is_ok());
        assert_eq!(toml_cfg.max_public_ports, Some(50));
        assert_eq!(toml_cfg.max_public_ports_per_tenant, Some(5));
        assert_eq!(toml_cfg.default_public_port_quota, Some(3));

        let bad_edge = EdgeConfig {
            public_port_range: Some("0-10".into()),
            ..Default::default()
        };
        assert!(bad_edge.validate_public_port_range().is_err());
    }
}
