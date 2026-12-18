#[cfg(test)]
mod conn_registry_tests {
    use super::super::*;

    #[test]
    fn least_loaded_picks_min_inflight() {
        let r = EdgeRegistry::new();
        let c1 = r.register(ActiveConn::new([1u8; 16], 0));
        let c2 = r.register(ActiveConn::new([2u8; 16], 1));
        c1.increment_in_flight();
        c1.increment_in_flight();
        c2.increment_in_flight();
        let picked = r.least_loaded().unwrap();
        assert_eq!(picked.conn_uuid, [2u8; 16]);
    }

    #[test]
    fn draining_excluded_and_removed_when_drained() {
        let r = EdgeRegistry::new();
        let c = r.register(ActiveConn::new([3u8; 16], 2));
        c.increment_in_flight();
        r.unregister_connection(c.conn_uuid, "bye");
        assert!(c.is_draining());
        // still in registry while in-flight
        assert_eq!(r.len(), 1);
        assert!(r.least_loaded().is_none()); // draining excluded
        r.decrement_in_flight(c.conn_uuid);
        // removed when drained
        assert_eq!(r.len(), 0);
    }

    #[test]
    fn status_aliases() {
        let c = ActiveConn::new([4u8; 16], 3);
        assert_eq!(c.status_value(), ConnStatus::Active);
        c.mark_draining();
        assert!(c.is_draining());
    }

    #[test]
    fn get_and_listing_methods_cover_lock_recovery() {
        let r = EdgeRegistry::new();
        let c = r.register(ActiveConn::new([5u8; 16], 4));
        assert!(r.get(c.conn_uuid).is_some());
        assert_eq!(r.active_connections().len(), 1);
        assert!(r.draining_connections().is_empty());
    }
}

#[cfg(test)]
mod hostname_ownership_tests {
    use super::super::EdgeState;

    #[test]
    fn empty_allowlist_maps_no_host() {
        let state = EdgeState::new();
        assert!(state.hostname_to_tunnel.is_empty());
        assert!(state.hostname_to_tunnel.get("example.com").is_none());
    }

    #[test]
    fn ownership_lookup_is_case_insensitive_pattern() {
        let state = EdgeState::new();
        state
            .hostname_to_tunnel
            .insert("Example.com".into(), [1u8; 16]);
        // direct key lookup remains case-sensitive in DashMap; eyeball uses eq_ignore_ascii_case.
        let found = state
            .hostname_to_tunnel
            .iter()
            .find(|e| e.key().eq_ignore_ascii_case("example.com"))
            .map(|e| *e.value());
        assert_eq!(found, Some([1u8; 16]));
    }
}

#[cfg(test)]
mod edge_state_and_registry_tests {
    use super::super::state_ops::parse_local_service_host_port;
    use super::super::*;
    use opentun_control::admin::UnifiedEdgeRegistry;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn tunnel_key_conversions_and_registry_lifecycle() {
        let uuid = [0xab; 16];
        let tk_bytes = TunnelKey::from(&uuid);
        assert_eq!(tk_bytes.to_bytes(), Some(uuid));
        let hex = tk_bytes.to_hex();
        assert_eq!(hex.len(), 32);
        assert_eq!(TunnelKey::from(hex.as_str()).to_bytes(), Some(uuid));
        assert_eq!(TunnelKey::from(hex.clone()).to_bytes(), Some(uuid));
        assert!(TunnelKey::from("short").to_bytes().is_none());

        let reg = EdgeRegistry::new();
        assert!(reg.is_empty());
        let conn = ActiveConn::new_with_tenant(uuid, 0, "t1").with_capabilities(0b101);
        assert_eq!(conn.capabilities(), 0b101);
        reg.register_connection(conn);
        assert_eq!(reg.connections_for_tenant("t1").len(), 1);
        assert_eq!(reg.tenant_connection_count("t1"), 1);
        assert_eq!(reg.tenants(), vec!["t1"]);
        assert_eq!(reg.list_tenants(), vec!["t1"]);
        assert!(reg.find(uuid).is_some());
        assert_eq!(reg.list().len(), 1);
        assert_eq!(reg.connections_vec().len(), 1);

        reg.track_stream(uuid);
        assert_eq!(reg.in_flight_streams_total(), 1);
        assert_eq!(reg.total_in_flight(), 1);
        assert!(!reg.drain(Duration::from_millis(100)).await);
        reg.release_stream(uuid);
        assert!(reg.drain(Duration::from_millis(100)).await);

        assert!(reg.drain_tunnel(uuid));
        assert!(reg.is_tunnel_draining(uuid));
        assert_eq!(reg.draining(), vec![hex.clone()]);
        assert!(reg.is_draining());
        assert!(reg.undrain_tunnel(uuid));
        assert!(!reg.is_draining());

        assert!(!reg.set_cordoned(true));
        assert!(reg.is_cordoned());
        assert!(reg.is_draining());

        // UnifiedEdgeRegistry trait methods
        assert!(UnifiedEdgeRegistry::contains_tunnel(&reg, &hex));
        assert!(UnifiedEdgeRegistry::lookup_connection(&reg, uuid).is_some());
        assert_eq!(UnifiedEdgeRegistry::len(&reg), 1);
        assert!(UnifiedEdgeRegistry::drain_tunnel(&reg, &hex));
        assert!(UnifiedEdgeRegistry::undrain_tunnel(&reg, &hex));

        reg.remove_when_drained(uuid);
        assert!(reg.is_empty());
        assert!(!reg.drain_tunnel(uuid));
    }

    #[test]
    fn edge_state_from_config_tenants_hostnames_and_mesh() {
        let cfg = opentun_core::config::EdgeConfig {
            max_connections_per_tenant: Some(2),
            default_tenant_max_connections: Some(1),
            tenant_limits: Some([("vip".to_string(), 1)].into_iter().collect()),
            tls_routing_mode: opentun_core::config::TlsRoutingMode::Passthrough,
            sni_passthrough_hosts: vec!["sni.example.com".into()],
            allowed_targets: Some(vec!["127.0.0.1:8080".into()]),
            peers: vec![
                ["https", "://10.0.0.2:443/"].concat(),
                ["http", "://10.0.0.3:443"].concat(),
            ],
            pop_id: Some("pop-1".into()),
            region: Some("us-east".into()),
            anycast_address: Some("198.51.100.1".into()),
            ..Default::default()
        };

        let state = EdgeState::from_config(&cfg);
        assert!(state.tls_routing_mode.is_passthrough());
        assert!(state.sni_passthrough_hosts.contains_key("sni.example.com"));
        assert!(state.target_allowed("127.0.0.1:8080"));
        assert!(!state.target_allowed("10.0.0.1:80"));
        assert_eq!(state.peers_vec().len(), 2);
        assert!(state.select_pop().is_some());
        assert!(state.route_cross_pop("k").is_some());
        assert_eq!(EdgeState::new().pop_location(), "local");
        assert_eq!(state.pop_location(), "pop-1");
        state.propagate_health("10.0.0.2:443", false);
        assert_eq!(state.healthy_peers().len(), 1);
        assert!(state.remove_peer("10.0.0.2:443"));

        // Per-tenant connection caps and idempotent move
        let t1 = [1u8; 16];
        let t2 = [2u8; 16];
        assert!(state.register_connection_tenant(t1, "vip"));
        assert!(!state.register_connection_tenant(t2, "vip")); // vip cap = 1
        assert!(state.register_connection_tenant(t1, "vip")); // idempotent
        assert!(state.register_connection_tenant(t1, "other")); // move to other
        assert_eq!(state.connection_count_for_tenant("vip"), 0);
        assert_eq!(state.tenant_for_connection(t1).as_deref(), Some("other"));
        state.unregister_connection_tenant(t1);
        assert!(state.tenant_for_connection(t1).is_none());

        // Hostname ownership & release
        assert!(state.claim_hostname("acme", "app.example.com", t1));
        assert!(!state.claim_hostname("beta", "app.example.com", t2));
        assert!(state.owns_hostname("acme", "app.example.com"));
        assert_eq!(
            state.tunnel_for_tenant_hostname("acme", "app.example.com"),
            Some(t1)
        );
        assert_eq!(state.hostname_owner_by_tunnel(t1).as_deref(), Some("acme"));
        state.unclaim_hostnames(t1);
        assert!(!state.owns_hostname("acme", "app.example.com"));

        // Draining via registry connection + cordon
        state.registry.register(ActiveConn::new(t1, 0));
        assert!(state.drain_tunnel(t1));
        assert!(state.is_tunnel_draining_bytes(t1));
        assert!(state.is_draining());
        assert!(state.undrain_tunnel(t1));
        assert!(!state.is_draining());
        assert!(!state.set_cordoned(true));
        assert!(state.is_draining());

        // ControlState sharing
        let ctrl = state.to_control_state();
        assert!(Arc::ptr_eq(
            &ctrl.hostname_to_tunnel,
            &state.hostname_to_tunnel
        ));

        // Signed snapshot application
        let key = b"test-signing-key";
        let src_registry = opentun_control::admin::Registry::new();
        src_registry.register_provisioned_tunnel(
            t1,
            "edge-sync-tun".into(),
            "acme".into(),
            "ot_orig_synced_secret",
        );
        let data = serde_json::to_vec(&src_registry.provisioned_tunnels()).expect("json");
        let mut snap = opentun_proto::EdgeSnapshot {
            version: 1,
            compiled_policy: opentun_proto::CompiledPolicy {
                data,
                ..Default::default()
            },
            ..Default::default()
        };
        snap.signature = opentun_core::sign_snapshot(&snap, key).expect("sign");
        assert!(state.apply_snapshot(snap, key).is_ok());
        assert_eq!(state.control_snapshot_load().version, 1);
        assert!(state.admin_registry.verify_provisioned_token(
            t1,
            "acme",
            b"ot_orig_synced_secret"
        ));
        assert!(!state
            .admin_registry
            .verify_provisioned_token(t1, "", b"ot_orig_synced_secret"));
        assert!(!state
            .admin_registry
            .verify_provisioned_token(t1, "acme", b"wrong-secret"));

        // Fallback via `policy.data` and warning-tolerant handling of invalid JSON.
        let mut policy_snap = opentun_proto::EdgeSnapshot {
            version: 2,
            policy: opentun_proto::CompiledPolicy {
                data: serde_json::to_vec(&vec![opentun_control::admin::ProvisionedTunnel {
                    tunnel_id: opentun_control::admin::hex_encode(&t1),
                    name: "policy-tun".into(),
                    tenant: "beta".into(),
                    token_sha256: opentun_control::admin::hex_encode(
                        &opentun_core::auth::hash_secret(b"ot_orig_policy"),
                    ),
                    created_at_epoch_secs: 1,
                }])
                .unwrap(),
                ..Default::default()
            },
            ..Default::default()
        };
        policy_snap.signature = opentun_core::sign_snapshot(&policy_snap, key).expect("sign");
        assert!(state.apply_snapshot(policy_snap, key).is_ok());
        assert!(state
            .admin_registry
            .verify_provisioned_token(t1, "beta", b"ot_orig_policy"));

        let mut bad_snap = opentun_proto::EdgeSnapshot {
            version: 3,
            compiled_policy: opentun_proto::CompiledPolicy {
                data: b"{invalid-json".to_vec(),
                ..Default::default()
            },
            ..Default::default()
        };
        bad_snap.signature = opentun_core::sign_snapshot(&bad_snap, key).expect("sign");
        assert!(state.apply_snapshot(bad_snap, key).is_ok());
        assert!(state
            .admin_registry
            .verify_provisioned_token(t1, "beta", b"ot_orig_policy"));
    }

    #[test]
    fn apply_local_configuration_routes_and_snapshot_sync_preserve_ownership() {
        let state = EdgeState::new();
        let origin_tid = [0x11u8; 16];
        let sync_tid = [0x22u8; 16];

        let slc = opentun_proto::SendLocalConfiguration {
            config_hash: 42,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [
                    { "hostname": "origin.example.com", "path": "*", "service_url": "http://127.0.0.1:5500" },
                    { "hostname": "*", "path": "*", "service_url": "http://127.0.0.1:5500" }
                ]
            }))
            .unwrap(),
        };
        state.apply_local_configuration_routes(origin_tid, "acme", &slc);
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("origin.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );
        assert!(state.hostname_to_tunnel.get("*").is_none());

        let key = b"snapshot-route-test-key";
        let mut snap1 = opentun_proto::EdgeSnapshot {
            version: 10,
            routes: vec![opentun_proto::RouteMapping {
                hostname: "sync-a.example.com".into(),
                tunnel_id: sync_tid,
                ..Default::default()
            }],
            ..Default::default()
        };
        snap1.signature = opentun_core::sign_snapshot(&snap1, key).unwrap();
        assert!(state.apply_snapshot(snap1, key).is_ok());
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("sync-a.example.com")
                .map(|r| *r.value()),
            Some(sync_tid)
        );
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("origin.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );

        // Next snapshot drops sync-a and introduces sync-b; origin-claimed route stays intact.
        let mut snap2 = opentun_proto::EdgeSnapshot {
            version: 11,
            routes: vec![opentun_proto::RouteMapping {
                hostname: "sync-b.example.com".into(),
                tunnel_id: sync_tid,
                ..Default::default()
            }],
            ..Default::default()
        };
        snap2.signature = opentun_core::sign_snapshot(&snap2, key).unwrap();
        assert!(state.apply_snapshot(snap2, key).is_ok());
        assert!(state.hostname_to_tunnel.get("sync-a.example.com").is_none());
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("sync-b.example.com")
                .map(|r| *r.value()),
            Some(sync_tid)
        );
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("origin.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );

        // Another tenant cannot hijack an already-claimed hostname via SendLocalConfiguration.
        let other_tid = [0x33u8; 16];
        let service_url = ["http", "://127.0.0.1:5501"].concat();
        let hijack_slc = opentun_proto::SendLocalConfiguration {
            config_hash: 43,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [
                    { "hostname": "origin.example.com", "path": "*", "service_url": service_url }
                ]
            }))
            .unwrap(),
        };
        state.apply_local_configuration_routes(other_tid, "beta", &hijack_slc);
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("origin.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );

        // If an origin/admin route replaces a snapshot-synced host, omitting it in a later snapshot must not delete the newer route.
        state
            .hostname_to_tunnel
            .insert("sync-b.example.com".into(), origin_tid);
        let mut snap3 = opentun_proto::EdgeSnapshot {
            version: 12,
            routes: vec![],
            ..Default::default()
        };
        snap3.signature = opentun_core::sign_snapshot(&snap3, key).unwrap();
        assert!(state.apply_snapshot(snap3, key).is_ok());
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("sync-b.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );
    }

    #[test]
    fn public_port_refcount_guards_against_untracked_and_ha_releases() {
        let cfg = opentun_core::config::EdgeConfig {
            public_port_range: Some("22200-22210".to_string()),
            ..Default::default()
        };
        let state = EdgeState::from_config(&cfg);
        let tid = [0x77u8; 16];

        let port = state.allocate_public_port(tid, "acme").unwrap();
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(port));

        // Calling release_public_port_if_unreferenced without any tracked connection
        // must be a safe no-op and keep the allocated port intact.
        assert!(!state.release_public_port_if_unreferenced(tid));
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(port));

        // Two HA connections share the same tunnel_id.
        assert_eq!(state.increment_tunnel_active_conns(tid), 1);
        assert_eq!(state.increment_tunnel_active_conns(tid), 2);

        // First disconnect drops count to 1; port stays allocated.
        assert!(!state.release_public_port_if_unreferenced(tid));
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(port));

        // Final disconnect drops count to 0 and releases the port.
        assert!(state.release_public_port_if_unreferenced(tid));
        assert_eq!(state.public_port_for_tunnel_id(tid), None);

        // Duplicate cleanup after 0 must remain a no-op.
        assert!(!state.release_public_port_if_unreferenced(tid));

        // Connection-keyed registration & release must be idempotent per connection key.
        let p2 = state.allocate_public_port(tid, "acme").unwrap();
        assert_eq!(state.register_tunnel_conn(tid, 1001), 1);
        // Re-registering the same connection key must not inflate the count.
        assert_eq!(state.register_tunnel_conn(tid, 1001), 1);
        assert_eq!(state.register_tunnel_conn(tid, 1002), 2);
        // Unknown connection key must be a safe no-op.
        assert!(!state.release_tunnel_conn_if_unreferenced(tid, 9999));
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(p2));
        // Claiming a hostname via SendLocalConfiguration while >1 connections are active
        // must keep the shared dynamic port intact for the active sibling.
        let slc_host = opentun_proto::SendLocalConfiguration {
            config_hash: 1,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [{ "hostname": "ha-host.example.com", "service": "http://127.0.0.1:8080" }]
            }))
            .unwrap(),
        };
        state.apply_local_configuration_routes(tid, "acme", &slc_host);
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(p2));
        // Duplicate release of conn 1001 leaves conn 1002 untouched.
        assert!(!state.release_tunnel_conn_if_unreferenced(tid, 1001));
        assert!(!state.release_tunnel_conn_if_unreferenced(tid, 1001));
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(p2));
        // Final release of conn 1002 releases the dynamic port.
        assert!(state.release_tunnel_conn_if_unreferenced(tid, 1002));
        assert_eq!(state.public_port_for_tunnel_id(tid), None);
    }

    #[test]
    fn public_port_quotas_release_aliases_and_cooldown_coverage() {
        let mut cfg = opentun_core::config::EdgeConfig {
            public_port_range: Some("22200-22210".into()),
            max_public_ports: Some(10),
            max_public_ports_per_tenant: Some(4),
            default_public_port_quota: Some(3),
            ..Default::default()
        };
        let mut qmap = std::collections::HashMap::new();
        qmap.insert(
            "t1".to_string(),
            opentun_core::config::TenantQuota {
                max_public_ports: Some(2),
                ..Default::default()
            },
        );
        cfg.tenant_quotas = Some(qmap);
        cfg.tenants = Some(vec![
            opentun_core::config::TenantConfig {
                tenant_id: String::new(),
                ..Default::default()
            },
            opentun_core::config::TenantConfig {
                tenant_id: "t2".into(),
                quota: Some(opentun_core::config::TenantQuota {
                    max_public_ports: Some(1),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ]);

        let state = EdgeState::from_config(&cfg);
        assert_eq!(state.public_port_range, Some((22200, 22210)));
        assert_eq!(
            state.public_port_tenant_limits.get("t1").map(|v| *v),
            Some(2)
        );
        assert_eq!(
            state.public_port_tenant_limits.get("t2").map(|v| *v),
            Some(1)
        );

        let tid = [0x77u8; 16];
        let p = state.allocate_public_port(tid, "t2").unwrap();
        assert!(!state.public_port_in_cooldown(p));
        assert!(state.release_public_port(p));
        assert!(!state.release_public_port(p));
        assert!(state.public_port_in_cooldown(p));

        // Exercise allocate + release aliases cleanly.
        let p_a = state.allocate_port(tid, "t1").unwrap();
        assert!(state.release_port(tid));
        assert!(state.public_port_in_cooldown(p_a));
        let _ = state.allocate(tid, "t1").unwrap();
        assert!(state.free_public_port(tid));
        let _ = state.acquire_public_port(tid, "t1").unwrap();
        assert!(state.deallocate_public_port(tid));
        let _ = state.reserve_public_port(tid, "t1").unwrap();
        assert!(state.unregister_public_port(tid));
        let _ = state.allocate_public_port(tid, "t1").unwrap();
        assert!(state.remove_public_port(tid));
        let _ = state.allocate_public_port(tid, "t1").unwrap();
        state.release_public_ports_for_tunnel(tid);
        assert_eq!(state.public_port_for_tunnel_id(tid), None);

        // Cover service URL parsing variants used for dynamic public-port TCP routing.
        assert_eq!(
            parse_local_service_host_port("ws://svc.internal/chat"),
            Some(("svc.internal".into(), 80))
        );
        assert_eq!(
            parse_local_service_host_port("tcp://db.internal:5432"),
            Some(("db.internal".into(), 5432))
        );
        assert_eq!(
            parse_local_service_host_port("http://[::1]:9000/api"),
            Some(("::1".into(), 9000))
        );
        assert_eq!(parse_local_service_host_port("https://"), None);
        assert_eq!(parse_local_service_host_port(""), None);
        assert_eq!(
            parse_local_service_host_port("localhost:8080"),
            Some(("localhost".into(), 8080))
        );
        assert_eq!(parse_local_service_host_port("tcp://host:99999"), None);
        assert_eq!(parse_local_service_host_port("tcp://::1:5432"), None);
    }
}
