use super::*;
use std::collections::HashSet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn send_http(addr: SocketAddr, req: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn audit_log_caps_entries_and_returns_newest_first() {
    let log = AuditLog::new(2);
    log.record("a", "act1", "t1", None);
    log.record("b", "act2", "t2", Some("d2".into()));
    log.record("c", "act3", "t3", None);
    let items = log.list(None);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].action, "act3");
    assert_eq!(items[1].action, "act2");
}

#[tokio::test]
async fn mutating_control_api_drain_cordon_and_audit() {
    let registry = Registry::new();
    let tid = [0xab; 16];
    let tid_hex = hex_encode(&tid);
    registry.register(
        tid,
        ConnectionInfo {
            conn_uuid: "conn-1".into(),
            tunnel_id: tid_hex.clone(),
            account_tag: "acct-1".into(),
            tenant_id: "acct-1".into(),
            tenant: "acct-1".into(),
            account_id: "acct-1".into(),
            account: "acct-1".into(),
            remote: "127.0.0.1:9000".into(),
        },
    );

    let state = make_test_state_with_port(&registry, Some("quic://edge.example.com:7844"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // Unauthorized without token
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/tunnels/{}/drain HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            tid_hex
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 401"), "resp={resp}");

    // Authorized drain
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/tunnels/{}/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            tid_hex
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(registry.is_tunnel_draining(&tid_hex));

    // Cordon edge
    let body = r#"{"cordoned":true,"reason":"maintenance"}"#;
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/cordon HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(registry.is_cordoned());

    // Audit log contains both actions
    let resp = send_http(
        addr,
        "GET /admin/audit?limit=10 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(resp.contains("edge.cordon"), "resp={resp}");
    assert!(resp.contains("tunnel.drain"), "resp={resp}");
    assert!(resp.contains("token:bearer@"), "resp={resp}");

    srv.abort();
}

#[tokio::test]
async fn admin_unauthenticated_endpoints_require_token() {
    let registry = Registry::default();
    let state = make_test_state_with_port(&registry, Some("quic://edge.example.com:7844"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    for path in [
        "/admin/tunnels",
        "/admin/connections",
        "/admin/registry",
        "/admin/tenants",
        "/admin/usage",
        "/admin/audit",
        "/admin/cordon",
    ] {
        let resp = send_http(
            addr,
            &format!(
                "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                path
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "path={} resp={}",
            path,
            resp
        );
    }
    srv.abort();
}

#[tokio::test]
async fn admin_read_endpoints_ok() {
    let registry = Registry::default();
    let state = make_test_state_with_port(&registry, Some("quic://edge.example.com:7844"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    for path in ["/ping", "/health", "/healthz", "/ready", "/version"] {
        let resp = send_http(addr, &format!("GET {} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n", path)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "path={} resp={}",
            path,
            resp
        );
    }
    // authorized admin endpoints
    for path in [
        "/admin/tunnels",
        "/admin/connections",
        "/admin/registry",
        "/admin/tenants",
        "/admin/usage",
        "/admin/audit?limit=5",
        "/admin/cordon",
    ] {
        let resp = send_http(addr, &format!("GET {} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n", path)).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "path={} resp={}",
            path,
            resp
        );
    }
    // diagnostic bundle
    let resp = send_http(addr, "GET /api/v1/diagnostics/bundle HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    srv.abort();
}

/// Test that unauthenticated access is allowed ONLY when:
/// 1. No admin_token is configured (admin_token is None or empty)
/// 2. The server is bound to loopback (loopback=true)
///
/// This is a deliberate development convenience: it allows local admin access
/// without a token when binding to 127.0.0.1. It MUST NOT be reachable via
/// a proxied/forwarded request because the loopback check is based on the
/// server's bind address, not the client's source IP.
#[tokio::test]
async fn admin_loopback_no_token_allowed() {
    let registry = Registry::default();
    let state = Arc::new(AdminState {
        admin_token: None,
        registry: registry.clone(),
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: None,
        edge_addr: None,
        listen_addr: None,
        edges: EdgeDirectory::new(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let resp = send_http(
        addr,
        "GET /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    srv.abort();
}

/// Verify that non-loopback binding rejects unauthenticated requests even
/// when no admin_token is configured. This ensures the loopback allowance
/// cannot be bypassed by binding to 0.0.0.0 or a non-loopback interface.
#[tokio::test]
async fn admin_non_loopback_requires_token() {
    let registry = Registry::default();
    let state = Arc::new(AdminState {
        admin_token: None,
        registry: registry.clone(),
        metrics_handle: None,
        loopback: false, // Non-loopback bind
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: None,
        edge_addr: None,
        listen_addr: None,
        edges: EdgeDirectory::new(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let resp = send_http(
        addr,
        "GET /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 401") || resp.starts_with("HTTP/1.1 403"),
        "resp={resp}"
    );
    srv.abort();
}

struct MockUnifiedRegistry {
    tunnels: std::sync::Mutex<HashSet<String>>,
    drained: std::sync::Mutex<HashSet<String>>,
}

impl UnifiedEdgeRegistry for MockUnifiedRegistry {
    fn lookup_connection(&self, _tunnel_id: [u8; 16]) -> Option<(String, String, String)> {
        Some(("acct-u".into(), "tenant-u".into(), "10.0.0.5:443".into()))
    }
    fn len(&self) -> usize {
        self.tunnels.lock().unwrap().len()
    }
    fn contains_tunnel(&self, tunnel_id_hex: &str) -> bool {
        self.tunnels
            .lock()
            .unwrap()
            .contains(&tunnel_id_hex.to_ascii_lowercase())
    }
    fn drain_tunnel(&self, tunnel_id: &str) -> bool {
        self.drained
            .lock()
            .unwrap()
            .insert(tunnel_id.to_ascii_lowercase())
    }
    fn undrain_tunnel(&self, tunnel_id: &str) -> bool {
        self.drained
            .lock()
            .unwrap()
            .remove(&tunnel_id.to_ascii_lowercase())
    }
    fn assigned_port_for_tunnel(&self, _tunnel_id: [u8; 16]) -> Option<u16> {
        Some(22007)
    }
}

fn make_test_state_with_port(registry: &Registry, edge_addr: Option<&str>) -> Arc<AdminState> {
    let tid_p = [0x55; 16];
    let tid_p_hex = hex_encode(&tid_p);
    let mut reg_p = registry.clone();
    let mock_p = Arc::new(MockUnifiedRegistry {
        tunnels: std::sync::Mutex::new([tid_p_hex.clone()].into_iter().collect()),
        drained: std::sync::Mutex::new(HashSet::new()),
    });
    reg_p.edge_registry = Some(mock_p);
    reg_p.register(
        tid_p,
        ConnectionInfo {
            conn_uuid: "c-port".into(),
            tunnel_id: tid_p_hex,
            account_tag: "dev".into(),
            tenant_id: "dev".into(),
            tenant: "dev".into(),
            account_id: "dev".into(),
            account: "dev".into(),
            remote: "127.0.0.1:9000".into(),
        },
    );
    Arc::new(AdminState {
        admin_token: Some("secret-tok".into()),
        registry: reg_p,
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: None,
        edge_addr: edge_addr.map(str::to_string),
        listen_addr: None,
        edges: EdgeDirectory::new(),
    })
}

#[test]
fn registry_lifecycle_tenants_local_configs_and_unified_fallback() {
    let tid = [0x12; 16];
    let tid_hex = hex_encode(&tid);
    let mut reg = Registry::new();

    assert_eq!(
        edge_host_from_addr("quic://edge.example.com:7844"),
        "edge.example.com"
    );
    let conn = ConnectionInfo {
        conn_uuid: "c1".into(),
        tunnel_id: tid_hex.clone(),
        account_tag: "acct-tag".into(),
        tenant_id: String::new(),
        tenant: "t-fallback".into(),
        account_id: String::new(),
        account: String::new(),
        remote: "127.0.0.1:5000".into(),
    };
    reg.register_connection(tid, conn.clone());
    reg.add_connection(tid, conn.clone());
    reg.add(tid, conn.clone());
    reg.insert(tid, conn.clone());
    assert_eq!(reg.connection_count(), 4);
    assert_eq!(reg.tenants(), vec!["t-fallback"]);
    assert_eq!(reg.list_tenants().len(), 1);
    assert_eq!(reg.usage_by_tenant().len(), 1);
    assert_eq!(reg.tenant_connection_count("t-fallback"), 4);

    reg.unregister_connection(tid, "c1");
    assert_eq!(reg.connection_count(), 0);
    reg.unregister_tunnel(tid);

    let lcfg = opentun_proto::SendLocalConfiguration {
        config_hash: 1,
        routes: b"{}".to_vec(),
    };
    reg.store_local_configuration(tid, lcfg);
    assert!(reg.local_configuration(tid).is_some());
    assert_eq!(reg.local_configurations().len(), 1);
    reg.remove_local_configuration(tid);
    assert!(reg.local_configuration(tid).is_none());

    let mut set = HashSet::new();
    set.insert(tid_hex.clone());
    let mock = Arc::new(MockUnifiedRegistry {
        tunnels: std::sync::Mutex::new(set),
        drained: std::sync::Mutex::new(HashSet::new()),
    });
    assert_eq!(mock.assigned_port_for_tunnel(tid), Some(22007));
    reg.edge_registry = Some(mock);
    reg.register(tid, conn);
    assert_eq!(reg.snapshot()[0].assigned_port, Some(22007));
    reg.unregister_connection(tid, "c1");
    assert_eq!(reg.connection_count(), 1);
    assert!(reg.drain_tunnel(&tid_hex));
    assert!(reg.is_tunnel_draining(&tid_hex));
    assert_eq!(reg.draining_tunnels(), vec![tid_hex.clone()]);
    assert!(reg.undrain_tunnel(&tid_hex));
    assert!(!reg.is_tunnel_draining(&tid_hex));
    assert!(!reg.drain_tunnel("00000000000000000000000000000000"));
}

#[tokio::test]
async fn admin_hostname_mappings_ready_503_local_cfg_and_bundle_aliases() {
    let registry = Registry::new();
    let tid = [0xcd; 16];
    let tid_hex = hex_encode(&tid);
    registry.store_local_configuration(
        tid,
        opentun_proto::SendLocalConfiguration {
            config_hash: 2,
            routes: b"{\"ok\":true}".to_vec(),
        },
    );
    let edge_state = Arc::new(ControlState::default());
    let state = Arc::new(AdminState {
        admin_token: Some("secret-tok".into()),
        registry: registry.clone(),
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: Some(edge_state.clone()),
        edge_addr: None,
        listen_addr: None,
        edges: EdgeDirectory::new(),
    });

    assert!(diagnostic_bundle_build(&state).get("status").is_some());
    assert!(generate_diagnostic_bundle(&state).get("status").is_some());
    assert!(make_diagnostic_bundle(&state).get("status").is_some());
    assert!(create_diagnostic_bundle(&state).get("status").is_some());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let resp = send_http(
        addr,
        "GET /admin/local-configuration?token=secret-tok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(resp.contains(&tid_hex), "resp={resp}");

    let resp = send_http(
        addr,
        "POST /admin/tunnels/00000000000000000000000000000000/drain HTTP/1.1\r\nHost: localhost\r\nx-admin-token: secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 404"), "resp={resp}");

    let body = format!(
        r#"{{"replace":true,"mappings":[{{"host":"  A.Local  ","tunnel_id":"{tid_hex}"}},{{"host":"bad host!","tunnel_id":"{tid_hex}"}}],"hosts":{{"B.LOCAL":"{tid_hex}"}}}}"#
    );
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert_eq!(
        edge_state.hostname_to_tunnel.get("a.local").map(|v| *v),
        Some(tid)
    );
    assert_eq!(
        edge_state.hostname_to_tunnel.get("b.local").map(|v| *v),
        Some(tid)
    );
    assert!(edge_state.hostname_to_tunnel.get("bad host!").is_none());

    let rm_body = r#"{"remove":["  A.LOCAL  "]}"#;
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            rm_body.len(),
            rm_body
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(edge_state.hostname_to_tunnel.get("a.local").is_none());

    // Missing or malformed tunnel_id must not delete an existing mapping, and bare "*" is ignored.
    let bad_upsert = serde_json::json!({
        "mappings": [
            { "host": "b.local" },
            { "host": "b.local", "tunnel_id": "not-hex" },
            { "host": "*", "tunnel_id": tid_hex }
        ]
    })
    .to_string();
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad_upsert.len(),
            bad_upsert
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(resp.contains("\"applied\":0"), "resp={resp}");
    assert_eq!(
        edge_state.hostname_to_tunnel.get("b.local").map(|v| *v),
        Some(tid)
    );
    assert!(edge_state.hostname_to_tunnel.get("*").is_none());

    registry.set_cordoned(true);
    let resp = send_http(
        addr,
        "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 503"), "resp={resp}");

    srv.abort();
}

#[tokio::test]
async fn serve_admin_with_shutdown_starts_and_exits_cleanly() {
    let token = tokio_util::sync::CancellationToken::new();
    let cfg = AdminConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        admin_token: Some("tok".into()),
        edge_addr: None,
        admin_public_addr: None,
    };
    let t2 = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        t2.cancel();
    });
    let res = serve_admin_with_shutdown(cfg, Registry::new(), token).await;
    assert!(res.is_ok());
}

#[tokio::test]
async fn create_tunnel_handler_handles_empty_body_and_persists_to_registry() {
    let registry = Registry::default();
    let edge_state = Arc::new(ControlState::default());
    let state = Arc::new(AdminState {
        admin_token: Some("secret-tok".into()),
        registry: registry.clone(),
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: Some(edge_state.clone()),
        edge_addr: Some("edge.example.com:4433".into()),
        listen_addr: None,
        edges: EdgeDirectory::new(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // Empty body should fall back to defaults and register in Registry
    let resp = send_http(
        addr,
        "POST /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(resp.contains("ot_orig_"), "resp={resp}");
    assert!(resp.contains("--edge edge.example.com:4433"), "resp={resp}");
    assert!(resp.contains("--tunnel-id "), "resp={resp}");
    let provisioned = registry.provisioned_tunnels();
    assert_eq!(provisioned.len(), 1);
    assert_eq!(provisioned[0].name, "origin-tunnel");
    assert_eq!(provisioned[0].tenant, "dev");
    assert!(!provisioned[0].token_sha256.is_empty());
    assert_eq!(edge_state.connection_tenants.len(), 1);
    assert!(resp.contains(&format!("--tunnel-id {}", provisioned[0].tunnel_id)));
    let tid_bytes: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&provisioned[0].tunnel_id[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let token_start = resp.find("ot_orig_").unwrap();
    let token_end = resp[token_start..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map(|rel| token_start + rel)
        .unwrap_or(resp.len());
    let raw_token = &resp[token_start..token_end];
    assert!(registry.has_provisioned_tunnel(tid_bytes));
    assert!(!registry.has_provisioned_tunnel([0xabu8; 16]));
    assert!(!registry.verify_provisioned_token([0xabu8; 16], "dev", raw_token.as_bytes()));
    assert!(registry.verify_provisioned_token(tid_bytes, "dev", raw_token.as_bytes()));
    assert!(!registry.verify_provisioned_token(tid_bytes, "", raw_token.as_bytes()));
    assert!(!registry.verify_provisioned_token(tid_bytes, "other-tenant", raw_token.as_bytes()));
    assert!(!registry.verify_provisioned_token(tid_bytes, "dev", b"wrong-secret"));
    registry.replace_provisioned_tunnels(vec![
        ProvisionedTunnel {
            tunnel_id: format!("  {}  ", provisioned[0].tunnel_id.to_ascii_uppercase()),
            name: "replaced".into(),
            tenant: "dev".into(),
            token_sha256: provisioned[0].token_sha256.clone(),
            created_at_epoch_secs: 10,
        },
        ProvisionedTunnel {
            tunnel_id: "ffffffffffffffffffffffffffffffff".into(),
            name: "bad-hex".into(),
            tenant: "dev".into(),
            token_sha256: "not-valid-hex".into(),
            created_at_epoch_secs: 11,
        },
    ]);
    assert!(registry.verify_provisioned_token(tid_bytes, "dev", raw_token.as_bytes()));
    assert!(!registry.verify_provisioned_token([0xffu8; 16], "dev", b"anything"));
    // Draining a provisioned-but-pending tunnel via admin API succeeds and records audit
    let drain_resp = send_http(
        addr,
        &format!(
            "POST /admin/tunnels/{}/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            provisioned[0].tunnel_id
        ),
    )
    .await;
    assert!(
        drain_resp.starts_with("HTTP/1.1 200"),
        "drain_resp={drain_resp}"
    );
    assert!(registry.is_tunnel_draining(&provisioned[0].tunnel_id));
    assert!(state
        .audit_log
        .list(Some(10))
        .iter()
        .any(|e| e.action == "tunnel.drain" && e.target == provisioned[0].tunnel_id));

    // Invalid non-empty JSON returns 400
    let bad = "{not-json";
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad.len(),
            bad
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400"), "resp={resp}");

    srv.abort();
}

#[tokio::test]
async fn admin_ui_routes_and_actions_cover_auth_partials_and_mutations() {
    let registry = Registry::default();
    let edge_state = Arc::new(ControlState::default());
    let state = Arc::new(AdminState {
        admin_token: Some("secret-tok".into()),
        registry: registry.clone(),
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: Some(edge_state.clone()),
        edge_addr: Some("  ".into()),
        listen_addr: Some("10.0.0.10:20242".into()),
        edges: EdgeDirectory::new(),
    });
    assert_eq!(state.resolved_edge_addr(), "127.0.0.1:7844");
    assert_eq!(
        advertised_bind_addr("0.0.0.0:20242".parse().unwrap()),
        "127.0.0.1:20242"
    );
    assert_eq!(
        advertised_bind_addr("[::]:8443".parse().unwrap()),
        "[::1]:8443"
    );
    assert_eq!(
        advertised_bind_addr("10.0.1.5:20242".parse().unwrap()),
        "10.0.1.5:20242"
    );
    assert_eq!(
        resolve_advertised_admin_addr(
            Some("control.acme.internal:8443"),
            "0.0.0.0:20242".parse().unwrap(),
        ),
        "control.acme.internal:8443"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // UI shell routes render configured listen_addr and ignore spoofed Host headers
    for path in ["/", "/ui"] {
        let resp = send_http(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{path}: {resp}");
        assert!(resp.contains("<div id=\"root\"></div>"), "{resp}");
        assert!(resp.contains("OpenTun Control Plane"), "{resp}");
    }

    // Admin cordon API (unauth -> 401, cordon -> 200, uncordon -> 200)
    let unauth_cordon = send_http(
        addr,
        "POST /admin/cordon HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"cordoned\":true}",
    )
    .await;
    assert!(unauth_cordon.starts_with("HTTP/1.1 401"), "{unauth_cordon}");

    let cordon_body = r#"{"cordoned":true,"reason":"maintenance"}"#;
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/cordon HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cordon_body}",
            cordon_body.len()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(registry.is_cordoned());

    let uncordon_body = r#"{"cordoned":false}"#;
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/cordon HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{uncordon_body}",
            uncordon_body.len()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(!registry.is_cordoned());

    // Admin create tunnel API (unauth -> 401, auth -> 200)
    let unauth_tun = send_http(
        addr,
        "POST /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"name\":\"web\"}",
    )
    .await;
    assert!(unauth_tun.starts_with("HTTP/1.1 401"), "{unauth_tun}");

    let tun_body = r#"{"name":"web","tenant":"acme"}"#;
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tun_body}",
            tun_body.len()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("ot_orig_"), "{resp}");
    let tid_hex = registry.provisioned_tunnels()[0].tunnel_id.clone();

    // Admin drain API (unauth -> 401, missing -> 404, valid -> 200)
    let unauth_drain = send_http(
        addr,
        &format!(
            "POST /admin/tunnels/{tid_hex}/drain HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(unauth_drain.starts_with("HTTP/1.1 401"), "{unauth_drain}");

    let missing_drain = send_http(
        addr,
        "POST /admin/tunnels/00000000000000000000000000000000/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(missing_drain.starts_with("HTTP/1.1 404"), "{missing_drain}");

    let valid_drain = send_http(
        addr,
        &format!(
            "POST /admin/tunnels/{tid_hex}/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(valid_drain.starts_with("HTTP/1.1 200"), "{valid_drain}");
    assert!(registry.is_tunnel_draining(&tid_hex));
    assert!(state
        .audit_log
        .list(Some(10))
        .iter()
        .any(|e| e.action == "tunnel.drain" && e.target == tid_hex));

    // Admin hostname mapping API (unauth -> 401, valid -> 200 + GET lists it, invalid hex -> 200 + 0 applied)
    let map_body =
        format!(r#"{{"mappings":[{{"host":"app.acme.internal","tunnel_id":"{tid_hex}"}}]}}"#);
    let unauth_map = send_http(
        addr,
        &format!(
            "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{map_body}",
            map_body.len()
        ),
    )
    .await;
    assert!(unauth_map.starts_with("HTTP/1.1 401"), "{unauth_map}");

    let resp = send_http(
        addr,
        &format!(
            "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{map_body}",
            map_body.len()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(edge_state
        .hostname_to_tunnel
        .contains_key("app.acme.internal"));

    let list_map = send_http(
        addr,
        "GET /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(list_map.starts_with("HTTP/1.1 200"), "{list_map}");
    assert!(list_map.contains("app.acme.internal"), "{list_map}");

    let bad_map = r#"{"mappings":[{"host":"bad.acme.internal","tunnel_id":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}]}"#;
    let resp = send_http(
        addr,
        &format!(
            "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_map}",
            bad_map.len()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(!edge_state
        .hostname_to_tunnel
        .contains_key("bad.acme.internal"));

    let tunnels_resp = send_http(
        addr,
        "GET /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(tunnels_resp.starts_with("HTTP/1.1 200"), "{tunnels_resp}");
    assert!(tunnels_resp.contains(&tid_hex), "{tunnels_resp}");

    let tenants_resp = send_http(
        addr,
        "GET /admin/tenants HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(tenants_resp.starts_with("HTTP/1.1 200"), "{tenants_resp}");
    assert!(tenants_resp.contains("\"tunnels\":1"), "{tenants_resp}");

    let audit_resp = send_http(
        addr,
        "GET /admin/audit HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(audit_resp.starts_with("HTTP/1.1 200"), "{audit_resp}");
    assert!(
        audit_resp.contains("hostname_mappings.update"),
        "{audit_resp}"
    );

    srv.abort();
}

#[tokio::test]
async fn edge_crud_outbound_poll_cordon_and_persistence() {
    use axum::routing::post;
    use axum::{Json, Router};

    let mock_edge_app = Router::new()
        .route(
            "/_edge/v1/sync",
            post(|| async {
                Json(serde_json::json!({
                    "ok": true,
                    "status": {
                        "ok": true,
                        "pop_id": "pop-a",
                        "version": "0.4.1",
                        "uptime_seconds": 12,
                        "applied_snapshot_version": 3,
                        "cordoned": false,
                        "draining": [],
                        "tunnels": 1,
                        "connections": 1,
                        "peers": 0
                    },
                    "tunnels": [{
                        "id": "11111111111111111111111111111111",
                        "tunnel_id": "11111111111111111111111111111111",
                        "tenant": "default",
                        "pop_id": "pop-a",
                        "connection_count": 1,
                        "remote_peer": "10.0.0.2:9000",
                        "draining": false,
                        "status": "active"
                    }],
                    "connections": [{
                        "id": "pop-a:11111111111111111111111111111111:c1",
                        "tunnel_id": "11111111111111111111111111111111",
                        "pop_id": "pop-a",
                        "peer": "10.0.0.2:9000"
                    }],
                    "peers": []
                }))
            }),
        )
        .route(
            "/_edge/v1/cordon",
            post(|| async { Json(serde_json::json!({ "ok": true, "cordoned": true })) }),
        );

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let edge_srv = tokio::spawn(async move {
        let _ = axum::serve(edge_listener, mock_edge_app).await;
    });

    let tmp_dir = std::env::temp_dir().join(format!(
        "opentun-ctrl-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let state_file = tmp_dir.join("control-state.json");

    let edges = EdgeDirectory::new();
    edges.set_state_path(Some(state_file.clone()));
    let registry = Registry::new();
    let edge_state = Arc::new(ControlState::new());
    let state = Arc::new(AdminState {
        admin_token: Some("ctrl-tok".into()),
        registry: registry.clone(),
        metrics_handle: None,
        loopback: false,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: Some(edge_state.clone()),
        edge_addr: None,
        listen_addr: None,
        edges: edges.clone(),
    });
    let app = build_admin_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let created = client
        .post(format!("http://{addr}/admin/edges"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({
            "name": "pop-a",
            "pop_id": "pop-a",
            "admin_url": format!("http://{edge_addr}"),
            "admin_token": "secret-edge-tok"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_json: serde_json::Value = created.json().await.unwrap();
    assert_eq!(created_json["status"], "online");
    assert_eq!(created_json["has_token"], true);
    assert!(created_json.get("admin_token").is_none());

    let tunnels: Vec<serde_json::Value> = client
        .get(format!("http://{addr}/admin/tunnels"))
        .bearer_auth("ctrl-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tunnels.len(), 1);
    assert_eq!(tunnels[0]["pops"][0], "pop-a");

    let cordon_resp = client
        .post(format!("http://{addr}/admin/edges/pop-a/cordon"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({ "cordoned": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(cordon_resp.status(), StatusCode::OK);

    // Verify persisted state reloads into a fresh directory.
    let reloaded_edges = EdgeDirectory::new();
    let reloaded_reg = Registry::new();
    let reloaded_es = ControlState::new();
    super::edges::load_persisted_state(
        &state_file,
        &reloaded_reg,
        Some(&reloaded_es),
        &reloaded_edges,
    )
    .unwrap();
    assert_eq!(reloaded_edges.list().len(), 1);
    assert_eq!(reloaded_edges.list()[0].record.pop_id, "pop-a");

    let del = client
        .delete(format!("http://{addr}/admin/edges/pop-a"))
        .bearer_auth("ctrl-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
    assert!(edges.list().is_empty());

    let _ = std::fs::remove_dir_all(&tmp_dir);
    srv.abort();
    edge_srv.abort();
}

#[tokio::test]
async fn edge_routes_error_paths_update_drain_sync_discover_and_auth() {
    use axum::routing::post;
    use axum::{Json, Router};

    let mock_edge_app = Router::new()
        .route(
            "/_edge/v1/sync",
            post(|| async {
                Json(serde_json::json!({
                    "ok": true,
                    "status": {
                        "ok": true,
                        "pop_id": "pop-b",
                        "version": "0.4.1",
                        "uptime_seconds": 5,
                        "applied_snapshot_version": 2,
                        "cordoned": false,
                        "draining": [],
                        "tunnels": 0,
                        "connections": 0,
                        "peers": 1
                    },
                    "tunnels": [],
                    "connections": [],
                    "peers": [{
                        "id": "pop-c",
                        "pop_id": "pop-c",
                        "addr": "http://127.0.0.1:17899",
                        "healthy": true
                    }]
                }))
            }),
        )
        .route(
            "/_edge/v1/drain",
            post(|| async {
                Json(serde_json::json!({ "ok": true, "cordoned": true, "draining": ["t1"] }))
            }),
        );

    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let edge_srv = tokio::spawn(async move {
        let _ = axum::serve(edge_listener, mock_edge_app).await;
    });

    let tmp_dir = std::env::temp_dir().join(format!(
        "opentun-ctrl-cov-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let state_file = tmp_dir.join("state.json");

    let edges = EdgeDirectory::new();
    edges.set_state_path(Some(state_file.clone()));
    let registry = Registry::new();
    registry.restore_provisioned_tunnel(super::registry::ProvisionedTunnel {
        tunnel_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        name: "demo".to_string(),
        tenant: "acme".to_string(),
        token_sha256: "00".repeat(32),
        created_at_epoch_secs: 100,
    });
    let edge_state = Arc::new(ControlState::new());
    let state = Arc::new(AdminState {
        admin_token: Some("ctrl-tok".into()),
        registry: registry.clone(),
        metrics_handle: None,
        loopback: false,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: Some(edge_state.clone()),
        edge_addr: None,
        listen_addr: None,
        edges: edges.clone(),
    });
    let app = build_admin_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();

    // Unauthorized checks
    assert_eq!(
        client
            .get(format!("http://{addr}/admin/edges"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(format!("http://{addr}/admin/edges"))
            .json(&serde_json::json!({ "name": "x", "admin_url": "http://127.0.0.1:1" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Validation failures on create
    assert_eq!(
        client
            .post(format!("http://{addr}/admin/edges"))
            .bearer_auth("ctrl-tok")
            .json(&serde_json::json!({ "name": "", "admin_url": "http://127.0.0.1:1" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .post(format!("http://{addr}/admin/edges"))
            .bearer_auth("ctrl-tok")
            .json(&serde_json::json!({ "name": "bad-url", "admin_url": "not a valid url" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        client
            .post(format!("http://{addr}/admin/edges"))
            .bearer_auth("ctrl-tok")
            .json(&serde_json::json!({
                "name": "bad-ca",
                "admin_url": format!("http://{edge_addr}"),
                "ca_pem": "not-a-pem"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Create + duplicate 409
    let create = client
        .post(format!("http://{addr}/admin/edges"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({
            "name": "pop-b",
            "pop_id": "pop-b",
            "admin_url": format!("http://{edge_addr}"),
            "admin_token": "tok"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);
    let dup = client
        .post(format!("http://{addr}/admin/edges"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({
            "name": "pop-b",
            "pop_id": "pop-b",
            "admin_url": format!("http://{edge_addr}")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // List, Get detail, 404 on missing
    let list: Vec<serde_json::Value> = client
        .get(format!("http://{addr}/admin/edges"))
        .bearer_auth("ctrl-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(
        client
            .get(format!("http://{addr}/admin/edges/pop-b"))
            .bearer_auth("ctrl-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("http://{addr}/admin/edges/missing"))
            .bearer_auth("ctrl-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Update, Sync, Drain, Discover
    let upd = client
        .patch(format!("http://{addr}/admin/edges/pop-b"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({ "name": "pop-b-renamed", "enabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(upd.status(), StatusCode::OK);

    let sync_res = client
        .post(format!("http://{addr}/admin/edges/pop-b/sync"))
        .bearer_auth("ctrl-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(sync_res.status(), StatusCode::OK);

    let drain_res = client
        .post(format!("http://{addr}/admin/edges/pop-b/drain"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({ "draining": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(drain_res.status(), StatusCode::OK);

    let disc_res = client
        .post(format!("http://{addr}/admin/edges/pop-b/discover"))
        .bearer_auth("ctrl-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(disc_res.status(), StatusCode::OK);
    assert!(edges.get("pop-c").is_some());

    // Direct poll_and_sync_edge with snapshot push + disabled + unreachable edge
    let snap = opentun_proto::EdgeSnapshot {
        version: 2,
        snapshot_version: 2,
        ..Default::default()
    };
    let entry_b = edges.get("pop-b").unwrap();
    let rt_ok = super::edges::poll_and_sync_edge(&entry_b, Some(&snap)).await;
    assert_eq!(rt_ok.status, "online");

    let entry_c = edges.get("pop-c").unwrap();
    let rt_disabled = super::edges::poll_and_sync_edge(&entry_c, Some(&snap)).await;
    assert_eq!(rt_disabled.status, "disabled");

    let unreachable = super::edges::EdgeEntry {
        record: super::edges::EdgeRecord {
            id: "dead".into(),
            name: "dead".into(),
            pop_id: "dead".into(),
            admin_url: "http://127.0.0.1:1".into(),
            admin_token: None,
            ca_pem: None,
            source: "manual".into(),
            enabled: true,
            created_at_epoch_secs: 0,
        },
        runtime: Default::default(),
    };
    let rt_dead = super::edges::poll_and_sync_edge(&unreachable, Some(&snap)).await;
    assert_eq!(rt_dead.status, "unreachable");
    assert!(rt_dead.last_error.is_some());

    // Health + connections endpoints
    assert_eq!(
        client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("http://{addr}/admin/connections"))
            .bearer_auth("ctrl-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
    srv.abort();
    edge_srv.abort();
}

#[cfg(feature = "acme")]
#[tokio::test]
async fn admin_hostname_mappings_reconciles_dns_records() {
    let registry = Registry::new();
    let edge_state = Arc::new(ControlState::new());
    let mock_dns = Arc::new(opentun_core::acme::MockDnsProvider::new());
    let mgr = crate::dns_acme::ControlDnsManager::new(
        mock_dns.clone(),
        "edge.opentun.local",
        crate::dns_acme::ControlDnsRecordType::Auto,
        120,
    )
    .with_managed_zone_suffix(Some("opentun.local".into()));
    edge_state.set_dns_manager(Arc::new(mgr));

    let state = Arc::new(AdminState {
        admin_token: Some("ctrl-tok".into()),
        registry: registry.clone(),
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: Some(edge_state.clone()),
        edge_addr: None,
        listen_addr: None,
        edges: EdgeDirectory::new(),
    });
    let app = build_admin_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let tid_hex = hex_encode(&[0x42u8; 16]);

    // 1. Add two hostnames (one eligible under opentun.local, one outside zone suffix)
    let r1: serde_json::Value = client
        .post(format!("http://{addr}/admin/hostname-mappings"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({
            "mappings": [
                { "host": "app.opentun.local", "tunnel_id": tid_hex },
                { "host": "other.internal", "tunnel_id": tid_hex }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["ok"], true);
    assert_eq!(
        r1["dns_reconcile"]["upserted"],
        serde_json::json!(["app.opentun.local"])
    );
    assert_eq!(
        mock_dns.dns_records(),
        vec![(
            "CNAME".to_string(),
            "app.opentun.local".to_string(),
            "edge.opentun.local".to_string(),
            120
        )]
    );

    // 2. Replace with a new hostname: old one deleted, new one created
    let r2: serde_json::Value = client
        .post(format!("http://{addr}/admin/hostname-mappings"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({
            "replace": true,
            "mappings": [
                { "host": "api.opentun.local", "tunnel_id": tid_hex }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["ok"], true);
    assert_eq!(
        r2["dns_reconcile"]["upserted"],
        serde_json::json!(["api.opentun.local"])
    );
    assert_eq!(
        r2["dns_reconcile"]["deleted"],
        serde_json::json!(["app.opentun.local"])
    );
    assert_eq!(
        mock_dns.dns_records(),
        vec![(
            "CNAME".to_string(),
            "api.opentun.local".to_string(),
            "edge.opentun.local".to_string(),
            120
        )]
    );

    // 3. Remove hostname: DNS record cleaned up
    let r3: serde_json::Value = client
        .post(format!("http://{addr}/admin/hostname-mappings"))
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({
            "remove": ["api.opentun.local"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r3["ok"], true);
    assert_eq!(
        r3["dns_reconcile"]["deleted"],
        serde_json::json!(["api.opentun.local"])
    );
    assert!(mock_dns.dns_records().is_empty());

    srv.abort();
}

#[cfg(feature = "acme")]
#[tokio::test]
async fn admin_hostname_mappings_serializes_concurrent_dns_reconcile() {
    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    let upsert_started = Arc::new(tokio::sync::Notify::new());
    let upsert_started_srv = upsert_started.clone();
    let dns_state = Arc::new(std::sync::Mutex::new(HashSet::<String>::new()));
    let dns_state_srv = dns_state.clone();

    let wh_srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = wh_listener.accept().await else {
                break;
            };
            let started = upsert_started_srv.clone();
            let state = dns_state_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body)) = req.split_once("\r\n\r\n") {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
                        let action = val["action"].as_str().unwrap_or("");
                        let name = val["name"].as_str().unwrap_or("").to_string();
                        if action == "upsert" {
                            started.notify_one();
                            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                            state.lock().unwrap().insert(name);
                        } else if action == "delete" {
                            state.lock().unwrap().remove(&name);
                        }
                    }
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let provider: Arc<dyn opentun_core::acme::DnsProvider> = Arc::new(
        opentun_core::acme::WebhookDnsProvider::new(format!("http://{wh_addr}/dns")),
    );
    let edge_state = Arc::new(ControlState::new());
    let mgr = crate::dns_acme::ControlDnsManager::new(
        provider,
        "edge.opentun.local",
        crate::dns_acme::ControlDnsRecordType::Auto,
        120,
    )
    .with_managed_zone_suffix(Some("opentun.local".into()));
    edge_state.set_dns_manager(Arc::new(mgr));

    let state = Arc::new(AdminState {
        admin_token: Some("ctrl-tok".into()),
        registry: Registry::new(),
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: Some(edge_state.clone()),
        edge_addr: None,
        listen_addr: None,
        edges: EdgeDirectory::new(),
    });
    let app = build_admin_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let tid_hex = hex_encode(&[0x55u8; 16]);

    // Start slow upsert, wait until webhook receives it, then fire concurrent delete.
    let c1 = client.clone();
    let url = format!("http://{addr}/admin/hostname-mappings");
    let u1 = url.clone();
    let upsert_task = tokio::spawn(async move {
        c1.post(u1)
            .bearer_auth("ctrl-tok")
            .json(&serde_json::json!({
                "mappings": [{ "host": "race.opentun.local", "tunnel_id": tid_hex }]
            }))
            .send()
            .await
            .unwrap()
            .status()
    });
    upsert_started.notified().await;

    let del_status = client
        .post(&url)
        .bearer_auth("ctrl-tok")
        .json(&serde_json::json!({ "remove": ["race.opentun.local"] }))
        .send()
        .await
        .unwrap()
        .status();
    let upsert_status = upsert_task.await.unwrap();

    assert_eq!(upsert_status, StatusCode::OK);
    assert_eq!(del_status, StatusCode::OK);
    assert!(!edge_state
        .hostname_to_tunnel
        .contains_key("race.opentun.local"));
    assert!(
        dns_state.lock().unwrap().is_empty(),
        "DNS record must stay deleted after serialized upsert -> delete"
    );

    srv.abort();
    wh_srv.abort();
}

#[tokio::test]
async fn canonical_api_v1_spa_routes_and_deprecated_admin_aliases() {
    let registry = Registry::default();
    let edge_state = Arc::new(ControlState::default());
    let state = Arc::new(AdminState {
        admin_token: Some("secret-tok".into()),
        registry: registry.clone(),
        metrics_handle: None,
        loopback: false,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: Arc::new(AuditLog::default()),
        edge_state: Some(edge_state.clone()),
        edge_addr: Some("edge.example.com:7844".into()),
        listen_addr: Some("127.0.0.1:17840".into()),
        edges: EdgeDirectory::new(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_admin_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();

    // 1. Bare SPA routes (and trailing-slash counterparts) serve HTML only (no auth required, no JSON collisions).
    let mut spa_paths = vec!["/".to_string()];
    for p in CONTROL_UI_SPA_PATHS {
        spa_paths.push((*p).to_string());
        spa_paths.push(format!("{p}/"));
    }
    for path in spa_paths {
        let resp = client
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "SPA path={path}");
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = resp.text().await.unwrap();
        assert!(ct.contains("text/html"), "SPA path={path} ct={ct}");
        assert!(body.contains("<div id=\"root\"></div>"), "SPA path={path}");
    }

    // 2. Removed colliding bare JSON and unversioned /api/* routes return 404.
    for path in [
        "/status",
        "/connections",
        "/usage",
        "/registry",
        "/local-configuration",
        "/ws",
        "/api/tunnels",
        "/api/tenants",
        "/api/usage",
        "/diagnostic/bundle",
        "/diagnostics/bundle",
        "/diagnostic_bundle",
        "/diagnostic",
        "/bundle",
    ] {
        let resp = client
            .get(format!("http://{addr}{path}"))
            .bearer_auth("secret-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "removed path={path}");
    }

    // 3. Canonical /api/v1/* endpoints require auth and return JSON without Deprecation header.
    for path in [
        "/api/v1/tunnels",
        "/api/v1/connections",
        "/api/v1/local-configuration",
        "/api/v1/hostname-mappings",
        "/api/v1/edges",
        "/api/v1/tenants",
        "/api/v1/usage",
        "/api/v1/registry",
        "/api/v1/cordon",
        "/api/v1/audit",
        "/api/v1/diagnostics/bundle",
    ] {
        let unauth = client
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED, "unauth {path}");

        let resp = client
            .get(format!("http://{addr}{path}"))
            .bearer_auth("secret-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "auth {path}");
        assert!(
            resp.headers().get("deprecation").is_none(),
            "canonical route {path} must not emit deprecation header"
        );
        let _ = resp.json::<serde_json::Value>().await.unwrap();
    }

    // Canonical /api/v1/* mutations: create tunnel, drain tunnel, update mappings, cordon.
    let created: serde_json::Value = client
        .post(format!("http://{addr}/api/v1/tunnels"))
        .bearer_auth("secret-tok")
        .json(&serde_json::json!({ "name": "v1-tun", "tenant": "acme" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tid = created["tunnel_id"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .post(format!("http://{addr}/api/v1/tunnels/{tid}/drain"))
            .bearer_auth("secret-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("http://{addr}/api/v1/hostname-mappings"))
            .bearer_auth("secret-tok")
            .json(&serde_json::json!({
                "mappings": [{ "host": "v1.acme.internal", "tunnel_id": tid }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert!(edge_state
        .hostname_to_tunnel
        .contains_key("v1.acme.internal"));

    // 4. Deprecated /admin/* aliases remain functional and include Deprecation + Link headers.
    for (legacy, expected_replacement) in [
        ("/admin/tunnels", "/api/v1/tunnels"),
        ("/admin/connections", "/api/v1/connections"),
        ("/admin/local-configuration", "/api/v1/local-configuration"),
        ("/admin/local_configuration", "/api/v1/local-configuration"),
        ("/admin/hostname-mappings", "/api/v1/hostname-mappings"),
        ("/admin/edges", "/api/v1/edges"),
        ("/admin/diagnostics/bundle", "/api/v1/diagnostics/bundle"),
        ("/admin/audit?limit=10", "/api/v1/audit?limit=10"),
        (
            "/admin/audit?limit=5&token=secret-tok",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&%74oken=secret-tok",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&%2574oken=secret-tok",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&token%20=secret-tok",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&access_token=secret-tok",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&admin_token=secret-tok",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&api_key=secret-key",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&apikey=secret-key",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&api-key=secret-key",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&x-api-key=secret-key",
            "/api/v1/audit?limit=5",
        ),
        (
            "/admin/audit?limit=5&api_keysomething=keep",
            "/api/v1/audit?limit=5&api_keysomething=keep",
        ),
    ] {
        let resp = client
            .get(format!("http://{addr}{legacy}"))
            .bearer_auth("secret-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "legacy {legacy}");
        assert_eq!(
            resp.headers()
                .get("deprecation")
                .and_then(|v| v.to_str().ok()),
            Some("true"),
            "legacy {legacy} missing Deprecation header"
        );
        let link = resp
            .headers()
            .get(reqwest::header::LINK)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(
            link,
            format!("<{expected_replacement}>; rel=\"successor-version\""),
            "legacy {legacy} link header mismatch"
        );
    }

    // 5. Error responses under /admin/* (401 unauthorized, 404 unknown route) do not emit deprecation headers.
    let unauth_legacy = client
        .get(format!("http://{addr}/admin/tunnels"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_legacy.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth_legacy.headers().get("deprecation").is_none());
    assert!(unauth_legacy.headers().get(reqwest::header::LINK).is_none());

    let unknown_legacy = client
        .get(format!("http://{addr}/admin/does-not-exist"))
        .bearer_auth("secret-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_legacy.status(), StatusCode::NOT_FOUND);
    assert!(unknown_legacy.headers().get("deprecation").is_none());
    assert!(unknown_legacy
        .headers()
        .get(reqwest::header::LINK)
        .is_none());

    srv.abort();
}
