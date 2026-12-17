use super::*;
use crate::IngressRule;
use crate::IngressTable;
use opentun_core::config::{shared_config, OriginConfig};
use serde_json::Value;
use std::sync::Arc;

fn make_state() -> Arc<ManagementState> {
    let ing = Arc::new(arc_swap::ArcSwap::from_pointee(IngressTable {
        rules: vec![IngressRule::new(
            "example.com",
            "/api",
            "http://127.0.0.1:8080",
        )],
        ..Default::default()
    }));
    let tracker = ConnTracker::new();
    tracker.set_state(0, ConnState::Connected);
    tracker.set_state(1, ConnState::Connecting);
    let cfg = shared_config(OriginConfig {
        ha_connections: 3,
        ..Default::default()
    });
    let rs = Arc::new(std::sync::Mutex::new(ReloadStatus {
        applied_version: 7,
        remotely_managed: true,
        last_error: None,
        reload_count: 2,
    }));
    Arc::new(ManagementState {
        loopback: true,
        ingress: Some(ing),
        conn_tracker: Some(tracker),
        config: Some(cfg),
        reload_status: Some(rs),
        ..Default::default()
    })
}

#[tokio::test]
async fn config_endpoint_exposes_ingress_and_ha() {
    let state = make_state();
    let resp = config_handler(
        Extension(state),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["ha_connections"], 3);
    assert!(v["rules"].is_array());
    assert_eq!(v["rules"][0]["hostname"], "example.com");
    assert!(v["ingress"]["rules"].is_array());
    assert!(v["ingress_table"]["rules"].is_array());
}

#[tokio::test]
async fn connections_endpoint_exposes_states() {
    let state = make_state();
    let resp = conn_tracker_handler(
        Extension(state),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["0"], "Connected");
    assert_eq!(v["1"], "Connecting");
}

#[tokio::test]
async fn ready_endpoint_reports_ready() {
    let state = make_state();
    let resp = ready_handler(
        Extension(state),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["ready"], true);
}

#[tokio::test]
async fn reload_endpoint_exposes_status() {
    let state = make_state();
    let resp = reload_handler(
        Extension(state),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["applied_version"], 7);
    assert_eq!(v["reload_count"], 2);
}

#[tokio::test]
async fn diagnostic_bundle_contains_fields() {
    let state = make_state();
    let bundle = build_diagnostic_bundle(&state);
    assert_eq!(bundle["status"], "ok");
    assert!(bundle["ingress_rules"].is_array());
    assert!(bundle["conn_tracker"].is_object() || bundle["conn_tracker"].is_array());
}

#[tokio::test]
async fn diagnostic_bundle_handler_unauthorized_without_token() {
    let state = make_state();
    // Disable loopback so the no-token request is not authorized.
    let mut st = (*state).clone();
    st.loopback = false;
    let state = Arc::new(st);
    let resp = diagnostic_bundle_handler(
        Extension(state),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
        ClientAddr(None),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn health_ping_host_details_ingress_and_pprof_endpoints() {
    let state = make_state();
    state
        .conn_tracker
        .as_ref()
        .unwrap()
        .set_assigned_endpoint("quic://edge.example.com:7844", Some(22011));

    let resp = origin_health(
        Extension(state.clone()),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["status"], "ok");
    assert!(v["ingress"].is_array());
    assert_eq!(v["assigned_port"], 22011);
    assert_eq!(v["public_endpoint"], "edge.example.com:22011");

    let resp = ping(
        Extension(state.clone()),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        ping_head(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default())
        )
        .await,
        StatusCode::OK
    );

    let resp = host_details(
        Extension(state.clone()),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = ingress_handler(
        Extension(state.clone()),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v["rules"][0]["service_url"],
        ["http", "://127.0.0.1:8080"].concat()
    );

    assert_eq!(
        pprof_index(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default())
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        pprof_heap(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default())
        )
        .await
        .status(),
        StatusCode::NOT_IMPLEMENTED
    );
    assert_eq!(
        pprof_goroutine(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default())
        )
        .await
        .status(),
        StatusCode::NOT_IMPLEMENTED
    );
}

#[tokio::test]
async fn ready_endpoint_returns_503_when_draining() {
    let state = make_state();
    if let Some(tracker) = &state.conn_tracker {
        tracker.set_state(0, ConnState::Draining);
    }
    let resp = ready_handler(
        Extension(state),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["ready"], false);
    assert_eq!(v["draining"], true);
}

#[test]
fn authorized_checks_tokens_and_headers() {
    let mut st = (*make_state()).clone();
    st.admin_token = Some("secret-tok".into());
    st.loopback = false;

    assert!(!authorized(&st, &HeaderMap::new(), &None, &None));
    assert!(authorized(
        &st,
        &HeaderMap::new(),
        &Some("secret-tok".into()),
        &None
    ));
    assert!(authorized(
        &st,
        &HeaderMap::new(),
        &None,
        &Some("secret-tok".into())
    ));

    let mut hdrs = HeaderMap::new();
    hdrs.insert("authorization", "Bearer secret-tok".parse().unwrap());
    assert!(authorized(&st, &hdrs, &None, &None));

    let mut hdrs2 = HeaderMap::new();
    hdrs2.insert("x-admin-token", "secret-tok".parse().unwrap());
    assert!(authorized(&st, &hdrs2, &None, &None));
}

#[tokio::test]
async fn ui_handler_serves_react_shell_and_json_endpoints_enforce_auth() {
    let mut st = (*make_state()).clone();
    st.admin_token = Some("secret-tok".into());
    st.loopback = false;
    let state = Arc::new(st);

    // Shell is intentionally reachable without a token so operators can authenticate in the UI.
    let shell_unauth = ui_handler(
        Extension(state.clone()),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(shell_unauth.status(), StatusCode::OK);
    let shell_unauth_body = axum::body::to_bytes(shell_unauth.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&shell_unauth_body).contains("<div id=\"root\"></div>"));

    // Management data endpoints reject unauthenticated requests with 401.
    let ingress_unauth = ingress_handler(
        Extension(state.clone()),
        HeaderMap::new(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(ingress_unauth.status(), StatusCode::UNAUTHORIZED);

    let mut hdrs = HeaderMap::new();
    hdrs.insert("authorization", "Bearer secret-tok".parse().unwrap());
    let ingress_auth = ingress_handler(
        Extension(state.clone()),
        hdrs.clone(),
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(ingress_auth.status(), StatusCode::OK);

    // Poisoned reload_status falls back cleanly without panicking.
    let rs = Arc::new(std::sync::Mutex::new(crate::ReloadStatus {
        applied_version: 42,
        remotely_managed: true,
        reload_count: 7,
        ..Default::default()
    }));
    let rs_clone = rs.clone();
    let _ = std::thread::spawn(move || {
        let _guard = rs_clone.lock().unwrap();
        panic!("simulated poison");
    })
    .join();
    assert!(rs.is_poisoned());
    let mut poisoned_st = (*state).clone();
    poisoned_st.reload_status = Some(rs);
    let reload_resp = reload_handler(
        Extension(Arc::new(poisoned_st)),
        hdrs,
        Query(HostDetailsQuery::default()),
    )
    .await;
    assert_eq!(reload_resp.status(), StatusCode::OK);
}

#[test]
fn log_filters_matches_level_target_and_search() {
    let f = LogFilters {
        level: Some("warn".into()),
        target: Some("opentun".into()),
        search: Some("timeout".into()),
    };
    assert!(f.matches(r#"{"level":"ERROR","target":"opentun::proxy","msg":"timeout"}"#));
    assert!(!f.matches(r#"{"level":"INFO","target":"opentun::proxy","msg":"timeout"}"#));
    assert!(!f.matches(r#"{"level":"ERROR","target":"other","msg":"timeout"}"#));
    assert!(!f.matches(r#"{"level":"ERROR","target":"opentun::proxy","msg":"ok"}"#));
    assert!(level_at_least("warning", "warn"));
    assert!(!level_at_least("debug", "info"));

    let mut dyn_f = LogFilters::default();
    dyn_f.apply_json(r#"{"level":" warn ","target":" opentun ","search":" err "}"#);
    assert_eq!(dyn_f.level.as_deref(), Some("warn"));
    assert_eq!(dyn_f.target.as_deref(), Some("opentun"));
    assert_eq!(dyn_f.search.as_deref(), Some("err"));
    dyn_f.apply_json(r#"{"level":"","target":" ","search":""}"#);
    assert!(dyn_f.level.is_none());
    assert!(dyn_f.target.is_none());
    assert!(dyn_f.search.is_none());
}

#[tokio::test]
async fn diagnostic_bundle_aliases_and_serve_shutdown() {
    let state = make_state();
    assert_eq!(diagnostic_bundle_build(&state)["status"], "ok");
    assert_eq!(generate_diagnostic_bundle(&state)["status"], "ok");
    assert_eq!(make_diagnostic_bundle(&state)["status"], "ok");
    assert_eq!(create_diagnostic_bundle(&state)["status"], "ok");

    for resp in [
        diagnostic_bundle(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
            ClientAddr(None),
        )
        .await,
        bundle_handler(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
            ClientAddr(None),
        )
        .await,
        bundle(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
            ClientAddr(None),
        )
        .await,
        diagnostics_bundle_handler(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
            ClientAddr(None),
        )
        .await,
        diagnostic_bundle_endpoint(
            Extension(state.clone()),
            HeaderMap::new(),
            Query(HostDetailsQuery::default()),
            ClientAddr(None),
        )
        .await,
    ] {
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let token = tokio_util::sync::CancellationToken::new();
    let cfg = ManagementConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        label: "unit-test".into(),
        enable_diagnostics: true,
        ..Default::default()
    };
    token.cancel();
    assert!(serve_management_with_shutdown(cfg, token).await.is_ok());
}
