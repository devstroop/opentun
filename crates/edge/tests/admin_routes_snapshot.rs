use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::time::{sleep, Duration};

use opentun_control::admin::{build_admin_router, AdminState, Registry};

fn make_state() -> Arc<AdminState> {
    Arc::new(AdminState {
        admin_token: None,
        registry: Registry::new(),
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            Duration::from_secs(60),
        )),
        audit_log: Arc::new(opentun_control::admin::AuditLog::default()),
        edge_state: None,
        edge_addr: None,
        listen_addr: None,
        edges: opentun_control::admin::EdgeDirectory::new(),
    })
}

async fn spawn_server() -> (String, tokio::task::AbortHandle) {
    let state = make_state();
    let router = build_admin_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (format!("http://{}", addr), handle.abort_handle())
}

#[tokio::test]
async fn admin_rest_routes_smoke() {
    let (base, abort) = spawn_server().await;
    let client = reqwest::Client::new();

    // Basic health/version endpoints.
    for path in [
        "/ping", "/health", "/healthz", "/ready", "/readyz", "/version",
    ] {
        let resp = client
            .get(format!("{}{}", base, path))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{} -> {}", path, resp.status());
    }

    // Bare SPA paths serve HTML (not JSON).
    for path in [
        "/",
        "/ui",
        "/overview",
        "/tunnels",
        "/edges",
        "/routing",
        "/tenants",
        "/audit",
        "/system",
    ] {
        let resp = client
            .get(format!("{}{}", base, path))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{} -> {}", path, resp.status());
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("text/html"), "{} content-type={}", path, ct);
    }

    // Canonical /api/v1/* endpoints return JSON without deprecation headers.
    for path in [
        "/api/v1/tunnels",
        "/api/v1/connections",
        "/api/v1/registry",
        "/api/v1/local-configuration",
        "/api/v1/tenants",
        "/api/v1/usage",
        "/api/v1/edges",
        "/api/v1/hostname-mappings",
        "/api/v1/audit",
        "/api/v1/diagnostics/bundle",
    ] {
        let resp = client
            .get(format!("{}{}", base, path))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{} -> {}", path, resp.status());
        assert!(
            resp.headers().get("deprecation").is_none(),
            "{} should not be marked deprecated",
            path
        );
        let _ = resp.json::<serde_json::Value>().await.unwrap();
    }

    // Deprecated /admin/* aliases still return JSON with Deprecation header.
    for path in [
        "/admin/tunnels",
        "/admin/registry",
        "/admin/diagnostics/bundle",
    ] {
        let resp = client
            .get(format!("{}{}", base, path))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{} -> {}", path, resp.status());
        assert_eq!(
            resp.headers()
                .get("deprecation")
                .and_then(|v| v.to_str().ok()),
            Some("true"),
            "{} missing deprecation header",
            path
        );
        let _ = resp.json::<serde_json::Value>().await.unwrap();
    }

    // Removed bare JSON and unversioned /api/* routes return 404.
    for path in [
        "/status",
        "/connections",
        "/registry",
        "/usage",
        "/local-configuration",
        "/api/tunnels",
        "/api/tenants",
        "/api/usage",
        "/diagnostic/bundle",
        "/diagnostics/bundle",
        "/bundle",
    ] {
        let resp = client
            .get(format!("{}{}", base, path))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::NOT_FOUND,
            "{} -> {}",
            path,
            resp.status()
        );
    }

    // Cordon GET/POST.
    let resp = client
        .get(format!("{}/api/v1/cordon", base))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let resp = client
        .post(format!("{}/api/v1/cordon", base))
        .json(&serde_json::json!({"cordoned": false}))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // Hostname mappings endpoint accepts empty update.
    let resp = client
        .post(format!("{}/api/v1/hostname-mappings", base))
        .json(&serde_json::json!({"mappings": [], "remove": []}))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "hostname-mappings -> {}",
        resp.status()
    );

    abort.abort();
    let _ = sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn admin_ws_echo() {
    use tokio_tungstenite::connect_async;
    let (base, abort) = spawn_server().await;
    let ws_url = base.replace("http://", "ws://") + "/api/v1/ws";
    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    // First message is the connected notification.
    if let Some(Ok(Message::Text(t))) = ws.next().await {
        let v: serde_json::Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["type"], "admin");
        assert_eq!(v["message"], "connected");
    } else {
        panic!("expected connected message");
    }

    ws.send(Message::Text("hello".into())).await.unwrap();
    if let Some(Ok(Message::Text(t))) = ws.next().await {
        assert_eq!(t, "echo: hello");
    } else {
        panic!("expected echo");
    }

    let _ = ws.close(None).await;
    abort.abort();
    let _ = sleep(Duration::from_millis(50)).await;
}
