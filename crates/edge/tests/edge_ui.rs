#![cfg(feature = "dev-tls")]

use opentun_control::policy::OidcConfig;
use opentun_core::tls::dev_client_config;
use opentun_edge::eyeball::run_eyeball_listener;
use opentun_edge::registry::EdgeState;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_test_edge(state: Arc<EdgeState>) -> SocketAddr {
    let eyeball_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eyeball_addr = eyeball_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = run_eyeball_listener(eyeball_listener, state).await;
    });
    eyeball_addr
}

async fn send_eyeball_request(addr: SocketAddr, raw_req: &str) -> (String, String) {
    let connector = tokio_rustls::TlsConnector::from(dev_client_config());
    for _ in 0..100 {
        if let Ok(tcp) = tokio::net::TcpStream::connect(addr).await {
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            if let Ok(mut tls) = connector.connect(server_name, tcp).await {
                let _ = tls.write_all(raw_req.as_bytes()).await;
                let _ = tls.flush().await;
                let mut buf = Vec::new();
                if tls.read_to_end(&mut buf).await.is_ok() && !buf.is_empty() {
                    let full = String::from_utf8_lossy(&buf).to_string();
                    if let Some((head, body)) = full.split_once("\r\n\r\n") {
                        return (head.to_string(), body.to_string());
                    }
                    return (full, String::new());
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for eyeball response from {addr}");
}

#[tokio::test]
async fn html_error_negotiation_and_security_headers() {
    let state = Arc::new(EdgeState::new());
    state.mesh.set_local_id("ewr");
    let addr = spawn_test_edge(state.clone()).await;

    // 1. Browser request (Accept: text/html) to unknown host -> 404 HTML page
    let html_req = "GET /missing HTTP/1.1\r\nHost: unknown.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n";
    let (head, body) = send_eyeball_request(addr, html_req).await;
    let head_lower = head.to_ascii_lowercase();
    assert!(head.starts_with("HTTP/1.1 404"), "head: {head}");
    assert!(head_lower.contains("content-type: text/html; charset=utf-8"));
    assert!(head_lower.contains("cache-control: no-store"));
    assert!(head_lower.contains("x-content-type-options: nosniff"));
    assert!(head_lower.contains("x-frame-options: deny"));
    assert!(head_lower.contains("x-opentun-ray:"));
    assert!(body.contains("Error 404"));
    assert!(body.contains("Route not found"));
    assert!(body.contains("unknown.example.com"));
    assert!(body.contains("Edge PoP: <code>ewr</code>"));
    assert!(body.contains("Opentun Edge"));
    for forbidden in [
        "is_cordoned",
        "StreamLimiter",
        "eyeball.rs",
        "MAX_FRAME_SIZE",
        "RbacRule",
        "PolicyEngine",
        "pve-del",
        "Was this page helpful",
    ] {
        assert!(!body.contains(forbidden), "unexpected leak: {forbidden}");
    }

    // 2. API/CLI request (Accept: application/json) -> 404 plain text
    let api_req = "GET /missing HTTP/1.1\r\nHost: unknown.example.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    let (head, body) = send_eyeball_request(addr, api_req).await;
    let head_lower = head.to_ascii_lowercase();
    assert!(head.starts_with("HTTP/1.1 404"), "head: {head}");
    assert!(head_lower.contains("content-type: text/plain; charset=utf-8"));
    assert!(!body.contains("<!DOCTYPE html>"));

    // 3. Cordoned edge -> 503 HTML without leaking internal flag name
    state.set_cordoned(true);
    let cordon_req =
        "GET / HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n";
    let (head, body) = send_eyeball_request(addr, cordon_req).await;
    assert!(head.starts_with("HTTP/1.1 503"), "head: {head}");
    assert!(body.contains("Error 503"));
    assert!(body.contains("Service unavailable"));
    assert!(!body.contains("is_cordoned"));
}

#[tokio::test]
async fn cdn_cgi_trace_and_edge_status_endpoints() {
    let state = Arc::new(EdgeState::new());
    state.mesh.set_local_id("iad");
    state.mesh.set_region("us-east");
    let addr = spawn_test_edge(state.clone()).await;

    // 1. /cdn-cgi/trace
    let trace_req =
        "GET /cdn-cgi/trace HTTP/1.1\r\nHost: status.example.com\r\nConnection: close\r\n\r\n";
    let (head, body) = send_eyeball_request(addr, trace_req).await;
    assert!(head.starts_with("HTTP/1.1 200"), "head: {head}");
    assert!(body.contains("fl=opentun-edge\n"));
    assert!(body.contains("h=status.example.com\n"));
    assert!(body.contains("colo=iad\n"));
    assert!(body.contains("ray="));

    // 2. /_edge/status JSON
    let json_req = "GET /_edge/status HTTP/1.1\r\nHost: status.example.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    let (head, body) = send_eyeball_request(addr, json_req).await;
    assert!(head.starts_with("HTTP/1.1 200"), "head: {head}");
    assert!(head
        .to_ascii_lowercase()
        .contains("content-type: application/json; charset=utf-8"));
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["status"], "operational");
    assert_eq!(parsed["pop"], "iad");
    assert_eq!(parsed["region"], "us-east");
    assert_eq!(parsed["cordoned"], false);

    // 3. /_edge/status HTML
    let html_req = "GET /_edge/status HTTP/1.1\r\nHost: status.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n";
    let (head, body) = send_eyeball_request(addr, html_req).await;
    assert!(head.starts_with("HTTP/1.1 200"), "head: {head}");
    assert!(body.contains("Edge Status"));
    assert!(body.contains("Operational"));
    assert!(body.contains("iad"));
    assert!(body.contains("us-east"));

    // 4. Cordoned edge still serves /_edge/status and reports cordoned
    state.set_cordoned(true);
    let (head, body) = send_eyeball_request(addr, json_req).await;
    assert!(head.starts_with("HTTP/1.1 200"), "head: {head}");
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["status"], "cordoned");
    assert_eq!(parsed["cordoned"], true);
}

#[tokio::test]
async fn oidc_access_gate_and_logout_pages() {
    let state = Arc::new(EdgeState::new());
    {
        let mut g = state.oidc_config.lock().unwrap();
        *g = Some(OidcConfig {
            issuer: Some("https://idp.example.com/realms/acme".into()),
            client_id: Some("opentun-edge".into()),
            redirect_uri: Some("https://app.example.com/auth/callback".into()),
            ..Default::default()
        });
    }
    let addr = spawn_test_edge(state).await;

    // 1. Browser /auth/login renders Askama Zero Trust gate
    let login_req = "GET /auth/login?redirect=%2Fdashboard HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n";
    let (head, body) = send_eyeball_request(addr, login_req).await;
    assert!(head.starts_with("HTTP/1.1 200"), "head: {head}");
    assert!(body.contains("Sign in to continue"));
    assert!(body.contains("idp.example.com"));
    assert!(body.contains("/auth/login?start=1&#38;redirect=/dashboard"));

    // 2. Browser /auth/logout clears cookie and renders Signed out page
    let logout_req = "GET /auth/logout HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n";
    let (head, body) = send_eyeball_request(addr, logout_req).await;
    let head_lower = head.to_ascii_lowercase();
    assert!(head.starts_with("HTTP/1.1 200"), "head: {head}");
    assert!(head_lower.contains("set-cookie: opentun_session=;"));
    assert!(head_lower.contains("max-age=0"));
    assert!(body.contains("Signed out"));
    assert!(body.contains("app.example.com"));

    // 3. Non-browser /auth/logout keeps 302 redirect
    let api_logout = "GET /auth/logout HTTP/1.1\r\nHost: app.example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    let (head, _) = send_eyeball_request(addr, api_logout).await;
    let head_lower = head.to_ascii_lowercase();
    assert!(head.starts_with("HTTP/1.1 302"), "head: {head}");
    assert!(head_lower.contains("location: /"));
    assert!(head_lower.contains("max-age=0"));

    // 4. Unauthenticated GET to protected app redirects to /auth/login
    let redir_req = "GET /dashboard HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n";
    let (head, _) = send_eyeball_request(addr, redir_req).await;
    assert!(head.starts_with("HTTP/1.1 302"), "head: {head}");
    assert!(head
        .to_ascii_lowercase()
        .contains("location: /auth/login?redirect=/dashboard"));
}

#[tokio::test]
async fn app_launcher_and_quick_preview_routes() {
    let state = Arc::new(EdgeState::new());
    state.mesh.set_local_id("ewr");
    state
        .hostname_to_tunnel
        .insert("grafana.example.com".into(), [0x42u8; 16]);
    state
        .hostname_to_tunnel
        .insert("status.example.com".into(), [0x43u8; 16]);
    state
        .hostname_to_tunnel
        .insert("app.example.com".into(), [0x44u8; 16]);
    {
        let mut rules = state.rbac_rules.lock().unwrap();
        rules.push(opentun_control::policy::RbacRule {
            host: Some("grafana.example.com".into()),
            allow_anonymous: true,
            ..Default::default()
        });
        rules.push(opentun_control::policy::RbacRule {
            host: Some("app.example.com".into()),
            required_role: Some("admin".into()),
            ..Default::default()
        });
    }
    let addr = spawn_test_edge(state).await;

    // 1. /_edge/apps renders Authorized Applications launcher
    let (head, body) = send_eyeball_request(
        addr,
        "GET /_edge/apps HTTP/1.1\r\nHost: edge.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "head: {head}");
    assert!(body.contains("grafana.example.com"));
    assert!(!body.contains("status.example.com"));
    assert!(!body.contains("app.example.com"));
    assert!(body.contains("https://grafana.example.com/"));

    // 2. Ephemeral quick-preview host renders interstitial warning until acknowledged (with or without :port)
    let (head, body) = send_eyeball_request(
        addr,
        "GET /demo HTTP/1.1\r\nHost: demo.tryopentun.dev:8443\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "head: {head}");
    assert!(body.contains("Temporary Tunnel Preview"));
    assert!(body.contains("/demo?opentun_preview_ack=1"));

    // 2b. Non-preview host with 32-hex first label does not trigger preview warning
    let (head, _) = send_eyeball_request(
        addr,
        "GET /demo HTTP/1.1\r\nHost: 0123456789abcdef0123456789abcdef.example.com:8443\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 404"), "head: {head}");

    // 3. Acknowledged quick-preview request bypasses warning and proceeds to routing (404 here)
    let (head, _) = send_eyeball_request(
        addr,
        "GET /demo?opentun_preview_ack=1 HTTP/1.1\r\nHost: demo.tryopentun.dev\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 404"), "head: {head}");
}

#[tokio::test]
async fn eyeball_error_paths_and_auth_enforcement() {
    let state = Arc::new(EdgeState::new());
    state.mesh.set_local_id("sjc");
    let addr = spawn_test_edge(state.clone()).await;

    // 1. Invalid Host -> 400 Bad Request
    let (head, body) = send_eyeball_request(
        addr,
        "GET / HTTP/1.1\r\nHost: bad host!\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 400"), "head: {head}");
    assert!(body.contains("Bad request"));

    // 2. OIDC unconfigured -> 501 Not Implemented
    let (head, _) = send_eyeball_request(
        addr,
        "GET /auth/login HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "head for /auth/login: {head}"
    );
    state.oidc_auth_states.lock().unwrap().insert(
        "s1".into(),
        opentun_control::policy::OidcAuthRequest {
            state: "s1".into(),
            nonce: "n1".into(),
            code_verifier: "v1".into(),
            redirect: None,
            created_at: None,
        },
    );
    let (head, _) = send_eyeball_request(
        addr,
        "GET /auth/callback?code=abc&state=s1 HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        head.starts_with("HTTP/1.1 501"),
        "head for /auth/callback: {head}"
    );

    // 3. OIDC callback error/missing-code/unknown-state -> 400
    for path in [
        "/auth/callback?error=access_denied",
        "/auth/callback",
        "/auth/callback?code=abc&state=missing",
    ] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
        );
        let (head, _) = send_eyeball_request(addr, &req).await;
        assert!(head.starts_with("HTTP/1.1 400"), "head for {path}: {head}");
    }

    // 4. Request smuggling / oversized body checks -> 400 / 413
    for bad_headers in [
        "Content-Length: 1\r\nContent-Length: 2\r\n",
        "Content-Length: 1, 2\r\n",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n",
        "Transfer-Encoding: chunked, gzip\r\n",
    ] {
        let req = format!(
            "POST / HTTP/1.1\r\nHost: app.example.com\r\n{bad_headers}Accept: text/html\r\nConnection: close\r\n\r\n"
        );
        let (head, _) = send_eyeball_request(addr, &req).await;
        assert!(head.starts_with("HTTP/1.1 400"), "head: {head}");
    }
    let (head, body) = send_eyeball_request(
        addr,
        "POST / HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 999999999\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 413"), "head: {head}");
    assert!(body.contains("Payload too large"));

    // 5. Access token enforcement -> 401
    *state.access_token_hash_str.lock().unwrap() = Some("secret-hash".into());
    let (head, body) = send_eyeball_request(
        addr,
        "GET / HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 401"), "head: {head}");
    assert!(body.contains("Authentication required"));
    let (head, _) = send_eyeball_request(
        addr,
        "GET / HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer wrong\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 401"), "head: {head}");
    *state.access_token_hash_str.lock().unwrap() = None;

    // 6. JWT policy enforcement -> 401
    *state.jwt_policy.lock().unwrap() = Some(opentun_core::jwt::JwtPolicy::new(
        opentun_core::jwt::JwtConfig {
            secret: Some("jwt-secret".into()),
            ..Default::default()
        },
    ));
    let (head, _) = send_eyeball_request(
        addr,
        "GET / HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 401"), "head: {head}");
    let (head, _) = send_eyeball_request(
        addr,
        "GET / HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer invalid.jwt.token\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 401"), "head: {head}");
    *state.jwt_policy.lock().unwrap() = None;

    // 7. RBAC rule denial -> 403
    state
        .rbac_rules
        .lock()
        .unwrap()
        .push(opentun_control::policy::RbacRule {
            host: Some("app.example.com".into()),
            required_role: Some("admin".into()),
            ..Default::default()
        });
    let (head, body) = send_eyeball_request(
        addr,
        "GET / HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 403"), "head: {head}");
    assert!(body.contains("Access denied"));
    state.rbac_rules.lock().unwrap().clear();

    // 8. Draining tunnel -> 503 Service Unavailable
    let draining_tid = [0x11u8; 16];
    state
        .registry
        .register(opentun_edge::registry::ActiveConn::new(draining_tid, 0));
    state.drain_tunnel(draining_tid);
    state
        .hostname_to_tunnel
        .insert("status.example.com".into(), draining_tid);
    let (head, body) = send_eyeball_request(
        addr,
        "GET / HTTP/1.1\r\nHost: status.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 503"), "head: {head}");
    assert!(body.contains("Service unavailable"));

    // 9. Registered host with no active transport -> 502 Bad Gateway
    state
        .hostname_to_tunnel
        .insert("unknown.example.com".into(), [0x22u8; 16]);
    let (head, body) = send_eyeball_request(
        addr,
        "GET / HTTP/1.1\r\nHost: unknown.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 502"), "head: {head}");
    assert!(body.contains("Error 502"));

    // 10. Expired OIDC state -> 400 Bad Request
    state.oidc_auth_states.lock().unwrap().insert(
        "expired".into(),
        opentun_control::policy::OidcAuthRequest {
            state: "expired".into(),
            nonce: "n2".into(),
            code_verifier: "v2".into(),
            redirect: None,
            created_at: Some(1),
        },
    );
    let (head, _) = send_eyeball_request(
        addr,
        "GET /auth/callback?code=abc&state=expired HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 400"), "head: {head}");

    // 11. OIDC start=1 without discovery/issuer -> 502 Bad Gateway
    *state.oidc_config.lock().unwrap() = Some(OidcConfig::default());
    let (head, body) = send_eyeball_request(
        addr,
        "GET /auth/login?start=1 HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 502"), "head: {head}");
    assert!(body.contains("Error 502"));
}
