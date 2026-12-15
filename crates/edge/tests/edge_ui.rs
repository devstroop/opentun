#![cfg(feature = "dev-tls")]

use opentun_control::policy::OidcConfig;
use opentun_core::tls::dev_client_config;
use opentun_edge::registry::EdgeState;
use opentun_edge::server::{run_edge, EdgeConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_test_edge(state: Arc<EdgeState>) -> SocketAddr {
    let quic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let quic_addr = quic_listener.local_addr().unwrap();
    drop(quic_listener);

    let eyeball_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eyeball_addr = eyeball_listener.local_addr().unwrap();
    drop(eyeball_listener);

    let edge_cfg = EdgeConfig {
        quic_listen: quic_addr,
        eyeball_listen: eyeball_addr,
        access_token: None,
        access_token_hash: None,
    };
    tokio::spawn(run_edge(edge_cfg, state));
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
    assert!(body.contains("/auth/login?start=1&amp;redirect=%2Fdashboard"));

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
}
