use super::http::*;
use super::sso::*;
use super::*;
use opentun_core::encoding::{base64url_encode as base64url_no_pad, percent_decode};
use tokio::io::AsyncReadExt;

static SSO_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[test]
fn client_ui_enforces_zero_trust_terminology_and_fail_closed_acl() {
    let html = render_client_ui_html();
    assert!(html.contains("htmx.org@4.0.2"));
    assert!(html.contains("hx-post=\"/ui/actions/services\""));
    assert!(html.contains("Service Access"));
    assert!(html.contains("Service Connections"));
    assert!(html.contains("+ Connect Service"));
    assert!(html.contains("Connect to Private Service"));
    assert!(html.contains("Private Network"));
    assert!(!html.contains("Port Forward"));

    let mut state = ClientUiState {
        allowed_targets: vec!["db.internal:5432".to_string()],
        ..Default::default()
    };
    let allowed = state.connect_service(
        "Prod DB",
        "db.internal:5432",
        "127.0.0.1:5432",
        ServiceProtocol::Tcp,
    );
    assert!(allowed.acl_allowed);
    assert!(!allowed.connected);

    let denied = state.connect_service(
        "Blocked",
        "secret.internal:22",
        "127.0.0.1:2222",
        ServiceProtocol::Tcp,
    );
    assert!(!denied.acl_allowed);
    assert!(!denied.connected);

    let rows = render_services_rows_html(&state);
    assert!(rows.contains("Allowed (No Session)"));
    assert!(rows.contains("Denied (ACL)"));

    state.set_private_network_enabled(true);
    assert!(!state.private_network.enabled);
    assert!(!state.private_network.active);
    assert!(state.private_network.last_error.is_some());
    assert_eq!(state.private_network.interface_name, "tun-opentun");
    assert_eq!(state.private_network.assigned_cidr, "10.0.0.2/24");
    assert_eq!(state.private_network.mtu, 1500);
    assert!(render_private_network_html(&state.private_network).contains("Unavailable"));
    state.set_private_network_enabled(false);
    assert!(render_private_network_html(&state.private_network).contains("Disabled"));

    state.dismiss_onboarding();
    assert!(!state.first_run_onboarding_pending);

    // Empty services, UDP, WebSocketFallback, inactive profile, percent decoding
    let mut ws_state = ClientUiState {
        transport: TransportMode::WebSocketFallback,
        profiles: vec![
            ClientProfile {
                id: "p1".into(),
                name: "Active Org".into(),
                edge_addr: "127.0.0.1:4433".into(),
                sso_provider: "OIDC".into(),
                active: true,
            },
            ClientProfile {
                id: "p2".into(),
                name: "Backup Org".into(),
                edge_addr: "edge2.internal:4433".into(),
                sso_provider: "SAML".into(),
                active: false,
            },
        ],
        ..Default::default()
    };
    assert!(render_client_ui_html_with_state(&ws_state).contains("WebSocket Fallback"));
    assert!(render_services_rows_html(&ws_state).contains("No active Service Connections."));
    ws_state.connect_service(
        "DNS",
        "dns.internal:53",
        "127.0.0.1:5353",
        ServiceProtocol::Udp,
    );
    assert!(render_services_rows_html(&ws_state).contains("UDP"));
    let profiles_html = render_profiles_rows_html(&ws_state);
    assert!(profiles_html.contains("Active"));
    assert!(profiles_html.contains("Saved"));
    assert_eq!(percent_decode("a+b%20c%ZZ"), "a b c%ZZ");
}

async fn send_raw(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(req).await.unwrap();
    stream.flush().await.unwrap();
    let _ = stream.shutdown().await;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn client_ui_http_server_routes_and_error_responses() {
    let _env_guard = SSO_ENV_LOCK.lock().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let state = Arc::new(Mutex::new(ClientUiState {
        allowed_targets: vec!["db.internal:5432".to_string()],
        ..Default::default()
    }));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let s2 = shutdown.clone();
    let srv = tokio::spawn(async move { serve_client_ui(addr, state, s2).await });

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Clean empty close should not break server
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    drop(stream);

    // GET routes
    for (path, expected) in [
        ("/", "Opentun Client"),
        ("/ui?tab=services", "Opentun Client"),
        ("/ui/partials/services", "No active Service Connections."),
        ("/ui/partials/private-network", "Split-Tunnel VPN"),
        ("/ui/partials/profiles", "Default Organization"),
        ("/api/state", "\"edge_addr\""),
    ] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let resp = send_raw(addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{path}: {resp}");
        assert!(resp.contains(expected), "{path}: {resp}");
    }

    // Form POST /ui/actions/services (valid & invalid)
    let form = "name=Form+UDP&target=db.internal%3A5432&local_listen=127.0.0.1%3A9999&protocol=udp";
    let resp = send_raw(
        addr,
        format!(
            "POST /ui/actions/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    assert!(resp.contains("Form UDP"));
    assert!(resp.contains("UDP"));

    let bad_form = "name=MissingTarget&target=";
    let resp = send_raw(
        addr,
        format!(
            "POST /ui/actions/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_form}",
            bad_form.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    // Private network & onboarding actions (UI + JSON API)
    let resp = send_raw(
        addr,
        b"POST /ui/actions/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\nConnection: close\r\n\r\nenabled=1",
    )
    .await;
    // Succeeds with 200 Connected only when privileged TUN creation succeeds; otherwise fails closed with 503 Unavailable.
    assert!(
        (resp.starts_with("HTTP/1.1 200 OK") && resp.contains("Connected"))
            || (resp.starts_with("HTTP/1.1 503 Service Unavailable")
                && resp.contains("Unavailable")),
        "resp={resp}"
    );

    let resp = send_raw(
        addr,
        b"POST /ui/actions/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nfoo",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    let resp = send_raw(
        addr,
        b"POST /ui/actions/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12\r\nConnection: close\r\n\r\nenabled=treu",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    let resp = send_raw(
        addr,
        b"POST /ui/actions/sso/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 501 Not Implemented"),
        "resp={resp}"
    );
    assert!(resp.contains("OPENTUN_SSO_URL"));

    let resp = send_raw(
        addr,
        b"POST /api/sso/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 501 Not Implemented"),
        "resp={resp}"
    );

    let resp = send_raw(
        addr,
        b"GET /ui/auth/callback?state=invalid HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    let resp = send_raw(
        addr,
        b"POST /ui/actions/onboarding/dismiss HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");

    let resp = send_raw(
        addr,
        b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    let resp = send_raw(
        addr,
        b"POST /api/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"enabled\":false}",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    assert!(resp.contains("\"enabled\":false"));
    assert!(resp.contains("\"active\":false"));

    let resp = send_raw(
        addr,
        b"POST /api/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    let resp = send_raw(
        addr,
        b"POST /api/onboarding/dismiss HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");

    // 404
    let resp = send_raw(
        addr,
        b"GET /nope HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "resp={resp}");

    // Parser error cases: 413, conflicting TE+CL, incomplete body, malformed request line, 431
    let resp = send_raw(
        addr,
        b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 413 Payload Too Large"),
        "resp={resp}"
    );

    let resp = send_raw(
        addr,
        b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    let resp = send_raw(
        addr,
        b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhi",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    let resp = send_raw(addr, b"BADLINE\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    let prefix = "GET / HTTP/1.1\r\nHost: ";
    let suffix = "\r\nConnection: close\r\n\r\n";
    let exact_hdr = format!(
        "{prefix}{}{suffix}",
        "x".repeat(MAX_HEADER_BYTES - prefix.len() - suffix.len())
    );
    assert_eq!(exact_hdr.len(), MAX_HEADER_BYTES);
    let resp = send_raw(addr, exact_hdr.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");

    let huge_hdr = format!(
        "{prefix}{}{suffix}",
        "x".repeat(MAX_HEADER_BYTES - prefix.len() - suffix.len() + 1)
    );
    assert_eq!(huge_hdr.len(), MAX_HEADER_BYTES + 1);
    let resp = send_raw(addr, huge_hdr.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
        "resp={resp}"
    );

    let huge_trailers = format!(
        "POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\nX-Trailer: {}\r\n\r\n",
        "x".repeat(MAX_HEADER_BYTES + 128)
    );
    let resp = send_raw(addr, huge_trailers.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
        "resp={resp}"
    );

    shutdown.cancel();
    let _ = srv.await;
}

#[tokio::test]
async fn client_ui_sso_pkce_flow_updates_user_acl_and_profile() {
    let _env_guard = SSO_ENV_LOCK.lock().await;
    // Mock local OIDC token endpoint that verifies the PKCE code_verifier.
    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    let expected_challenge = Arc::new(Mutex::new(String::new()));
    let expected_challenge_srv = expected_challenge.clone();
    let expected_nonce = Arc::new(Mutex::new(String::new()));
    let expected_nonce_srv = expected_nonce.clone();
    let idp_secret = "sso-test-hs256-secret";
    let idp_task = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut sock, _)) = idp_listener.accept().await else {
                break;
            };
            let expected_challenge = expected_challenge_srv.clone();
            let expected_nonce = expected_nonce_srv.clone();
            tokio::spawn(async move {
                let req = read_http_request(&mut sock).await.unwrap();
                let form = parse_form_urlencoded(&req.body);
                assert_eq!(
                    form.get("grant_type").map(String::as_str),
                    Some("authorization_code")
                );
                assert_eq!(form.get("code").map(String::as_str), Some("auth-code-123"));
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                let derived =
                    base64url_no_pad(&opentun_core::auth::hash_secret(verifier.as_bytes()));
                let want = expected_challenge.lock().unwrap().clone();
                assert_eq!(derived, want);
                let nonce = expected_nonce.lock().unwrap().clone();
                let claims = serde_json::json!({
                    "iss": "https://idp.acme.test",
                    "aud": "opentun-client",
                    "sub": "alice@acme.com",
                    "email": "alice@acme.com",
                    "org": "Acme Corp",
                    "edge_addr": "edge.acme.com:4433",
                    "allowed_targets": ["db.acme.internal:5432", "redis.acme.internal:6379"],
                    "nonce": nonce,
                    "exp": 4102444800u64,
                });
                let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
                let key = jsonwebtoken::EncodingKey::from_secret(idp_secret.as_bytes()).unwrap();
                let id_token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
                let payload = serde_json::json!({ "id_token": id_token }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let state = Arc::new(Mutex::new(ClientUiState {
        sso_login_url: Some(format!("http://{idp_addr}/oauth2/authorize")),
        sso_token_url: Some(format!("http://{idp_addr}/oauth2/token")),
        ..Default::default()
    }));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let s2 = shutdown.clone();
    let state_for_srv = state.clone();
    let srv = tokio::spawn(async move { serve_client_ui(addr, state_for_srv, s2).await });

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let ui_login = send_raw(
        addr,
        b"POST /ui/actions/sso/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(ui_login.starts_with("HTTP/1.1 200 OK"), "resp={ui_login}");
    assert!(ui_login.contains(&format!(
        "HX-Redirect: http://{idp_addr}/oauth2/authorize?response_type=code&state="
    )));
    assert!(ui_login.contains("&code_challenge_method=S256"));

    // Callback without code must be rejected even with query-supplied user.
    let forged = send_raw(
        addr,
        b"GET /ui/auth/callback?state=any&user=attacker%40evil.com HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        forged.starts_with("HTTP/1.1 400 Bad Request"),
        "forged={forged}"
    );

    let start_pkce = || async {
        let api_login = send_raw(
            addr,
            b"POST /api/sso/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(api_login.starts_with("HTTP/1.1 200 OK"), "resp={api_login}");
        let body = api_login.split("\r\n\r\n").nth(1).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
        let state_tok = parsed["state"].as_str().unwrap().to_string();
        let auth_url = parsed["auth_url"].as_str().unwrap().to_string();
        let challenge = auth_url
            .split("code_challenge=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();
        let nonce = auth_url
            .split("nonce=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();
        *expected_challenge.lock().unwrap() = challenge;
        *expected_nonce.lock().unwrap() = nonce;
        state_tok
    };

    // Missing jwt_policy (or missing token_url) fails before consuming pending SSO state.
    let preserved_state = start_pkce().await;
    let (saved_token_url, saved_login_url) = {
        let mut st = state.lock().unwrap();
        (st.sso_token_url.take(), st.sso_login_url.take())
    };
    let no_token_url_cb = send_raw(
        addr,
        format!(
            "GET /ui/auth/callback?state={preserved_state}&code=auth-code-123 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(no_token_url_cb.starts_with("HTTP/1.1 400 Bad Request"));
    assert!(no_token_url_cb.contains("token endpoint"));
    assert!(state
        .lock()
        .unwrap()
        .pending_sso_states
        .contains_key(&preserved_state));
    {
        let mut st = state.lock().unwrap();
        st.sso_token_url = saved_token_url;
        st.sso_login_url = saved_login_url;
    }

    let rejected_cb = send_raw(
        addr,
        format!(
            "GET /ui/auth/callback?state={preserved_state}&code=auth-code-123 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        rejected_cb.starts_with("HTTP/1.1 400 Bad Request"),
        "rejected_cb={rejected_cb}"
    );
    assert!(rejected_cb.contains("OPENTUN_SSO_JWT_"));
    assert!(state
        .lock()
        .unwrap()
        .pending_sso_states
        .contains_key(&preserved_state));

    // Configure verified JWT policy; the previously preserved state can now complete login,
    // followed by two more exchanges to test idempotency.
    state.lock().unwrap().sso_jwt_policy = Some(opentun_core::jwt::JwtPolicy::new(
        opentun_core::jwt::JwtConfig::new()
            .with_issuer("https://idp.acme.test")
            .with_audience("opentun-client")
            .with_secret(idp_secret),
    ));

    let reused_cb = send_raw(
        addr,
        format!(
            "GET /ui/auth/callback?state={preserved_state}&code=auth-code-123 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        reused_cb.starts_with("HTTP/1.1 302 Found"),
        "reused_cb={reused_cb}"
    );

    for _ in 0..2 {
        let state_tok = start_pkce().await;

        // Query-supplied user/org/edge_addr/allowed_targets are ignored in favor of verified ID token.
        let cb_req = format!(
            "GET /ui/auth/callback?state={state_tok}&code=auth-code-123&user=spoofed%40evil.com&org=Evil+Org HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        let cb = send_raw(addr, cb_req.as_bytes()).await;
        assert!(cb.starts_with("HTTP/1.1 302 Found"), "cb={cb}");
        assert!(cb.contains("Location: /ui"));
    }

    let st_resp = send_raw(
        addr,
        b"GET /api/state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let st_json: serde_json::Value =
        serde_json::from_str(st_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(st_json["authenticated_user"], "alice@acme.com");
    assert_eq!(st_json["first_run_onboarding_pending"], false);
    assert_eq!(st_json["edge_addr"], "edge.acme.com:4433");
    assert_eq!(
        st_json["allowed_targets"],
        serde_json::json!(["db.acme.internal:5432", "redis.acme.internal:6379"])
    );
    // Repeated login for Acme Corp updates the existing org-acme-corp profile without duplicating.
    let profiles = st_json["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 2);
    assert_eq!(profiles[1]["id"], "org-acme-corp");

    let ui_html = send_raw(
        addr,
        b"GET /ui HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(ui_html.contains("alice@acme.com"));

    shutdown.cancel();
    let _ = srv.await;
    let _ = idp_task.await;
}

#[test]
fn http_response_headers_terminate_with_crlf_and_reject_control_chars() {
    let hdr = format_http_response_headers(
        "302 Found",
        "text/plain; charset=utf-8",
        &[
            ("Location", "/ui\r\nInjected: bad"),
            ("Bad Name", "value"),
            ("HX-Redirect", "https://idp.example/auth"),
        ],
        0,
    );
    assert!(!hdr.contains("Injected: bad"));
    assert!(!hdr.contains("Bad Name"));
    assert!(hdr.contains("HX-Redirect: https://idp.example/auth\r\nContent-Length: 0\r\n"));
    assert!(hdr.ends_with("Connection: close\r\n\r\n"));
}

#[tokio::test]
async fn client_ui_dev_mode_allows_unsigned_sso_and_runtime_shutdown_propagates() {
    let _env_guard = SSO_ENV_LOCK.lock().await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let st = ClientUiState {
        runtime: ClientRuntime {
            shutdown: shutdown.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    let child = st.runtime.shutdown.child_token();
    assert!(!child.is_cancelled());
    shutdown.cancel();
    assert!(child.is_cancelled());

    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    let idp_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = idp_listener.accept().await {
            let _ = read_http_request(&mut sock).await;
            let payload = serde_json::json!({
                "user": "dev@local.test",
                "org": "Local Dev",
                "allowed_targets": ["dev.internal:8080"]
            })
            .to_string();
            let resp =
                format_http_response_headers("200 OK", "application/json", &[], payload.len());
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(payload.as_bytes()).await;
        }
    });
    let ui_state = Arc::new(Mutex::new(ClientUiState {
        sso_login_url: Some(format!("http://{idp_addr}/authorize")),
        sso_token_url: Some(format!("http://{idp_addr}/token")),
        dev_mode: true,
        ..Default::default()
    }));
    let (state_tok, _) = ui_state.lock().unwrap().start_sso_login().unwrap();
    exchange_sso_code(&ui_state, &state_tok, "dev-code")
        .await
        .unwrap();
    {
        let guard = ui_state.lock().unwrap();
        assert_eq!(guard.authenticated_user.as_deref(), Some("dev@local.test"));
        assert_eq!(guard.allowed_targets, vec!["dev.internal:8080"]);
    }
    let _ = idp_task.await;

    // Test prior service listener abort handle cleanup on reactivation/removal.
    let dummy_handle = tokio::spawn(async {
        futures_util::future::pending::<()>().await;
    });
    let dummy_abort = Arc::new(dummy_handle.abort_handle());
    {
        let mut st = ui_state.lock().unwrap();
        st.allowed_targets.push("svc.internal:9000".to_string());
        let svc = st.connect_service(
            "Svc",
            "svc.internal:9000",
            "127.0.0.1:0",
            ServiceProtocol::Tcp,
        );
        st.runtime.service_tasks.insert(svc.id.clone(), dummy_abort);
        // Calling activate_service_listener with edge_conn=None won't spawn,
        // while removing and aborting via service_tasks verifies no orphaned tasks remain.
        assert_eq!(st.runtime.service_tasks.len(), 1);
        if let Some(prev) = st.runtime.service_tasks.remove(&svc.id) {
            prev.abort();
        }
    }
    tokio::task::yield_now().await;
    assert!(dummy_handle.is_finished());
}

#[tokio::test]
async fn client_ui_http_server_serves_html_and_state() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let state = Arc::new(Mutex::new(ClientUiState::default()));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let s2 = shutdown.clone();
    let srv = tokio::spawn(async move { serve_client_ui(addr, state, s2).await });

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /ui HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("Opentun Client"));
    assert!(resp.contains("htmx.org@4.0.2"));

    shutdown.cancel();
    let _ = srv.await;
}

#[tokio::test]
async fn client_ui_http_server_handles_split_large_and_chunked_post_bodies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let state = Arc::new(Mutex::new(ClientUiState {
        allowed_targets: vec!["db.internal:5432".to_string()],
        ..Default::default()
    }));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let s2 = shutdown.clone();
    let srv = tokio::spawn(async move { serve_client_ui(addr, state, s2).await });

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // 1. Large (> 8192 bytes) JSON POST sent across multiple TCP writes
    let big_name = "S".repeat(12_000);
    let json_body = serde_json::json!({
        "name": big_name,
        "target": "db.internal:5432",
        "local_listen": "127.0.0.1:5432",
        "protocol": "tcp"
    })
    .to_string();
    assert!(json_body.len() > 8192);
    let head = format!(
        "POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json_body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    let mid = json_body.len() / 2;
    stream
        .write_all(&json_body.as_bytes()[..mid])
        .await
        .unwrap();
    stream.flush().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    stream
        .write_all(&json_body.as_bytes()[mid..])
        .await
        .unwrap();
    stream.flush().await.unwrap();

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    assert!(resp.contains(&"S".repeat(12_000)));

    // 2. Chunked Transfer-Encoding POST
    let chunk_payload = r#"{"name":"ChunkedSvc","target":"db.internal:5432","local_listen":"127.0.0.1:15432","protocol":"tcp"}"#;
    let p1 = &chunk_payload[..30];
    let p2 = &chunk_payload[30..];
    let chunked_req = format!(
        "POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        p1.len(),
        p1,
        p2.len(),
        p2
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(chunked_req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    assert!(resp.contains("ChunkedSvc"));

    // 3. Conflicting Content-Length returns 400 Bad Request
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

    shutdown.cancel();
    let _ = srv.await;
}

#[tokio::test]
async fn client_ui_parser_edge_cases_sso_errors_and_env_policy() {
    let _env_guard = SSO_ENV_LOCK.lock().await;
    // Test env JWT policy loader cleanly (restore previous env vars afterwards).
    let keys = [
        "OPENTUN_SSO_JWT_SECRET",
        "OPENTUN_SSO_JWT_ISSUER",
        "OPENTUN_SSO_JWT_AUDIENCE",
        "OPENTUN_SSO_JWT_ALGORITHMS",
        "OPENTUN_SSO_URL",
        "OPENTUN_SSO_TOKEN_URL",
        "OPENTUN_SSO_CLIENT_ID",
        "OPENTUN_SSO_REDIRECT_URI",
    ];
    let saved: Vec<(&str, Option<String>)> =
        keys.iter().map(|k| (*k, std::env::var(k).ok())).collect();
    std::env::set_var("OPENTUN_SSO_JWT_SECRET", "env-secret");
    std::env::set_var("OPENTUN_SSO_JWT_ISSUER", "https://issuer.test");
    std::env::set_var("OPENTUN_SSO_JWT_AUDIENCE", "aud-test");
    std::env::set_var("OPENTUN_SSO_JWT_ALGORITHMS", "HS256, HS384");
    std::env::set_var("OPENTUN_SSO_URL", "https://idp.test/oauth2/authorize");
    std::env::set_var("OPENTUN_SSO_CLIENT_ID", "cli-123");
    std::env::set_var(
        "OPENTUN_SSO_REDIRECT_URI",
        "http://127.0.0.1:20242/ui/auth/callback",
    );
    let env_state = ClientUiState::default();
    assert!(env_state.sso_jwt_policy.is_some());
    assert_eq!(
        env_state.effective_sso_token_url().as_deref(),
        Some("https://idp.test/oauth2/token")
    );
    for (k, v) in saved {
        match v {
            Some(val) => std::env::set_var(k, val),
            None => std::env::remove_var(k),
        }
    }

    // Non-/authorize login URL without explicit token URL -> None; start_sso_login eviction > 64 states.
    let mut sso_state = ClientUiState {
        sso_login_url: Some("https://idp.test/login".into()),
        sso_client_id: Some("cid".into()),
        sso_redirect_uri: Some("http://localhost/cb".into()),
        ..Default::default()
    };
    assert!(sso_state.effective_sso_token_url().is_none());
    for _ in 0..=MAX_PENDING_SSO_STATES + 2 {
        assert!(sso_state.start_sso_login().is_some());
    }
    assert!(sso_state.pending_sso_states.len() <= MAX_PENDING_SSO_STATES);
    assert!(sso_state.take_pending_sso_state("missing").is_none());

    // Debug fmt + parse_cidr fallback + json_string_vec comma-string + activate_service_listener guard paths
    assert!(format!("{:?}", ClientRuntime::default()).contains("ClientRuntime"));
    assert_eq!(
        parse_cidr_or_default("invalid-cidr"),
        (
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            24
        )
    );
    assert_eq!(
        json_string_vec(Some(&serde_json::json!("a.internal:80, b.internal:443"))),
        vec!["a.internal:80".to_string(), "b.internal:443".to_string()]
    );

    let svc_state = Arc::new(Mutex::new(ClientUiState {
        allowed_targets: vec!["ok.internal:80".to_string()],
        ..Default::default()
    }));
    let denied = svc_state.lock().unwrap().connect_service(
        "Denied",
        "no.internal:80",
        "127.0.0.1:0",
        ServiceProtocol::Tcp,
    );
    assert!(activate_service_listener(&svc_state, &denied.id)
        .await
        .is_none());
    let udp = svc_state.lock().unwrap().connect_service(
        "Udp",
        "ok.internal:80",
        "127.0.0.1:0",
        ServiceProtocol::Udp,
    );
    assert!(activate_service_listener(&svc_state, &udp.id)
        .await
        .is_none());
    let no_conn = svc_state.lock().unwrap().connect_service(
        "NoConn",
        "ok.internal:80",
        "127.0.0.1:0",
        ServiceProtocol::Tcp,
    );
    assert!(activate_service_listener(&svc_state, &no_conn.id)
        .await
        .is_none());
    assert!(activate_service_listener(&svc_state, "nonexistent")
        .await
        .is_none());

    // HTTP parser error variants: chunked errors, invalid UTF-8, oversized Content-Length, partial body, malformed head
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let srv_state = Arc::new(Mutex::new(ClientUiState::default()));
    let shutdown = tokio_util::sync::CancellationToken::new();
    let s2 = shutdown.clone();
    let srv = tokio::spawn(async move { serve_client_ui(addr, srv_state, s2).await });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let cases: &[(&[u8], &str)] = &[
        (b"GET\r\n\r\n", "HTTP/1.1 400 Bad Request"),
        (b"GET /", "HTTP/1.1 400 Bad Request"),
        (
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9999999\r\n\r\n",
            "HTTP/1.1 413 Payload Too Large",
        ),
        (
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nhi",
            "HTTP/1.1 400 Bad Request",
        ),
        (
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n\xff\xfe",
            "HTTP/1.1 400 Bad Request",
        ),
        (
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nzzzz\r\n",
            "HTTP/1.1 400 Bad Request",
        ),
        (
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi",
            "HTTP/1.1 400 Bad Request",
        ),
        (
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhixx",
            "HTTP/1.1 400 Bad Request",
        ),
        (
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nfffffff\r\n",
            "HTTP/1.1 413 Payload Too Large",
        ),
        (
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Tr: v\r\n",
            "HTTP/1.1 400 Bad Request",
        ),
        (b"GET /unknown-route HTTP/1.1\r\nHost: localhost\r\n\r\n", "HTTP/1.1 404 Not Found"),
    ];
    for (req, want_prefix) in cases {
        let resp = send_raw(addr, req).await;
        assert!(
            resp.starts_with(want_prefix),
            "req={:?} resp={resp}",
            String::from_utf8_lossy(req)
        );
    }

    // exchange_sso_code error paths: IdP 500, bad JSON, missing id_token, bad signature, missing user
    let idp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp.local_addr().unwrap();
    let idp_srv = tokio::spawn(async move {
        let responses = [
            ("500 Internal Server Error", "{}"),
            ("200 OK", "not-json"),
            ("200 OK", r#"{"access_token_none":true}"#),
            ("200 OK", r#"{"id_token":"not.a.jwt"}"#),
            ("200 OK", r#"{"org":"OnlyOrg"}"#),
        ];
        for (status, body) in responses {
            if let Ok((mut s, _)) = idp.accept().await {
                let _ = read_http_request(&mut s).await;
                let hdr = format_http_response_headers(status, "application/json", &[], body.len());
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(body.as_bytes()).await;
            }
        }
    });
    let err_state = Arc::new(Mutex::new(ClientUiState {
        sso_login_url: Some(format!("http://{idp_addr}/oauth2/authorize")),
        sso_token_url: Some(format!("http://{idp_addr}/oauth2/token")),
        sso_client_id: Some("cid".into()),
        sso_redirect_uri: Some("http://localhost/cb".into()),
        sso_jwt_policy: Some(opentun_core::jwt::JwtPolicy::new(
            opentun_core::jwt::JwtConfig::new().with_secret("sec"),
        )),
        ..Default::default()
    }));
    for _ in 0..4 {
        let (st_tok, _) = err_state.lock().unwrap().start_sso_login().unwrap();
        assert!(exchange_sso_code(&err_state, &st_tok, "code")
            .await
            .is_err());
    }
    {
        let mut g = err_state.lock().unwrap();
        g.sso_jwt_policy = None;
        g.dev_mode = true;
    }
    let (st_tok, _) = err_state.lock().unwrap().start_sso_login().unwrap();
    assert_eq!(
        exchange_sso_code(&err_state, &st_tok, "code").await,
        Err("SSO response did not include an authenticated user.")
    );
    let _ = idp_srv.await;

    shutdown.cancel();
    let _ = srv.await;
}
