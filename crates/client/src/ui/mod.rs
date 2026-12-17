//! Opentun Client UI state model & local status/control web server
//! (Pages 08 & 09 of opentun-v2-design).

pub mod http;
pub mod render;
pub mod sso;
pub mod state;
#[cfg(test)]
mod tests;

pub use render::*;
pub use state::*;

use http::{format_http_response_headers, read_http_request, HttpReadError};
use sso::exchange_sso_code;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

pub async fn serve_client_ui(
    listen: SocketAddr,
    state: Arc<Mutex<ClientUiState>>,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.runtime.shutdown = shutdown.clone();
    }
    let listener = TcpListener::bind(listen).await?;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            res = listener.accept() => {
                let (mut stream, _) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let parsed = match read_http_request(&mut stream).await {
                        Ok(req) => req,
                        Err(HttpReadError::Closed) => return,
                        Err(HttpReadError::Status(status, msg)) => {
                            let header = format_http_response_headers(
                                status,
                                "text/plain; charset=utf-8",
                                &[],
                                msg.len(),
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(msg.as_bytes()).await;
                            return;
                        }
                    };
                    let method = parsed.method.as_str();
                    let path = parsed.path.as_str();
                    let query = parsed.query.as_str();
                    let body = parsed.body.as_str();
                    let mut extra_headers: Vec<(&'static str, String)> = Vec::new();

                    let (status, ctype, resp_body) = match (method, path) {
                        ("GET", "/" | "/ui") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "text/html; charset=utf-8",
                                render_client_ui_html_with_state(&st),
                            )
                        }
                        ("GET", "/ui/partials/services") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "text/html; charset=utf-8",
                                render_services_rows_html(&st),
                            )
                        }
                        ("GET", "/ui/partials/private-network") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "text/html; charset=utf-8",
                                render_private_network_html(&st.private_network),
                            )
                        }
                        ("GET", "/ui/partials/profiles") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "text/html; charset=utf-8",
                                render_profiles_rows_html(&st),
                            )
                        }
                        ("POST", "/ui/actions/services") => {
                            let req_parsed = serde_json::from_str::<ConnectServiceReq>(body).ok().or_else(|| {
                                let form = parse_form_urlencoded(body);
                                let target = form.get("target")?.trim().to_string();
                                if target.is_empty() {
                                    return None;
                                }
                                let name = form
                                    .get("name")
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| "Private Service".to_string());
                                let local_listen = form
                                    .get("local_listen")
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| "127.0.0.1:18080".to_string());
                                let protocol = match form.get("protocol").map(|s| s.as_str()) {
                                    Some("udp") => ServiceProtocol::Udp,
                                    _ => ServiceProtocol::Tcp,
                                };
                                Some(ConnectServiceReq {
                                    name,
                                    target,
                                    local_listen,
                                    protocol,
                                })
                            });
                            if let Some(r) = req_parsed {
                                let conn = {
                                    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                    st.connect_service(r.name, r.target, r.local_listen, r.protocol)
                                };
                                if conn.acl_allowed {
                                    let _ = activate_service_listener(&state, &conn.id).await;
                                }
                                let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                                (
                                    "200 OK",
                                    "text/html; charset=utf-8",
                                    render_services_rows_html(&st),
                                )
                            } else {
                                (
                                    "400 Bad Request",
                                    "text/html; charset=utf-8",
                                    r#"<tr><td colspan="5" style="color:var(--err);">Target is required.</td></tr>"#
                                        .into(),
                                )
                            }
                        }
                        ("POST", "/ui/actions/private-network") => {
                            let enabled = serde_json::from_str::<TogglePrivateNetworkReq>(body)
                                .ok()
                                .map(|r| r.enabled)
                                .or_else(|| {
                                    parse_form_urlencoded(body).get("enabled").and_then(|v| {
                                        match v.trim() {
                                            "true" | "1" => Some(true),
                                            "false" | "0" => Some(false),
                                            _ => None,
                                        }
                                    })
                                });
                            if let Some(en) = enabled {
                                let res = apply_private_network(&state, en).await;
                                let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                                let status = if res.is_ok() {
                                    "200 OK"
                                } else {
                                    "503 Service Unavailable"
                                };
                                (
                                    status,
                                    "text/html; charset=utf-8",
                                    render_private_network_html(&st.private_network),
                                )
                            } else {
                                (
                                    "400 Bad Request",
                                    "text/html; charset=utf-8",
                                    r#"<div style="color:var(--err);">Invalid toggle payload.</div>"#.into(),
                                )
                            }
                        }
                        ("POST", "/ui/actions/sso/login") => {
                            let res = state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .start_sso_login();
                            if let Some((_st, auth_url)) = res {
                                extra_headers.push(("HX-Redirect", auth_url));
                                (
                                    "200 OK",
                                    "text/html; charset=utf-8",
                                    r#"<span>Redirecting to SSO...</span>"#.into(),
                                )
                            } else {
                                (
                                    "501 Not Implemented",
                                    "text/html; charset=utf-8",
                                    r#"<span style="color:var(--warn-ink);">SSO login URL is not configured (set OPENTUN_SSO_URL) or use Dismiss.</span>"#.into(),
                                )
                            }
                        }
                        ("GET", "/ui/auth/callback") => {
                            let params = parse_form_urlencoded(query);
                            let oauth_err = params.get("error").map(String::as_str).unwrap_or("");
                            let state_tok = params.get("state").map(String::as_str).unwrap_or("");
                            let code = params.get("code").map(String::as_str).unwrap_or("");
                            if !oauth_err.is_empty() || state_tok.is_empty() || code.is_empty() {
                                (
                                    "400 Bad Request",
                                    "text/html; charset=utf-8",
                                    r#"<div style="color:var(--err);">Missing authorization code or state.</div>"#.into(),
                                )
                            } else {
                                match exchange_sso_code(&state, state_tok, code).await {
                                    Ok(()) => {
                                        extra_headers.push(("Location", "/ui".to_string()));
                                        ("302 Found", "text/plain; charset=utf-8", String::new())
                                    }
                                    Err(msg) => (
                                        "400 Bad Request",
                                        "text/html; charset=utf-8",
                                        format!(
                                            r#"<div style="color:var(--err);">{}</div>"#,
                                            escape_html(msg)
                                        ),
                                    ),
                                }
                            }
                        }
                        ("POST", "/ui/actions/onboarding/dismiss") => {
                            state.lock().unwrap_or_else(|e| e.into_inner()).dismiss_onboarding();
                            ("200 OK", "text/html; charset=utf-8", String::new())
                        }
                        ("GET", "/api/state") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "application/json; charset=utf-8",
                                serde_json::to_string(&st).unwrap_or_else(|_| "{}".into()),
                            )
                        }
                        ("POST", "/api/services") => {
                            if let Ok(r) = serde_json::from_str::<ConnectServiceReq>(body) {
                                let mut conn = state
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .connect_service(r.name, r.target, r.local_listen, r.protocol);
                                if conn.acl_allowed {
                                    if let Some(active) = activate_service_listener(&state, &conn.id).await {
                                        conn = active;
                                    }
                                }
                                (
                                    "200 OK",
                                    "application/json; charset=utf-8",
                                    serde_json::to_string(&conn).unwrap_or_else(|_| "{}".into()),
                                )
                            } else {
                                ("400 Bad Request", "application/json", r#"{"error":"invalid payload"}"#.into())
                            }
                        }
                        ("POST", "/api/private-network") => {
                            if let Ok(r) = serde_json::from_str::<TogglePrivateNetworkReq>(body) {
                                match apply_private_network(&state, r.enabled).await {
                                    Ok(()) => {
                                        let pn = state
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .private_network
                                            .clone();
                                        (
                                            "200 OK",
                                            "application/json; charset=utf-8",
                                            serde_json::to_string(&pn).unwrap_or_else(|_| "{}".into()),
                                        )
                                    }
                                    Err(err) => (
                                        "503 Service Unavailable",
                                        "application/json",
                                        serde_json::json!({"error": err}).to_string(),
                                    ),
                                }
                            } else {
                                ("400 Bad Request", "application/json", r#"{"error":"invalid payload"}"#.into())
                            }
                        }
                        ("POST", "/api/sso/login") => {
                            let res = state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .start_sso_login();
                            if let Some((state_tok, auth_url)) = res {
                                (
                                    "200 OK",
                                    "application/json; charset=utf-8",
                                    serde_json::json!({"state": state_tok, "auth_url": auth_url})
                                        .to_string(),
                                )
                            } else {
                                (
                                    "501 Not Implemented",
                                    "application/json",
                                    r#"{"error":"sso not configured"}"#.into(),
                                )
                            }
                        }
                        ("POST", "/api/onboarding/dismiss") => {
                            state.lock().unwrap_or_else(|e| e.into_inner()).dismiss_onboarding();
                            ("200 OK", "application/json", r#"{"ok":true}"#.into())
                        }
                        _ => ("404 Not Found", "text/plain; charset=utf-8", "Not Found".into()),
                    };

                    let extra_refs: Vec<(&str, &str)> = extra_headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect();
                    let header =
                        format_http_response_headers(status, ctype, &extra_refs, resp_body.len());
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(resp_body.as_bytes()).await;
                });
            }
        }
    }
    Ok(())
}
