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
                        ("GET", "/" | "/ui") => (
                            "200 OK",
                            "text/html; charset=utf-8",
                            render_client_ui_html(),
                        ),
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
                        ("POST", p) if p.starts_with("/api/services/") && p.ends_with("/disconnect") => {
                            let id = p
                                .strip_prefix("/api/services/")
                                .and_then(|s| s.strip_suffix("/disconnect"))
                                .unwrap_or("");
                            if id.is_empty() || id.contains('/') {
                                ("404 Not Found", "application/json", r#"{"error":"not found"}"#.into())
                            } else if state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .disconnect_service(id)
                            {
                                ("200 OK", "application/json", r#"{"ok":true}"#.into())
                            } else {
                                ("404 Not Found", "application/json", r#"{"error":"service not found"}"#.into())
                            }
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
