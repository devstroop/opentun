//! Minimal local HTTP surface for thin edges: /healthz, /readyz, /metrics, /admin/hostname-mappings.

use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::registry::EdgeState;

pub fn router(state: Option<Arc<EdgeState>>) -> Router {
    router_with_token(state, None)
}

pub fn router_with_token(state: Option<Arc<EdgeState>>, admin_token: Option<String>) -> Router {
    router_with_token_and_loopback(state, admin_token, false)
}

pub fn router_with_token_and_loopback(
    state: Option<Arc<EdgeState>>,
    admin_token: Option<String>,
    allow_unauth_loopback: bool,
) -> Router {
    let st = state.clone();
    let st_status = state.clone();
    let tok = admin_token.filter(|t| !t.trim().is_empty());
    let make_map_handler = || {
        let st = state.clone();
        let tok = tok.clone();
        move |headers: HeaderMap, body: Option<Json<serde_json::Value>>| {
            let st = st.clone();
            let tok = tok.clone();
            async move { handle_hostname_mappings(st, tok, allow_unauth_loopback, headers, body).await }
        }
    };
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/readyz",
            get(move || {
                let st = st.clone();
                async move {
                    let ready = st.as_ref().map(|s| !s.is_cordoned()).unwrap_or(true);
                    if ready {
                        (StatusCode::OK, "ready")
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
                    }
                }
            }),
        )
        .route(
            "/metrics",
            get(|| async {
                match opentun_core::metrics::get_prometheus() {
                    Some(h) => opentun_core::metrics::render(&h),
                    None => "# metrics\n".to_string(),
                }
            }),
        )
        .route(
            "/status",
            get(move || {
                let st = st_status.clone();
                async move {
                    Json(json!({
                        "cordoned": st.as_ref().map(|s| s.is_cordoned()).unwrap_or(false),
                        "draining": st.as_ref().map(|s| s.draining_tunnels()).unwrap_or_default(),
                    }))
                }
            }),
        )
        .route(
            "/admin/hostname-mappings",
            axum::routing::post(make_map_handler())
                .put(make_map_handler())
                .patch(make_map_handler())
                .delete(make_map_handler()),
        )
}

async fn handle_hostname_mappings(
    state: Option<Arc<EdgeState>>,
    admin_token: Option<String>,
    allow_unauth_loopback: bool,
    headers: HeaderMap,
    body: Option<Json<serde_json::Value>>,
) -> impl IntoResponse {
    if let Some(expected) = admin_token.as_deref() {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            })
            .or_else(|| headers.get("x-admin-token").and_then(|v| v.to_str().ok()));
        let ok = auth
            .map(|a| opentun_core::auth::ct_eq_str(a, expected))
            .unwrap_or(false);
        if !ok {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    } else if !allow_unauth_loopback {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(es) = state else {
        return Json(json!({"ok": true, "applied": 0})).into_response();
    };
    let payload = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    let updates = opentun_control::admin::parse_hostname_mapping_updates(&payload);
    if updates.replace {
        es.hostname_to_tunnel.clear();
        es.hostname_tenants.clear();
        for entry in es.tenant_hostname_to_tunnel.iter() {
            entry.value().clear();
        }
    }
    let clear_host = |norm: &str| {
        es.hostname_to_tunnel.remove(norm);
        es.hostname_tenants.remove(norm);
        for entry in es.tenant_hostname_to_tunnel.iter() {
            entry.value().remove(norm);
        }
    };
    let mut applied = 0usize;
    for (host, tid) in &updates.upserts {
        let norm = host.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        match tid {
            Some(id) => {
                if norm != "*" && opentun_proto::validation::validate_hostname(&norm).is_ok() {
                    es.hostname_to_tunnel.insert(norm.clone(), *id);
                    // Remove any stale tenant association for this host before reassigning.
                    for entry in es.tenant_hostname_to_tunnel.iter() {
                        entry.value().remove(&norm);
                    }
                    let tenant = es
                        .connection_tenants
                        .get(id)
                        .map(|v| v.clone())
                        .unwrap_or_else(|| "default".to_string());
                    es.hostname_tenants.insert(norm.clone(), tenant.clone());
                    let tenant_map = es
                        .tenant_hostname_to_tunnel
                        .entry(tenant)
                        .or_insert_with(|| std::sync::Arc::new(dashmap::DashMap::new()))
                        .clone();
                    tenant_map.insert(norm.clone(), *id);
                    applied += 1;
                }
            }
            None => {
                clear_host(&norm);
                applied += 1;
            }
        }
    }
    for host in &updates.removals {
        let norm = host.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            clear_host(&norm);
            applied += 1;
        }
    }
    Json(json!({"ok": true, "applied": applied})).into_response()
}

pub async fn serve(listen: SocketAddr, state: Option<Arc<EdgeState>>) -> anyhow::Result<()> {
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

// Aliases
pub type HealthRouter = Router;
pub async fn serve_health(listen: SocketAddr, state: Option<Arc<EdgeState>>) -> anyhow::Result<()> {
    serve(listen, state).await
}
pub async fn run_health_server(
    listen: SocketAddr,
    state: Option<Arc<EdgeState>>,
) -> anyhow::Result<()> {
    serve(listen, state).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    async fn spawn_test_server(state: Option<Arc<EdgeState>>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        addr
    }

    #[tokio::test]
    async fn health_endpoints_without_state() {
        let addr = spawn_test_server(None).await;
        let client = reqwest::Client::new();

        let health = client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(health.text().await.unwrap(), "ok");

        let ready = client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
        assert_eq!(ready.text().await.unwrap(), "ready");

        let metrics = client
            .get(format!("http://{addr}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);
        assert!(!metrics.text().await.unwrap().is_empty());

        let status = client
            .get(format!("http://{addr}/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(status.status(), StatusCode::OK);
        let body: serde_json::Value = status.json().await.unwrap();
        assert_eq!(body["cordoned"], serde_json::json!(false));
        assert_eq!(body["draining"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn readyz_and_status_reflect_cordon_state() {
        let state = Arc::new(EdgeState::new());
        let addr = spawn_test_server(Some(state.clone())).await;
        let client = reqwest::Client::new();

        let ready = client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
        assert_eq!(ready.text().await.unwrap(), "ready");

        state.set_cordoned(true);

        let not_ready = client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(not_ready.text().await.unwrap(), "not ready");

        let status = client
            .get(format!("http://{addr}/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(status.status(), StatusCode::OK);
        let body: serde_json::Value = status.json().await.unwrap();
        assert_eq!(body["cordoned"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn serve_returns_error_when_port_is_occupied() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let res = serve_health(addr, None).await;
        assert!(res.is_err());
        let res2 = run_health_server(addr, None).await;
        assert!(res2.is_err());
        drop(listener);
    }

    #[tokio::test]
    async fn admin_hostname_mappings_requires_auth_and_updates_edge_state() {
        let state = Arc::new(EdgeState::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router_with_token(Some(state.clone()), Some("edge-admin-secret".into()));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let tid_hex = "0102030405060708090a0b0c0d0e0f10";

        let unauth = client
            .post(format!("http://{addr}/admin/hostname-mappings"))
            .json(&serde_json::json!({ "host": "app.example.com", "tunnel_id": tid_hex }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let wrong = client
            .post(format!("http://{addr}/admin/hostname-mappings"))
            .header("x-admin-token", "wrong")
            .json(&serde_json::json!({ "host": "app.example.com", "tunnel_id": tid_hex }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let ok_post = client
            .post(format!("http://{addr}/admin/hostname-mappings"))
            .bearer_auth("edge-admin-secret")
            .json(&serde_json::json!({ "host": "APP.Example.com", "tunnel_id": tid_hex }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_post.status(), StatusCode::OK);
        let tid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("app.example.com")
                .map(|r| *r.value()),
            Some(tid)
        );

        let ok_del = client
            .delete(format!("http://{addr}/admin/hostname-mappings"))
            .header("x-admin-token", "edge-admin-secret")
            .json(&serde_json::json!({ "remove": ["app.example.com"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_del.status(), StatusCode::OK);
        assert!(state.hostname_to_tunnel.get("app.example.com").is_none());
    }

    #[tokio::test]
    async fn admin_hostname_mappings_denies_unauthenticated_non_loopback_when_no_token() {
        let state = Arc::new(EdgeState::new());
        let client = reqwest::Client::new();
        let tid_hex = "0102030405060708090a0b0c0d0e0f10";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router_with_token_and_loopback(Some(state.clone()), None, false);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let denied = client
            .post(format!("http://{addr}/admin/hostname-mappings"))
            .json(&serde_json::json!({ "host": "app.example.com", "tunnel_id": tid_hex }))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert!(state.hostname_to_tunnel.is_empty());

        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let app2 = router_with_token_and_loopback(Some(state.clone()), None, true);
        tokio::spawn(async move {
            let _ = axum::serve(listener2, app2).await;
        });
        let allowed = client
            .post(format!("http://{addr2}/admin/hostname-mappings"))
            .json(&serde_json::json!({ "host": "app.example.com", "tunnel_id": tid_hex }))
            .send()
            .await
            .unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);
        assert!(state.hostname_to_tunnel.contains_key("app.example.com"));
    }
}
