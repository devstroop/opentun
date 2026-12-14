//! Minimal local HTTP surface for thin edges: /healthz, /readyz, /metrics.

use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::registry::EdgeState;

pub fn router(state: Option<Arc<EdgeState>>) -> Router {
    let st = state.clone();
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/readyz",
            get(move || {
                let st = st.clone();
                async move {
                    let ready = st.as_ref().map(|s| !s.is_cordoned()).unwrap_or(true);
                    if ready {
                        (axum::http::StatusCode::OK, "ready")
                    } else {
                        (axum::http::StatusCode::SERVICE_UNAVAILABLE, "not ready")
                    }
                }
            }),
        )
        .route(
            "/metrics",
            get(|| async {
                // Recorder installation happens during startup (see runtime.rs),
                // not in the request path, to avoid lock contention and repeated
                // install attempts while scraping. Fall back to the placeholder
                // when no recorder is available.
                match opentun_core::metrics::get_prometheus() {
                    Some(h) => opentun_core::metrics::render(&h),
                    None => "# metrics\n".to_string(),
                }
            }),
        )
        .route(
            "/status",
            get(move || {
                let st = state.clone();
                async move {
                    Json(json!({
                        "cordoned": st.as_ref().map(|s| s.is_cordoned()).unwrap_or(false),
                        "draining": st.as_ref().map(|s| s.draining_tunnels()).unwrap_or_default(),
                    }))
                }
            }),
        )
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
}
