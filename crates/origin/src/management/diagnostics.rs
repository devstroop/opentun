use super::{authorized, HostDetailsQuery, ManagementState};
use axum::extract::{ConnectInfo, FromRequestParts, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use http::request::Parts;
use std::net::SocketAddr;
use std::sync::Arc;

pub fn build_diagnostic_bundle(state: &ManagementState) -> serde_json::Value {
    let cfg_snap = state
        .config
        .as_ref()
        .map(|c| c.load().clone().as_ref().clone());
    let mut config_value = cfg_snap.as_ref().and_then(|c| serde_json::to_value(c).ok());
    if let Some(v) = &mut config_value {
        opentun_core::diagnostic::redact_secrets(v);
    }
    let conn_tracker = if let Some(t) = &state.conn_tracker {
        t.snapshot()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<std::collections::BTreeMap<_, _>>()
    } else {
        std::collections::BTreeMap::new()
    };
    let conn_tracker_value = serde_json::to_value(&conn_tracker).unwrap_or(serde_json::json!({}));
    let metrics_value = state
        .metrics_handle
        .clone()
        .or_else(opentun_core::metrics::get_prometheus)
        .map(|h| h.render());
    let reload_status = if let Some(rs) = &state.reload_status {
        if let Ok(g) = rs.lock() {
            serde_json::json!({
                "applied_version": g.applied_version,
                "remotely_managed": g.remotely_managed,
                "last_error": g.last_error,
                "reload_count": g.reload_count,
            })
        } else {
            serde_json::json!({})
        }
    } else if let Some(cfg) = cfg_snap.as_ref() {
        serde_json::json!({
            "applied_version": cfg.applied_version,
            "remotely_managed": cfg.remotely_managed,
        })
    } else {
        serde_json::json!({})
    };
    let ingress_rules: Vec<_> = if let Some(ing) = &state.ingress {
        let table = ing.load();
        table
            .rules
            .iter()
            .map(|r| {
                serde_json::json!({
                    "hostname": r.hostname,
                    "path": r.path,
                    "service_url": r.service_url,
                    "methods": r.methods,
                    "weight": r.weight,
                    "health_check_path": r.health_check_path,
                    "healthy": r.healthy.load(std::sync::atomic::Ordering::Relaxed),
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    let logs: Vec<serde_json::Value> = Vec::new();
    let assigned_port = state.conn_tracker.as_ref().and_then(|t| t.assigned_port());
    let public_endpoint = state
        .conn_tracker
        .as_ref()
        .and_then(|t| t.public_endpoint());
    let mut bundle = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "connector_id": state.connector_id.to_string(),
        "hostname": state.hostname.clone(),
        "assigned_port": assigned_port,
        "public_endpoint": public_endpoint,
        "config": config_value.clone().unwrap_or(serde_json::Value::Null),
        "active_config": config_value.clone().unwrap_or(serde_json::Value::Null),
        "conn_tracker": conn_tracker.clone(),
        "connection_tracker": conn_tracker.clone(),
        "connections": conn_tracker_value.clone(),
        "conn_tracker_state": conn_tracker_value,
        "metrics": metrics_value.clone(),
        "prometheus_metrics": metrics_value,
        "metrics_text": metrics_value,
        "logs": logs.clone(),
        "recent_logs": logs,
        "reload_status": reload_status,
        "ingress": { "rules": ingress_rules.clone() },
        "ingress_rules": ingress_rules,
    });
    opentun_core::diagnostic::redact_secrets(&mut bundle);
    bundle
}

#[derive(Clone, Copy)]
pub struct ClientAddr(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for ClientAddr {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientAddr(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0),
        ))
    }
}

fn origin_rate_key(client_addr: ClientAddr) -> Option<String> {
    client_addr.0.map(|addr| format!("origin:{}", addr.ip()))
}

pub async fn diagnostic_bundle_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    if let Some(rate_key) = origin_rate_key(client_addr) {
        if !state.rate_limiter.check(&rate_key) {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
    }
    if !authorized(&state, &headers, &q.access_token, &q.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let bundle = build_diagnostic_bundle(&state);
    Json(bundle).into_response()
}

pub async fn diagnostic_bundle(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn bundle_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn bundle(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn diagnostics_bundle_handler(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn diagnostic_bundle_endpoint(
    Extension(state): Extension<Arc<ManagementState>>,
    headers: HeaderMap,
    Query(q): Query<HostDetailsQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}

pub fn diagnostic_bundle_build(state: &ManagementState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn generate_diagnostic_bundle(state: &ManagementState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn make_diagnostic_bundle(state: &ManagementState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn create_diagnostic_bundle(state: &ManagementState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
