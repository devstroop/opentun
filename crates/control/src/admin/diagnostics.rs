use super::routes::{admin_authorized, admin_rate_key, AuthQuery, ClientAddr};
use super::{AdminState, ADMIN_STARTED};
use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use std::sync::Arc;

pub fn build_diagnostic_bundle(state: &AdminState) -> serde_json::Value {
    let tunnels = state.registry.snapshot();
    let connection_count = state.registry.connection_count();
    let tenants = state.registry.list_tenants();
    let usage = state.registry.usage();
    let local_configurations = state.registry.local_configurations();
    let draining_tunnels = state.registry.draining_tunnels();
    let cordoned = state.registry.is_cordoned();
    let metrics_value = state
        .metrics_handle
        .clone()
        .or_else(opentun_core::metrics::get_prometheus)
        .map(|h| h.render());
    let uptime_seconds = ADMIN_STARTED
        .get()
        .map(|i| i.elapsed().as_secs())
        .unwrap_or(0);
    let audit_entries = state.audit_log.list(Some(50));
    let edge_state_summary = state.edge_state.as_ref().map(|es| {
        serde_json::json!({
            "connections": es.connections.len(),
            "hostname_mappings": es.hostname_to_tunnel.len(),
            "tenants": es.connection_tenants.len(),
        })
    });
    let mut bundle = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": uptime_seconds,

        "connection_count": connection_count,
        "tunnels": tunnels,
        "tenants": tenants,
        "usage": usage,
        "draining_tunnels": draining_tunnels,
        "cordoned": cordoned,
        "local_configurations": local_configurations,
        "metrics": metrics_value.clone(),
        "prometheus_metrics": metrics_value,
        "metrics_text": metrics_value,
        "logs": [],
        "recent_logs": [],
        "audit": audit_entries,
        "edge_state": edge_state_summary,
    });
    opentun_core::diagnostic::redact_secrets(&mut bundle);
    bundle
}

pub async fn diagnostic_bundle_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let bundle = build_diagnostic_bundle(&state);
    Json(bundle).into_response()
}

pub async fn diagnostic_bundle(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn bundle_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn bundle(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn diagnostics_bundle_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}
pub async fn diagnostic_bundle_endpoint(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    diagnostic_bundle_handler(Extension(state), headers, Query(q), client_addr).await
}

pub fn diagnostic_bundle_build(state: &AdminState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn generate_diagnostic_bundle(state: &AdminState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn make_diagnostic_bundle(state: &AdminState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
pub fn create_diagnostic_bundle(state: &AdminState) -> serde_json::Value {
    build_diagnostic_bundle(state)
}
