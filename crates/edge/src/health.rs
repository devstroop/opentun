//! Edge local HTTP surface:
//! - Root probes / observability: `/healthz`, `/readyz`, `/metrics`, `/status`
//! - Control-Plane Agent API (`/_edge/v1/*`): `/_edge/v1/sync`, `/_edge/v1/cordon`,
//!   `/_edge/v1/drain`, `/_edge/v1/hostname-mappings`
//! - Deprecated `/admin/*` aliases retained for mixed-version rollout compatibility.

use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::registry::EdgeState;

static EDGE_STARTED: OnceLock<Instant> = OnceLock::new();

#[derive(Clone, Default)]
pub struct EdgeAdminOptions {
    pub admin_token: Option<String>,
    pub allow_unauth_loopback: bool,
    pub pop_id: Option<String>,
    pub signing_key: Vec<u8>,
    /// When true, snapshot endpoints (`/_edge/v1/sync`, `/admin/snapshot`) fail closed even on
    /// loopback if `signing_key` is empty (e.g., when a signing-key file was configured but failed
    /// to load).
    pub require_signed_snapshots: bool,
}

#[derive(Deserialize, Default)]
struct EdgeSyncRequest {
    #[serde(default)]
    snapshot: Option<opentun_proto::EdgeSnapshot>,
}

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
    router_with_options(
        state,
        EdgeAdminOptions {
            admin_token,
            allow_unauth_loopback,
            ..Default::default()
        },
    )
}

pub fn router_with_options(state: Option<Arc<EdgeState>>, opts: EdgeAdminOptions) -> Router {
    let _ = EDGE_STARTED.get_or_init(Instant::now);
    let st = state.clone();
    let st_status = state.clone();
    let tok = opts.admin_token.filter(|t| !t.trim().is_empty());
    let allow_loopback = opts.allow_unauth_loopback;
    let pop_id = opts
        .pop_id
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| "local".to_string());
    let signing_key = opts.signing_key;
    let require_signed = opts.require_signed_snapshots || !signing_key.is_empty();

    let make_map_handler = || {
        let st = state.clone();
        let tok = tok.clone();
        move |headers: HeaderMap, body: Option<Json<serde_json::Value>>| {
            let st = st.clone();
            let tok = tok.clone();
            async move { handle_hostname_mappings(st, tok, allow_loopback, headers, body).await }
        }
    };

    let make_cordon_handler = || {
        let st = state.clone();
        let tok = tok.clone();
        move |headers: HeaderMap, body: Option<Json<serde_json::Value>>| {
            let st = st.clone();
            let tok = tok.clone();
            async move { handle_cordon(st, tok, allow_loopback, headers, body) }
        }
    };

    let make_drain_handler = || {
        let st = state.clone();
        let tok = tok.clone();
        move |headers: HeaderMap, body: Option<Json<serde_json::Value>>| {
            let st = st.clone();
            let tok = tok.clone();
            async move { handle_drain(st, tok, allow_loopback, headers, body) }
        }
    };

    let st_sync = state.clone();
    let tok_sync = tok.clone();
    let pop_sync = pop_id.clone();
    let key_sync = signing_key.clone();

    let st_admin_status = state.clone();
    let tok_status = tok.clone();
    let pop_status = pop_id.clone();

    let st_tunnels = state.clone();
    let tok_tunnels = tok.clone();
    let pop_tunnels = pop_id.clone();

    let st_conns = state.clone();
    let tok_conns = tok.clone();
    let pop_conns = pop_id.clone();

    let st_peers = state.clone();
    let tok_peers = tok.clone();

    let st_snap = state.clone();
    let tok_snap = tok.clone();
    let pop_snap = pop_id.clone();
    let key_snap = signing_key.clone();

    Router::new()
        // Probes / observability (root)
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
        // Control-Plane Agent API (/_edge/v1/*)
        .route(
            "/_edge/v1/sync",
            post(
                move |headers: HeaderMap, body: Option<Json<EdgeSyncRequest>>| {
                    let st = st_sync.clone();
                    let tok = tok_sync.clone();
                    let pop = pop_sync.clone();
                    let key = key_sync.clone();
                    async move {
                        if !is_authorized(tok.as_deref(), allow_loopback, &headers) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let req = body.map(|b| b.0).unwrap_or_default();
                        handle_edge_sync(
                            st.as_deref(),
                            &pop,
                            &key,
                            allow_loopback,
                            require_signed,
                            req.snapshot,
                        )
                    }
                },
            ),
        )
        .route("/_edge/v1/cordon", post(make_cordon_handler()))
        .route("/_edge/v1/drain", post(make_drain_handler()))
        .route(
            "/_edge/v1/hostname-mappings",
            axum::routing::post(make_map_handler())
                .put(make_map_handler())
                .patch(make_map_handler())
                .delete(make_map_handler()),
        )
        // Deprecated /admin/* aliases for mixed-version rollout compatibility
        .route(
            "/admin/status",
            get(move |headers: HeaderMap| {
                let st = st_admin_status.clone();
                let tok = tok_status.clone();
                let pop = pop_status.clone();
                async move {
                    if !is_authorized(tok.as_deref(), allow_loopback, &headers) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(build_edge_status(st.as_deref(), &pop)).into_response()
                }
            }),
        )
        .route(
            "/admin/tunnels",
            get(move |headers: HeaderMap| {
                let st = st_tunnels.clone();
                let tok = tok_tunnels.clone();
                let pop = pop_tunnels.clone();
                async move {
                    if !is_authorized(tok.as_deref(), allow_loopback, &headers) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(build_edge_tunnels(st.as_deref(), &pop)).into_response()
                }
            }),
        )
        .route(
            "/admin/connections",
            get(move |headers: HeaderMap| {
                let st = st_conns.clone();
                let tok = tok_conns.clone();
                let pop = pop_conns.clone();
                async move {
                    if !is_authorized(tok.as_deref(), allow_loopback, &headers) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(build_edge_connections(st.as_deref(), &pop)).into_response()
                }
            }),
        )
        .route(
            "/admin/peers",
            get(move |headers: HeaderMap| {
                let st = st_peers.clone();
                let tok = tok_peers.clone();
                async move {
                    if !is_authorized(tok.as_deref(), allow_loopback, &headers) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(json!({ "peers": build_edge_peers(st.as_deref()) })).into_response()
                }
            }),
        )
        .route(
            "/admin/snapshot",
            post(
                move |headers: HeaderMap, Json(snap): Json<opentun_proto::EdgeSnapshot>| {
                    let st = st_snap.clone();
                    let tok = tok_snap.clone();
                    let pop = pop_snap.clone();
                    let key = key_snap.clone();
                    async move {
                        if !is_authorized(tok.as_deref(), allow_loopback, &headers) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        handle_snapshot_push(
                            st.as_deref(),
                            &pop,
                            &key,
                            allow_loopback,
                            require_signed,
                            snap,
                        )
                    }
                },
            ),
        )
        .route("/admin/cordon", post(make_cordon_handler()))
        .route("/admin/drain", post(make_drain_handler()))
        .route(
            "/admin/hostname-mappings",
            axum::routing::post(make_map_handler())
                .put(make_map_handler())
                .patch(make_map_handler())
                .delete(make_map_handler()),
        )
}

fn is_authorized(
    admin_token: Option<&str>,
    allow_unauth_loopback: bool,
    headers: &HeaderMap,
) -> bool {
    if let Some(expected) = admin_token {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            })
            .or_else(|| headers.get("x-admin-token").and_then(|v| v.to_str().ok()));
        auth.map(|a| opentun_core::auth::ct_eq_str(a, expected))
            .unwrap_or(false)
    } else {
        allow_unauth_loopback
    }
}

fn build_edge_status(es: Option<&EdgeState>, pop_id: &str) -> serde_json::Value {
    let uptime = EDGE_STARTED.get_or_init(Instant::now).elapsed().as_secs();
    let Some(es) = es else {
        return json!({
            "ok": true,
            "pop_id": pop_id,
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_seconds": uptime,
            "applied_snapshot_version": 0,
            "cordoned": false,
            "draining": [],
            "tunnels": 0,
            "connections": 0,
            "peers": 0,
        });
    };
    let active = es.admin_registry.snapshot();
    let mut tunnel_ids: HashSet<String> = active
        .iter()
        .map(|t| t.tunnel_id.to_ascii_lowercase())
        .collect();
    for entry in es.connections.iter() {
        tunnel_ids.insert(opentun_control::admin::hex_encode(entry.key()));
    }
    for entry in es.conns.iter() {
        tunnel_ids.insert(opentun_control::admin::hex_encode(entry.key()));
    }
    let conn_count: usize = active.iter().map(|t| t.connections.len()).sum();
    let draining = es.draining_tunnels();
    json!({
        "ok": true,
        "pop_id": pop_id,
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": uptime,
        "applied_snapshot_version": es.snapshot_guard.last(),
        "cordoned": es.is_cordoned(),
        "draining": draining,
        "tunnels": tunnel_ids.len(),
        "connections": conn_count.max(es.connections.len()).max(es.conns.len()),
        "peers": es.peers_vec().len(),
    })
}

fn build_edge_tunnels(es: Option<&EdgeState>, pop_id: &str) -> Vec<serde_json::Value> {
    let Some(es) = es else {
        return Vec::new();
    };
    let draining_set: HashSet<String> = es
        .draining_tunnels()
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut hosts_by_tid: HashMap<String, Vec<String>> = HashMap::new();
    for entry in es.hostname_to_tunnel.iter() {
        let tid = opentun_control::admin::hex_encode(entry.value());
        hosts_by_tid
            .entry(tid)
            .or_default()
            .push(entry.key().clone());
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for t in es.admin_registry.snapshot() {
        let tid_lower = t.tunnel_id.to_ascii_lowercase();
        seen.insert(tid_lower.clone());
        let draining = draining_set.contains(&tid_lower);
        let status = if draining { "draining" } else { "active" };
        let hosts = hosts_by_tid.remove(&tid_lower).unwrap_or_default();
        let tenant = t
            .connections
            .first()
            .map(|c| c.tenant.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string());
        let remote_peer = t
            .connections
            .first()
            .map(|c| c.remote.clone())
            .filter(|s| !s.is_empty());
        out.push(json!({
            "id": tid_lower,
            "tunnel_id": tid_lower,
            "tenant": tenant,
            "pop_id": pop_id,
            "connection_count": t.connections.len(),
            "remote_peer": remote_peer,
            "public_endpoint": t.public_endpoint,
            "assigned_port": t.assigned_port,
            "hostnames": hosts,
            "draining": draining,
            "status": status,
        }));
    }
    for entry in es.connections.iter() {
        let tid = opentun_control::admin::hex_encode(entry.key());
        if !seen.insert(tid.clone()) {
            continue;
        }
        let draining = draining_set.contains(&tid);
        let tenant = es
            .connection_tenants
            .get(entry.key())
            .map(|v| v.clone())
            .unwrap_or_else(|| "default".to_string());
        let hosts = hosts_by_tid.remove(&tid).unwrap_or_default();
        out.push(json!({
            "id": tid,
            "tunnel_id": tid,
            "tenant": tenant,
            "pop_id": pop_id,
            "connection_count": 1,
            "remote_peer": null,
            "public_endpoint": null,
            "assigned_port": null,
            "hostnames": hosts,
            "draining": draining,
            "status": if draining { "draining" } else { "active" },
        }));
    }
    out
}

fn build_edge_connections(es: Option<&EdgeState>, pop_id: &str) -> Vec<serde_json::Value> {
    let Some(es) = es else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen_tids = HashSet::new();
    for t in es.admin_registry.snapshot() {
        let tid = t.tunnel_id.to_ascii_lowercase();
        for c in &t.connections {
            seen_tids.insert(tid.clone());
            let tenant = if c.tenant.is_empty() {
                "default"
            } else {
                &c.tenant
            };
            out.push(json!({
                "id": format!("{pop_id}:{tid}:{}", c.conn_uuid),
                "tunnel_id": tid,
                "tenant": tenant,
                "pop_id": pop_id,
                "peer": c.remote,
                "remote": c.remote,
                "connection_count": 1,
            }));
        }
    }
    for entry in es.connections.iter() {
        let tid = opentun_control::admin::hex_encode(entry.key());
        if !seen_tids.insert(tid.clone()) {
            continue;
        }
        let tenant = es
            .connection_tenants
            .get(entry.key())
            .map(|v| v.clone())
            .unwrap_or_else(|| "default".to_string());
        out.push(json!({
            "id": format!("{pop_id}:{tid}"),
            "tunnel_id": tid,
            "tenant": tenant,
            "pop_id": pop_id,
            "peer": null,
            "remote": null,
            "connection_count": 1,
        }));
    }
    out
}

fn build_edge_peers(es: Option<&EdgeState>) -> Vec<serde_json::Value> {
    es.map(|es| {
        es.peers_vec()
            .into_iter()
            .map(|p| {
                let healthy = p.effective_health();
                let latency = p.effective_latency();
                let pop = if p.pop_id.is_empty() { p.pop } else { p.pop_id };
                let addr = if p.url.is_empty() { p.addr } else { p.url };
                json!({
                    "id": p.id,
                    "pop_id": pop,
                    "region": p.region,
                    "addr": addr,
                    "healthy": healthy,
                    "latency_ms": latency,
                })
            })
            .collect()
    })
    .unwrap_or_default()
}

fn apply_snapshot_with_policy(
    es: Option<&EdgeState>,
    signing_key: &[u8],
    allow_loopback: bool,
    require_signed: bool,
    snap: opentun_proto::EdgeSnapshot,
) -> Result<u64, (StatusCode, String)> {
    let Some(es) = es else {
        return Ok(0);
    };
    let version = if snap.version != 0 {
        snap.version
    } else {
        snap.snapshot_version
    };
    if signing_key.is_empty() {
        if require_signed || !allow_loopback {
            return Err((
                StatusCode::FORBIDDEN,
                "snapshot signing key required; failing closed".to_string(),
            ));
        }
        tracing::warn!("accepting unsigned snapshot on loopback admin listener");
        if let Err(e) = es.snapshot_guard.accept(version) {
            return Err((StatusCode::CONFLICT, e.to_string()));
        }
        es.sync_provisioned_from_snapshot(&snap);
        es.snapshot.store(Arc::new(snap));
    } else if let Err(e) = es.apply_control_snapshot(snap, signing_key) {
        let code = match e {
            opentun_core::ControlSyncError::Stale { .. }
            | opentun_core::ControlSyncError::Replayed(_) => StatusCode::CONFLICT,
            _ => StatusCode::BAD_REQUEST,
        };
        return Err((code, e.to_string()));
    }
    Ok(es.snapshot_guard.last())
}

fn handle_edge_sync(
    es: Option<&EdgeState>,
    pop_id: &str,
    signing_key: &[u8],
    allow_loopback: bool,
    require_signed: bool,
    snapshot: Option<opentun_proto::EdgeSnapshot>,
) -> axum::response::Response {
    if let Some(snap) = snapshot {
        if let Err((code, error)) =
            apply_snapshot_with_policy(es, signing_key, allow_loopback, require_signed, snap)
        {
            let body = if code == StatusCode::CONFLICT {
                json!({
                    "ok": false,
                    "error": error,
                    "applied_snapshot_version": es.map(|s| s.snapshot_guard.last()).unwrap_or(0),
                })
            } else {
                json!({ "ok": false, "error": error })
            };
            return (code, Json(body)).into_response();
        }
    }
    Json(json!({
        "ok": true,
        "status": build_edge_status(es, pop_id),
        "tunnels": build_edge_tunnels(es, pop_id),
        "connections": build_edge_connections(es, pop_id),
        "peers": build_edge_peers(es),
    }))
    .into_response()
}

fn handle_snapshot_push(
    es: Option<&EdgeState>,
    pop_id: &str,
    signing_key: &[u8],
    allow_loopback: bool,
    require_signed: bool,
    snap: opentun_proto::EdgeSnapshot,
) -> axum::response::Response {
    match apply_snapshot_with_policy(es, signing_key, allow_loopback, require_signed, snap) {
        Ok(applied_version) => Json(json!({
            "ok": true,
            "pop_id": pop_id,
            "applied_version": applied_version,
        }))
        .into_response(),
        Err((code, error)) => (code, Json(json!({ "ok": false, "error": error }))).into_response(),
    }
}

fn handle_cordon(
    st: Option<Arc<EdgeState>>,
    tok: Option<String>,
    allow_loopback: bool,
    headers: HeaderMap,
    body: Option<Json<serde_json::Value>>,
) -> axum::response::Response {
    if !is_authorized(tok.as_deref(), allow_loopback, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(es) = st else {
        return Json(json!({ "ok": true, "cordoned": false })).into_response();
    };
    let desired = body
        .as_ref()
        .and_then(|b| b.0.get("cordoned").and_then(|v| v.as_bool()))
        .unwrap_or_else(|| !es.is_cordoned());
    es.set_cordoned(desired);
    Json(json!({ "ok": true, "cordoned": es.is_cordoned() })).into_response()
}

fn handle_drain(
    st: Option<Arc<EdgeState>>,
    tok: Option<String>,
    allow_loopback: bool,
    headers: HeaderMap,
    body: Option<Json<serde_json::Value>>,
) -> axum::response::Response {
    if !is_authorized(tok.as_deref(), allow_loopback, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(es) = st else {
        return Json(json!({ "ok": true, "draining": [] })).into_response();
    };
    let payload = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    if let Some(tid) = payload.get("tunnel_id").and_then(|v| v.as_str()) {
        let drain = payload
            .get("draining")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if drain {
            es.drain_tunnel(tid);
        } else {
            es.undrain_tunnel(tid);
        }
    } else {
        let drain = payload
            .get("draining")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        es.set_cordoned(drain);
        for t in es.admin_registry.snapshot() {
            if drain {
                es.drain_tunnel(t.tunnel_id.as_str());
            } else {
                es.undrain_tunnel(t.tunnel_id.as_str());
            }
        }
    }
    Json(json!({
        "ok": true,
        "cordoned": es.is_cordoned(),
        "draining": es.draining_tunnels(),
    }))
    .into_response()
}

async fn handle_hostname_mappings(
    state: Option<Arc<EdgeState>>,
    admin_token: Option<String>,
    allow_unauth_loopback: bool,
    headers: HeaderMap,
    body: Option<Json<serde_json::Value>>,
) -> impl IntoResponse {
    if !is_authorized(admin_token.as_deref(), allow_unauth_loopback, &headers) {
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

    #[tokio::test]
    async fn edge_admin_status_snapshot_cordon_drain_and_tunnels() {
        let state = Arc::new(EdgeState::new());
        let tid = [0x42u8; 16];
        let tid_hex = opentun_control::admin::hex_encode(&tid);
        state.registry.register_with_uuid(tid, 0);
        state.admin_registry.register_connection(
            tid,
            opentun_control::admin::ConnectionInfo {
                conn_uuid: "conn-1".to_string(),
                tunnel_id: tid_hex.clone(),
                account_tag: "acme".to_string(),
                tenant_id: "acme".to_string(),
                tenant: "acme".to_string(),
                account_id: "acme".to_string(),
                account: "acme".to_string(),
                remote: "127.0.0.1:45000".to_string(),
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let signing_key = vec![0x11u8; 32];
        let app = router_with_options(
            Some(state.clone()),
            EdgeAdminOptions {
                admin_token: Some("edge-tok".to_string()),
                allow_unauth_loopback: false,
                pop_id: Some("pop-test".to_string()),
                signing_key: signing_key.clone(),
                ..Default::default()
            },
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let mut snap = opentun_proto::EdgeSnapshot {
            version: 7,
            snapshot_version: 7,
            routes: vec![opentun_proto::RouteMapping {
                host: "svc.example.com".to_string(),
                hostname: "svc.example.com".to_string(),
                tunnel_id: tid,
                ..Default::default()
            }],
            ..Default::default()
        };
        let sig = opentun_core::sign_snapshot(&snap, &signing_key).unwrap();
        snap.signature = sig.clone();
        snap.sig = sig;
        let push = client
            .post(format!("http://{addr}/admin/snapshot"))
            .bearer_auth("edge-tok")
            .json(&snap)
            .send()
            .await
            .unwrap();
        assert_eq!(push.status(), StatusCode::OK);
        let push_json: serde_json::Value = push.json().await.unwrap();
        assert_eq!(push_json["applied_version"], 7);
        assert_eq!(push_json["pop_id"], "pop-test");

        let status: serde_json::Value = client
            .get(format!("http://{addr}/admin/status"))
            .bearer_auth("edge-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["pop_id"], "pop-test");
        assert_eq!(status["applied_snapshot_version"], 7);
        assert_eq!(status["tunnels"], 1);

        let tunnels: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/admin/tunnels"))
            .bearer_auth("edge-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tunnels.len(), 1);
        assert_eq!(tunnels[0]["tunnel_id"], tid_hex);
        assert_eq!(tunnels[0]["pop_id"], "pop-test");

        let cordon: serde_json::Value = client
            .post(format!("http://{addr}/admin/cordon"))
            .bearer_auth("edge-tok")
            .json(&serde_json::json!({ "cordoned": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cordon["cordoned"], true);
        assert!(state.is_cordoned());

        let drain: serde_json::Value = client
            .post(format!("http://{addr}/admin/drain"))
            .bearer_auth("edge-tok")
            .json(&serde_json::json!({ "tunnel_id": tid_hex, "draining": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(drain["ok"], true);
        assert!(state.is_tunnel_draining(tid_hex.as_str()));

        // /admin/connections, /admin/peers, full-edge drain/undrain, and auth rejections
        let conns: Vec<serde_json::Value> = client
            .get(format!("http://{addr}/admin/connections"))
            .bearer_auth("edge-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(conns.len(), 1);

        let peers: serde_json::Value = client
            .get(format!("http://{addr}/admin/peers"))
            .bearer_auth("edge-tok")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(peers["peers"].is_array());

        let edge_drain = client
            .post(format!("http://{addr}/admin/drain"))
            .bearer_auth("edge-tok")
            .json(&serde_json::json!({ "draining": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(edge_drain.status(), StatusCode::OK);
        assert!(!state.is_tunnel_draining(tid_hex.as_str()));

        assert_eq!(
            client
                .get(format!("http://{addr}/admin/status"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // Non-loopback without signing key rejects unsigned snapshot with 403
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let app2 = router_with_options(
            Some(state.clone()),
            EdgeAdminOptions {
                admin_token: Some("t".to_string()),
                allow_unauth_loopback: false,
                pop_id: None,
                signing_key: Vec::new(),
                ..Default::default()
            },
        );
        tokio::spawn(async move {
            let _ = axum::serve(l2, app2).await;
        });
        let forbidden = client
            .post(format!("http://{a2}/admin/snapshot"))
            .bearer_auth("t")
            .json(&opentun_proto::EdgeSnapshot {
                version: 9,
                ..Default::default()
            })
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    }

    struct DummyTransport;

    impl opentun_core::TunnelTransport for DummyTransport {
        fn open_bi<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            (
                                Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                                (),
                            ),
                            opentun_core::transport::TransportError,
                        >,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
        }

        fn accept_bi<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            (
                                Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
                                (),
                            ),
                            opentun_core::transport::TransportError,
                        >,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
        }

        fn send_datagram<'life0, 'async_trait>(
            &'life0 self,
            _data: bytes::Bytes,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<(), opentun_core::transport::TransportError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }

        fn recv_datagram<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<bytes::Bytes, opentun_core::transport::TransportError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(opentun_core::transport::TransportError::Closed) })
        }

        fn close<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _reason: &'life1 str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async {})
        }
    }

    #[test]
    fn build_edge_connections_falls_back_when_registry_tunnel_has_no_connections() {
        assert!(build_edge_connections(None, "pop-1").is_empty());

        let state = EdgeState::new();
        let other_tid: [u8; 16] = [0xcd; 16];
        let other_hex = opentun_control::admin::hex_encode(&other_tid);
        let tid_bytes: [u8; 16] = [0xab; 16];
        let tid_hex = opentun_control::admin::hex_encode(&tid_bytes);
        // Register another tunnel in admin_registry so snapshot() is non-empty,
        // while tid_bytes is only present in es.connections.
        state.admin_registry.register_connection(
            other_tid,
            opentun_control::admin::ConnectionInfo {
                conn_uuid: "c0".to_string(),
                tunnel_id: other_hex,
                account_tag: "other".to_string(),
                tenant_id: "other".to_string(),
                tenant: "other".to_string(),
                account_id: "other".to_string(),
                account: "other".to_string(),
                remote: "1.2.3.4:5678".to_string(),
            },
        );
        // Live connection in es.connections for tid_bytes.
        state
            .connections
            .insert(tid_bytes, Arc::new(DummyTransport));
        state
            .connection_tenants
            .insert(tid_bytes, "acme".to_string());

        let conns = build_edge_connections(Some(&state), "pop-1");
        assert_eq!(conns.len(), 2);
        let fallback = conns
            .iter()
            .find(|c| c["tunnel_id"] == tid_hex)
            .expect("fallback connection for tid_bytes");
        assert_eq!(fallback["tenant"], "acme");
        assert_eq!(fallback["pop_id"], "pop-1");

        // Also cover build_edge_tunnels with hostname mapping + draining + None state.
        assert!(build_edge_tunnels(None, "pop-1").is_empty());
        state
            .hostname_to_tunnel
            .insert("app.acme.test".into(), tid_bytes);
        state.drain_tunnel(tid_hex.as_str());
        let tunnels = build_edge_tunnels(Some(&state), "pop-1");
        assert_eq!(tunnels.len(), 2);
        let draining_tun = tunnels
            .iter()
            .find(|t| t["tunnel_id"] == tid_hex)
            .expect("tid_bytes in build_edge_tunnels");
        assert_eq!(draining_tun["status"], "draining");
        assert_eq!(draining_tun["draining"], true);
        assert_eq!(
            draining_tun["hostnames"],
            serde_json::json!(["app.acme.test"])
        );
    }

    #[tokio::test]
    async fn handle_snapshot_push_covers_none_signed_bad_sig_and_stale() {
        // None state returns ok with applied_version 0
        let resp_none = handle_snapshot_push(
            None,
            "pop-0",
            b"",
            true,
            false,
            opentun_proto::EdgeSnapshot::default(),
        );
        assert_eq!(resp_none.status(), StatusCode::OK);

        // Signed snapshot with valid key succeeds; bad signature fails 400
        let state = EdgeState::new();
        let signing_key = b"edge-secret-key";
        let mut snap = opentun_proto::EdgeSnapshot {
            version: 10,
            ..Default::default()
        };
        let sig = opentun_core::sign_snapshot(&snap, signing_key).unwrap();
        snap.signature = sig.clone();
        snap.sig = sig;
        let ok_resp = handle_snapshot_push(
            Some(&state),
            "pop-1",
            signing_key,
            false,
            true,
            snap.clone(),
        );
        assert_eq!(ok_resp.status(), StatusCode::OK);

        let mut bad_snap = snap;
        bad_snap.version = 11;
        bad_snap.signature = vec![0u8; 32];
        let bad_resp =
            handle_snapshot_push(Some(&state), "pop-1", signing_key, false, true, bad_snap);
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // Loopback with require_signed=true and empty key (unreadable key file) fails closed 403
        let closed_resp = handle_snapshot_push(
            Some(&state),
            "pop-1",
            b"",
            true,
            true,
            opentun_proto::EdgeSnapshot {
                version: 12,
                ..Default::default()
            },
        );
        assert_eq!(closed_resp.status(), StatusCode::FORBIDDEN);

        // Loopback unsigned stale version returns 409 CONFLICT
        let stale_snap = opentun_proto::EdgeSnapshot {
            snapshot_version: 5,
            ..Default::default()
        };
        let stale_resp = handle_snapshot_push(Some(&state), "pop-1", b"", true, false, stale_snap);
        assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn edge_v1_sync_cordon_drain_and_hostname_mappings() {
        let state = Arc::new(EdgeState::new());
        let tid = [0x55u8; 16];
        let tid_hex = opentun_control::admin::hex_encode(&tid);
        state.registry.register_with_uuid(tid, 0);
        state.admin_registry.register_connection(
            tid,
            opentun_control::admin::ConnectionInfo {
                conn_uuid: "conn-v1".to_string(),
                tunnel_id: tid_hex.clone(),
                account_tag: "acme".to_string(),
                tenant_id: "acme".to_string(),
                tenant: "acme".to_string(),
                account_id: "acme".to_string(),
                account: "acme".to_string(),
                remote: "10.0.0.10:50000".to_string(),
            },
        );

        let signing_key = vec![0x22u8; 32];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router_with_options(
            Some(state.clone()),
            EdgeAdminOptions {
                admin_token: Some("v1-tok".to_string()),
                allow_unauth_loopback: false,
                pop_id: Some("pop-v1".to_string()),
                signing_key: signing_key.clone(),
                require_signed_snapshots: true,
            },
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();

        // Auth enforced on all /_edge/v1/* routes
        for path in [
            "/_edge/v1/sync",
            "/_edge/v1/cordon",
            "/_edge/v1/drain",
            "/_edge/v1/hostname-mappings",
        ] {
            let resp = client
                .post(format!("http://{addr}{path}"))
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path={path}");
        }

        // Poll-only /_edge/v1/sync without snapshot
        let poll_only = client
            .post(format!("http://{addr}/_edge/v1/sync"))
            .bearer_auth("v1-tok")
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(poll_only.status(), StatusCode::OK);
        let poll_body: serde_json::Value = poll_only.json().await.unwrap();
        assert_eq!(poll_body["ok"], true);
        assert_eq!(poll_body["status"]["pop_id"], "pop-v1");
        assert_eq!(poll_body["status"]["applied_snapshot_version"], 0);
        assert_eq!(poll_body["tunnels"].as_array().unwrap().len(), 1);
        assert_eq!(poll_body["connections"].as_array().unwrap().len(), 1);
        assert!(poll_body["peers"].is_array());

        // Atomic /_edge/v1/sync with valid signed snapshot
        let mut snap = opentun_proto::EdgeSnapshot {
            version: 10,
            snapshot_version: 10,
            routes: vec![opentun_proto::RouteMapping {
                host: "v1.example.com".to_string(),
                hostname: "v1.example.com".to_string(),
                tunnel_id: tid,
                ..Default::default()
            }],
            ..Default::default()
        };
        let sig = opentun_core::sign_snapshot(&snap, &signing_key).unwrap();
        snap.signature = sig.clone();
        snap.sig = sig;
        let synced = client
            .post(format!("http://{addr}/_edge/v1/sync"))
            .bearer_auth("v1-tok")
            .json(&serde_json::json!({ "snapshot": snap }))
            .send()
            .await
            .unwrap();
        assert_eq!(synced.status(), StatusCode::OK);
        let synced_body: serde_json::Value = synced.json().await.unwrap();
        assert_eq!(synced_body["status"]["applied_snapshot_version"], 10);
        assert_eq!(
            synced_body["tunnels"][0]["hostnames"],
            serde_json::json!(["v1.example.com"])
        );

        // Stale / replayed signed snapshot returns 409 CONFLICT
        let replayed = client
            .post(format!("http://{addr}/_edge/v1/sync"))
            .bearer_auth("v1-tok")
            .json(&serde_json::json!({ "snapshot": snap }))
            .send()
            .await
            .unwrap();
        assert_eq!(replayed.status(), StatusCode::CONFLICT);

        // Bad signature returns 400 BAD_REQUEST
        let mut bad_snap = snap;
        bad_snap.version = 11;
        bad_snap.snapshot_version = 11;
        bad_snap.signature = vec![0u8; 32];
        bad_snap.sig = vec![0u8; 32];
        let bad_sig = client
            .post(format!("http://{addr}/_edge/v1/sync"))
            .bearer_auth("v1-tok")
            .json(&serde_json::json!({ "snapshot": bad_snap }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_sig.status(), StatusCode::BAD_REQUEST);

        // Cordon and drain via /_edge/v1/*
        let cordon: serde_json::Value = client
            .post(format!("http://{addr}/_edge/v1/cordon"))
            .bearer_auth("v1-tok")
            .json(&serde_json::json!({ "cordoned": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cordon["cordoned"], true);
        assert!(state.is_cordoned());

        let drain: serde_json::Value = client
            .post(format!("http://{addr}/_edge/v1/drain"))
            .bearer_auth("v1-tok")
            .json(&serde_json::json!({ "tunnel_id": tid_hex, "draining": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(drain["ok"], true);
        assert!(state.is_tunnel_draining(tid_hex.as_str()));

        // Hostname mapping via /_edge/v1/hostname-mappings
        let map_resp = client
            .post(format!("http://{addr}/_edge/v1/hostname-mappings"))
            .bearer_auth("v1-tok")
            .json(&serde_json::json!({ "host": "direct.example.com", "tunnel_id": tid_hex }))
            .send()
            .await
            .unwrap();
        assert_eq!(map_resp.status(), StatusCode::OK);
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("direct.example.com")
                .map(|r| *r.value()),
            Some(tid)
        );

        // Fail-closed: require_signed_snapshots=true with empty signing key rejects unsigned snapshot with 403
        let l_closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_closed = l_closed.local_addr().unwrap();
        let app_closed = router_with_options(
            Some(state.clone()),
            EdgeAdminOptions {
                admin_token: Some("v1-tok".to_string()),
                allow_unauth_loopback: true,
                pop_id: Some("pop-closed".to_string()),
                signing_key: Vec::new(),
                require_signed_snapshots: true,
            },
        );
        tokio::spawn(async move {
            let _ = axum::serve(l_closed, app_closed).await;
        });
        let forbidden = client
            .post(format!("http://{a_closed}/_edge/v1/sync"))
            .bearer_auth("v1-tok")
            .json(&serde_json::json!({
                "snapshot": opentun_proto::EdgeSnapshot {
                    version: 12,
                    ..Default::default()
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        // Loopback unsigned mode allows monotonic snapshot and rejects stale version with 409
        let state_loop = Arc::new(EdgeState::new());
        let l_loop = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_loop = l_loop.local_addr().unwrap();
        let app_loop = router_with_options(
            Some(state_loop),
            EdgeAdminOptions {
                admin_token: None,
                allow_unauth_loopback: true,
                pop_id: Some("pop-loop".to_string()),
                signing_key: Vec::new(),
                require_signed_snapshots: false,
            },
        );
        tokio::spawn(async move {
            let _ = axum::serve(l_loop, app_loop).await;
        });
        let ok_unsigned = client
            .post(format!("http://{a_loop}/_edge/v1/sync"))
            .json(&serde_json::json!({
                "snapshot": opentun_proto::EdgeSnapshot {
                    version: 3,
                    ..Default::default()
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_unsigned.status(), StatusCode::OK);
        let stale_unsigned = client
            .post(format!("http://{a_loop}/_edge/v1/sync"))
            .json(&serde_json::json!({
                "snapshot": opentun_proto::EdgeSnapshot {
                    version: 2,
                    ..Default::default()
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_unsigned.status(), StatusCode::CONFLICT);
    }
}
