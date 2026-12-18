use super::{hex_encode, AdminState, ControlState, ADMIN_STARTED};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use http::request::Parts;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;

pub(super) async fn ping(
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
    "OK".into_response()
}

pub(super) async fn health(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    _q: Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    opentun_core::metrics::admin_status();
    let active_tunnels = state.registry.snapshot();
    let provisioned = state.registry.provisioned_tunnels();
    let mut tunnel_ids: std::collections::HashSet<String> = active_tunnels
        .iter()
        .map(|t| t.tunnel_id.to_ascii_lowercase())
        .collect();
    for p in &provisioned {
        tunnel_ids.insert(p.tunnel_id.to_ascii_lowercase());
    }
    for d in state.registry.draining_tunnels() {
        tunnel_ids.insert(d.to_ascii_lowercase());
    }
    let edge_tunnels = state.edges.aggregated_tunnels();
    for et in &edge_tunnels {
        if let Some(tid) = et.get("tunnel_id").and_then(|v| v.as_str()) {
            tunnel_ids.insert(tid.to_ascii_lowercase());
        }
    }
    let edge_conns = state.edges.aggregated_connections();
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": ADMIN_STARTED
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_secs(),
        "connections": state.registry.connection_count() + edge_conns.len(),
        "tunnels": tunnel_ids.len(),
        "edges": state.edges.list().len(),
        "metrics_available": state.metrics_handle.is_some() || opentun_core::metrics::get_prometheus().is_some(),
    }))
    .into_response()
}

pub(super) async fn ready(
    Extension(state): Extension<Arc<AdminState>>,
    _headers: HeaderMap,
    _q: Query<AuthQuery>,
    _client_addr: ClientAddr,
) -> Response {
    opentun_core::metrics::admin_status();
    let cordoned = state.registry.is_cordoned();
    let draining = !state.registry.draining_tunnels().is_empty();
    let ready = !cordoned && !draining;
    let status = if cordoned {
        "cordoned"
    } else if draining {
        "draining"
    } else {
        "ok"
    };
    let mut resp = Json(json!({
        "ready": ready,
        "status": status,
        "cordoned": cordoned,
        "draining_tunnels": state.registry.draining_tunnels(),
    }))
    .into_response();
    if !ready {
        *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    }
    resp
}

pub(super) async fn version(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    opentun_core::metrics::admin_status();
    Json(json!({"version": env!("CARGO_PKG_VERSION")})).into_response()
}

#[derive(Deserialize, Clone, Default)]
pub struct AuthQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    admin_token: Option<String>,
}

pub(super) async fn metrics_handler(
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
    let h = state
        .metrics_handle
        .clone()
        .or_else(opentun_core::metrics::get_prometheus);
    if let Some(h) = h {
        (StatusCode::OK, h.render()).into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "metrics unavailable").into_response()
    }
}

pub(super) async fn list_tunnels(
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
    let mut active_tunnels = state.registry.snapshot();
    for t in &mut active_tunnels {
        if t.public_endpoint.is_none() {
            if let Some(port) = t.assigned_port {
                t.public_endpoint = state.public_endpoint_for_port(port);
            }
        }
    }
    let provisioned = state.registry.provisioned_tunnels();
    let provisioned_by_id: std::collections::HashMap<String, _> = provisioned
        .iter()
        .map(|p| (p.tunnel_id.to_ascii_lowercase(), p))
        .collect();
    let draining_set: std::collections::HashSet<String> = state
        .registry
        .draining_tunnels()
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut seen_ids = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(active_tunnels.len() + provisioned.len());

    let mut edge_by_tid: std::collections::HashMap<String, (usize, Option<String>, Vec<String>)> =
        std::collections::HashMap::new();
    for et in state.edges.aggregated_tunnels() {
        let Some(tid) = et.get("tunnel_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let tid_lower = tid.to_ascii_lowercase();
        let conns = et
            .get("connection_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let peer = et
            .get("remote_peer")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let pop = et
            .get("pop_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let entry = edge_by_tid
            .entry(tid_lower)
            .or_insert_with(|| (0, None, Vec::new()));
        entry.0 += conns;
        if entry.1.is_none() {
            entry.1 = peer;
        }
        if let Some(p) = pop {
            if !entry.2.contains(&p) {
                entry.2.push(p);
            }
        }
    }

    for t in active_tunnels {
        let id_lower = t.tunnel_id.to_ascii_lowercase();
        seen_ids.insert(id_lower.clone());
        let (edge_conns, edge_peer, pops) =
            edge_by_tid
                .remove(&id_lower)
                .unwrap_or((0, None, Vec::new()));
        let prov = provisioned_by_id.get(&id_lower);
        let draining = draining_set.contains(&id_lower);
        let tenant = prov
            .map(|p| p.tenant.clone())
            .or_else(|| t.connections.first().map(|c| c.tenant.clone()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string());
        let remote_peer = t
            .connections
            .first()
            .map(|c| c.remote.clone())
            .filter(|r| !r.is_empty())
            .or(edge_peer);
        out.push(json!({
            "id": id_lower,
            "tunnel_id": id_lower,
            "name": prov.map(|p| p.name.as_str()),
            "tenant": tenant,
            "connections": t.connections,
            "connection_count": t.connections.len() + edge_conns,
            "assigned_port": t.assigned_port,
            "public_endpoint": t.public_endpoint,
            "remote_peer": remote_peer,
            "pops": pops,
            "draining": draining,
            "status": if draining { "draining" } else { "active" },
        }));
    }

    for p in provisioned {
        let id_hex = p.tunnel_id.to_ascii_lowercase();
        if !seen_ids.insert(id_hex.clone()) {
            continue;
        }
        let draining = draining_set.contains(&id_hex);
        let (edge_conns, edge_peer, pops) =
            edge_by_tid.remove(&id_hex).unwrap_or((0, None, Vec::new()));
        let status = if draining {
            "draining"
        } else if edge_conns > 0 {
            "active"
        } else {
            "provisioned"
        };
        out.push(json!({
            "id": id_hex,
            "tunnel_id": id_hex,
            "name": p.name,
            "tenant": if p.tenant.is_empty() { "default" } else { &p.tenant },
            "connections": [],
            "connection_count": edge_conns,
            "assigned_port": serde_json::Value::Null,
            "public_endpoint": serde_json::Value::Null,
            "remote_peer": edge_peer,
            "pops": pops,
            "draining": draining,
            "status": status,
            "created_at_epoch_secs": p.created_at_epoch_secs,
        }));
    }
    for (id_hex, (edge_conns, edge_peer, pops)) in edge_by_tid {
        if !seen_ids.insert(id_hex.clone()) {
            continue;
        }
        let draining = draining_set.contains(&id_hex);
        out.push(json!({
            "id": id_hex,
            "tunnel_id": id_hex,
            "name": serde_json::Value::Null,
            "tenant": "default",
            "connections": [],
            "connection_count": edge_conns,
            "assigned_port": serde_json::Value::Null,
            "public_endpoint": serde_json::Value::Null,
            "remote_peer": edge_peer,
            "pops": pops,
            "draining": draining,
            "status": if draining { "draining" } else { "active" },
        }));
    }

    let mut remaining_draining: Vec<String> = draining_set
        .into_iter()
        .filter(|id| seen_ids.insert(id.clone()))
        .collect();
    remaining_draining.sort();
    let edge_tenants: std::collections::HashMap<String, String> = state
        .edge_state
        .as_ref()
        .map(|es| {
            es.connection_tenants
                .iter()
                .map(|e| (hex_encode(e.key()), e.value().clone()))
                .collect()
        })
        .unwrap_or_default();
    for id_hex in remaining_draining {
        let tenant = edge_tenants
            .get(&id_hex)
            .filter(|s| !s.is_empty())
            .map(String::as_str)
            .unwrap_or("default");
        out.push(json!({
            "id": id_hex,
            "tunnel_id": id_hex,
            "name": serde_json::Value::Null,
            "tenant": tenant,
            "connections": [],
            "connection_count": 0,
            "assigned_port": serde_json::Value::Null,
            "public_endpoint": serde_json::Value::Null,
            "remote_peer": serde_json::Value::Null,
            "draining": true,
            "status": "draining",
        }));
    }

    Json(out).into_response()
}

pub(super) async fn list_connections(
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
    let mut conns: Vec<serde_json::Value> = state
        .registry
        .snapshot()
        .into_iter()
        .flat_map(|t| t.connections)
        .filter_map(|c| serde_json::to_value(c).ok())
        .collect();
    conns.extend(state.edges.aggregated_connections());
    Json(conns).into_response()
}

pub(super) async fn list_tenants_admin(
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
    let mut tenants = state.registry.list_tenants();
    let mut seen: std::collections::HashSet<String> = tenants
        .iter()
        .map(|t| t.tenant.to_ascii_lowercase())
        .collect();
    let mut tenant_tunnels: std::collections::HashMap<String, std::collections::HashSet<String>> =
        std::collections::HashMap::new();
    for t in state.registry.snapshot() {
        let tid = t.tunnel_id.to_ascii_lowercase();
        let name = t
            .connections
            .first()
            .map(|c| c.tenant.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_ascii_lowercase();
        tenant_tunnels.entry(name).or_default().insert(tid);
    }
    for p in state.registry.provisioned_tunnels() {
        let name = if p.tenant.is_empty() {
            "default".to_string()
        } else {
            p.tenant
        };
        tenant_tunnels
            .entry(name.to_ascii_lowercase())
            .or_default()
            .insert(p.tunnel_id.to_ascii_lowercase());
    }
    if let Some(es) = &state.edge_state {
        let mut by_tunnel: std::collections::HashMap<[u8; 16], String> =
            std::collections::HashMap::new();
        for entry in es.connection_tenants.iter() {
            by_tunnel.insert(*entry.key(), entry.value().clone());
        }
        for entry in es.hostname_to_tunnel.iter() {
            if let Some(tenant) = by_tunnel.get(entry.value()) {
                let name = if tenant.is_empty() {
                    "default".to_string()
                } else {
                    tenant.clone()
                };
                tenant_tunnels
                    .entry(name.to_ascii_lowercase())
                    .or_default()
                    .insert(hex_encode(entry.value()));
            }
        }
    }
    let provisioned_counts: std::collections::HashMap<String, usize> = tenant_tunnels
        .into_iter()
        .map(|(k, v)| (k, v.len()))
        .collect();
    for t in &mut tenants {
        if let Some(&prov_count) = provisioned_counts.get(&t.tenant.to_ascii_lowercase()) {
            if prov_count > t.tunnel_count {
                t.tunnel_count = prov_count;
                t.tunnels = prov_count;
                t.usage.tunnel_count = prov_count;
                t.usage.tunnels = prov_count;
            }
        }
    }
    let mut extra: Vec<_> = provisioned_counts
        .into_iter()
        .filter(|(name, _)| seen.insert(name.to_ascii_lowercase()))
        .collect();
    extra.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, tunnel_count) in extra {
        let usage = super::TenantUsage {
            tenant_id: name.clone(),
            tenant: name.clone(),
            id: name.clone(),
            name: name.clone(),
            connections: 0,
            connection_count: 0,
            tunnels: tunnel_count,
            tunnel_count,
            requests: 0,
        };
        tenants.push(super::TenantInfo {
            tenant_id: name.clone(),
            tenant: name.clone(),
            id: name.clone(),
            name,
            connection_count: 0,
            connections: 0,
            tunnel_count,
            tunnels: tunnel_count,
            usage,
        });
    }
    Json(tenants).into_response()
}

pub(super) async fn list_usage_admin(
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
    Json(state.registry.usage()).into_response()
}

pub(super) async fn registry_status(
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
    Json(json!({
        "tunnels": state.registry.snapshot(),
        "connection_count": state.registry.connection_count(),
    }))
    .into_response()
}

/// Parsed `/admin/hostname-mappings` JSON payload.
#[derive(Debug, Default, Clone)]
pub struct HostnameMappingUpdates {
    pub replace: bool,
    pub upserts: Vec<(String, Option<[u8; 16]>)>,
    pub removals: Vec<String>,
}

/// Parse a `/admin/hostname-mappings` JSON payload into [`HostnameMappingUpdates`].
pub fn parse_hostname_mapping_updates(body: &serde_json::Value) -> HostnameMappingUpdates {
    let mut replace = false;
    if let Some(v) = body.get("replace").and_then(|v| v.as_bool()) {
        replace = v;
    }
    if let Some(v) = body.get("replace_all").and_then(|v| v.as_bool()) {
        replace = v;
    }
    if let Some(v) = body.get("full").and_then(|v| v.as_bool()) {
        replace = v;
    }

    let mut removals: Vec<String> = Vec::new();
    for key in [
        "remove",
        "removals",
        "delete",
        "deleted",
        "removed",
        "hosts_remove",
    ] {
        if let Some(arr) = body.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(host) = item.as_str() {
                    let host = host.trim().to_ascii_lowercase();
                    if !host.is_empty() {
                        removals.push(host.to_string());
                    }
                } else if let Some(obj) = item.as_object() {
                    if let Some(host) = obj
                        .get("host")
                        .or(obj.get("hostname"))
                        .and_then(|v| v.as_str())
                    {
                        let host = host.trim().to_ascii_lowercase();
                        if !host.is_empty() {
                            removals.push(host.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut upserts: Vec<(String, Option<[u8; 16]>)> = Vec::new();

    fn parse_upsert_tid(v: Option<&serde_json::Value>) -> Option<Option<[u8; 16]>> {
        let v = v?;
        if v.is_null() {
            return Some(None);
        }
        let s = v.as_str()?.trim();
        if s.len() != 32 {
            return None;
        }
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Some(out))
    }

    let mut arrays_to_process: Vec<&serde_json::Value> = Vec::new();
    for key in ["mappings", "hosts_list", "items", "data"] {
        if let Some(v) = body.get(key) {
            if v.as_array().is_some() {
                arrays_to_process.push(v);
            }
        }
    }
    for arr in arrays_to_process {
        if let Some(arr) = arr.as_array() {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    let host = obj
                        .get("host")
                        .or(obj.get("hostname"))
                        .or(obj.get("host_name"))
                        .or(obj.get("name"))
                        .or(obj.get("domain"))
                        .and_then(|v| v.as_str());
                    if let Some(host) = host {
                        let host = host.trim().to_ascii_lowercase();
                        if !host.is_empty() {
                            let tid_val = obj
                                .get("tunnel_id")
                                .or(obj.get("tunnel"))
                                .or(obj.get("tunnelId"))
                                .or(obj.get("id"))
                                .or(obj.get("value"));
                            if let Some(parsed) = parse_upsert_tid(tid_val) {
                                upserts.push((host.to_string(), parsed));
                            }
                        }
                    }
                }
            }
        }
    }

    for key in [
        "hosts",
        "hostname_to_tunnel",
        "hostnameToTunnel",
        "mappings_map",
        "map",
    ] {
        if let Some(obj) = body.get(key).and_then(|v| v.as_object()) {
            for (host, v) in obj {
                let host = host.trim().to_ascii_lowercase();
                if !host.is_empty() {
                    if let Some(parsed) = parse_upsert_tid(Some(v)) {
                        upserts.push((host.to_string(), parsed));
                    }
                }
            }
        }
    }

    if let Some(host) = body.get("host").and_then(|v| v.as_str()) {
        let host = host.trim().to_ascii_lowercase();
        if !host.is_empty() {
            let tid_val = body
                .get("tunnel_id")
                .or(body.get("tunnel"))
                .or(body.get("tunnelId"))
                .or(body.get("id"));
            if let Some(parsed) = parse_upsert_tid(tid_val) {
                upserts.push((host.to_string(), parsed));
            }
        }
    }

    if let Some(arr) = body.as_array() {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let host = obj
                    .get("host")
                    .or(obj.get("hostname"))
                    .or(obj.get("name"))
                    .and_then(|v| v.as_str());
                if let Some(host) = host {
                    let host = host.trim();
                    if !host.is_empty() {
                        let tid_val = obj.get("tunnel_id").or(obj.get("tunnel")).or(obj.get("id"));
                        if let Some(parsed) = parse_upsert_tid(tid_val) {
                            upserts.push((host.to_string(), parsed));
                        }
                    }
                }
            }
        }
    }

    HostnameMappingUpdates {
        replace,
        upserts,
        removals,
    }
}

fn clear_host_mapping(es: &ControlState, norm: &str) {
    es.hostname_to_tunnel.remove(norm);
    es.hostname_tenants.remove(norm);
    for entry in es.tenant_hostname_to_tunnel.iter() {
        entry.value().remove(norm);
    }
}

pub(super) fn upsert_host_mapping(es: &ControlState, norm: &str, id: [u8; 16]) -> bool {
    if norm.is_empty() || norm == "*" || opentun_proto::validation::validate_hostname(norm).is_err()
    {
        return false;
    }
    es.hostname_to_tunnel.insert(norm.to_string(), id);
    // Remove any stale tenant association for this host before reassigning.
    for entry in es.tenant_hostname_to_tunnel.iter() {
        entry.value().remove(norm);
    }
    // Keep tenant maps synchronized.
    let tenant = es
        .connection_tenants
        .get(&id)
        .map(|v| v.clone())
        .unwrap_or_else(|| "default".to_string());
    es.hostname_tenants.insert(norm.to_string(), tenant.clone());
    let tenant_map = es
        .tenant_hostname_to_tunnel
        .entry(tenant)
        .or_insert_with(|| std::sync::Arc::new(dashmap::DashMap::new()))
        .clone();
    tenant_map.insert(norm.to_string(), id);
    true
}

pub(super) fn apply_hostname_mapping_updates(
    es: &ControlState,
    updates: &HostnameMappingUpdates,
) -> usize {
    if updates.replace {
        es.hostname_to_tunnel.clear();
        es.hostname_tenants.clear();
        for entry in es.tenant_hostname_to_tunnel.iter() {
            entry.value().clear();
        }
    }

    let mut applied = 0usize;
    for (host, tid) in &updates.upserts {
        let norm = host.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        match tid {
            Some(id) => {
                if upsert_host_mapping(es, &norm, *id) {
                    applied += 1;
                }
            }
            None => {
                clear_host_mapping(es, &norm);
                applied += 1;
            }
        }
    }
    for host in &updates.removals {
        let norm = host.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            clear_host_mapping(es, &norm);
            applied += 1;
        }
    }
    applied
}

pub(super) async fn ui_handler(Extension(state): Extension<Arc<AdminState>>) -> Response {
    crate::ui::control_ui_response_for_host(&state.resolved_listen_addr())
}

#[derive(Deserialize, Default)]
pub(super) struct CreateTunnelRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

pub(super) async fn create_tunnel_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    body: axum::body::Bytes,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let req: CreateTunnelRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        CreateTunnelRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid JSON body: {err}") })),
                )
                    .into_response();
            }
        }
    };
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("origin-tunnel")
        .to_string();
    let tenant = req
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("dev")
        .to_string();
    if name.len() > 128
        || tenant.len() > 64
        || name.chars().any(char::is_control)
        || tenant.chars().any(char::is_control)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid tunnel name or tenant" })),
        )
            .into_response();
    }
    let mut tid = [0u8; 16];
    let mut token_bytes = [0u8; 24];
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(&mut tid);
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    let tunnel_id = hex_encode(&tid);
    let origin_token = format!("ot_orig_{}", hex_encode(&token_bytes));
    state
        .registry
        .register_provisioned_tunnel(tid, name.clone(), tenant.clone(), &origin_token);
    if let Some(es) = &state.edge_state {
        es.connection_tenants.insert(tid, tenant.clone());
    }
    let entry = state.audit_log.record(
        &actor,
        "tunnel.create",
        &tunnel_id,
        Some(format!("name={name}, tenant={tenant}")),
    );
    persist_control_state_if_configured(&state);
    let edge_addr = state.resolved_edge_addr();
    let cli_command = format!(
        "opentun-origin --edge {edge_addr} --tunnel-id {tunnel_id} --account-tag {tenant} --tunnel-secret {origin_token}"
    );
    Json(json!({
        "tunnel_id": tunnel_id,
        "name": name,
        "tenant": tenant,
        "origin_token": origin_token,
        "cli_command": cli_command,
        "audit_id": entry.id.to_string(),
    }))
    .into_response()
}

pub(super) async fn list_hostname_mappings(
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
    let mut mappings: Vec<serde_json::Value> = Vec::new();
    if let Some(es) = &state.edge_state {
        for entry in es.hostname_to_tunnel.iter() {
            let host = entry.key().clone();
            let tid = *entry.value();
            let tenant = es
                .hostname_tenants
                .get(&host)
                .map(|t| t.clone())
                .unwrap_or_else(|| "default".to_string());
            mappings.push(json!({
                "host": host,
                "tunnel_id": hex_encode(&tid),
                "tenant": tenant,
            }));
        }
    }
    mappings.sort_by(|a, b| {
        a.get("host")
            .and_then(|v| v.as_str())
            .cmp(&b.get("host").and_then(|v| v.as_str()))
    });
    Json(json!({ "mappings": mappings })).into_response()
}

pub(super) async fn update_hostname_mappings(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    body: Option<axum::extract::Json<serde_json::Value>>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(es) = &state.edge_state else {
        return Json(serde_json::json!({"ok": true, "applied": 0})).into_response();
    };
    let body = body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({}));
    let updates = parse_hostname_mapping_updates(&body);
    let _reconcile_guard = es.hostname_reconcile_lock.lock().await;
    #[cfg(feature = "acme")]
    let before_hosts: std::collections::HashSet<String> = es
        .hostname_to_tunnel
        .iter()
        .map(|entry| entry.key().clone())
        .collect();
    let applied = apply_hostname_mapping_updates(es, &updates);
    #[cfg(feature = "acme")]
    let after_hosts: std::collections::HashSet<String> = es
        .hostname_to_tunnel
        .iter()
        .map(|entry| entry.key().clone())
        .collect();

    #[cfg(feature = "acme")]
    let dns_report = if let Some(dns) = es.dns_manager() {
        let upserted: Vec<String> = updates
            .upserts
            .iter()
            .filter_map(|(h, tid)| {
                tid.as_ref()?;
                let norm = h.trim().to_ascii_lowercase();
                after_hosts.contains(&norm).then_some(norm)
            })
            .collect();
        let removed: Vec<String> = before_hosts.difference(&after_hosts).cloned().collect();
        Some(dns.reconcile_hostname_changes(&upserted, &removed).await)
    } else {
        None
    };

    state.audit_log.record(
        &actor,
        "hostname_mappings.update",
        "hostname-mappings",
        Some(format!("applied={applied}")),
    );
    persist_control_state_if_configured(&state);
    drop(_reconcile_guard);

    #[cfg(feature = "acme")]
    if let Some(report) = dns_report {
        return Json(serde_json::json!({
            "ok": true,
            "applied": applied,
            "dns_reconcile": report,
        }))
        .into_response();
    }

    Json(serde_json::json!({"ok": true, "applied": applied})).into_response()
}

pub(super) async fn admin_ws(
    ws: WebSocketUpgrade,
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
    ws.on_upgrade(handle_admin_socket)
}

async fn handle_admin_socket(mut socket: WebSocket) {
    let _ = socket
        .send(Message::Text(
            json!({"type":"admin","message":"connected"})
                .to_string()
                .into(),
        ))
        .await;
    loop {
        tokio::select! {
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    Some(Ok(Message::Text(t))) => {
                        let _ = socket.send(Message::Text(format!("echo: {}", t).into())).await;
                    }
                    _ => {}
                }
            }
        }
    }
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

pub(super) fn admin_rate_key(_headers: &HeaderMap, client_addr: ClientAddr) -> String {
    // Prefer the actual peer address. Do not trust spoofable forwarding
    // headers unless a known proxy is in front (not modeled here), to
    // prevent clients from evading per-IP limits by forging X-Forwarded-For.
    if let Some(addr) = client_addr.0 {
        return format!("admin:{}", addr.ip());
    }
    "admin:unknown".to_string()
}

pub(super) fn admin_auth_identity(
    state: &AdminState,
    headers: &HeaderMap,
    q: &AuthQuery,
    client_addr: ClientAddr,
) -> Option<String> {
    let peer = client_addr
        .0
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    // allow unauthenticated if token empty and bind is loopback
    let Some(expected) = &state.admin_token else {
        return state.loopback.then(|| format!("loopback@{peer}"));
    };
    if expected.is_empty() {
        return state.loopback.then(|| format!("loopback@{peer}"));
    }
    for t in [&q.access_token, &q.token, &q.admin_token]
        .into_iter()
        .flatten()
    {
        if t.as_bytes().ct_eq(expected.as_bytes()).into() {
            return Some(format!("token:query@{peer}"));
        }
    }
    if let Some(v) = headers.get("authorization") {
        if let Ok(s) = v.to_str() {
            if let Some(tok) = s.strip_prefix("Bearer ") {
                if tok.as_bytes().ct_eq(expected.as_bytes()).into() {
                    return Some(format!("token:bearer@{peer}"));
                }
            }
        }
    }
    if let Some(v) = headers.get("x-admin-token") {
        if let Ok(s) = v.to_str() {
            if s.as_bytes().ct_eq(expected.as_bytes()).into() {
                return Some(format!("token:x-admin-token@{peer}"));
            }
        }
    }
    None
}

pub(super) fn admin_authorized(
    state: &AdminState,
    headers: &HeaderMap,
    q: &AuthQuery,
    client_addr: ClientAddr,
) -> bool {
    admin_auth_identity(state, headers, q, client_addr).is_some()
}

#[derive(Deserialize, Default)]
pub(super) struct CordonRequest {
    #[serde(default)]
    cordoned: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
pub(super) struct AuditQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    admin_token: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

pub(super) async fn drain_tunnel_handler(
    Extension(state): Extension<Arc<AdminState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !state.registry.drain_tunnel(&id) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "tunnel not found", "tunnel_id": id})),
        )
            .into_response();
    }
    let entry = state.audit_log.record(
        &actor,
        "tunnel.drain",
        &id,
        Some("marked draining via admin API".to_string()),
    );
    Json(json!({
        "status": "draining",
        "tunnel_id": id,
        "audit_id": entry.id,
    }))
    .into_response()
}

pub(super) async fn get_cordon_handler(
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
    Json(json!({
        "cordoned": state.registry.is_cordoned(),
        "draining_tunnels": state.registry.draining_tunnels(),
    }))
    .into_response()
}

pub(super) async fn post_cordon_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    body: Option<Json<CordonRequest>>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let req = body.map(|b| b.0).unwrap_or_default();
    let cordoned = req.cordoned.unwrap_or(true);
    let prev = state.registry.set_cordoned(cordoned);
    let action = if cordoned {
        "edge.cordon"
    } else {
        "edge.uncordon"
    };
    let entry = state.audit_log.record(&actor, action, "edge", req.reason);
    Json(json!({
        "cordoned": cordoned,
        "previous": prev,
        "audit_id": entry.id,
    }))
    .into_response()
}

pub(super) async fn list_audit_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let auth_q = AuthQuery {
        access_token: q.access_token,
        token: q.token,
        admin_token: q.admin_token,
    };
    if !admin_authorized(&state, &headers, &auth_q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let entries = state.audit_log.list(q.limit);
    Json(entries).into_response()
}

fn persist_control_state_if_configured(state: &AdminState) {
    if let Some(path) = state.edges.state_path() {
        if let Err(e) = super::edges::save_persisted_state(
            &path,
            &state.registry,
            state.edge_state.as_deref(),
            &state.edges,
        ) {
            tracing::warn!(%e, path = %path.display(), "failed to persist control state");
        }
    }
    state.edges.sync_notify.notify_one();
}

pub(super) async fn list_edges_handler(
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
    let items: Vec<serde_json::Value> = state
        .edges
        .list()
        .iter()
        .map(super::edges::serialize_edge_summary)
        .collect();
    Json(items).into_response()
}

#[derive(Deserialize)]
pub(super) struct CreateEdgeRequest {
    id: Option<String>,
    name: String,
    pop_id: Option<String>,
    admin_url: String,
    admin_token: Option<String>,
    ca_pem: Option<String>,
    enabled: Option<bool>,
}

pub(super) async fn create_edge_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    Json(req): Json<CreateEdgeRequest>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(admin_url) = super::edges::normalize_admin_url(&req.admin_url) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "admin_url is required" })),
        )
            .into_response();
    };
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "name is required" })),
        )
            .into_response();
    }
    let pop_id = req
        .pop_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&name)
        .to_string();
    if let Err(e) = super::edges::validate_ca_pem(req.ca_pem.as_deref()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("invalid ca_pem: {e}") })),
        )
            .into_response();
    }
    let id = req
        .id
        .as_deref()
        .map(super::edges::normalize_edge_id)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| super::edges::normalize_edge_id(&pop_id));

    let entry = match state.edges.create_unique(super::edges::EdgeRecord {
        id,
        name,
        pop_id,
        admin_url,
        admin_token: req.admin_token.filter(|t| !t.trim().is_empty()),
        ca_pem: req.ca_pem.filter(|c| !c.trim().is_empty()),
        source: "manual".to_string(),
        enabled: req.enabled.unwrap_or(true),
        created_at_epoch_secs: 0,
    }) {
        Ok(e) => e,
        Err(msg) => {
            return (StatusCode::CONFLICT, Json(json!({ "error": msg }))).into_response();
        }
    };
    let runtime = super::edges::poll_and_sync_edge(&entry, None).await;
    state.edges.update_runtime(&entry.record.id, runtime);
    persist_control_state_if_configured(&state);
    state.audit_log.record(
        &actor,
        "edge.create",
        &entry.record.id,
        Some(entry.record.admin_url.clone()),
    );
    let updated = state.edges.get(&entry.record.id).unwrap_or(entry);
    (
        StatusCode::CREATED,
        Json(super::edges::serialize_edge_detail(&updated)),
    )
        .into_response()
}

pub(super) async fn get_edge_handler(
    Extension(state): Extension<Arc<AdminState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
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
    let Some(entry) = state.edges.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Json(super::edges::serialize_edge_detail(&entry)).into_response()
}

#[derive(Deserialize, Default)]
pub(super) struct UpdateEdgeRequest {
    name: Option<String>,
    pop_id: Option<String>,
    admin_url: Option<String>,
    admin_token: Option<String>,
    ca_pem: Option<String>,
    enabled: Option<bool>,
}

pub(super) async fn update_edge_handler(
    Extension(state): Extension<Arc<AdminState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    Json(req): Json<UpdateEdgeRequest>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(mut entry) = state.edges.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(name) = req
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        entry.record.name = name;
    }
    if let Some(pop_id) = req
        .pop_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        entry.record.pop_id = pop_id;
    }
    if let Some(raw_url) = req.admin_url {
        let Some(url) = super::edges::normalize_admin_url(&raw_url) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "admin_url cannot be empty" })),
            )
                .into_response();
        };
        entry.record.admin_url = url;
    }
    if let Some(tok) = req.admin_token {
        entry.record.admin_token = if tok.trim().is_empty() {
            None
        } else {
            Some(tok)
        };
    }
    if let Some(ca) = req.ca_pem {
        if let Err(e) = super::edges::validate_ca_pem(Some(&ca)) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid ca_pem: {e}") })),
            )
                .into_response();
        }
        entry.record.ca_pem = if ca.trim().is_empty() { None } else { Some(ca) };
    }
    if let Some(enabled) = req.enabled {
        entry.record.enabled = enabled;
    }
    let saved = state.edges.upsert(entry.record);
    let runtime = super::edges::poll_and_sync_edge(&saved, None).await;
    state.edges.update_runtime(&saved.record.id, runtime);
    persist_control_state_if_configured(&state);
    state
        .audit_log
        .record(&actor, "edge.update", &saved.record.id, None);
    let updated = state.edges.get(&saved.record.id).unwrap_or(saved);
    Json(super::edges::serialize_edge_detail(&updated)).into_response()
}

pub(super) async fn delete_edge_handler(
    Extension(state): Extension<Arc<AdminState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(removed) = state.edges.remove(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    persist_control_state_if_configured(&state);
    state
        .audit_log
        .record(&actor, "edge.delete", &removed.record.id, None);
    Json(json!({ "ok": true, "id": removed.record.id })).into_response()
}

pub(super) async fn cordon_edge_handler(
    Extension(state): Extension<Arc<AdminState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    body: Option<Json<serde_json::Value>>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(entry) = state.edges.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let payload = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    match super::edges::send_edge_action(&entry, "/_edge/v1/cordon", payload).await {
        Ok(res) => {
            let mut runtime = entry.runtime.clone();
            if let Some(cordoned) = res.get("cordoned").and_then(|v| v.as_bool()) {
                runtime.cordoned = cordoned;
                runtime.status = if !runtime.draining.is_empty() {
                    "draining".to_string()
                } else if cordoned {
                    "cordoned".to_string()
                } else {
                    "online".to_string()
                };
            }
            state.edges.update_runtime(&entry.record.id, runtime);
            state
                .audit_log
                .record(&actor, "edge.cordon", &entry.record.id, None);
            Json(res).into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub(super) async fn drain_edge_handler(
    Extension(state): Extension<Arc<AdminState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    body: Option<Json<serde_json::Value>>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(entry) = state.edges.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let payload = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    match super::edges::send_edge_action(&entry, "/_edge/v1/drain", payload).await {
        Ok(res) => {
            let mut runtime = entry.runtime.clone();
            if let Some(cordoned) = res.get("cordoned").and_then(|v| v.as_bool()) {
                runtime.cordoned = cordoned;
            }
            if let Some(arr) = res.get("draining").and_then(|v| v.as_array()) {
                runtime.draining = arr
                    .iter()
                    .filter_map(|i| i.as_str().map(ToString::to_string))
                    .collect();
            }
            runtime.status = if !runtime.draining.is_empty() {
                "draining".to_string()
            } else if runtime.cordoned {
                "cordoned".to_string()
            } else {
                "online".to_string()
            };
            state.edges.update_runtime(&entry.record.id, runtime);
            state
                .audit_log
                .record(&actor, "edge.drain", &entry.record.id, None);
            Json(res).into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub(super) async fn sync_edge_handler(
    Extension(state): Extension<Arc<AdminState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(entry) = state.edges.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let runtime = super::edges::poll_and_sync_edge(&entry, None).await;
    state.edges.update_runtime(&entry.record.id, runtime);
    state.edges.sync_notify.notify_one();
    state
        .audit_log
        .record(&actor, "edge.sync", &entry.record.id, None);
    let updated = state.edges.get(&entry.record.id).unwrap_or(entry);
    Json(super::edges::serialize_edge_detail(&updated)).into_response()
}

pub(super) async fn discover_edge_peers_handler(
    Extension(state): Extension<Arc<AdminState>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(entry) = state.edges.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let runtime = super::edges::poll_and_sync_edge(&entry, None).await;
    let peers = runtime.peers.clone();
    state.edges.update_runtime(&entry.record.id, runtime);
    state.edges.register_detected_peers(&peers);
    persist_control_state_if_configured(&state);
    state
        .audit_log
        .record(&actor, "edge.discover", &entry.record.id, None);
    Json(json!({ "ok": true, "peers": peers })).into_response()
}
