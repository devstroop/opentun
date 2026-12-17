use super::diagnostics::build_diagnostic_bundle;
use super::routes::{admin_auth_identity, admin_authorized, admin_rate_key, AuthQuery, ClientAddr};
use super::AdminState;
use axum::extract::{Form, Path, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use opentun_core::encoding::hex_encode;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub(super) async fn ui_handler(Extension(state): Extension<Arc<AdminState>>) -> Response {
    crate::ui::control_ui_response_for_host(&state.resolved_listen_addr())
}

pub(super) async fn ui_overview_partial(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::response::Html(crate::ui::render_overview_partial(&state)).into_response()
}

pub(super) async fn ui_tunnels_partial(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::response::Html(crate::ui::render_tunnels_rows(&state)).into_response()
}

pub(super) async fn ui_tenants_partial(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::response::Html(crate::ui::render_tenants_rows(&state)).into_response()
}

pub(super) async fn ui_audit_partial(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::response::Html(crate::ui::render_audit_rows(&state)).into_response()
}

pub(super) async fn ui_diagnostics_partial(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let bundle = build_diagnostic_bundle(&state);
    serde_json::to_string_pretty(&bundle)
        .unwrap_or_else(|_| "{}".into())
        .into_response()
}

#[derive(Deserialize, Default)]
pub(super) struct UiCordonForm {
    #[serde(default)]
    cordoned: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn ui_cordon_action(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    Form(form): Form<UiCordonForm>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let cordoned = form.cordoned.as_deref() == Some("true");
    state.registry.set_cordoned(cordoned);
    let action = if cordoned {
        "edge.cordon"
    } else {
        "edge.uncordon"
    };
    let reason = form.reason.filter(|s| !s.trim().is_empty());
    let entry = state.audit_log.record(&actor, action, "edge", reason);
    let msg = format!(
        "{} (audit: {})",
        if cordoned {
            "Traffic paused"
        } else {
            "Traffic resumed"
        },
        entry.id
    );
    let body = format!(
        "{}{}",
        crate::ui::render_toast_html(&msg),
        crate::ui::render_cordon_partials(cordoned)
    );
    (
        [("HX-Trigger", "refreshControl")],
        axum::response::Html(body),
    )
        .into_response()
}

struct CreatedTunnel {
    tunnel_id: String,
    name: String,
    tenant: String,
    origin_token: String,
    cli_command: String,
    audit_id: String,
}

fn provision_tunnel(state: &AdminState, actor: &str, req: CreateTunnelRequest) -> CreatedTunnel {
    use rand::RngCore;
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
    let mut tid = [0u8; 16];
    let mut token_bytes = [0u8; 24];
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
        actor,
        "tunnel.create",
        &tunnel_id,
        Some(format!("name={name}, tenant={tenant}")),
    );
    let edge_addr = state.resolved_edge_addr();
    let cli_command = format!(
        "opentun-origin --edge {edge_addr} --tunnel-id {tunnel_id} --account-tag {tenant} --tunnel-secret {origin_token}"
    );
    CreatedTunnel {
        tunnel_id,
        name,
        tenant,
        origin_token,
        cli_command,
        audit_id: entry.id.to_string(),
    }
}

pub(super) async fn ui_create_tunnel_action(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    Form(req): Form<CreateTunnelRequest>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let created = provision_tunnel(&state, &actor, req);
    let out = format!(
        "Tunnel ID: {}\nOrigin Token: {}\n\nCLI:\n{}",
        created.tunnel_id, created.origin_token, created.cli_command
    );
    let toast = crate::ui::render_toast_html(&format!(
        "Created tunnel {} (audit: {})",
        created.tunnel_id, created.audit_id
    ));
    let html = format!(
        "<pre class=\"mono\" id=\"created-tunnel-out\" style=\"background:var(--surface-2);padding:10px;border-radius:6px;white-space:pre-wrap;\">{}</pre><hx-partial hx-target=\"#toast-slot\" hx-swap=\"innerHTML\">{toast}</hx-partial>",
        crate::ui::escape_html(&out)
    );
    (
        [("HX-Trigger", "refreshControl")],
        axum::response::Html(html),
    )
        .into_response()
}

pub(super) async fn ui_drain_tunnel_action(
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
            axum::response::Html(crate::ui::render_toast_html(&format!(
                "Tunnel {id} not found"
            ))),
        )
            .into_response();
    }
    let entry = state.audit_log.record(
        &actor,
        "tunnel.drain",
        &id,
        Some("marked draining via admin UI".to_string()),
    );
    let toast =
        crate::ui::render_toast_html(&format!("Draining tunnel {id} (audit: {})", entry.id));
    (
        [("HX-Trigger", "refreshControl")],
        axum::response::Html(toast),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
pub(super) struct UiHostnameMappingForm {
    #[serde(default)]
    host: String,
    #[serde(default)]
    tunnel_id: String,
}

pub(super) async fn ui_hostname_mapping_action(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
    Form(form): Form<UiHostnameMappingForm>,
) -> Response {
    let rate_key = admin_rate_key(&headers, client_addr);
    if !state.rate_limiter.check(&rate_key) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Some(actor) = admin_auth_identity(&state, &headers, &q, client_addr) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let host = form.host.trim().to_ascii_lowercase();
    let tid_str = form.tunnel_id.trim();
    let mut applied = 0usize;
    if let Some(es) = &state.edge_state {
        if !host.is_empty()
            && host != "*"
            && opentun_proto::validation::validate_hostname(&host).is_ok()
            && tid_str.len() == 32
        {
            let mut out = [0u8; 16];
            let mut ok = true;
            for i in 0..16 {
                if let Ok(b) = u8::from_str_radix(&tid_str[i * 2..i * 2 + 2], 16) {
                    out[i] = b;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                es.hostname_to_tunnel.insert(host.clone(), out);
                // Remove any stale tenant association for this host before reassigning.
                for entry in es.tenant_hostname_to_tunnel.iter() {
                    entry.value().remove(&host);
                }
                let tenant = es
                    .connection_tenants
                    .get(&out)
                    .map(|v| v.clone())
                    .unwrap_or_else(|| "default".to_string());
                es.hostname_tenants.insert(host.clone(), tenant.clone());
                let tenant_map = es
                    .tenant_hostname_to_tunnel
                    .entry(tenant)
                    .or_insert_with(|| std::sync::Arc::new(dashmap::DashMap::new()))
                    .clone();
                tenant_map.insert(host.clone(), out);
                applied = 1;
            }
        }
    }
    let entry = state.audit_log.record(
        &actor,
        "routing.mapping",
        &host,
        Some(format!("tunnel_id={tid_str}, applied={applied}")),
    );
    let msg = format!(
        "Saved mapping for {host} ({applied} applied, audit: {})",
        entry.id
    );
    (
        [("HX-Trigger", "refreshControl")],
        axum::response::Html(crate::ui::render_toast_html(&msg)),
    )
        .into_response()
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
    let created = provision_tunnel(&state, &actor, req);
    Json(json!({
        "tunnel_id": created.tunnel_id,
        "name": created.name,
        "tenant": created.tenant,
        "origin_token": created.origin_token,
        "cli_command": created.cli_command,
        "audit_id": created.audit_id,
    }))
    .into_response()
}
