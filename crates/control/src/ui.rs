//! Embedded Control Plane Web UI (Pages 05, 06, 07 of opentun-v2-design).

use crate::admin::AdminState;
use askama::Template;
use axum::http::header;
use axum::response::{Html, IntoResponse, Response};

#[derive(Template)]
#[template(path = "control.html")]
struct ControlUiTemplate<'a> {
    version: &'a str,
    listen_addr: &'a str,
}

pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn render_control_ui_html() -> String {
    render_control_ui_html_for_host("127.0.0.1:20242")
}

pub fn render_control_ui_html_for_host(listen_addr: &str) -> String {
    let addr = if listen_addr.trim().is_empty() {
        "127.0.0.1:20242"
    } else {
        listen_addr.trim()
    };
    ControlUiTemplate {
        version: env!("CARGO_PKG_VERSION"),
        listen_addr: addr,
    }
    .render()
    .unwrap_or_else(|_| "Opentun Control Plane".to_string())
}

pub fn control_ui_response() -> Response {
    control_ui_response_for_host("127.0.0.1:20242")
}

pub fn control_ui_response_for_host(listen_addr: &str) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(render_control_ui_html_for_host(listen_addr)),
    )
        .into_response()
}

pub fn render_cordon_partials(cordoned: bool) -> String {
    let (badge_cls, badge_txt) = if cordoned {
        ("badge-warn", "Traffic Paused")
    } else {
        ("badge-ok", "Operational")
    };
    let btn_txt = if cordoned {
        "Resume Traffic"
    } else {
        "Pause Traffic"
    };
    let data_val = if cordoned { "true" } else { "false" };
    format!(
        r##"<hx-partial hx-target="#edge-state-badge" hx-swap="outerHTML"><span class="badge {badge_cls}" id="edge-state-badge">{badge_txt}</span></hx-partial>
<hx-partial hx-target="#cordon-btn" hx-swap="outerHTML"><button class="btn" type="button" id="cordon-btn" data-cordoned="{data_val}" onclick="openCordonModal()">{btn_txt}</button></hx-partial>"##
    )
}

pub fn render_toast_html(msg: &str) -> String {
    format!(
        r#"<div class="toast" id="toast" onclick="this.remove()">{}</div>"#,
        escape_html(msg)
    )
}

pub fn render_overview_partial(state: &AdminState) -> String {
    let tunnels = state.registry.snapshot();
    let conns = state.registry.connection_count();
    let tenants = state.registry.list_tenants().len();
    let cordoned = state.registry.is_cordoned();
    let traffic_txt = if cordoned { "Paused" } else { "Active" };
    let edge_addr = escape_html(&state.resolved_edge_addr());
    let empty_or_summary = if tunnels.is_empty() {
        format!(
            r#"<div class="empty">
  <span class="badge badge-muted">0 ACTIVE TUNNELS</span>
  <h3 style="margin:10px 0 6px;">No origin tunnels connected yet</h3>
  <p style="color:var(--muted);margin:0 0 8px;">Start an opentun-origin daemon pointed at your edge endpoint to register your first tunnel and populate live telemetry.</p>
  <div class="codebox">opentun-origin --edge {edge_addr} --config origin.toml</div>
</div>"#
        )
    } else {
        format!(
            "<p style=\"margin:0;\"><strong>{}</strong> active tunnel(s) connected across <strong>{}</strong> origin session(s).</p>",
            tunnels.len(),
            conns
        )
    };
    let cordon_partials = render_cordon_partials(cordoned);
    format!(
        r#"<div class="grid">
  <div class="card"><p class="card-title">Active Tunnels</p><p class="kpi" id="kpi-tunnels">{}</p></div>
  <div class="card"><p class="card-title">Origin Connections</p><p class="kpi" id="kpi-conns">{}</p></div>
  <div class="card"><p class="card-title">Tenants</p><p class="kpi" id="kpi-tenants">{}</p></div>
  <div class="card"><p class="card-title">Traffic State</p><p class="kpi" id="kpi-traffic">{}</p></div>
</div>
<div class="card" style="margin-top:20px;" id="overview-empty-wrap">{empty_or_summary}</div>
{cordon_partials}"#,
        tunnels.len(),
        conns,
        tenants,
        traffic_txt
    )
}

fn render_tunnel_action_cell(tid_esc: &str, draining: bool) -> String {
    if draining {
        r#"<span class="badge badge-warn">Draining</span>"#.to_string()
    } else {
        format!(
            r##"<button class="btn" type="button" hx-post="/ui/actions/tunnels/{tid_esc}/drain" hx-confirm="Drain tunnel {tid_esc}?" hx-target="#toast-slot" hx-swap="innerHTML">Drain</button>"##
        )
    }
}

pub fn render_tunnels_rows(state: &AdminState) -> String {
    let tunnels = state.registry.snapshot();
    let provisioned = state.registry.provisioned_tunnels();
    let active_ids: std::collections::HashSet<&str> =
        tunnels.iter().map(|t| t.tunnel_id.as_str()).collect();
    let pending: Vec<_> = provisioned
        .iter()
        .filter(|p| !active_ids.contains(p.tunnel_id.as_str()))
        .collect();
    if tunnels.is_empty() && pending.is_empty() {
        return r#"<tr><td colspan="6" style="color:var(--muted);">No active tunnels.</td></tr>"#
            .to_string();
    }
    let mut rows: Vec<String> = tunnels
        .iter()
        .map(|t| {
            let c0 = t.connections.first();
            let tenant = c0
                .map(|c| {
                    if !c.tenant.is_empty() {
                        c.tenant.as_str()
                    } else if !c.account_tag.is_empty() {
                        c.account_tag.as_str()
                    } else {
                        "default"
                    }
                })
                .unwrap_or("default");
            let remote = c0
                .map(|c| if c.remote.is_empty() { "-" } else { c.remote.as_str() })
                .unwrap_or("-");
            let public_endpoint = t
                .public_endpoint
                .clone()
                .or_else(|| t.assigned_port.and_then(|p| state.public_endpoint_for_port(p)))
                .unwrap_or_else(|| "-".to_string());
            let tid_esc = escape_html(&t.tunnel_id);
            let action = render_tunnel_action_cell(
                &tid_esc,
                state.registry.is_tunnel_draining(&t.tunnel_id),
            );
            format!(
                r#"<tr><td class="mono">{tid_esc}</td><td>{}</td><td>{}</td><td class="mono">{}</td><td class="mono">{}</td><td>{action}</td></tr>"#,
                escape_html(tenant),
                t.connections.len(),
                escape_html(remote),
                escape_html(&public_endpoint),
            )
        })
        .collect();
    for p in pending {
        let tid_esc = escape_html(&p.tunnel_id);
        let status_label = format!("{} (awaiting origin)", escape_html(&p.name));
        let action =
            render_tunnel_action_cell(&tid_esc, state.registry.is_tunnel_draining(&p.tunnel_id));
        rows.push(format!(
            r#"<tr><td class="mono">{tid_esc}</td><td>{}</td><td>0</td><td class="mono">{status_label}</td><td class="mono">-</td><td>{action}</td></tr>"#,
            escape_html(&p.tenant),
        ));
    }
    rows.join("")
}

pub fn render_tenants_rows(state: &AdminState) -> String {
    let tenants = state.registry.list_tenants();
    if tenants.is_empty() {
        return r#"<tr><td colspan="4" style="color:var(--muted);">No tenants recorded.</td></tr>"#
            .to_string();
    }
    tenants
        .iter()
        .map(|tn| {
            let name = if tn.name.is_empty() {
                &tn.tenant_id
            } else {
                &tn.name
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(name),
                tn.tunnels,
                tn.connections,
                tn.usage.requests
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

pub fn render_audit_rows(state: &AdminState) -> String {
    let audit = state.audit_log.list(Some(25));
    if audit.is_empty() {
        return r#"<tr><td colspan="5" style="color:var(--muted);">No audit entries yet.</td></tr>"#
            .to_string();
    }
    audit
        .iter()
        .map(|a| {
            format!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td><span class=\"badge badge-muted\">{}</span></td><td class=\"mono\">{}</td><td>{}</td></tr>",
                a.id,
                escape_html(&a.actor),
                escape_html(&a.action),
                escape_html(&a.target),
                escape_html(a.detail.as_deref().unwrap_or("")),
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::Registry;
    use std::sync::Arc;

    #[test]
    fn control_ui_renders_askama_template_with_htmx_v4() {
        let html = render_control_ui_html();
        assert!(html.contains("htmx.org@4.0.2"));
        assert!(html.contains("hx-get=\"/ui/partials/overview\""));
        assert!(html.contains("hx-post=\"/ui/actions/cordon\""));
        assert!(html.contains("hx-post=\"/ui/actions/tunnels\""));
        assert!(html.contains("Opentun Control"));
        assert!(html.contains("Pause Traffic"));
        assert!(html.contains("+ Create Tunnel"));
        assert!(html.contains("Save Mapping"));
        assert!(html.contains("aria-live=\"polite\""));
        assert!(html.contains("role=\"dialog\""));
        assert!(
            render_control_ui_html_for_host("ctrl.internal:8443").contains("ctrl.internal:8443")
        );

        let st = AdminState {
            admin_token: None,
            registry: Registry::default(),
            metrics_handle: None,
            loopback: true,
            rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: Arc::new(crate::admin::AuditLog::default()),
            edge_state: None,
            edge_addr: None,
            listen_addr: None,
        };
        let ov = render_overview_partial(&st);
        assert!(ov.contains("opentun-origin --edge 127.0.0.1:7844 --config origin.toml"));
        assert!(ov.contains("<hx-partial hx-target=\"#edge-state-badge\""));

        let st_custom = AdminState {
            edge_addr: Some("edge.prod.internal:4433".into()),
            ..st
        };
        assert!(render_overview_partial(&st_custom)
            .contains("opentun-origin --edge edge.prod.internal:4433 --config origin.toml"));
    }

    #[test]
    fn control_ui_partials_render_empty_active_draining_tenants_and_audit_states() {
        let resp = control_ui_response();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );

        let toast = render_toast_html("<script>x</script>");
        assert!(!toast.contains("<script>"));
        assert!(toast.contains("&lt;script&gt;x&lt;/script&gt;"));

        let registry = Registry::default();
        let audit_log = Arc::new(crate::admin::AuditLog::default());
        let st = AdminState {
            admin_token: None,
            registry: registry.clone(),
            metrics_handle: None,
            loopback: true,
            rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: audit_log.clone(),
            edge_state: None,
            edge_addr: None,
            listen_addr: None,
        };

        assert!(render_tunnels_rows(&st).contains("No active tunnels."));
        assert!(render_tenants_rows(&st).contains("No tenants recorded."));
        assert!(render_audit_rows(&st).contains("No audit entries yet."));

        // Active connections covering tenant, account_tag fallback, default fallback, and remote fallback
        let t1 = [0x11u8; 16];
        let t2 = [0x22u8; 16];
        let t3 = [0x33u8; 16];
        registry.register(
            t1,
            crate::admin::ConnectionInfo {
                conn_uuid: "c1".into(),
                tunnel_id: crate::admin::hex_encode(&t1),
                account_tag: "acct-1".into(),
                tenant_id: "tenant-alpha".into(),
                tenant: "tenant-alpha".into(),
                account_id: "acct-1".into(),
                account: "acct-1".into(),
                remote: "10.0.0.5:51000".into(),
            },
        );
        registry.register(
            t2,
            crate::admin::ConnectionInfo {
                conn_uuid: "c2".into(),
                tunnel_id: crate::admin::hex_encode(&t2),
                account_tag: "tag-beta".into(),
                tenant_id: String::new(),
                tenant: String::new(),
                account_id: String::new(),
                account: String::new(),
                remote: String::new(),
            },
        );
        registry.register(
            t3,
            crate::admin::ConnectionInfo {
                conn_uuid: "c3".into(),
                tunnel_id: crate::admin::hex_encode(&t3),
                account_tag: String::new(),
                tenant_id: String::new(),
                tenant: String::new(),
                account_id: String::new(),
                account: String::new(),
                remote: String::new(),
            },
        );
        assert!(registry.drain_tunnel(&crate::admin::hex_encode(&t1)));
        registry.set_cordoned(true);

        let ov = render_overview_partial(&st);
        assert!(ov.contains("active tunnel(s) connected"));
        assert!(ov.contains("Traffic Paused"));
        assert!(ov.contains("Resume Traffic"));

        let rows = render_tunnels_rows(&st);
        assert!(rows.contains("tenant-alpha"));
        assert!(rows.contains("10.0.0.5:51000"));
        assert!(rows.contains("tag-beta"));
        assert!(rows.contains("default"));
        assert!(rows.contains("Draining"));
        assert!(rows.contains("Drain</button>"));

        let tenants_html = render_tenants_rows(&st);
        assert!(tenants_html.contains("tenant-alpha"));
        assert!(tenants_html.contains("tag-beta"));

        audit_log.record("admin", "edge.cordon", "edge", Some("maint".into()));
        audit_log.record("admin", "edge.uncordon", "edge", None);
        let audit_html = render_audit_rows(&st);
        assert!(audit_html.contains("edge.cordon"));
        assert!(audit_html.contains("maint"));
        assert!(audit_html.contains("edge.uncordon"));
    }
}
