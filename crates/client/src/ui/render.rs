use super::state::{ClientUiState, PrivateNetworkStatus, ServiceProtocol, TransportMode};
use askama::Template;
use opentun_core::encoding::percent_decode;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Template)]
#[template(path = "client.html")]
pub(super) struct ClientUiTemplate<'a> {
    version: &'a str,
    transport_label: &'a str,
    edge_addr: &'a str,
    authenticated_user: Option<&'a str>,
    first_run_onboarding_pending: bool,
}

#[derive(Deserialize)]
pub(super) struct ConnectServiceReq {
    pub(super) name: String,
    pub(super) target: String,
    pub(super) local_listen: String,
    pub(super) protocol: ServiceProtocol,
}

#[derive(Deserialize)]
pub(super) struct TogglePrivateNetworkReq {
    pub(super) enabled: bool,
}

pub fn render_client_ui_html() -> String {
    render_client_ui_html_with_state(&ClientUiState::default())
}

pub fn render_client_ui_html_with_state(state: &ClientUiState) -> String {
    let transport_label = match state.transport {
        TransportMode::Quic => "QUIC",
        TransportMode::WebSocketFallback => "WebSocket Fallback",
    };
    ClientUiTemplate {
        version: &state.version,
        transport_label,
        edge_addr: &state.edge_addr,
        authenticated_user: state.authenticated_user.as_deref(),
        first_run_onboarding_pending: state.first_run_onboarding_pending,
    }
    .render()
    .unwrap_or_else(|_| "Opentun Client".to_string())
}

pub(super) fn escape_html(s: &str) -> String {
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

pub fn render_services_rows_html(state: &ClientUiState) -> String {
    if state.service_connections.is_empty() {
        return r#"<tr><td colspan="5" style="color:var(--muted);">No active Service Connections.</td></tr>"#
            .to_string();
    }
    state
        .service_connections
        .iter()
        .map(|s| {
            let proto = match s.protocol {
                ServiceProtocol::Tcp => "TCP",
                ServiceProtocol::Udp => "UDP",
            };
            let (badge_cls, badge_txt) = if !s.acl_allowed {
                ("badge-err", "Denied (ACL)")
            } else if s.connected {
                ("badge-ok", "Connected")
            } else {
                ("badge-warn", "Allowed (No Session)")
            };
            format!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td></tr>",
                escape_html(&s.name),
                escape_html(&s.target),
                escape_html(&s.local_listen),
                proto,
                badge_cls,
                badge_txt
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

pub fn render_private_network_html(pn: &PrivateNetworkStatus) -> String {
    let active = pn.enabled && pn.active;
    let next_enabled = if active { "false" } else { "true" };
    let btn_label = if active {
        "Disconnect Private Network"
    } else {
        "Enable Split-Tunnel"
    };
    let (status_cls, status_txt) = if active {
        ("badge-ok", "Connected")
    } else if pn.last_error.is_some() {
        ("badge-err", "Unavailable")
    } else {
        ("badge-muted", "Disabled")
    };
    let error_html = pn
        .last_error
        .as_deref()
        .map(|e| {
            format!(
                r#"<p style="margin:10px 0 0;color:var(--err);font-size:12px;">{}</p>"#,
                escape_html(e)
            )
        })
        .unwrap_or_default();
    format!(
        r##"<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
  <div>
    <h2 style="margin:0;font-size:15px;">Private Network (Split-Tunnel VPN)</h2>
    <p style="margin:4px 0 0;color:var(--muted);font-size:13px;">L3 CIDR routing without per-app L7 auth or per-service TCP listeners.</p>
  </div>
  <button class="btn btn-primary" type="button" hx-post="/ui/actions/private-network" hx-vals='{{"enabled":{next_enabled}}}' hx-target="#panel-vpn" hx-swap="innerHTML">{btn_label}</button>
</div>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;">
  <div><span style="color:var(--muted);font-size:12px;">Interface</span><div class="mono">{iface}</div></div>
  <div><span style="color:var(--muted);font-size:12px;">Assigned CIDR</span><div class="mono">{cidr}</div></div>
  <div><span style="color:var(--muted);font-size:12px;">MTU</span><div class="mono">{mtu}</div></div>
  <div><span style="color:var(--muted);font-size:12px;">Status</span><div><span class="badge {status_cls}">{status_txt}</span></div></div>
</div>{error_html}"##,
        iface = escape_html(&pn.interface_name),
        cidr = escape_html(&pn.assigned_cidr),
        mtu = pn.mtu,
    )
}

pub fn render_profiles_rows_html(state: &ClientUiState) -> String {
    state
        .profiles
        .iter()
        .map(|p| {
            let (cls, txt) = if p.active {
                ("badge-ok", "Active")
            } else {
                ("badge-muted", "Saved")
            };
            format!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td></tr>",
                escape_html(&p.name),
                escape_html(&p.edge_addr),
                escape_html(&p.sso_provider),
                cls,
                txt
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

pub(super) fn parse_form_urlencoded(body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut kv = pair.splitn(2, '=');
        let k = percent_decode(kv.next().unwrap_or(""));
        let v = percent_decode(kv.next().unwrap_or(""));
        map.insert(k, v);
    }
    map
}
