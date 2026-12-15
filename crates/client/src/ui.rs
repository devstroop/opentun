//! Opentun Client UI state model & local status/control web server
//! (Pages 08 & 09 of opentun-v2-design).

use askama::Template;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    Quic,
    WebSocketFallback,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceConnection {
    pub id: String,
    pub name: String,
    pub target: String,
    pub local_listen: String,
    pub protocol: ServiceProtocol,
    pub acl_allowed: bool,
    pub connected: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateNetworkStatus {
    pub enabled: bool,
    pub interface_name: String,
    pub assigned_cidr: String,
    pub mtu: u16,
    pub split_tunnel_routes: Vec<String>,
}

impl Default for PrivateNetworkStatus {
    fn default() -> Self {
        Self {
            enabled: std::env::var("OPENTUN_L3_ENABLED").ok().as_deref() == Some("1"),
            interface_name: std::env::var("OPENTUN_L3_IFACE")
                .unwrap_or_else(|_| "tun-opentun".to_string()),
            assigned_cidr: "10.0.0.2/24".to_string(),
            mtu: 1500,
            split_tunnel_routes: vec!["10.0.0.0/24".to_string(), "172.16.0.0/12".to_string()],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientProfile {
    pub id: String,
    pub name: String,
    pub edge_addr: String,
    pub sso_provider: String,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientUiState {
    pub version: String,
    pub first_run_onboarding_pending: bool,
    pub authenticated_user: Option<String>,
    pub edge_addr: String,
    pub transport: TransportMode,
    pub allowed_targets: Vec<String>,
    pub service_connections: Vec<ServiceConnection>,
    pub private_network: PrivateNetworkStatus,
    pub profiles: Vec<ClientProfile>,
}

impl Default for ClientUiState {
    fn default() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            first_run_onboarding_pending: true,
            authenticated_user: None,
            edge_addr: "127.0.0.1:4433".to_string(),
            transport: TransportMode::Quic,
            allowed_targets: opentun_core::allowed_targets_from_env(),
            service_connections: Vec::new(),
            private_network: PrivateNetworkStatus::default(),
            profiles: vec![ClientProfile {
                id: "default".to_string(),
                name: "Default Organization".to_string(),
                edge_addr: "127.0.0.1:4433".to_string(),
                sso_provider: "OIDC + PKCE".to_string(),
                active: true,
            }],
        }
    }
}

impl ClientUiState {
    pub fn connect_service(
        &mut self,
        name: impl Into<String>,
        target: impl Into<String>,
        local_listen: impl Into<String>,
        protocol: ServiceProtocol,
    ) -> ServiceConnection {
        let target_str = target.into();
        let acl_allowed = opentun_core::target_allowed(&target_str, &self.allowed_targets);
        let conn = ServiceConnection {
            id: format!("svc-{}", self.service_connections.len() + 1),
            name: name.into(),
            target: target_str,
            local_listen: local_listen.into(),
            protocol,
            acl_allowed,
            connected: acl_allowed,
        };
        self.service_connections.push(conn.clone());
        conn
    }

    pub fn set_private_network_enabled(&mut self, enabled: bool) {
        self.private_network.enabled = enabled;
    }

    pub fn dismiss_onboarding(&mut self) {
        self.first_run_onboarding_pending = false;
    }
}

#[derive(Template)]
#[template(path = "client.html")]
struct ClientUiTemplate<'a> {
    version: &'a str,
    transport_label: &'a str,
    edge_addr: &'a str,
    first_run_onboarding_pending: bool,
}

#[derive(Deserialize)]
struct ConnectServiceReq {
    name: String,
    target: String,
    local_listen: String,
    protocol: ServiceProtocol,
}

#[derive(Deserialize)]
struct TogglePrivateNetworkReq {
    enabled: bool,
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
        first_run_onboarding_pending: state.first_run_onboarding_pending,
    }
    .render()
    .unwrap_or_else(|_| "Opentun Client".to_string())
}

fn escape_html(s: &str) -> String {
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
            let (badge_cls, badge_txt) = if s.acl_allowed {
                ("badge-ok", "Allowed")
            } else {
                ("badge-err", "Denied (ACL)")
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
    let next_enabled = if pn.enabled { "false" } else { "true" };
    let btn_label = if pn.enabled {
        "Disconnect Private Network"
    } else {
        "Enable Split-Tunnel"
    };
    let (status_cls, status_txt) = if pn.enabled {
        ("badge-ok", "Connected")
    } else {
        ("badge-muted", "Disabled")
    };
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
</div>"##,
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

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form_urlencoded(body: &str) -> HashMap<String, String> {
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

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const HTTP_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

struct ParsedHttpRequest {
    method: String,
    path: String,
    body: String,
}

enum HttpReadError {
    Closed,
    Status(&'static str, &'static str),
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_more_bytes(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> Result<usize, HttpReadError> {
    let mut tmp = [0u8; 4096];
    let n = tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut tmp))
        .await
        .map_err(|_| HttpReadError::Status("408 Request Timeout", "Request Timeout"))?
        .map_err(|_| HttpReadError::Closed)?;
    if n > 0 {
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(n)
}

async fn read_chunked_body(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, HttpReadError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if buf.len() - pos > MAX_HEADER_BYTES {
                return Err(HttpReadError::Status(
                    "400 Bad Request",
                    "Invalid chunk size",
                ));
            }
            if read_more_bytes(stream, buf).await? == 0 {
                return Err(HttpReadError::Status(
                    "400 Bad Request",
                    "Incomplete chunked body",
                ));
            }
        };
        let line = std::str::from_utf8(&buf[pos..line_end])
            .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid chunk size"))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid chunk size"))?;
        pos = line_end + 2;

        if chunk_len == 0 {
            loop {
                if buf.len() >= pos + 2 && &buf[pos..pos + 2] == b"\r\n" {
                    return Ok(out);
                }
                if let Some(rel) = find_header_end(&buf[pos..]) {
                    if rel + 4 > MAX_HEADER_BYTES {
                        return Err(HttpReadError::Status(
                            "431 Request Header Fields Too Large",
                            "Trailers Too Large",
                        ));
                    }
                    return Ok(out);
                }
                if buf.len().saturating_sub(pos) > MAX_HEADER_BYTES {
                    return Err(HttpReadError::Status(
                        "431 Request Header Fields Too Large",
                        "Trailers Too Large",
                    ));
                }
                if read_more_bytes(stream, buf).await? == 0 {
                    return Err(HttpReadError::Status(
                        "400 Bad Request",
                        "Incomplete chunked trailers",
                    ));
                }
            }
        }

        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err(HttpReadError::Status(
                "413 Payload Too Large",
                "Payload Too Large",
            ));
        }

        while buf.len() < pos + chunk_len + 2 {
            if read_more_bytes(stream, buf).await? == 0 {
                return Err(HttpReadError::Status(
                    "400 Bad Request",
                    "Incomplete chunked body",
                ));
            }
        }
        out.extend_from_slice(&buf[pos..pos + chunk_len]);
        if &buf[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(HttpReadError::Status(
                "400 Bad Request",
                "Malformed chunk terminator",
            ));
        }
        pos += chunk_len + 2;
        if pos > 4096 {
            buf.drain(..pos);
            pos = 0;
        }
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Result<ParsedHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(idx) = find_header_end(&buf) {
            if idx + 4 > MAX_HEADER_BYTES {
                return Err(HttpReadError::Status(
                    "431 Request Header Fields Too Large",
                    "Headers Too Large",
                ));
            }
            break idx;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpReadError::Status(
                "431 Request Header Fields Too Large",
                "Headers Too Large",
            ));
        }
        let n = read_more_bytes(stream, &mut buf).await?;
        if n == 0 {
            if buf.is_empty() {
                return Err(HttpReadError::Closed);
            }
            return Err(HttpReadError::Status(
                "400 Bad Request",
                "Incomplete request",
            ));
        }
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid headers"))?;
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/").to_string();
    if method.is_empty() || parts.next().is_none() {
        return Err(HttpReadError::Status(
            "400 Bad Request",
            "Malformed request line",
        ));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let val = val.trim();
        if name_lower == "content-length" {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid Content-Length"))?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(HttpReadError::Status(
                        "400 Bad Request",
                        "Conflicting Content-Length",
                    ));
                }
            }
            content_length = Some(parsed);
        } else if name_lower == "transfer-encoding"
            && val
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        {
            is_chunked = true;
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(HttpReadError::Status(
            "400 Bad Request",
            "Conflicting Transfer-Encoding and Content-Length",
        ));
    }

    let mut body_buf = buf.split_off(header_end + 4);
    let body_bytes = if is_chunked {
        read_chunked_body(stream, &mut body_buf).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(HttpReadError::Status(
                "413 Payload Too Large",
                "Payload Too Large",
            ));
        }
        while body_buf.len() < len {
            if read_more_bytes(stream, &mut body_buf).await? == 0 {
                return Err(HttpReadError::Status(
                    "400 Bad Request",
                    "Incomplete request body",
                ));
            }
        }
        body_buf.truncate(len);
        body_buf
    } else {
        Vec::new()
    };

    let body = String::from_utf8(body_bytes)
        .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid UTF-8 body"))?;
    Ok(ParsedHttpRequest { method, path, body })
}

pub async fn serve_client_ui(
    listen: SocketAddr,
    state: Arc<Mutex<ClientUiState>>,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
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
                            let header = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                msg.len()
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(msg.as_bytes()).await;
                            return;
                        }
                    };
                    let method = parsed.method.as_str();
                    let path = parsed.path.as_str();
                    let body = parsed.body.as_str();

                    let (status, ctype, resp_body) = match (method, path) {
                        ("GET", "/" | "/ui") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "text/html; charset=utf-8",
                                render_client_ui_html_with_state(&st),
                            )
                        }
                        ("GET", "/ui/partials/services") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "text/html; charset=utf-8",
                                render_services_rows_html(&st),
                            )
                        }
                        ("GET", "/ui/partials/private-network") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "text/html; charset=utf-8",
                                render_private_network_html(&st.private_network),
                            )
                        }
                        ("GET", "/ui/partials/profiles") => {
                            let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            (
                                "200 OK",
                                "text/html; charset=utf-8",
                                render_profiles_rows_html(&st),
                            )
                        }
                        ("POST", "/ui/actions/services") => {
                            let req_parsed = serde_json::from_str::<ConnectServiceReq>(body).ok().or_else(|| {
                                let form = parse_form_urlencoded(body);
                                let target = form.get("target")?.trim().to_string();
                                if target.is_empty() {
                                    return None;
                                }
                                let name = form
                                    .get("name")
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| "Private Service".to_string());
                                let local_listen = form
                                    .get("local_listen")
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| "127.0.0.1:8080".to_string());
                                let protocol = match form.get("protocol").map(|s| s.as_str()) {
                                    Some("udp") => ServiceProtocol::Udp,
                                    _ => ServiceProtocol::Tcp,
                                };
                                Some(ConnectServiceReq {
                                    name,
                                    target,
                                    local_listen,
                                    protocol,
                                })
                            });
                            if let Some(r) = req_parsed {
                                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                st.connect_service(r.name, r.target, r.local_listen, r.protocol);
                                (
                                    "200 OK",
                                    "text/html; charset=utf-8",
                                    render_services_rows_html(&st),
                                )
                            } else {
                                (
                                    "400 Bad Request",
                                    "text/html; charset=utf-8",
                                    r#"<tr><td colspan="5" style="color:var(--err);">Target is required.</td></tr>"#
                                        .into(),
                                )
                            }
                        }
                        ("POST", "/ui/actions/private-network") => {
                            let enabled = serde_json::from_str::<TogglePrivateNetworkReq>(body)
                                .ok()
                                .map(|r| r.enabled)
                                .or_else(|| {
                                    parse_form_urlencoded(body).get("enabled").and_then(|v| {
                                        match v.trim() {
                                            "true" | "1" => Some(true),
                                            "false" | "0" => Some(false),
                                            _ => None,
                                        }
                                    })
                                });
                            if let Some(en) = enabled {
                                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                st.set_private_network_enabled(en);
                                (
                                    "200 OK",
                                    "text/html; charset=utf-8",
                                    render_private_network_html(&st.private_network),
                                )
                            } else {
                                (
                                    "400 Bad Request",
                                    "text/html; charset=utf-8",
                                    r#"<div style="color:var(--err);">Invalid toggle payload.</div>"#.into(),
                                )
                            }
                        }
                        ("POST", "/ui/actions/onboarding/dismiss") => {
                            state.lock().unwrap_or_else(|e| e.into_inner()).dismiss_onboarding();
                            ("200 OK", "text/html; charset=utf-8", String::new())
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
                                let conn = state
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .connect_service(r.name, r.target, r.local_listen, r.protocol);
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
                                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                st.set_private_network_enabled(r.enabled);
                                (
                                    "200 OK",
                                    "application/json; charset=utf-8",
                                    serde_json::to_string(&st.private_network).unwrap_or_else(|_| "{}".into()),
                                )
                            } else {
                                ("400 Bad Request", "application/json", r#"{"error":"invalid payload"}"#.into())
                            }
                        }
                        ("POST", "/api/onboarding/dismiss") => {
                            state.lock().unwrap_or_else(|e| e.into_inner()).dismiss_onboarding();
                            ("200 OK", "application/json", r#"{"ok":true}"#.into())
                        }
                        _ => ("404 Not Found", "text/plain; charset=utf-8", "Not Found".into()),
                    };

                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(resp_body.as_bytes()).await;
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ui_enforces_zero_trust_terminology_and_fail_closed_acl() {
        let html = render_client_ui_html();
        assert!(html.contains("htmx.org@4.0.2"));
        assert!(html.contains("hx-post=\"/ui/actions/services\""));
        assert!(html.contains("Service Access"));
        assert!(html.contains("Service Connections"));
        assert!(html.contains("+ Connect Service"));
        assert!(html.contains("Connect to Private Service"));
        assert!(html.contains("Private Network"));
        assert!(!html.contains("Port Forward"));

        let mut state = ClientUiState {
            allowed_targets: vec!["db.internal:5432".to_string()],
            ..Default::default()
        };
        let allowed = state.connect_service(
            "Prod DB",
            "db.internal:5432",
            "127.0.0.1:5432",
            ServiceProtocol::Tcp,
        );
        assert!(allowed.acl_allowed);
        assert!(allowed.connected);

        let denied = state.connect_service(
            "Blocked",
            "secret.internal:22",
            "127.0.0.1:2222",
            ServiceProtocol::Tcp,
        );
        assert!(!denied.acl_allowed);
        assert!(!denied.connected);

        let rows = render_services_rows_html(&state);
        assert!(rows.contains("Allowed"));
        assert!(rows.contains("Denied (ACL)"));

        state.set_private_network_enabled(true);
        assert!(state.private_network.enabled);
        assert_eq!(state.private_network.interface_name, "tun-opentun");
        assert_eq!(state.private_network.assigned_cidr, "10.0.0.2/24");
        assert_eq!(state.private_network.mtu, 1500);
        assert!(render_private_network_html(&state.private_network).contains("Connected"));

        state.dismiss_onboarding();
        assert!(!state.first_run_onboarding_pending);

        // Empty services, UDP, WebSocketFallback, inactive profile, percent decoding
        let mut ws_state = ClientUiState {
            transport: TransportMode::WebSocketFallback,
            profiles: vec![
                ClientProfile {
                    id: "p1".into(),
                    name: "Active Org".into(),
                    edge_addr: "127.0.0.1:4433".into(),
                    sso_provider: "OIDC".into(),
                    active: true,
                },
                ClientProfile {
                    id: "p2".into(),
                    name: "Backup Org".into(),
                    edge_addr: "edge2.internal:4433".into(),
                    sso_provider: "SAML".into(),
                    active: false,
                },
            ],
            ..Default::default()
        };
        assert!(render_client_ui_html_with_state(&ws_state).contains("WebSocket Fallback"));
        assert!(render_services_rows_html(&ws_state).contains("No active Service Connections."));
        ws_state.connect_service(
            "DNS",
            "dns.internal:53",
            "127.0.0.1:5353",
            ServiceProtocol::Udp,
        );
        assert!(render_services_rows_html(&ws_state).contains("UDP"));
        let profiles_html = render_profiles_rows_html(&ws_state);
        assert!(profiles_html.contains("Active"));
        assert!(profiles_html.contains("Saved"));
        assert_eq!(percent_decode("a+b%20c%ZZ"), "a b c%ZZ");
    }

    async fn send_raw(addr: SocketAddr, req: &[u8]) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req).await.unwrap();
        stream.flush().await.unwrap();
        let _ = stream.shutdown().await;
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn client_ui_http_server_routes_and_error_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let state = Arc::new(Mutex::new(ClientUiState {
            allowed_targets: vec!["db.internal:5432".to_string()],
            ..Default::default()
        }));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let s2 = shutdown.clone();
        let srv = tokio::spawn(async move { serve_client_ui(addr, state, s2).await });

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Clean empty close should not break server
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        drop(stream);

        // GET routes
        for (path, expected) in [
            ("/", "Opentun Client"),
            ("/ui?tab=services", "Opentun Client"),
            ("/ui/partials/services", "No active Service Connections."),
            ("/ui/partials/private-network", "Split-Tunnel VPN"),
            ("/ui/partials/profiles", "Default Organization"),
            ("/api/state", "\"edge_addr\""),
        ] {
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let resp = send_raw(addr, req.as_bytes()).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{path}: {resp}");
            assert!(resp.contains(expected), "{path}: {resp}");
        }

        // Form POST /ui/actions/services (valid & invalid)
        let form =
            "name=Form+UDP&target=db.internal%3A5432&local_listen=127.0.0.1%3A9999&protocol=udp";
        let resp = send_raw(
            addr,
            format!(
                "POST /ui/actions/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
                form.len()
            )
            .as_bytes(),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("Form UDP"));
        assert!(resp.contains("UDP"));

        let bad_form = "name=MissingTarget&target=";
        let resp = send_raw(
            addr,
            format!(
                "POST /ui/actions/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_form}",
                bad_form.len()
            )
            .as_bytes(),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        // Private network & onboarding actions (UI + JSON API)
        let resp = send_raw(
            addr,
            b"POST /ui/actions/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\nConnection: close\r\n\r\nenabled=1",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("Connected"));

        let resp = send_raw(
            addr,
            b"POST /ui/actions/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nfoo",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        let resp = send_raw(
            addr,
            b"POST /ui/actions/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12\r\nConnection: close\r\n\r\nenabled=treu",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        let resp = send_raw(
            addr,
            b"POST /ui/actions/onboarding/dismiss HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");

        let resp = send_raw(
            addr,
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        let resp = send_raw(
            addr,
            b"POST /api/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"enabled\":false}",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("\"enabled\":false"));

        let resp = send_raw(
            addr,
            b"POST /api/private-network HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        let resp = send_raw(
            addr,
            b"POST /api/onboarding/dismiss HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");

        // 404
        let resp = send_raw(
            addr,
            b"GET /nope HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "resp={resp}");

        // Parser error cases: 413, conflicting TE+CL, incomplete body, malformed request line, 431
        let resp = send_raw(
            addr,
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 413 Payload Too Large"),
            "resp={resp}"
        );

        let resp = send_raw(
            addr,
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        let resp = send_raw(
            addr,
            b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhi",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        let resp = send_raw(addr, b"BADLINE\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        let prefix = "GET / HTTP/1.1\r\nHost: ";
        let suffix = "\r\nConnection: close\r\n\r\n";
        let exact_hdr = format!(
            "{prefix}{}{suffix}",
            "x".repeat(MAX_HEADER_BYTES - prefix.len() - suffix.len())
        );
        assert_eq!(exact_hdr.len(), MAX_HEADER_BYTES);
        let resp = send_raw(addr, exact_hdr.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");

        let huge_hdr = format!(
            "{prefix}{}{suffix}",
            "x".repeat(MAX_HEADER_BYTES - prefix.len() - suffix.len() + 1)
        );
        assert_eq!(huge_hdr.len(), MAX_HEADER_BYTES + 1);
        let resp = send_raw(addr, huge_hdr.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
            "resp={resp}"
        );

        let huge_trailers = format!(
            "POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\nX-Trailer: {}\r\n\r\n",
            "x".repeat(MAX_HEADER_BYTES + 128)
        );
        let resp = send_raw(addr, huge_trailers.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
            "resp={resp}"
        );

        shutdown.cancel();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn client_ui_http_server_serves_html_and_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let state = Arc::new(Mutex::new(ClientUiState::default()));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let s2 = shutdown.clone();
        let srv = tokio::spawn(async move { serve_client_ui(addr, state, s2).await });

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /ui HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("Opentun Client"));
        assert!(resp.contains("htmx.org@4.0.2"));

        shutdown.cancel();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn client_ui_http_server_handles_split_large_and_chunked_post_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let state = Arc::new(Mutex::new(ClientUiState {
            allowed_targets: vec!["db.internal:5432".to_string()],
            ..Default::default()
        }));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let s2 = shutdown.clone();
        let srv = tokio::spawn(async move { serve_client_ui(addr, state, s2).await });

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // 1. Large (> 8192 bytes) JSON POST sent across multiple TCP writes
        let big_name = "S".repeat(12_000);
        let json_body = serde_json::json!({
            "name": big_name,
            "target": "db.internal:5432",
            "local_listen": "127.0.0.1:5432",
            "protocol": "tcp"
        })
        .to_string();
        assert!(json_body.len() > 8192);
        let head = format!(
            "POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            json_body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        let mid = json_body.len() / 2;
        stream
            .write_all(&json_body.as_bytes()[..mid])
            .await
            .unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        stream
            .write_all(&json_body.as_bytes()[mid..])
            .await
            .unwrap();
        stream.flush().await.unwrap();

        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains(&"S".repeat(12_000)));

        // 2. Chunked Transfer-Encoding POST
        let chunk_payload = r#"{"name":"ChunkedSvc","target":"db.internal:5432","local_listen":"127.0.0.1:15432","protocol":"tcp"}"#;
        let p1 = &chunk_payload[..30];
        let p2 = &chunk_payload[30..];
        let chunked_req = format!(
            "POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            p1.len(),
            p1,
            p2.len(),
            p2
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(chunked_req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("ChunkedSvc"));

        // 3. Conflicting Content-Length returns 400 Bad Request
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={resp}");

        shutdown.cancel();
        let _ = srv.await;
    }
}
