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
    #[serde(default)]
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub interface_name: String,
    pub assigned_cidr: String,
    pub mtu: u16,
    pub split_tunnel_routes: Vec<String>,
}

impl Default for PrivateNetworkStatus {
    fn default() -> Self {
        Self {
            enabled: false,
            active: false,
            last_error: None,
            interface_name: std::env::var("OPENTUN_L3_IFACE")
                .unwrap_or_else(|_| "tun-opentun".to_string()),
            assigned_cidr: "10.0.0.2/24".to_string(),
            mtu: 1500,
            split_tunnel_routes: vec!["10.0.0.0/24".to_string(), "172.16.0.0/12".to_string()],
        }
    }
}

#[derive(Clone, Default)]
pub struct ClientRuntime {
    pub edge_conn: Option<quinn::Connection>,
    pub service_token: String,
    pub tun_device: Option<Arc<opentun_core::tun::TunDevice>>,
    pub service_tasks: HashMap<String, Arc<tokio::task::AbortHandle>>,
    pub shutdown: tokio_util::sync::CancellationToken,
}

impl std::fmt::Debug for ClientRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientRuntime")
            .field("has_edge_conn", &self.edge_conn.is_some())
            .field("has_tun_device", &self.tun_device.is_some())
            .field("service_tasks", &self.service_tasks.len())
            .finish()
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

const SSO_STATE_TTL: std::time::Duration = std::time::Duration::from_secs(600);
const MAX_PENDING_SSO_STATES: usize = 64;

#[derive(Clone, Debug)]
pub struct PendingSsoState {
    pub verifier: String,
    pub nonce: String,
    pub created_at: std::time::Instant,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientUiState {
    pub version: String,
    pub first_run_onboarding_pending: bool,
    pub authenticated_user: Option<String>,
    pub sso_login_url: Option<String>,
    #[serde(skip)]
    pub sso_token_url: Option<String>,
    #[serde(skip)]
    pub sso_client_id: Option<String>,
    #[serde(skip)]
    pub sso_redirect_uri: Option<String>,
    #[serde(skip)]
    pub sso_jwt_policy: Option<opentun_core::jwt::JwtPolicy>,
    #[serde(skip)]
    pub dev_mode: bool,
    #[serde(skip)]
    pub pending_sso_states: HashMap<String, PendingSsoState>,
    #[serde(skip)]
    pub runtime: ClientRuntime,
    pub edge_addr: String,
    pub transport: TransportMode,
    pub allowed_targets: Vec<String>,
    pub service_connections: Vec<ServiceConnection>,
    pub private_network: PrivateNetworkStatus,
    pub profiles: Vec<ClientProfile>,
}

impl Default for ClientUiState {
    fn default() -> Self {
        let env_url = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        };
        let sso_login_url = env_url("OPENTUN_SSO_URL");
        let sso_token_url = env_url("OPENTUN_SSO_TOKEN_URL");
        let sso_client_id = std::env::var("OPENTUN_SSO_CLIENT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let sso_redirect_uri = env_url("OPENTUN_SSO_REDIRECT_URI");
        let sso_jwt_policy = sso_jwt_policy_from_env();
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            first_run_onboarding_pending: true,
            authenticated_user: None,
            sso_login_url,
            sso_token_url,
            sso_client_id,
            sso_redirect_uri,
            sso_jwt_policy,
            dev_mode: false,
            pending_sso_states: HashMap::new(),
            runtime: ClientRuntime::default(),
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

fn sso_jwt_policy_from_env() -> Option<opentun_core::jwt::JwtPolicy> {
    let env_opt = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let secret = env_opt("OPENTUN_SSO_JWT_SECRET");
    let public_key_pem = env_opt("OPENTUN_SSO_JWT_PUBLIC_KEY_PEM");
    if secret.is_none() && public_key_pem.is_none() {
        return None;
    }
    let algorithms = env_opt("OPENTUN_SSO_JWT_ALGORITHMS")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Some(opentun_core::jwt::JwtPolicy::new(
        opentun_core::jwt::JwtConfig {
            issuer: env_opt("OPENTUN_SSO_JWT_ISSUER"),
            audience: env_opt("OPENTUN_SSO_JWT_AUDIENCE"),
            secret,
            public_key_pem,
            algorithms,
            ..Default::default()
        },
    ))
}

fn base64url_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn org_profile_id(name: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() {
        "org-default".to_string()
    } else {
        format!("org-{slug}")
    }
}

impl ClientUiState {
    fn prune_pending_sso_states(&mut self) {
        self.pending_sso_states
            .retain(|_, v| v.created_at.elapsed() < SSO_STATE_TTL);
    }

    pub fn effective_sso_token_url(&self) -> Option<String> {
        if let Some(u) = self
            .sso_token_url
            .as_deref()
            .map(str::trim)
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
        {
            return Some(u.to_string());
        }
        let login = self
            .sso_login_url
            .as_deref()
            .map(str::trim)
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))?;
        let base = login.split('?').next().unwrap_or(login);
        base.strip_suffix("/authorize")
            .map(|prefix| format!("{prefix}/token"))
    }

    pub fn start_sso_login(&mut self) -> Option<(String, String)> {
        let base = self
            .sso_login_url
            .as_deref()
            .map(str::trim)
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .map(str::to_string)?;
        self.prune_pending_sso_states();
        while self.pending_sso_states.len() >= MAX_PENDING_SSO_STATES {
            if let Some(oldest) = self
                .pending_sso_states
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                self.pending_sso_states.remove(&oldest);
            } else {
                break;
            }
        }
        let state_tok =
            opentun_core::auth::hex_encode(&opentun_core::quick_tunnel::ephemeral_tunnel_id());
        let verifier =
            opentun_core::auth::hex_encode(&opentun_core::quick_tunnel::ephemeral_tunnel_id());
        let nonce =
            opentun_core::auth::hex_encode(&opentun_core::quick_tunnel::ephemeral_tunnel_id());
        let challenge = base64url_no_pad(&opentun_core::auth::hash_secret(verifier.as_bytes()));
        self.pending_sso_states.insert(
            state_tok.clone(),
            PendingSsoState {
                verifier,
                nonce: nonce.clone(),
                created_at: std::time::Instant::now(),
            },
        );
        let sep = if base.contains('?') { '&' } else { '?' };
        let auth_url = format!(
            "{base}{sep}response_type=code&state={state_tok}&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256"
        );
        Some((state_tok, auth_url))
    }

    pub fn take_pending_sso_state(&mut self, state_tok: &str) -> Option<PendingSsoState> {
        self.prune_pending_sso_states();
        self.pending_sso_states.remove(state_tok)
    }

    pub fn apply_verified_sso_identity(
        &mut self,
        user: &str,
        org_name: Option<&str>,
        edge_addr: Option<&str>,
        acl_targets: Vec<String>,
    ) {
        let user = user.trim();
        if !user.is_empty() {
            self.authenticated_user = Some(user.to_string());
        }
        if let Some(edge) = edge_addr.map(str::trim).filter(|s| !s.is_empty()) {
            self.edge_addr = edge.to_string();
        }
        if !acl_targets.is_empty() {
            self.allowed_targets = acl_targets;
        }
        if let Some(name) = org_name.map(str::trim).filter(|s| !s.is_empty()) {
            for p in &mut self.profiles {
                p.active = false;
            }
            let profile_id = org_profile_id(name);
            if let Some(existing) = self
                .profiles
                .iter_mut()
                .find(|p| p.id == profile_id || p.name.eq_ignore_ascii_case(name))
            {
                existing.name = name.to_string();
                existing.edge_addr = self.edge_addr.clone();
                existing.sso_provider = "OIDC + PKCE".to_string();
                existing.active = true;
            } else {
                self.profiles.push(ClientProfile {
                    id: profile_id,
                    name: name.to_string(),
                    edge_addr: self.edge_addr.clone(),
                    sso_provider: "OIDC + PKCE".to_string(),
                    active: true,
                });
            }
        }
        self.first_run_onboarding_pending = false;
    }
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
            connected: false,
        };
        self.service_connections.push(conn.clone());
        conn
    }

    /// Synchronizes private-network status flags when toggling state synchronously.
    ///
    /// Enabling (`true`) only succeeds if `runtime.tun_device` is already open and
    /// active; otherwise it fails closed (`enabled = false`, `active = false`) and
    /// records `last_error`. Call [`apply_private_network`] to open and enable the
    /// TUN device asynchronously.
    pub fn set_private_network_enabled(&mut self, enabled: bool) {
        if !enabled {
            self.runtime.tun_device = None;
            self.private_network.enabled = false;
            self.private_network.active = false;
            self.private_network.last_error = None;
        } else if self.runtime.tun_device.is_some() && self.private_network.active {
            self.private_network.enabled = true;
            self.private_network.last_error = None;
        } else {
            self.private_network.enabled = false;
            self.private_network.active = false;
            self.private_network.last_error =
                Some("TUN device not opened; invoke apply_private_network".to_string());
        }
    }

    pub fn dismiss_onboarding(&mut self) {
        self.first_run_onboarding_pending = false;
    }
}

fn parse_cidr_or_default(cidr: &str) -> (std::net::IpAddr, u8) {
    if let Some((ip_str, prefix_str)) = cidr.trim().split_once('/') {
        if let (Ok(ip), Ok(prefix)) = (ip_str.parse::<std::net::IpAddr>(), prefix_str.parse::<u8>())
        {
            return (ip, prefix);
        }
    }
    (
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
        24,
    )
}

pub async fn activate_service_listener(
    state: &Arc<Mutex<ClientUiState>>,
    conn_id: &str,
) -> Option<ServiceConnection> {
    let (target, local_listen, protocol, acl_allowed, edge_conn, service_token, shutdown) = {
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        let svc = st.service_connections.iter().find(|s| s.id == conn_id)?;
        (
            svc.target.clone(),
            svc.local_listen.clone(),
            svc.protocol.clone(),
            svc.acl_allowed,
            st.runtime.edge_conn.clone(),
            st.runtime.service_token.clone(),
            st.runtime.shutdown.child_token(),
        )
    };
    if !acl_allowed || protocol != ServiceProtocol::Tcp {
        return None;
    }
    let conn = edge_conn?;
    let prev_abort = {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.runtime.service_tasks.remove(conn_id)
    };
    if let Some(prev) = prev_abort {
        prev.abort();
        tokio::task::yield_now().await;
    }
    let listener = match TcpListener::bind(&local_listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(
                %conn_id,
                %local_listen,
                error = %e,
                "failed to bind UI service listener"
            );
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(svc) = st.service_connections.iter_mut().find(|s| s.id == conn_id) {
                svc.connected = false;
            }
            return None;
        }
    };
    let handle = tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = shutdown.cancelled() => break,
                res = listener.accept() => res,
            };
            let (tcp, _) = match accept_res {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(%e, "service listener accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            let conn = conn.clone();
            let token = service_token.clone();
            let target = target.clone();
            tokio::spawn(async move {
                if let Err(e) = crate::handle_tcp(tcp, conn, token, target).await {
                    tracing::warn!(%e, "UI service bridge failed");
                }
            });
        }
    });
    let abort = Arc::new(handle.abort_handle());
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    let updated = if let Some(svc) = st.service_connections.iter_mut().find(|s| s.id == conn_id) {
        svc.connected = true;
        Some(svc.clone())
    } else {
        None
    };
    if let Some(svc) = updated {
        if let Some(prev) = st.runtime.service_tasks.insert(conn_id.to_string(), abort) {
            prev.abort();
        }
        return Some(svc);
    }
    abort.abort();
    None
}

pub async fn apply_private_network(
    state: &Arc<Mutex<ClientUiState>>,
    enable: bool,
) -> Result<(), String> {
    if !enable {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.set_private_network_enabled(false);
        return Ok(());
    }
    let cfg = {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        if st.runtime.tun_device.is_some() && st.private_network.active {
            st.set_private_network_enabled(true);
            return Ok(());
        }
        let (address, prefix_len) = parse_cidr_or_default(&st.private_network.assigned_cidr);
        opentun_core::tun::TunConfig {
            name: st.private_network.interface_name.clone(),
            address,
            prefix_len,
            mtu: st.private_network.mtu,
            enabled: true,
        }
    };
    match opentun_core::tun::TunDevice::open(&cfg).await {
        Ok(dev) => {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.runtime.tun_device = Some(Arc::new(dev));
            st.private_network.enabled = true;
            st.private_network.active = true;
            st.private_network.last_error = None;
            Ok(())
        }
        Err(e) => {
            let msg = e.to_string();
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.runtime.tun_device = None;
            st.private_network.enabled = false;
            st.private_network.active = false;
            st.private_network.last_error = Some(msg.clone());
            Err(msg)
        }
    }
}

#[derive(Template)]
#[template(path = "client.html")]
struct ClientUiTemplate<'a> {
    version: &'a str,
    transport_label: &'a str,
    edge_addr: &'a str,
    authenticated_user: Option<&'a str>,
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
        authenticated_user: state.authenticated_user.as_deref(),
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
    query: String,
    body: String,
}

#[derive(Debug)]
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
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };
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
    Ok(ParsedHttpRequest {
        method,
        path,
        query,
        body,
    })
}

fn sso_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .connect_timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap_or_default()
        })
        .clone()
}

fn json_string_vec(val: Option<&serde_json::Value>) -> Vec<String> {
    match val {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .collect(),
        Some(serde_json::Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

async fn exchange_sso_code(
    state: &Arc<Mutex<ClientUiState>>,
    state_tok: &str,
    code: &str,
) -> Result<(), &'static str> {
    let (pending, token_url, client_id, redirect_uri, jwt_policy, dev_mode) = {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let token_url = st
            .effective_sso_token_url()
            .ok_or("SSO token endpoint is not configured.")?;
        let jwt_policy = st.sso_jwt_policy.clone();
        let dev_mode = st.dev_mode;
        if jwt_policy.is_none() && !dev_mode {
            return Err("SSO JWT verification policy is not configured (set OPENTUN_SSO_JWT_*).");
        }
        let pending = st
            .take_pending_sso_state(state_tok)
            .ok_or("Invalid or expired SSO state.")?;
        (
            pending,
            token_url,
            st.sso_client_id.clone(),
            st.sso_redirect_uri.clone(),
            jwt_policy,
            dev_mode,
        )
    };

    let mut params = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("code_verifier", pending.verifier),
    ];
    if let Some(cid) = client_id {
        params.push(("client_id", cid));
    }
    if let Some(ru) = redirect_uri {
        params.push(("redirect_uri", ru));
    }

    let resp = sso_http_client()
        .post(&token_url)
        .form(&params)
        .send()
        .await
        .map_err(|_| "SSO token exchange failed.")?;
    if !resp.status().is_success() {
        return Err("SSO token exchange rejected.");
    }
    let token_json: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| "Invalid SSO token response.")?;

    let (user, org, edge_addr, targets) = if let Some(policy) = jwt_policy {
        let tok = token_json
            .get("id_token")
            .or_else(|| token_json.get("access_token"))
            .and_then(|v| v.as_str())
            .ok_or("Missing verified ID token in SSO response.")?;
        let claims =
            opentun_core::jwt::verify_oidc_token_with_policy(tok, &policy, Some(&pending.nonce))
                .map_err(|_| "Invalid SSO ID token signature or claims.")?;
        let user = claims
            .extra
            .get("email")
            .or_else(|| claims.extra.get("preferred_username"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or(claims.sub.clone())
            .unwrap_or_default();
        let org = claims
            .extra
            .get("org")
            .or_else(|| claims.extra.get("org_name"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let edge_addr = claims
            .extra
            .get("edge_addr")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let targets = json_string_vec(claims.extra.get("allowed_targets"));
        (user, org, edge_addr, targets)
    } else if dev_mode {
        let user = token_json
            .get("user")
            .or_else(|| token_json.get("email"))
            .or_else(|| token_json.get("sub"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let org = token_json
            .get("org")
            .or_else(|| token_json.get("org_name"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let edge_addr = token_json
            .get("edge_addr")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let targets = json_string_vec(token_json.get("allowed_targets"));
        (user, org, edge_addr, targets)
    } else {
        return Err("SSO JWT verification policy is not configured (set OPENTUN_SSO_JWT_*).");
    };

    if user.trim().is_empty() {
        return Err("SSO response did not include an authenticated user.");
    }

    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    st.apply_verified_sso_identity(&user, org.as_deref(), edge_addr.as_deref(), targets);
    Ok(())
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b':' | b'('
                        | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}

fn format_http_response_headers(
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    content_length: usize,
) -> String {
    use std::fmt::Write;
    let mut header =
        format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\n");
    for (name, value) in extra_headers {
        let trimmed_name = name.trim();
        let trimmed_val = value.trim();
        let has_ctl = trimmed_val.chars().any(|c| c.is_control() && c != '\t');
        if !is_valid_header_name(trimmed_name) || has_ctl {
            tracing::warn!(
                header_name = trimmed_name,
                "rejecting malformed HTTP response header"
            );
            continue;
        }
        let _ = write!(header, "{trimmed_name}: {trimmed_val}\r\n");
    }
    let _ = write!(
        header,
        "Content-Length: {content_length}\r\nConnection: close\r\n\r\n"
    );
    header
}

pub async fn serve_client_ui(
    listen: SocketAddr,
    state: Arc<Mutex<ClientUiState>>,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        st.runtime.shutdown = shutdown.clone();
    }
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
                            let header = format_http_response_headers(
                                status,
                                "text/plain; charset=utf-8",
                                &[],
                                msg.len(),
                            );
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.write_all(msg.as_bytes()).await;
                            return;
                        }
                    };
                    let method = parsed.method.as_str();
                    let path = parsed.path.as_str();
                    let query = parsed.query.as_str();
                    let body = parsed.body.as_str();
                    let mut extra_headers: Vec<(&'static str, String)> = Vec::new();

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
                                    .unwrap_or_else(|| "127.0.0.1:18080".to_string());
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
                                let conn = {
                                    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                    st.connect_service(r.name, r.target, r.local_listen, r.protocol)
                                };
                                if conn.acl_allowed {
                                    let _ = activate_service_listener(&state, &conn.id).await;
                                }
                                let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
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
                                let res = apply_private_network(&state, en).await;
                                let st = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                                let status = if res.is_ok() {
                                    "200 OK"
                                } else {
                                    "503 Service Unavailable"
                                };
                                (
                                    status,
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
                        ("POST", "/ui/actions/sso/login") => {
                            let res = state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .start_sso_login();
                            if let Some((_st, auth_url)) = res {
                                extra_headers.push(("HX-Redirect", auth_url));
                                (
                                    "200 OK",
                                    "text/html; charset=utf-8",
                                    r#"<span>Redirecting to SSO...</span>"#.into(),
                                )
                            } else {
                                (
                                    "501 Not Implemented",
                                    "text/html; charset=utf-8",
                                    r#"<span style="color:var(--warn-ink);">SSO login URL is not configured (set OPENTUN_SSO_URL) or use Dismiss.</span>"#.into(),
                                )
                            }
                        }
                        ("GET", "/ui/auth/callback") => {
                            let params = parse_form_urlencoded(query);
                            let oauth_err = params.get("error").map(String::as_str).unwrap_or("");
                            let state_tok = params.get("state").map(String::as_str).unwrap_or("");
                            let code = params.get("code").map(String::as_str).unwrap_or("");
                            if !oauth_err.is_empty() || state_tok.is_empty() || code.is_empty() {
                                (
                                    "400 Bad Request",
                                    "text/html; charset=utf-8",
                                    r#"<div style="color:var(--err);">Missing authorization code or state.</div>"#.into(),
                                )
                            } else {
                                match exchange_sso_code(&state, state_tok, code).await {
                                    Ok(()) => {
                                        extra_headers.push(("Location", "/ui".to_string()));
                                        ("302 Found", "text/plain; charset=utf-8", String::new())
                                    }
                                    Err(msg) => (
                                        "400 Bad Request",
                                        "text/html; charset=utf-8",
                                        format!(
                                            r#"<div style="color:var(--err);">{}</div>"#,
                                            escape_html(msg)
                                        ),
                                    ),
                                }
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
                                let mut conn = state
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .connect_service(r.name, r.target, r.local_listen, r.protocol);
                                if conn.acl_allowed {
                                    if let Some(active) = activate_service_listener(&state, &conn.id).await {
                                        conn = active;
                                    }
                                }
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
                                match apply_private_network(&state, r.enabled).await {
                                    Ok(()) => {
                                        let pn = state
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .private_network
                                            .clone();
                                        (
                                            "200 OK",
                                            "application/json; charset=utf-8",
                                            serde_json::to_string(&pn).unwrap_or_else(|_| "{}".into()),
                                        )
                                    }
                                    Err(err) => (
                                        "503 Service Unavailable",
                                        "application/json",
                                        serde_json::json!({"error": err}).to_string(),
                                    ),
                                }
                            } else {
                                ("400 Bad Request", "application/json", r#"{"error":"invalid payload"}"#.into())
                            }
                        }
                        ("POST", "/api/sso/login") => {
                            let res = state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .start_sso_login();
                            if let Some((state_tok, auth_url)) = res {
                                (
                                    "200 OK",
                                    "application/json; charset=utf-8",
                                    serde_json::json!({"state": state_tok, "auth_url": auth_url})
                                        .to_string(),
                                )
                            } else {
                                (
                                    "501 Not Implemented",
                                    "application/json",
                                    r#"{"error":"sso not configured"}"#.into(),
                                )
                            }
                        }
                        ("POST", "/api/onboarding/dismiss") => {
                            state.lock().unwrap_or_else(|e| e.into_inner()).dismiss_onboarding();
                            ("200 OK", "application/json", r#"{"ok":true}"#.into())
                        }
                        _ => ("404 Not Found", "text/plain; charset=utf-8", "Not Found".into()),
                    };

                    let extra_refs: Vec<(&str, &str)> = extra_headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect();
                    let header =
                        format_http_response_headers(status, ctype, &extra_refs, resp_body.len());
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
        assert!(!allowed.connected);

        let denied = state.connect_service(
            "Blocked",
            "secret.internal:22",
            "127.0.0.1:2222",
            ServiceProtocol::Tcp,
        );
        assert!(!denied.acl_allowed);
        assert!(!denied.connected);

        let rows = render_services_rows_html(&state);
        assert!(rows.contains("Allowed (No Session)"));
        assert!(rows.contains("Denied (ACL)"));

        state.set_private_network_enabled(true);
        assert!(!state.private_network.enabled);
        assert!(!state.private_network.active);
        assert!(state.private_network.last_error.is_some());
        assert_eq!(state.private_network.interface_name, "tun-opentun");
        assert_eq!(state.private_network.assigned_cidr, "10.0.0.2/24");
        assert_eq!(state.private_network.mtu, 1500);
        assert!(render_private_network_html(&state.private_network).contains("Unavailable"));
        state.set_private_network_enabled(false);
        assert!(render_private_network_html(&state.private_network).contains("Disabled"));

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
        // Succeeds with 200 Connected only when privileged TUN creation succeeds; otherwise fails closed with 503 Unavailable.
        assert!(
            (resp.starts_with("HTTP/1.1 200 OK") && resp.contains("Connected"))
                || (resp.starts_with("HTTP/1.1 503 Service Unavailable")
                    && resp.contains("Unavailable")),
            "resp={resp}"
        );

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
            b"POST /ui/actions/sso/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 501 Not Implemented"),
            "resp={resp}"
        );
        assert!(resp.contains("OPENTUN_SSO_URL"));

        let resp = send_raw(
            addr,
            b"POST /api/sso/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 501 Not Implemented"),
            "resp={resp}"
        );

        let resp = send_raw(
            addr,
            b"GET /ui/auth/callback?state=invalid HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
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
        assert!(resp.contains("\"active\":false"));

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
    async fn client_ui_sso_pkce_flow_updates_user_acl_and_profile() {
        // Mock local OIDC token endpoint that verifies the PKCE code_verifier.
        let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp_addr = idp_listener.local_addr().unwrap();
        let expected_challenge = Arc::new(Mutex::new(String::new()));
        let expected_challenge_srv = expected_challenge.clone();
        let expected_nonce = Arc::new(Mutex::new(String::new()));
        let expected_nonce_srv = expected_nonce.clone();
        let idp_secret = "sso-test-hs256-secret";
        let idp_task = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = idp_listener.accept().await else {
                    break;
                };
                let expected_challenge = expected_challenge_srv.clone();
                let expected_nonce = expected_nonce_srv.clone();
                tokio::spawn(async move {
                    let req = read_http_request(&mut sock).await.unwrap();
                    let form = parse_form_urlencoded(&req.body);
                    assert_eq!(
                        form.get("grant_type").map(String::as_str),
                        Some("authorization_code")
                    );
                    assert_eq!(form.get("code").map(String::as_str), Some("auth-code-123"));
                    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                    let derived =
                        base64url_no_pad(&opentun_core::auth::hash_secret(verifier.as_bytes()));
                    let want = expected_challenge.lock().unwrap().clone();
                    assert_eq!(derived, want);
                    let nonce = expected_nonce.lock().unwrap().clone();
                    let claims = serde_json::json!({
                        "iss": "https://idp.acme.test",
                        "aud": "opentun-client",
                        "sub": "alice@acme.com",
                        "email": "alice@acme.com",
                        "org": "Acme Corp",
                        "edge_addr": "edge.acme.com:4433",
                        "allowed_targets": ["db.acme.internal:5432", "redis.acme.internal:6379"],
                        "nonce": nonce,
                        "exp": 4102444800u64,
                    });
                    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
                    let key =
                        jsonwebtoken::EncodingKey::from_secret(idp_secret.as_bytes()).unwrap();
                    let id_token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
                    let payload = serde_json::json!({ "id_token": id_token }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let state = Arc::new(Mutex::new(ClientUiState {
            sso_login_url: Some(format!("http://{idp_addr}/oauth2/authorize")),
            sso_token_url: Some(format!("http://{idp_addr}/oauth2/token")),
            ..Default::default()
        }));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let s2 = shutdown.clone();
        let state_for_srv = state.clone();
        let srv = tokio::spawn(async move { serve_client_ui(addr, state_for_srv, s2).await });

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let ui_login = send_raw(
            addr,
            b"POST /ui/actions/sso/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ui_login.starts_with("HTTP/1.1 200 OK"), "resp={ui_login}");
        assert!(ui_login.contains(&format!(
            "HX-Redirect: http://{idp_addr}/oauth2/authorize?response_type=code&state="
        )));
        assert!(ui_login.contains("&code_challenge_method=S256"));

        // Callback without code must be rejected even with query-supplied user.
        let forged = send_raw(
            addr,
            b"GET /ui/auth/callback?state=any&user=attacker%40evil.com HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            forged.starts_with("HTTP/1.1 400 Bad Request"),
            "forged={forged}"
        );

        let start_pkce = || async {
            let api_login = send_raw(
                addr,
                b"POST /api/sso/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(api_login.starts_with("HTTP/1.1 200 OK"), "resp={api_login}");
            let body = api_login.split("\r\n\r\n").nth(1).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
            let state_tok = parsed["state"].as_str().unwrap().to_string();
            let auth_url = parsed["auth_url"].as_str().unwrap().to_string();
            let challenge = auth_url
                .split("code_challenge=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string();
            let nonce = auth_url
                .split("nonce=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string();
            *expected_challenge.lock().unwrap() = challenge;
            *expected_nonce.lock().unwrap() = nonce;
            state_tok
        };

        // Missing jwt_policy (or missing token_url) fails before consuming pending SSO state.
        let preserved_state = start_pkce().await;
        let (saved_token_url, saved_login_url) = {
            let mut st = state.lock().unwrap();
            (st.sso_token_url.take(), st.sso_login_url.take())
        };
        let no_token_url_cb = send_raw(
            addr,
            format!(
                "GET /ui/auth/callback?state={preserved_state}&code=auth-code-123 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(no_token_url_cb.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(no_token_url_cb.contains("token endpoint"));
        assert!(state
            .lock()
            .unwrap()
            .pending_sso_states
            .contains_key(&preserved_state));
        {
            let mut st = state.lock().unwrap();
            st.sso_token_url = saved_token_url;
            st.sso_login_url = saved_login_url;
        }

        let rejected_cb = send_raw(
            addr,
            format!(
                "GET /ui/auth/callback?state={preserved_state}&code=auth-code-123 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(
            rejected_cb.starts_with("HTTP/1.1 400 Bad Request"),
            "rejected_cb={rejected_cb}"
        );
        assert!(rejected_cb.contains("OPENTUN_SSO_JWT_"));
        assert!(state
            .lock()
            .unwrap()
            .pending_sso_states
            .contains_key(&preserved_state));

        // Configure verified JWT policy; the previously preserved state can now complete login,
        // followed by two more exchanges to test idempotency.
        state.lock().unwrap().sso_jwt_policy = Some(opentun_core::jwt::JwtPolicy::new(
            opentun_core::jwt::JwtConfig::new()
                .with_issuer("https://idp.acme.test")
                .with_audience("opentun-client")
                .with_secret(idp_secret),
        ));

        let reused_cb = send_raw(
            addr,
            format!(
                "GET /ui/auth/callback?state={preserved_state}&code=auth-code-123 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(
            reused_cb.starts_with("HTTP/1.1 302 Found"),
            "reused_cb={reused_cb}"
        );

        for _ in 0..2 {
            let state_tok = start_pkce().await;

            // Query-supplied user/org/edge_addr/allowed_targets are ignored in favor of verified ID token.
            let cb_req = format!(
                "GET /ui/auth/callback?state={state_tok}&code=auth-code-123&user=spoofed%40evil.com&org=Evil+Org HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            let cb = send_raw(addr, cb_req.as_bytes()).await;
            assert!(cb.starts_with("HTTP/1.1 302 Found"), "cb={cb}");
            assert!(cb.contains("Location: /ui"));
        }

        let st_resp = send_raw(
            addr,
            b"GET /api/state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let st_json: serde_json::Value =
            serde_json::from_str(st_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(st_json["authenticated_user"], "alice@acme.com");
        assert_eq!(st_json["first_run_onboarding_pending"], false);
        assert_eq!(st_json["edge_addr"], "edge.acme.com:4433");
        assert_eq!(
            st_json["allowed_targets"],
            serde_json::json!(["db.acme.internal:5432", "redis.acme.internal:6379"])
        );
        // Repeated login for Acme Corp updates the existing org-acme-corp profile without duplicating.
        let profiles = st_json["profiles"].as_array().unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[1]["id"], "org-acme-corp");

        let ui_html = send_raw(
            addr,
            b"GET /ui HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ui_html.contains("alice@acme.com"));

        shutdown.cancel();
        let _ = srv.await;
        let _ = idp_task.await;
    }

    #[test]
    fn http_response_headers_terminate_with_crlf_and_reject_control_chars() {
        let hdr = format_http_response_headers(
            "302 Found",
            "text/plain; charset=utf-8",
            &[
                ("Location", "/ui\r\nInjected: bad"),
                ("Bad Name", "value"),
                ("HX-Redirect", "https://idp.example/auth"),
            ],
            0,
        );
        assert!(!hdr.contains("Injected: bad"));
        assert!(!hdr.contains("Bad Name"));
        assert!(hdr.contains("HX-Redirect: https://idp.example/auth\r\nContent-Length: 0\r\n"));
        assert!(hdr.ends_with("Connection: close\r\n\r\n"));
    }

    #[tokio::test]
    async fn client_ui_dev_mode_allows_unsigned_sso_and_runtime_shutdown_propagates() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        let st = ClientUiState {
            runtime: ClientRuntime {
                shutdown: shutdown.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        let child = st.runtime.shutdown.child_token();
        assert!(!child.is_cancelled());
        shutdown.cancel();
        assert!(child.is_cancelled());

        let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp_addr = idp_listener.local_addr().unwrap();
        let idp_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = idp_listener.accept().await {
                let _ = read_http_request(&mut sock).await;
                let payload = serde_json::json!({
                    "user": "dev@local.test",
                    "org": "Local Dev",
                    "allowed_targets": ["dev.internal:8080"]
                })
                .to_string();
                let resp =
                    format_http_response_headers("200 OK", "application/json", &[], payload.len());
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(payload.as_bytes()).await;
            }
        });
        let ui_state = Arc::new(Mutex::new(ClientUiState {
            sso_login_url: Some(format!("http://{idp_addr}/authorize")),
            sso_token_url: Some(format!("http://{idp_addr}/token")),
            dev_mode: true,
            ..Default::default()
        }));
        let (state_tok, _) = ui_state.lock().unwrap().start_sso_login().unwrap();
        exchange_sso_code(&ui_state, &state_tok, "dev-code")
            .await
            .unwrap();
        {
            let guard = ui_state.lock().unwrap();
            assert_eq!(guard.authenticated_user.as_deref(), Some("dev@local.test"));
            assert_eq!(guard.allowed_targets, vec!["dev.internal:8080"]);
        }
        let _ = idp_task.await;

        // Test prior service listener abort handle cleanup on reactivation/removal.
        let dummy_handle = tokio::spawn(async {
            futures_util::future::pending::<()>().await;
        });
        let dummy_abort = Arc::new(dummy_handle.abort_handle());
        {
            let mut st = ui_state.lock().unwrap();
            st.allowed_targets.push("svc.internal:9000".to_string());
            let svc = st.connect_service(
                "Svc",
                "svc.internal:9000",
                "127.0.0.1:0",
                ServiceProtocol::Tcp,
            );
            st.runtime.service_tasks.insert(svc.id.clone(), dummy_abort);
            // Calling activate_service_listener with edge_conn=None won't spawn,
            // while removing and aborting via service_tasks verifies no orphaned tasks remain.
            assert_eq!(st.runtime.service_tasks.len(), 1);
            if let Some(prev) = st.runtime.service_tasks.remove(&svc.id) {
                prev.abort();
            }
        }
        tokio::task::yield_now().await;
        assert!(dummy_handle.is_finished());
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

    #[tokio::test]
    async fn client_ui_parser_edge_cases_sso_errors_and_env_policy() {
        // Test env JWT policy loader cleanly (restore previous env vars afterwards).
        let keys = [
            "OPENTUN_SSO_JWT_SECRET",
            "OPENTUN_SSO_JWT_ISSUER",
            "OPENTUN_SSO_JWT_AUDIENCE",
            "OPENTUN_SSO_JWT_ALGORITHMS",
            "OPENTUN_SSO_URL",
            "OPENTUN_SSO_TOKEN_URL",
            "OPENTUN_SSO_CLIENT_ID",
            "OPENTUN_SSO_REDIRECT_URI",
        ];
        let saved: Vec<(&str, Option<String>)> =
            keys.iter().map(|k| (*k, std::env::var(k).ok())).collect();
        std::env::set_var("OPENTUN_SSO_JWT_SECRET", "env-secret");
        std::env::set_var("OPENTUN_SSO_JWT_ISSUER", "https://issuer.test");
        std::env::set_var("OPENTUN_SSO_JWT_AUDIENCE", "aud-test");
        std::env::set_var("OPENTUN_SSO_JWT_ALGORITHMS", "HS256, HS384");
        std::env::set_var("OPENTUN_SSO_URL", "https://idp.test/oauth2/authorize");
        std::env::set_var("OPENTUN_SSO_CLIENT_ID", "cli-123");
        std::env::set_var(
            "OPENTUN_SSO_REDIRECT_URI",
            "http://127.0.0.1:20242/ui/auth/callback",
        );
        let env_state = ClientUiState::default();
        assert!(env_state.sso_jwt_policy.is_some());
        assert_eq!(
            env_state.effective_sso_token_url().as_deref(),
            Some("https://idp.test/oauth2/token")
        );
        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }

        // Non-/authorize login URL without explicit token URL -> None; start_sso_login eviction > 64 states.
        let mut sso_state = ClientUiState {
            sso_login_url: Some("https://idp.test/login".into()),
            sso_client_id: Some("cid".into()),
            sso_redirect_uri: Some("http://localhost/cb".into()),
            ..Default::default()
        };
        assert!(sso_state.effective_sso_token_url().is_none());
        for _ in 0..=MAX_PENDING_SSO_STATES + 2 {
            assert!(sso_state.start_sso_login().is_some());
        }
        assert!(sso_state.pending_sso_states.len() <= MAX_PENDING_SSO_STATES);
        assert!(sso_state.take_pending_sso_state("missing").is_none());

        // Debug fmt + parse_cidr fallback + json_string_vec comma-string + activate_service_listener guard paths
        assert!(format!("{:?}", ClientRuntime::default()).contains("ClientRuntime"));
        assert_eq!(
            parse_cidr_or_default("invalid-cidr"),
            (
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                24
            )
        );
        assert_eq!(
            json_string_vec(Some(&serde_json::json!("a.internal:80, b.internal:443"))),
            vec!["a.internal:80".to_string(), "b.internal:443".to_string()]
        );

        let svc_state = Arc::new(Mutex::new(ClientUiState {
            allowed_targets: vec!["ok.internal:80".to_string()],
            ..Default::default()
        }));
        let denied = svc_state.lock().unwrap().connect_service(
            "Denied",
            "no.internal:80",
            "127.0.0.1:0",
            ServiceProtocol::Tcp,
        );
        assert!(activate_service_listener(&svc_state, &denied.id)
            .await
            .is_none());
        let udp = svc_state.lock().unwrap().connect_service(
            "Udp",
            "ok.internal:80",
            "127.0.0.1:0",
            ServiceProtocol::Udp,
        );
        assert!(activate_service_listener(&svc_state, &udp.id)
            .await
            .is_none());
        let no_conn = svc_state.lock().unwrap().connect_service(
            "NoConn",
            "ok.internal:80",
            "127.0.0.1:0",
            ServiceProtocol::Tcp,
        );
        assert!(activate_service_listener(&svc_state, &no_conn.id)
            .await
            .is_none());
        assert!(activate_service_listener(&svc_state, "nonexistent")
            .await
            .is_none());

        // HTTP parser error variants: chunked errors, invalid UTF-8, oversized Content-Length, partial body, malformed head
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let srv_state = Arc::new(Mutex::new(ClientUiState::default()));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let s2 = shutdown.clone();
        let srv = tokio::spawn(async move { serve_client_ui(addr, srv_state, s2).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let cases: &[(&[u8], &str)] = &[
            (b"GET\r\n\r\n", "HTTP/1.1 400 Bad Request"),
            (b"GET /", "HTTP/1.1 400 Bad Request"),
            (
                b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9999999\r\n\r\n",
                "HTTP/1.1 413 Payload Too Large",
            ),
            (
                b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nhi",
                "HTTP/1.1 400 Bad Request",
            ),
            (
                b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n\xff\xfe",
                "HTTP/1.1 400 Bad Request",
            ),
            (
                b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nzzzz\r\n",
                "HTTP/1.1 400 Bad Request",
            ),
            (
                b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhi",
                "HTTP/1.1 400 Bad Request",
            ),
            (
                b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhixx",
                "HTTP/1.1 400 Bad Request",
            ),
            (
                b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nfffffff\r\n",
                "HTTP/1.1 413 Payload Too Large",
            ),
            (
                b"POST /api/services HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Tr: v\r\n",
                "HTTP/1.1 400 Bad Request",
            ),
            (b"GET /unknown-route HTTP/1.1\r\nHost: localhost\r\n\r\n", "HTTP/1.1 404 Not Found"),
        ];
        for (req, want_prefix) in cases {
            let resp = send_raw(addr, req).await;
            assert!(
                resp.starts_with(want_prefix),
                "req={:?} resp={resp}",
                String::from_utf8_lossy(req)
            );
        }

        // exchange_sso_code error paths: IdP 500, bad JSON, missing id_token, bad signature, missing user
        let idp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp_addr = idp.local_addr().unwrap();
        let idp_srv = tokio::spawn(async move {
            let responses = [
                ("500 Internal Server Error", "{}"),
                ("200 OK", "not-json"),
                ("200 OK", r#"{"access_token_none":true}"#),
                ("200 OK", r#"{"id_token":"not.a.jwt"}"#),
                ("200 OK", r#"{"org":"OnlyOrg"}"#),
            ];
            for (status, body) in responses {
                if let Ok((mut s, _)) = idp.accept().await {
                    let _ = read_http_request(&mut s).await;
                    let hdr =
                        format_http_response_headers(status, "application/json", &[], body.len());
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(body.as_bytes()).await;
                }
            }
        });
        let err_state = Arc::new(Mutex::new(ClientUiState {
            sso_login_url: Some(format!("http://{idp_addr}/oauth2/authorize")),
            sso_token_url: Some(format!("http://{idp_addr}/oauth2/token")),
            sso_client_id: Some("cid".into()),
            sso_redirect_uri: Some("http://localhost/cb".into()),
            sso_jwt_policy: Some(opentun_core::jwt::JwtPolicy::new(
                opentun_core::jwt::JwtConfig::new().with_secret("sec"),
            )),
            ..Default::default()
        }));
        for _ in 0..4 {
            let (st_tok, _) = err_state.lock().unwrap().start_sso_login().unwrap();
            assert!(exchange_sso_code(&err_state, &st_tok, "code")
                .await
                .is_err());
        }
        {
            let mut g = err_state.lock().unwrap();
            g.sso_jwt_policy = None;
            g.dev_mode = true;
        }
        let (st_tok, _) = err_state.lock().unwrap().start_sso_login().unwrap();
        assert_eq!(
            exchange_sso_code(&err_state, &st_tok, "code").await,
            Err("SSO response did not include an authenticated user.")
        );
        let _ = idp_srv.await;

        shutdown.cancel();
        let _ = srv.await;
    }
}
