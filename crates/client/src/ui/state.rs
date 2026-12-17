use opentun_core::encoding::base64url_encode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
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
        let assigned_cidr = std::env::var("OPENTUN_L3_CIDR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "10.0.0.2/24".to_string());
        let split_tunnel_routes = std::env::var("OPENTUN_SPLIT_ROUTES")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|r| !r.is_empty())
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["10.0.0.0/24".to_string(), "172.16.0.0/12".to_string()]);
        Self {
            enabled: false,
            active: false,
            last_error: None,
            interface_name: std::env::var("OPENTUN_L3_IFACE")
                .unwrap_or_else(|_| "tun-opentun".to_string()),
            assigned_cidr,
            mtu: 1500,
            split_tunnel_routes,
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

pub(super) const SSO_STATE_TTL: std::time::Duration = std::time::Duration::from_secs(600);
pub(super) const MAX_PENDING_SSO_STATES: usize = 64;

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
        let sso_jwt_policy = super::sso::sso_jwt_policy_from_env();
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

pub(super) fn org_profile_id(name: &str) -> String {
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
        let challenge = base64url_encode(&opentun_core::auth::hash_secret(verifier.as_bytes()));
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

    fn is_valid_edge_addr_host_port(addr: &str) -> bool {
        if let Ok(sa) = addr.parse::<std::net::SocketAddr>() {
            return sa.port() > 0;
        }
        if addr.chars().any(|c| c.is_whitespace() || c.is_control())
            || addr.contains("://")
            || addr.contains(['/', '?', '#', '@'])
        {
            return false;
        }
        let Some((host, port_str)) = addr.rsplit_once(':') else {
            return false;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        if port == 0 || host.is_empty() || host.len() > 253 {
            return false;
        }
        if let Some(ip_str) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return ip_str.parse::<std::net::IpAddr>().is_ok();
        }
        if host.parse::<std::net::IpAddr>().is_ok() {
            return true;
        }
        // RFC 1123 hostname validation (no underscores or empty/trailing labels).
        host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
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
            if Self::is_valid_edge_addr_host_port(edge) {
                self.edge_addr = edge.to_string();
            } else {
                tracing::warn!(edge_addr = %edge, "ignoring malformed edge_addr claim in SSO response");
            }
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
        let id = (1..)
            .map(|n| format!("svc-{n}"))
            .find(|cand| !self.service_connections.iter().any(|s| s.id == *cand))
            .expect("unbounded range yields unused service id");
        let conn = ServiceConnection {
            id,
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

    pub fn disconnect_service(&mut self, id: &str) -> bool {
        if let Some(handle) = self.runtime.service_tasks.remove(id) {
            handle.abort();
        }
        let before = self.service_connections.len();
        self.service_connections.retain(|s| s.id != id);
        self.service_connections.len() != before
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

pub(super) fn parse_cidr_or_default(cidr: &str) -> (std::net::IpAddr, u8) {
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
    if !acl_allowed {
        return None;
    }
    if protocol != ServiceProtocol::Tcp {
        tracing::warn!(%conn_id, ?protocol, "skipping service listener activation for non-TCP protocol");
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
