//! Admin REST + WebSocket API + metrics for opentun-control.

pub use crate::ControlState;
// Re-export policy helpers.
pub use crate::policy;
pub use crate::policy::*;

pub type EdgeConnectionMap =
    Arc<dashmap::DashMap<[u8; 16], Arc<dyn opentun_core::TunnelTransport + Send + Sync>>>;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Form, FromRequestParts, Path, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::{Json, Router};
use http::request::Parts;
use metrics_exporter_prometheus::PrometheusHandle;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

#[derive(Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub conn_uuid: String,
    pub tunnel_id: String,
    pub account_tag: String,
    pub tenant_id: String,
    pub tenant: String,
    pub account_id: String,
    pub account: String,
    pub remote: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub tunnel_id: String,
    pub connections: Vec<ConnectionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_endpoint: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ProvisionedTunnel {
    pub tunnel_id: String,
    pub name: String,
    pub tenant: String,
    pub token_sha256: String,
    pub created_at_epoch_secs: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TenantUsage {
    pub tenant_id: String,
    pub tenant: String,
    pub id: String,
    pub name: String,
    pub connections: usize,
    pub connection_count: usize,
    pub tunnels: usize,
    pub tunnel_count: usize,
    pub requests: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TenantInfo {
    pub tenant_id: String,
    pub tenant: String,
    pub id: String,
    pub name: String,
    pub connection_count: usize,
    pub connections: usize,
    pub tunnel_count: usize,
    pub tunnels: usize,
    pub usage: TenantUsage,
}

/// Abstraction over the unified edge origin-connection registry, used by the
/// admin `Registry` to enrich connection listings, count connections, and check
/// existence/draining state when the admin observability map (`inner`) is empty.
pub trait UnifiedEdgeRegistry: Send + Sync {
    /// Look up account/tenant/remote metadata for a tunnel (by tunnel id bytes).
    fn lookup_connection(&self, tunnel_id: [u8; 16]) -> Option<(String, String, String)>;
    /// Number of active origin connections tracked by the unified registry.
    fn len(&self) -> usize;
    /// Whether the unified registry is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Whether a tunnel (hex id, case-insensitive) is present in the unified
    /// registry. Implementations should normalize case internally.
    fn contains_tunnel(&self, tunnel_id_hex: &str) -> bool;
    /// Mark a tunnel as draining in the unified registry.
    fn drain_tunnel(&self, tunnel_id: &str) -> bool;
    /// Clear draining state for a tunnel in the unified registry.
    fn undrain_tunnel(&self, tunnel_id: &str) -> bool;
    /// Look up a dynamically assigned public port for `tunnel_id`, if any.
    fn assigned_port_for_tunnel(&self, _tunnel_id: [u8; 16]) -> Option<u16> {
        None
    }
}

#[derive(Clone)]
pub struct Registry {
    // tunnel_id (hex) -> connections
    pub inner: Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<ConnectionInfo>>>>,
    pub draining_tunnels: Arc<std::sync::Mutex<HashSet<String>>>,
    pub cordoned: Arc<AtomicBool>,
    /// Shared http-proxy edge connection map (tunnel_id bytes -> transport), used
    /// for existence checks when `inner` is not populated (production http-proxy
    /// path). `None` in the standalone admin/QUIC path, where `inner` is the
    /// source of truth.
    pub edge_connections: Option<EdgeConnectionMap>,
    /// Shared QUIC origin connection map (tunnel_id bytes -> quinn connection),
    /// used for existence checks when `inner` is not populated.
    pub edge_conns: Option<Arc<dashmap::DashMap<[u8; 16], quinn::Connection>>>,
    /// Shared unified origin connection registry, used for enrichment, counts,
    /// and existence checks when `inner` is not populated.
    pub edge_registry: Option<Arc<dyn UnifiedEdgeRegistry>>,
    /// Last received local configuration per tunnel.
    pub local_configurations: Arc<
        std::sync::Mutex<std::collections::HashMap<String, opentun_proto::SendLocalConfiguration>>,
    >,
    /// Tunnels provisioned via the admin API/UI (metadata + hashed token).
    pub provisioned_tunnels:
        Arc<std::sync::Mutex<std::collections::HashMap<String, ProvisionedTunnel>>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            draining_tunnels: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            cordoned: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            edge_connections: None,
            edge_conns: None,
            edge_registry: None,
            local_configurations: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            provisioned_tunnels: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        let key = hex_encode(&tunnel_id);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.entry(key.clone()).or_default().push(conn);
        drop(g);
        // Total counter via delta; gauge reconciled from authoritative count.
        opentun_core::metrics::connections_inc();
        opentun_core::metrics::connections_active(self.connection_count());
    }
    pub fn register_connection(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        self.register(tunnel_id, conn);
    }
    pub fn add_connection(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        self.register(tunnel_id, conn);
    }
    pub fn add(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        self.register(tunnel_id, conn);
    }
    pub fn insert(&self, tunnel_id: [u8; 16], conn: ConnectionInfo) {
        self.register(tunnel_id, conn);
    }

    pub fn register_provisioned_tunnel(
        &self,
        tunnel_id: [u8; 16],
        name: String,
        tenant: String,
        origin_token: &str,
    ) {
        use sha2::{Digest, Sha256};
        let key = hex_encode(&tunnel_id);
        let digest = Sha256::digest(origin_token.as_bytes());
        let token_sha256 = hex_encode(&digest);
        let created_at_epoch_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut g = self
            .provisioned_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.insert(
            key.clone(),
            ProvisionedTunnel {
                tunnel_id: key,
                name,
                tenant,
                token_sha256,
                created_at_epoch_secs,
            },
        );
    }

    pub fn provisioned_tunnels(&self) -> Vec<ProvisionedTunnel> {
        let g = self
            .provisioned_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ProvisionedTunnel> = g.values().cloned().collect();
        out.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
        out
    }

    pub fn has_provisioned_tunnel(&self, tunnel_id: [u8; 16]) -> bool {
        let key = hex_encode(&tunnel_id);
        let g = self
            .provisioned_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.contains_key(&key)
    }

    pub fn verify_provisioned_token(
        &self,
        tunnel_id: [u8; 16],
        tenant: &str,
        secret: &[u8],
    ) -> bool {
        let key = hex_encode(&tunnel_id);
        let entry = {
            let g = self
                .provisioned_tunnels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            g.get(&key).cloned()
        };
        let Some(p) = entry else {
            return false;
        };
        let tenant = tenant.trim();
        let provisioned_tenant = p.tenant.trim();
        if provisioned_tenant.is_empty() || tenant.is_empty() || provisioned_tenant != tenant {
            return false;
        }
        let Some(expected) = opentun_core::auth::hex_decode_32(&p.token_sha256) else {
            return false;
        };
        opentun_core::auth::verify_secret(secret, &expected)
    }

    pub fn replace_provisioned_tunnels(&self, tunnels: Vec<ProvisionedTunnel>) {
        let mut g = self
            .provisioned_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.clear();
        for mut t in tunnels {
            t.tunnel_id = t.tunnel_id.trim().to_ascii_lowercase();
            g.insert(t.tunnel_id.clone(), t);
        }
    }

    pub fn unregister_tunnel(&self, tunnel_id: [u8; 16]) {
        let key = hex_encode(&tunnel_id);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&key);
    }

    pub fn unregister_connection(&self, tunnel_id: [u8; 16], conn_uuid: &str) {
        let key = hex_encode(&tunnel_id);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(vec) = g.get_mut(&key) {
            vec.retain(|c| c.conn_uuid != conn_uuid);
            if vec.is_empty() {
                g.remove(&key);
            }
        }
        drop(g);
        // Gauge reconciled from authoritative count; dec kept for total/delta callers.
        opentun_core::metrics::connections_dec();
        opentun_core::metrics::connections_active(self.connection_count());
    }

    pub fn snapshot(&self) -> Vec<TunnelStatus> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.is_empty() {
            let out = g
                .iter()
                .map(|(k, v)| {
                    let assigned_port = self.edge_registry.as_ref().and_then(|er| {
                        crate::k8s::parse_tunnel_id(k)
                            .and_then(|id| er.assigned_port_for_tunnel(id))
                    });
                    TunnelStatus {
                        tunnel_id: k.clone(),
                        connections: v.clone(),
                        assigned_port,
                        public_endpoint: None,
                    }
                })
                .collect();
            drop(g);
            return out;
        }
        drop(g);
        // Helper to enrich a fallback ConnectionInfo from the shared unified
        // registry (tenant/account/remote) when available.
        let enrich = |tunnel_bytes: [u8; 16], key: String| -> ConnectionInfo {
            let (account_tag, tenant_id, remote) = if let Some(er) = &self.edge_registry {
                match er.lookup_connection(tunnel_bytes) {
                    Some((a, t, r)) => (a, t, r),
                    None => (String::new(), String::new(), String::new()),
                }
            } else {
                (String::new(), String::new(), String::new())
            };
            ConnectionInfo {
                conn_uuid: key.clone(),
                tunnel_id: key.clone(),
                account_tag: account_tag.clone(),
                tenant_id: tenant_id.clone(),
                tenant: tenant_id.clone(),
                account_id: account_tag.clone(),
                account: account_tag.clone(),
                remote,
            }
        };

        // Unified path: derive a snapshot from the shared connection map when
        // the observability map is empty.
        if let Some(m) = &self.edge_connections {
            if !m.is_empty() {
                return m
                    .iter()
                    .map(|e| {
                        let bytes = *e.key();
                        let key = hex_encode(&bytes);
                        let assigned_port = self
                            .edge_registry
                            .as_ref()
                            .and_then(|er| er.assigned_port_for_tunnel(bytes));
                        TunnelStatus {
                            tunnel_id: key.clone(),
                            connections: vec![enrich(bytes, key)],
                            assigned_port,
                            public_endpoint: None,
                        }
                    })
                    .collect();
            }
        }
        // Fallback to the quinn connection map when the transport map is empty.
        if let Some(m) = &self.edge_conns {
            if !m.is_empty() {
                return m
                    .iter()
                    .map(|e| {
                        let bytes = *e.key();
                        let key = hex_encode(&bytes);
                        let assigned_port = self
                            .edge_registry
                            .as_ref()
                            .and_then(|er| er.assigned_port_for_tunnel(bytes));
                        TunnelStatus {
                            tunnel_id: key.clone(),
                            connections: vec![enrich(bytes, key)],
                            assigned_port,
                            public_endpoint: None,
                        }
                    })
                    .collect();
            }
        }
        Vec::new()
    }

    pub fn connection_count(&self) -> usize {
        // The unified maps hold one entry per tunnel (one active origin
        // connection per tunnel), so their length is the connection count in
        // that path.
        if let Some(m) = &self.edge_connections {
            if !m.is_empty() {
                return m.len();
            }
        }
        if let Some(m) = &self.edge_conns {
            if !m.is_empty() {
                return m.len();
            }
        }
        if let Some(er) = &self.edge_registry {
            let n = er.len();
            if n > 0 {
                return n;
            }
        }
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.values().map(|v| v.len()).sum()
    }

    // --- tenant aggregation ---

    fn tenant_id_of(conn: &ConnectionInfo) -> String {
        if !conn.tenant_id.is_empty() {
            conn.tenant_id.clone()
        } else if !conn.tenant.is_empty() {
            conn.tenant.clone()
        } else if !conn.account_id.is_empty() {
            conn.account_id.clone()
        } else if !conn.account.is_empty() {
            conn.account.clone()
        } else {
            conn.account_tag.clone()
        }
    }

    pub fn tenants(&self) -> Vec<String> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = g
            .values()
            .flatten()
            .map(Self::tenant_id_of)
            .filter(|t| !t.is_empty())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn list_tenants(&self) -> Vec<TenantInfo> {
        self.tenants()
            .into_iter()
            .map(|t| {
                let usage = self.tenant_usage(&t);
                TenantInfo {
                    tenant_id: t.clone(),
                    tenant: t.clone(),
                    id: t.clone(),
                    name: t.clone(),
                    connection_count: usage.connections,
                    connections: usage.connections,
                    tunnel_count: usage.tunnels,
                    tunnels: usage.tunnels,
                    usage: usage.clone(),
                }
            })
            .collect()
    }

    pub fn tenant_usage(&self, tenant: &str) -> TenantUsage {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut connections = 0usize;
        let mut tunnels = std::collections::HashSet::new();
        for (tunnel_key, conns) in g.iter() {
            for c in conns {
                if Self::tenant_id_of(c) == tenant {
                    connections += 1;
                    tunnels.insert(tunnel_key.clone());
                }
            }
        }
        TenantUsage {
            tenant_id: tenant.to_string(),
            tenant: tenant.to_string(),
            id: tenant.to_string(),
            name: tenant.to_string(),
            connections,
            connection_count: connections,
            tunnels: tunnels.len(),
            tunnel_count: tunnels.len(),
            requests: 0,
        }
    }

    pub fn usage(&self) -> Vec<TenantUsage> {
        self.tenants()
            .into_iter()
            .map(|t| self.tenant_usage(&t))
            .collect()
    }

    pub fn usage_by_tenant(&self) -> Vec<TenantUsage> {
        self.usage()
    }

    pub fn tenant_connection_count(&self, tenant: &str) -> usize {
        self.tenant_usage(tenant).connections
    }

    pub fn drain_tunnel(&self, tunnel_id: &str) -> bool {
        let tk = crate::TunnelKey::from(tunnel_id);
        let key = tk.to_hex().to_ascii_lowercase();
        let bytes = tk.to_bytes();
        // Consult the shared draining/edge stores so a tunnel registered in the
        // production http-proxy or unified registry path can be located even when
        // `inner` (admin observability map) is empty.
        let exists = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.contains_key(&key)
        } || {
            let p = self
                .provisioned_tunnels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            p.contains_key(&key)
        } || bytes
            .map(|b| {
                self.edge_connections
                    .as_ref()
                    .map(|m| m.contains_key(&b))
                    .unwrap_or(false)
                    || self
                        .edge_conns
                        .as_ref()
                        .map(|m| m.contains_key(&b))
                        .unwrap_or(false)
            })
            .unwrap_or(false)
            || self
                .edge_registry
                .as_ref()
                .map(|er| er.contains_tunnel(&key))
                .unwrap_or(false);
        if !exists {
            return false;
        }
        // Keep the unified edge registry's draining set in sync.
        if let Some(er) = &self.edge_registry {
            let _ = er.drain_tunnel(&key);
        }
        let mut draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        draining.insert(key);
        true
    }

    pub fn undrain_tunnel(&self, tunnel_id: &str) -> bool {
        let key = crate::TunnelKey::from(tunnel_id)
            .to_hex()
            .to_ascii_lowercase();
        if let Some(er) = &self.edge_registry {
            let _ = er.undrain_tunnel(&key);
        }
        let mut draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        draining.remove(&key)
    }

    pub fn is_tunnel_draining(&self, tunnel_id: &str) -> bool {
        let key = crate::TunnelKey::from(tunnel_id)
            .to_hex()
            .to_ascii_lowercase();
        let draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        draining.contains(&key)
    }

    pub fn draining_tunnels(&self) -> Vec<String> {
        let draining = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = draining.iter().cloned().collect();
        out.sort();
        out
    }

    pub fn set_cordoned(&self, cordoned: bool) -> bool {
        self.cordoned.swap(cordoned, Ordering::SeqCst)
    }

    pub fn is_cordoned(&self) -> bool {
        self.cordoned.load(Ordering::SeqCst)
    }

    pub fn store_local_configuration(
        &self,
        tunnel_id: [u8; 16],
        cfg: opentun_proto::SendLocalConfiguration,
    ) {
        let key = hex_encode(&tunnel_id);
        let mut g = match self.local_configurations.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(error = %e, "local_configurations mutex poisoned; recovering");
                e.into_inner()
            }
        };
        g.insert(key, cfg);
    }

    pub fn remove_local_configuration(&self, tunnel_id: [u8; 16]) {
        let key = hex_encode(&tunnel_id);
        let mut g = match self.local_configurations.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(error = %e, "local_configurations mutex poisoned; recovering");
                e.into_inner()
            }
        };
        g.remove(&key);
    }

    pub fn local_configuration(
        &self,
        tunnel_id: [u8; 16],
    ) -> Option<opentun_proto::SendLocalConfiguration> {
        let key = hex_encode(&tunnel_id);
        let g = match self.local_configurations.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(error = %e, "local_configurations mutex poisoned; recovering");
                e.into_inner()
            }
        };
        g.get(&key).cloned()
    }

    pub fn local_configurations(
        &self,
    ) -> std::collections::HashMap<String, opentun_proto::SendLocalConfiguration> {
        match self.local_configurations.lock() {
            Ok(g) => g.clone(),
            Err(e) => {
                tracing::warn!(error = %e, "local_configurations mutex poisoned; recovering");
                e.into_inner().clone()
            }
        }
    }
}

pub use opentun_core::audit::{
    AuditBackend, AuditEntry, AuditLog, AuditLogBackend, AuditLogStore, AuditRepository,
    AuditStore, ExternalAuditStore, FileAuditStore, FileBackedAuditStore, InMemoryAuditStore,
    JsonFileAuditStore, JsonlAuditStore, MemAuditStore, MemoryAuditStore, PersistentAuditStore,
};

#[derive(Clone)]
pub struct AdminState {
    pub admin_token: Option<String>,
    pub registry: Registry,
    pub metrics_handle: Option<PrometheusHandle>,
    pub loopback: bool,
    pub rate_limiter: Arc<opentun_core::auth::RateLimiter>,
    pub audit_log: Arc<AuditLog>,
    pub edge_state: Option<Arc<crate::ControlState>>,
    pub edge_addr: Option<String>,
    pub listen_addr: Option<String>,
}

fn resolve_configured_addr(explicit: Option<&str>, env_var: &str, default: &str) -> String {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var(env_var)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| default.to_string())
}

pub fn advertised_bind_addr(bind: SocketAddr) -> String {
    if bind.ip().is_unspecified() {
        match bind {
            SocketAddr::V4(v4) => format!("127.0.0.1:{}", v4.port()),
            SocketAddr::V6(v6) => format!("[::1]:{}", v6.port()),
        }
    } else {
        bind.to_string()
    }
}

pub fn resolve_advertised_admin_addr(explicit: Option<&str>, bind: SocketAddr) -> String {
    let fallback = advertised_bind_addr(bind);
    resolve_configured_addr(explicit, "OPENTUN_ADMIN_PUBLIC_ADDR", &fallback)
}

impl AdminState {
    pub fn resolved_edge_addr(&self) -> String {
        resolve_configured_addr(
            self.edge_addr.as_deref(),
            "OPENTUN_EDGE_ADDR",
            "127.0.0.1:7844",
        )
    }

    pub fn resolved_listen_addr(&self) -> String {
        resolve_configured_addr(
            self.listen_addr.as_deref(),
            "OPENTUN_ADMIN_PUBLIC_ADDR",
            "127.0.0.1:17840",
        )
    }

    pub fn public_endpoint_for_port(&self, port: u16) -> Option<String> {
        let host = edge_host_from_addr(&self.resolved_edge_addr());
        opentun_core::format_host_port(&host, port)
    }
}

/// Extract the host (preserving bracketed IPv6 literals) from an edge address string.
pub fn edge_host_from_addr(edge_addr: &str) -> String {
    opentun_core::extract_edge_host(edge_addr)
}

static ADMIN_STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[derive(Clone)]
pub struct AdminConfig {
    pub listen: SocketAddr,
    pub admin_token: Option<String>,
    pub edge_addr: Option<String>,
    pub admin_public_addr: Option<String>,
}

async fn local_configuration_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let cfgs = state.registry.local_configurations();
    Json(json!({ "local_configurations": cfgs })).into_response()
}

pub fn build_admin_router(state: Arc<AdminState>) -> Router {
    Router::new()
        .route("/", get(ui_handler))
        .route("/ui", get(ui_handler))
        .route("/ui/partials/overview", get(ui_overview_partial))
        .route("/ui/partials/tunnels", get(ui_tunnels_partial))
        .route("/ui/partials/tenants", get(ui_tenants_partial))
        .route("/ui/partials/audit", get(ui_audit_partial))
        .route("/ui/partials/diagnostics", get(ui_diagnostics_partial))
        .route("/ui/actions/cordon", post(ui_cordon_action))
        .route("/ui/actions/tunnels", post(ui_create_tunnel_action))
        .route(
            "/ui/actions/tunnels/{id}/drain",
            post(ui_drain_tunnel_action),
        )
        .route(
            "/ui/actions/hostname-mappings",
            post(ui_hostname_mapping_action),
        )
        .route("/ping", get(ping))
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/ready", get(ready))
        .route("/readyz", get(ready))
        .route("/version", get(version))
        .route("/metrics", get(metrics_handler))
        .route(
            "/admin/tunnels",
            get(list_tunnels).post(create_tunnel_handler),
        )
        .route("/tunnels", get(list_tunnels).post(create_tunnel_handler))
        .route(
            "/api/tunnels",
            get(list_tunnels).post(create_tunnel_handler),
        )
        .route(
            "/api/v1/tunnels",
            get(list_tunnels).post(create_tunnel_handler),
        )
        .route("/admin/tunnels/{id}/drain", post(drain_tunnel_handler))
        .route("/api/v1/tunnels/{id}/drain", post(drain_tunnel_handler))
        .route("/admin/connections", get(list_connections))
        .route("/connections", get(list_connections))
        .route("/admin/registry", get(registry_status))
        .route("/registry", get(registry_status))
        .route("/status", get(registry_status))
        .route(
            "/admin/local-configuration",
            get(local_configuration_handler),
        )
        .route(
            "/admin/local_configuration",
            get(local_configuration_handler),
        )
        .route("/local-configuration", get(local_configuration_handler))
        .route("/admin/tenants", get(list_tenants_admin))
        .route("/tenants", get(list_tenants_admin))
        .route("/api/tenants", get(list_tenants_admin))
        .route("/api/v1/tenants", get(list_tenants_admin))
        .route("/admin/usage", get(list_usage_admin))
        .route("/usage", get(list_usage_admin))
        .route("/api/usage", get(list_usage_admin))
        .route("/api/v1/usage", get(list_usage_admin))
        .route(
            "/admin/cordon",
            get(get_cordon_handler).post(post_cordon_handler),
        )
        .route(
            "/api/v1/cordon",
            get(get_cordon_handler).post(post_cordon_handler),
        )
        .route("/admin/audit", get(list_audit_handler))
        .route("/api/v1/audit", get(list_audit_handler))
        .route("/diagnostic/bundle", get(diagnostic_bundle_handler))
        .route("/diagnostics/bundle", get(diagnostic_bundle_handler))
        .route("/diagnostic_bundle", get(diagnostic_bundle_handler))
        .route("/diagnostic", get(diagnostic_bundle_handler))
        .route("/bundle", get(diagnostic_bundle_handler))
        .route(
            "/admin/hostname-mappings",
            post(update_hostname_mappings)
                .put(update_hostname_mappings)
                .patch(update_hostname_mappings)
                .delete(update_hostname_mappings),
        )
        .route("/admin/ws", get(admin_ws))
        .route("/ws", get(admin_ws))
        .layer(Extension(state))
}

pub async fn serve_admin(config: AdminConfig, registry: Registry) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, None, None).await
}

pub async fn serve_admin_with_shutdown(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), None, None).await
}

pub async fn serve_admin_with_edge_state(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_state(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_edge(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_edge_state(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_state(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_edge(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

// Audit-aware variants.
pub async fn serve_admin_with_audit_log(
    config: AdminConfig,
    registry: Registry,
    audit_log: Arc<AuditLog>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, None, Some(audit_log)).await
}

pub async fn serve_admin_with_audit_store(
    config: AdminConfig,
    registry: Registry,
    audit_store: Arc<dyn AuditStore>,
) -> anyhow::Result<()> {
    serve_admin_inner(
        config,
        registry,
        None,
        None,
        Some(Arc::new(AuditLog::with_store(audit_store))),
    )
    .await
}

pub async fn serve_admin_with_audit_store_path(
    config: AdminConfig,
    registry: Registry,
    audit_store_path: impl AsRef<std::path::Path>,
) -> anyhow::Result<()> {
    serve_admin_inner(
        config,
        registry,
        None,
        None,
        Some(Arc::new(AuditLog::from_path(audit_store_path))),
    )
    .await
}

pub async fn serve_admin_with_audit_path(
    config: AdminConfig,
    registry: Registry,
    path: impl AsRef<std::path::Path>,
) -> anyhow::Result<()> {
    serve_admin_with_audit_store_path(config, registry, path).await
}

pub async fn serve_admin_with_audit(
    config: AdminConfig,
    registry: Registry,
    audit: Arc<AuditLog>,
) -> anyhow::Result<()> {
    serve_admin_with_audit_log(config, registry, audit).await
}

async fn serve_admin_inner(
    config: AdminConfig,
    registry: Registry,
    shutdown: Option<tokio_util::sync::CancellationToken>,
    edge_state: Option<Arc<crate::ControlState>>,
    audit_log: Option<Arc<AuditLog>>,
) -> anyhow::Result<()> {
    let metrics_handle = if let Some(h) = opentun_core::metrics::get_prometheus() {
        Some(h)
    } else {
        opentun_core::metrics::install_prometheus().await
    };
    let loopback = config.listen.ip().is_loopback();
    let _ = ADMIN_STARTED.set(std::time::Instant::now());
    let state = Arc::new(AdminState {
        admin_token: config.admin_token.clone().filter(|t| !t.is_empty()),
        registry,
        metrics_handle,
        loopback,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: audit_log.unwrap_or_else(|| Arc::new(AuditLog::default())),
        edge_state,
        edge_addr: config.edge_addr.clone(),
        listen_addr: Some(resolve_advertised_admin_addr(
            config.admin_public_addr.as_deref(),
            config.listen,
        )),
    });

    let router = build_admin_router(state);

    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(addr = %config.listen, "edge admin server listening");
    if let Some(shutdown) = shutdown {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await?;
    } else {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }
    Ok(())
}

// handlers

async fn ui_handler(Extension(state): Extension<Arc<AdminState>>) -> Response {
    crate::ui::control_ui_response_for_host(&state.resolved_listen_addr())
}

async fn ui_overview_partial(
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

async fn ui_tunnels_partial(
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

async fn ui_tenants_partial(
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

async fn ui_audit_partial(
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

async fn ui_diagnostics_partial(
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
struct UiCordonForm {
    #[serde(default)]
    cordoned: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

async fn ui_cordon_action(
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

async fn ui_create_tunnel_action(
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

async fn ui_drain_tunnel_action(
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
struct UiHostnameMappingForm {
    #[serde(default)]
    host: String,
    #[serde(default)]
    tunnel_id: String,
}

async fn ui_hostname_mapping_action(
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
struct CreateTunnelRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

async fn create_tunnel_handler(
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

async fn ping(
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

async fn health(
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
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": ADMIN_STARTED.get().map(|i| i.elapsed().as_secs()).unwrap_or(0),
        "connections": state.registry.connection_count(),
        "tunnels": state.registry.snapshot().len(),
        "metrics_available": state.metrics_handle.is_some() || opentun_core::metrics::get_prometheus().is_some(),
    }))
    .into_response()
}

async fn ready(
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

async fn version(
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

async fn metrics_handler(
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

async fn list_tunnels(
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
    let mut tunnels = state.registry.snapshot();
    for t in &mut tunnels {
        if t.public_endpoint.is_none() {
            if let Some(port) = t.assigned_port {
                t.public_endpoint = state.public_endpoint_for_port(port);
            }
        }
    }
    Json(tunnels).into_response()
}

async fn list_connections(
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
    let conns: Vec<ConnectionInfo> = state
        .registry
        .snapshot()
        .into_iter()
        .flat_map(|t| t.connections)
        .collect();
    Json(conns).into_response()
}

async fn list_tenants_admin(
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
    Json(state.registry.list_tenants()).into_response()
}

async fn list_usage_admin(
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

async fn registry_status(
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

fn apply_hostname_mapping_updates(es: &ControlState, updates: &HostnameMappingUpdates) -> usize {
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
                if norm != "*" && opentun_proto::validation::validate_hostname(&norm).is_ok() {
                    es.hostname_to_tunnel.insert(norm.clone(), *id);
                    // Remove any stale tenant association for this host before reassigning.
                    for entry in es.tenant_hostname_to_tunnel.iter() {
                        entry.value().remove(&norm);
                    }
                    // Keep tenant maps synchronized.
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

async fn update_hostname_mappings(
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
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(es) = &state.edge_state else {
        return Json(serde_json::json!({"ok": true, "applied": 0})).into_response();
    };
    let body = body.map(|b| b.0).unwrap_or_else(|| serde_json::json!({}));
    let updates = parse_hostname_mapping_updates(&body);
    let applied = apply_hostname_mapping_updates(es, &updates);

    Json(serde_json::json!({"ok": true, "applied": applied})).into_response()
}

async fn admin_ws(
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

fn admin_rate_key(_headers: &HeaderMap, client_addr: ClientAddr) -> String {
    // Prefer the actual peer address. Do not trust spoofable forwarding
    // headers unless a known proxy is in front (not modeled here), to
    // prevent clients from evading per-IP limits by forging X-Forwarded-For.
    if let Some(addr) = client_addr.0 {
        return format!("admin:{}", addr.ip());
    }
    "admin:unknown".to_string()
}

fn admin_auth_identity(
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

fn admin_authorized(
    state: &AdminState,
    headers: &HeaderMap,
    q: &AuthQuery,
    client_addr: ClientAddr,
) -> bool {
    admin_auth_identity(state, headers, q, client_addr).is_some()
}

#[derive(Deserialize, Default)]
struct CordonRequest {
    #[serde(default)]
    cordoned: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
struct AuditQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    admin_token: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn drain_tunnel_handler(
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

async fn get_cordon_handler(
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

async fn post_cordon_handler(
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

async fn list_audit_handler(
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

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn send_http(addr: SocketAddr, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn audit_log_caps_entries_and_returns_newest_first() {
        let log = AuditLog::new(2);
        log.record("a", "act1", "t1", None);
        log.record("b", "act2", "t2", Some("d2".into()));
        log.record("c", "act3", "t3", None);
        let items = log.list(None);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].action, "act3");
        assert_eq!(items[1].action, "act2");
    }

    #[tokio::test]
    async fn mutating_control_api_drain_cordon_and_audit() {
        let registry = Registry::new();
        let tid = [0xab; 16];
        let tid_hex = hex_encode(&tid);
        registry.register(
            tid,
            ConnectionInfo {
                conn_uuid: "conn-1".into(),
                tunnel_id: tid_hex.clone(),
                account_tag: "acct-1".into(),
                tenant_id: "acct-1".into(),
                tenant: "acct-1".into(),
                account_id: "acct-1".into(),
                account: "acct-1".into(),
                remote: "127.0.0.1:9000".into(),
            },
        );

        let state = make_test_state_with_port(&registry, Some("quic://edge.example.com:7844"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // Unauthorized without token
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/tunnels/{}/drain HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                tid_hex
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 401"), "resp={resp}");

        // Authorized drain
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/tunnels/{}/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                tid_hex
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(registry.is_tunnel_draining(&tid_hex));

        // Cordon edge
        let body = r#"{"cordoned":true,"reason":"maintenance"}"#;
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/cordon HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(registry.is_cordoned());

        // Audit log contains both actions
        let resp = send_http(
            addr,
            "GET /admin/audit?limit=10 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(resp.contains("edge.cordon"), "resp={resp}");
        assert!(resp.contains("tunnel.drain"), "resp={resp}");
        assert!(resp.contains("token:bearer@"), "resp={resp}");

        srv.abort();
    }

    #[tokio::test]
    async fn admin_unauthenticated_endpoints_require_token() {
        let registry = Registry::default();
        let state = make_test_state_with_port(&registry, Some("quic://edge.example.com:7844"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        for path in [
            "/admin/tunnels",
            "/admin/connections",
            "/admin/registry",
            "/admin/tenants",
            "/admin/usage",
            "/admin/audit",
            "/admin/cordon",
        ] {
            let resp = send_http(
                addr,
                &format!(
                    "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    path
                ),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 401"),
                "path={} resp={}",
                path,
                resp
            );
        }
        srv.abort();
    }

    #[tokio::test]
    async fn admin_read_endpoints_ok() {
        let registry = Registry::default();
        let state = make_test_state_with_port(&registry, Some("quic://edge.example.com:7844"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        for path in ["/ping", "/health", "/healthz", "/ready", "/version"] {
            let resp = send_http(addr, &format!("GET {} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n", path)).await;
            assert!(
                resp.starts_with("HTTP/1.1 200"),
                "path={} resp={}",
                path,
                resp
            );
        }
        // authorized admin endpoints
        for path in [
            "/admin/tunnels",
            "/admin/connections",
            "/admin/registry",
            "/admin/tenants",
            "/admin/usage",
            "/admin/audit?limit=5",
            "/admin/cordon",
        ] {
            let resp = send_http(addr, &format!("GET {} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n", path)).await;
            assert!(
                resp.starts_with("HTTP/1.1 200"),
                "path={} resp={}",
                path,
                resp
            );
        }
        // diagnostic bundle
        let resp = send_http(addr, "GET /diagnostic/bundle HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        srv.abort();
    }

    /// Test that unauthenticated access is allowed ONLY when:
    /// 1. No admin_token is configured (admin_token is None or empty)
    /// 2. The server is bound to loopback (loopback=true)
    ///
    /// This is a deliberate development convenience: it allows local admin access
    /// without a token when binding to 127.0.0.1. It MUST NOT be reachable via
    /// a proxied/forwarded request because the loopback check is based on the
    /// server's bind address, not the client's source IP.
    #[tokio::test]
    async fn admin_loopback_no_token_allowed() {
        let registry = Registry::default();
        let state = Arc::new(AdminState {
            admin_token: None,
            registry: registry.clone(),
            metrics_handle: None,
            loopback: true,
            rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: Arc::new(AuditLog::default()),
            edge_state: None,
            edge_addr: None,
            listen_addr: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let resp = send_http(
            addr,
            "GET /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        srv.abort();
    }

    /// Verify that non-loopback binding rejects unauthenticated requests even
    /// when no admin_token is configured. This ensures the loopback allowance
    /// cannot be bypassed by binding to 0.0.0.0 or a non-loopback interface.
    #[tokio::test]
    async fn admin_non_loopback_requires_token() {
        let registry = Registry::default();
        let state = Arc::new(AdminState {
            admin_token: None,
            registry: registry.clone(),
            metrics_handle: None,
            loopback: false, // Non-loopback bind
            rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: Arc::new(AuditLog::default()),
            edge_state: None,
            edge_addr: None,
            listen_addr: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let resp = send_http(
            addr,
            "GET /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 401") || resp.starts_with("HTTP/1.1 403"),
            "resp={resp}"
        );
        srv.abort();
    }

    struct MockUnifiedRegistry {
        tunnels: std::sync::Mutex<HashSet<String>>,
        drained: std::sync::Mutex<HashSet<String>>,
    }

    impl UnifiedEdgeRegistry for MockUnifiedRegistry {
        fn lookup_connection(&self, _tunnel_id: [u8; 16]) -> Option<(String, String, String)> {
            Some(("acct-u".into(), "tenant-u".into(), "10.0.0.5:443".into()))
        }
        fn len(&self) -> usize {
            self.tunnels.lock().unwrap().len()
        }
        fn contains_tunnel(&self, tunnel_id_hex: &str) -> bool {
            self.tunnels
                .lock()
                .unwrap()
                .contains(&tunnel_id_hex.to_ascii_lowercase())
        }
        fn drain_tunnel(&self, tunnel_id: &str) -> bool {
            self.drained
                .lock()
                .unwrap()
                .insert(tunnel_id.to_ascii_lowercase())
        }
        fn undrain_tunnel(&self, tunnel_id: &str) -> bool {
            self.drained
                .lock()
                .unwrap()
                .remove(&tunnel_id.to_ascii_lowercase())
        }
        fn assigned_port_for_tunnel(&self, _tunnel_id: [u8; 16]) -> Option<u16> {
            Some(22007)
        }
    }

    fn make_test_state_with_port(registry: &Registry, edge_addr: Option<&str>) -> Arc<AdminState> {
        let tid_p = [0x55; 16];
        let tid_p_hex = hex_encode(&tid_p);
        let mut reg_p = registry.clone();
        let mock_p = Arc::new(MockUnifiedRegistry {
            tunnels: std::sync::Mutex::new([tid_p_hex.clone()].into_iter().collect()),
            drained: std::sync::Mutex::new(HashSet::new()),
        });
        reg_p.edge_registry = Some(mock_p);
        reg_p.register(
            tid_p,
            ConnectionInfo {
                conn_uuid: "c-port".into(),
                tunnel_id: tid_p_hex,
                account_tag: "dev".into(),
                tenant_id: "dev".into(),
                tenant: "dev".into(),
                account_id: "dev".into(),
                account: "dev".into(),
                remote: "127.0.0.1:9000".into(),
            },
        );
        Arc::new(AdminState {
            admin_token: Some("secret-tok".into()),
            registry: reg_p,
            metrics_handle: None,
            loopback: true,
            rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: Arc::new(AuditLog::default()),
            edge_state: None,
            edge_addr: edge_addr.map(str::to_string),
            listen_addr: None,
        })
    }

    #[test]
    fn registry_lifecycle_tenants_local_configs_and_unified_fallback() {
        let tid = [0x12; 16];
        let tid_hex = hex_encode(&tid);
        let mut reg = Registry::new();

        assert_eq!(
            edge_host_from_addr("quic://edge.example.com:7844"),
            "edge.example.com"
        );
        let conn = ConnectionInfo {
            conn_uuid: "c1".into(),
            tunnel_id: tid_hex.clone(),
            account_tag: "acct-tag".into(),
            tenant_id: String::new(),
            tenant: "t-fallback".into(),
            account_id: String::new(),
            account: String::new(),
            remote: "127.0.0.1:5000".into(),
        };
        reg.register_connection(tid, conn.clone());
        reg.add_connection(tid, conn.clone());
        reg.add(tid, conn.clone());
        reg.insert(tid, conn.clone());
        assert_eq!(reg.connection_count(), 4);
        assert_eq!(reg.tenants(), vec!["t-fallback"]);
        assert_eq!(reg.list_tenants().len(), 1);
        assert_eq!(reg.usage_by_tenant().len(), 1);
        assert_eq!(reg.tenant_connection_count("t-fallback"), 4);

        reg.unregister_connection(tid, "c1");
        assert_eq!(reg.connection_count(), 0);
        reg.unregister_tunnel(tid);

        let lcfg = opentun_proto::SendLocalConfiguration {
            config_hash: 1,
            routes: b"{}".to_vec(),
        };
        reg.store_local_configuration(tid, lcfg);
        assert!(reg.local_configuration(tid).is_some());
        assert_eq!(reg.local_configurations().len(), 1);
        reg.remove_local_configuration(tid);
        assert!(reg.local_configuration(tid).is_none());

        let mut set = HashSet::new();
        set.insert(tid_hex.clone());
        let mock = Arc::new(MockUnifiedRegistry {
            tunnels: std::sync::Mutex::new(set),
            drained: std::sync::Mutex::new(HashSet::new()),
        });
        assert_eq!(mock.assigned_port_for_tunnel(tid), Some(22007));
        reg.edge_registry = Some(mock);
        reg.register(tid, conn);
        assert_eq!(reg.snapshot()[0].assigned_port, Some(22007));
        reg.unregister_connection(tid, "c1");
        assert_eq!(reg.connection_count(), 1);
        assert!(reg.drain_tunnel(&tid_hex));
        assert!(reg.is_tunnel_draining(&tid_hex));
        assert_eq!(reg.draining_tunnels(), vec![tid_hex.clone()]);
        assert!(reg.undrain_tunnel(&tid_hex));
        assert!(!reg.is_tunnel_draining(&tid_hex));
        assert!(!reg.drain_tunnel("00000000000000000000000000000000"));
    }

    #[tokio::test]
    async fn admin_hostname_mappings_ready_503_local_cfg_and_bundle_aliases() {
        let registry = Registry::new();
        let tid = [0xcd; 16];
        let tid_hex = hex_encode(&tid);
        registry.store_local_configuration(
            tid,
            opentun_proto::SendLocalConfiguration {
                config_hash: 2,
                routes: b"{\"ok\":true}".to_vec(),
            },
        );
        let edge_state = Arc::new(ControlState::default());
        let state = Arc::new(AdminState {
            admin_token: Some("secret-tok".into()),
            registry: registry.clone(),
            metrics_handle: None,
            loopback: true,
            rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: Arc::new(AuditLog::default()),
            edge_state: Some(edge_state.clone()),
            edge_addr: None,
            listen_addr: None,
        });

        assert!(diagnostic_bundle_build(&state).get("status").is_some());
        assert!(generate_diagnostic_bundle(&state).get("status").is_some());
        assert!(make_diagnostic_bundle(&state).get("status").is_some());
        assert!(create_diagnostic_bundle(&state).get("status").is_some());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let resp = send_http(
            addr,
            "GET /admin/local-configuration?token=secret-tok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(resp.contains(&tid_hex), "resp={resp}");

        let resp = send_http(
            addr,
            "POST /admin/tunnels/00000000000000000000000000000000/drain HTTP/1.1\r\nHost: localhost\r\nx-admin-token: secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404"), "resp={resp}");

        let body = format!(
            r#"{{"replace":true,"mappings":[{{"host":"  A.Local  ","tunnel_id":"{tid_hex}"}},{{"host":"bad host!","tunnel_id":"{tid_hex}"}}],"hosts":{{"B.LOCAL":"{tid_hex}"}}}}"#
        );
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert_eq!(
            edge_state.hostname_to_tunnel.get("a.local").map(|v| *v),
            Some(tid)
        );
        assert_eq!(
            edge_state.hostname_to_tunnel.get("b.local").map(|v| *v),
            Some(tid)
        );
        assert!(edge_state.hostname_to_tunnel.get("bad host!").is_none());

        let rm_body = r#"{"remove":["  A.LOCAL  "]}"#;
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                rm_body.len(),
                rm_body
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(edge_state.hostname_to_tunnel.get("a.local").is_none());

        // Missing or malformed tunnel_id must not delete an existing mapping, and bare "*" is ignored.
        let bad_upsert = serde_json::json!({
            "mappings": [
                { "host": "b.local" },
                { "host": "b.local", "tunnel_id": "not-hex" },
                { "host": "*", "tunnel_id": tid_hex }
            ]
        })
        .to_string();
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                bad_upsert.len(),
                bad_upsert
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(resp.contains("\"applied\":0"), "resp={resp}");
        assert_eq!(
            edge_state.hostname_to_tunnel.get("b.local").map(|v| *v),
            Some(tid)
        );
        assert!(edge_state.hostname_to_tunnel.get("*").is_none());

        registry.set_cordoned(true);
        let resp = send_http(
            addr,
            "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 503"), "resp={resp}");

        srv.abort();
    }

    #[tokio::test]
    async fn serve_admin_with_shutdown_starts_and_exits_cleanly() {
        let token = tokio_util::sync::CancellationToken::new();
        let cfg = AdminConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            admin_token: Some("tok".into()),
            edge_addr: None,
            admin_public_addr: None,
        };
        let t2 = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            t2.cancel();
        });
        let res = serve_admin_with_shutdown(cfg, Registry::new(), token).await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn create_tunnel_handler_handles_empty_body_and_persists_to_registry() {
        let registry = Registry::default();
        let edge_state = Arc::new(ControlState::default());
        let state = Arc::new(AdminState {
            admin_token: Some("secret-tok".into()),
            registry: registry.clone(),
            metrics_handle: None,
            loopback: true,
            rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: Arc::new(AuditLog::default()),
            edge_state: Some(edge_state.clone()),
            edge_addr: Some("edge.example.com:4433".into()),
            listen_addr: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // Empty body should fall back to defaults and register in Registry
        let resp = send_http(
            addr,
            "POST /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(resp.contains("ot_orig_"), "resp={resp}");
        assert!(resp.contains("--edge edge.example.com:4433"), "resp={resp}");
        assert!(resp.contains("--tunnel-id "), "resp={resp}");
        let provisioned = registry.provisioned_tunnels();
        assert_eq!(provisioned.len(), 1);
        assert_eq!(provisioned[0].name, "origin-tunnel");
        assert_eq!(provisioned[0].tenant, "dev");
        assert!(!provisioned[0].token_sha256.is_empty());
        assert_eq!(edge_state.connection_tenants.len(), 1);
        assert!(resp.contains(&format!("--tunnel-id {}", provisioned[0].tunnel_id)));
        let tid_bytes: [u8; 16] = (0..16)
            .map(|i| u8::from_str_radix(&provisioned[0].tunnel_id[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let token_start = resp.find("ot_orig_").unwrap();
        let token_end = resp[token_start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map(|rel| token_start + rel)
            .unwrap_or(resp.len());
        let raw_token = &resp[token_start..token_end];
        assert!(registry.has_provisioned_tunnel(tid_bytes));
        assert!(!registry.has_provisioned_tunnel([0xabu8; 16]));
        assert!(!registry.verify_provisioned_token([0xabu8; 16], "dev", raw_token.as_bytes()));
        assert!(registry.verify_provisioned_token(tid_bytes, "dev", raw_token.as_bytes()));
        assert!(!registry.verify_provisioned_token(tid_bytes, "", raw_token.as_bytes()));
        assert!(!registry.verify_provisioned_token(
            tid_bytes,
            "other-tenant",
            raw_token.as_bytes()
        ));
        assert!(!registry.verify_provisioned_token(tid_bytes, "dev", b"wrong-secret"));
        registry.replace_provisioned_tunnels(vec![
            ProvisionedTunnel {
                tunnel_id: format!("  {}  ", provisioned[0].tunnel_id.to_ascii_uppercase()),
                name: "replaced".into(),
                tenant: "dev".into(),
                token_sha256: provisioned[0].token_sha256.clone(),
                created_at_epoch_secs: 10,
            },
            ProvisionedTunnel {
                tunnel_id: "ffffffffffffffffffffffffffffffff".into(),
                name: "bad-hex".into(),
                tenant: "dev".into(),
                token_sha256: "not-valid-hex".into(),
                created_at_epoch_secs: 11,
            },
        ]);
        assert!(registry.verify_provisioned_token(tid_bytes, "dev", raw_token.as_bytes()));
        assert!(!registry.verify_provisioned_token([0xffu8; 16], "dev", b"anything"));
        assert!(crate::ui::render_tunnels_rows(&state).contains(&provisioned[0].tunnel_id));

        // Draining a provisioned-but-pending tunnel via UI action succeeds and records audit
        let drain_resp = send_http(
            addr,
            &format!(
                "POST /ui/actions/tunnels/{}/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                provisioned[0].tunnel_id
            ),
        )
        .await;
        assert!(
            drain_resp.starts_with("HTTP/1.1 200"),
            "drain_resp={drain_resp}"
        );
        assert!(registry.is_tunnel_draining(&provisioned[0].tunnel_id));
        assert!(state
            .audit_log
            .list(Some(10))
            .iter()
            .any(|e| e.action == "tunnel.drain" && e.target == provisioned[0].tunnel_id));
        assert!(crate::ui::render_tunnels_rows(&state).contains("Draining"));

        // Invalid non-empty JSON returns 400
        let bad = "{not-json";
        let resp = send_http(
            addr,
            &format!(
                "POST /admin/tunnels HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                bad.len(),
                bad
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400"), "resp={resp}");

        srv.abort();
    }

    #[tokio::test]
    async fn admin_ui_routes_and_actions_cover_auth_partials_and_mutations() {
        let registry = Registry::default();
        let edge_state = Arc::new(ControlState::default());
        let state = Arc::new(AdminState {
            admin_token: Some("secret-tok".into()),
            registry: registry.clone(),
            metrics_handle: None,
            loopback: true,
            rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
                1000,
                std::time::Duration::from_secs(60),
            )),
            audit_log: Arc::new(AuditLog::default()),
            edge_state: Some(edge_state.clone()),
            edge_addr: Some("  ".into()),
            listen_addr: Some("10.0.0.10:20242".into()),
        });
        assert_eq!(state.resolved_edge_addr(), "127.0.0.1:7844");
        assert_eq!(
            advertised_bind_addr("0.0.0.0:20242".parse().unwrap()),
            "127.0.0.1:20242"
        );
        assert_eq!(
            advertised_bind_addr("[::]:8443".parse().unwrap()),
            "[::1]:8443"
        );
        assert_eq!(
            advertised_bind_addr("10.0.1.5:20242".parse().unwrap()),
            "10.0.1.5:20242"
        );
        assert_eq!(
            resolve_advertised_admin_addr(
                Some("control.acme.internal:8443"),
                "0.0.0.0:20242".parse().unwrap(),
            ),
            "control.acme.internal:8443"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_admin_router(state.clone());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // UI shell routes render configured listen_addr and ignore spoofed Host headers
        for path in ["/", "/ui"] {
            let resp = send_http(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 200"), "{path}: {resp}");
            assert!(resp.contains("Opentun Control"));
            assert!(resp.contains("10.0.0.10:20242"), "{resp}");
            assert!(!resp.contains("evil.example"), "{resp}");
        }

        // UI partials require auth and succeed with bearer token
        for path in [
            "/ui/partials/overview",
            "/ui/partials/tunnels",
            "/ui/partials/tenants",
            "/ui/partials/audit",
            "/ui/partials/diagnostics",
        ] {
            let unauth = send_http(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(unauth.starts_with("HTTP/1.1 401"), "{path}: {unauth}");

            let auth = send_http(
                addr,
                &format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(auth.starts_with("HTTP/1.1 200"), "{path}: {auth}");
        }

        // UI cordon action (unauth -> 401, cordon -> 200, uncordon -> 200)
        let unauth_cordon = send_http(
            addr,
            "POST /ui/actions/cordon HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\nConnection: close\r\n\r\ncordoned=true",
        )
        .await;
        assert!(unauth_cordon.starts_with("HTTP/1.1 401"), "{unauth_cordon}");

        let cordon_body = "cordoned=true&reason=maintenance";
        let resp = send_http(
            addr,
            &format!(
                "POST /ui/actions/cordon HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cordon_body}",
                cordon_body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(registry.is_cordoned());

        let uncordon_body = "cordoned=false";
        let resp = send_http(
            addr,
            &format!(
                "POST /ui/actions/cordon HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{uncordon_body}",
                uncordon_body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(!registry.is_cordoned());

        // UI create tunnel action (unauth -> 401, auth -> 200)
        let unauth_tun = send_http(
            addr,
            "POST /ui/actions/tunnels HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\nConnection: close\r\n\r\nname=web",
        )
        .await;
        assert!(unauth_tun.starts_with("HTTP/1.1 401"), "{unauth_tun}");

        let tun_body = "name=web&tenant=acme";
        let resp = send_http(
            addr,
            &format!(
                "POST /ui/actions/tunnels HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tun_body}",
                tun_body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("ot_orig_"), "{resp}");
        let tid_hex = registry.provisioned_tunnels()[0].tunnel_id.clone();

        // UI drain action (unauth -> 401, missing -> 404, valid -> 200)
        let unauth_drain = send_http(
            addr,
            &format!(
                "POST /ui/actions/tunnels/{tid_hex}/drain HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(unauth_drain.starts_with("HTTP/1.1 401"), "{unauth_drain}");

        let missing_drain = send_http(
            addr,
            "POST /ui/actions/tunnels/00000000000000000000000000000000/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(missing_drain.starts_with("HTTP/1.1 404"), "{missing_drain}");

        let valid_drain = send_http(
            addr,
            &format!(
                "POST /ui/actions/tunnels/{tid_hex}/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(valid_drain.starts_with("HTTP/1.1 200"), "{valid_drain}");
        assert!(valid_drain.contains("Draining tunnel"), "{valid_drain}");
        assert!(registry.is_tunnel_draining(&tid_hex));
        assert!(state
            .audit_log
            .list(Some(10))
            .iter()
            .any(|e| e.action == "tunnel.drain" && e.target == tid_hex));

        // UI hostname mapping action (unauth -> 401, valid -> 200 + applied=1, invalid hex -> 200 + applied=0)
        let map_body = format!("host=app.acme.internal&tunnel_id={tid_hex}");
        let unauth_map = send_http(
            addr,
            &format!(
                "POST /ui/actions/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{map_body}",
                map_body.len()
            ),
        )
        .await;
        assert!(unauth_map.starts_with("HTTP/1.1 401"), "{unauth_map}");

        let resp = send_http(
            addr,
            &format!(
                "POST /ui/actions/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{map_body}",
                map_body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("1 applied"), "{resp}");
        assert!(edge_state
            .hostname_to_tunnel
            .contains_key("app.acme.internal"));

        let bad_map = "host=bad.acme.internal&tunnel_id=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        let resp = send_http(
            addr,
            &format!(
                "POST /ui/actions/hostname-mappings HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-tok\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_map}",
                bad_map.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("0 applied"), "{resp}");

        srv.abort();
    }
}
