use opentun_core::encoding::hex_encode;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub type EdgeConnectionMap =
    Arc<dashmap::DashMap<[u8; 16], Arc<dyn opentun_core::TunnelTransport + Send + Sync>>>;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

    pub fn restore_provisioned_tunnel(&self, tunnel: ProvisionedTunnel) {
        let mut g = self
            .provisioned_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.insert(tunnel.tunnel_id.to_ascii_lowercase(), tunnel);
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
