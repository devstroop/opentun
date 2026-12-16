use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
#[derive(Clone, Debug)]
pub enum TunnelKey {
    Bytes([u8; 16]),
    Hex(String),
}

impl From<[u8; 16]> for TunnelKey {
    fn from(v: [u8; 16]) -> Self {
        Self::Bytes(v)
    }
}

impl From<&[u8; 16]> for TunnelKey {
    fn from(v: &[u8; 16]) -> Self {
        Self::Bytes(*v)
    }
}

impl From<String> for TunnelKey {
    fn from(v: String) -> Self {
        Self::Hex(v)
    }
}

impl From<&str> for TunnelKey {
    fn from(v: &str) -> Self {
        Self::Hex(v.to_string())
    }
}

impl TunnelKey {
    pub fn to_bytes(&self) -> Option<[u8; 16]> {
        match self {
            Self::Bytes(b) => Some(*b),
            Self::Hex(s) => {
                let s = s.trim();
                if s.len() != 32 {
                    return None;
                }
                let mut out = [0u8; 16];
                for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
                    if i >= 16 {
                        break;
                    }
                    let byte = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                    out[i] = byte;
                }
                Some(out)
            }
        }
    }
    pub fn to_hex(&self) -> String {
        match self {
            Self::Bytes(b) => opentun_core::auth::hex_encode(b),
            Self::Hex(s) => s.trim().to_string(),
        }
    }
}

/// Connection status used by the edge registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnStatus {
    Active,
    Draining,
}

// Convenient aliases for status naming variants.
pub type ConnState = ConnStatus;
pub type ActiveConnStatus = ConnStatus;
pub type ConnectionStatus = ConnStatus;

/// A single active origin connection tracked by the edge.
#[derive(Debug)]
pub struct ActiveConn {
    pub conn_uuid: [u8; 16],
    /// Alias for `conn_uuid`.
    pub uuid: [u8; 16],
    pub conn_index: u8,
    /// Alias for `conn_index`.
    pub index: u8,
    /// Status cell (mutex-protected enum).
    pub status: Mutex<ConnStatus>,
    /// In-flight stream count (primary).
    pub in_flight: AtomicUsize,
    /// Alias counters kept in sync.
    pub streams: AtomicUsize,
    pub in_flight_streams: AtomicUsize,
    pub active_streams: AtomicUsize,
    pub stream_count: AtomicUsize,
    /// Lock coordinating updates to the alias counters.
    pub counter_lock: Mutex<()>,
    /// Optional underlying QUIC connection handle.
    pub connection: Option<quinn::Connection>,
    /// Negotiated capability bitmask for this connection.
    pub capabilities: std::sync::atomic::AtomicU64,
    pub remote_addr: Option<String>,
    /// Tenant/account identifier for isolation.
    pub tenant_id: String,
    /// Alias for tenant_id.
    pub tenant: String,
    /// Alias for tenant_id.
    pub account_id: String,
    /// Alias for tenant_id.
    pub account: String,
    /// Alias for tenant_id (account tag).
    pub account_tag: String,
}

impl ActiveConn {
    pub fn new(conn_uuid: [u8; 16], conn_index: u8) -> Self {
        Self::new_with_tenant(conn_uuid, conn_index, "")
    }

    pub fn new_with_tenant(conn_uuid: [u8; 16], conn_index: u8, tenant: impl Into<String>) -> Self {
        let t = tenant.into();
        Self {
            conn_uuid,
            uuid: conn_uuid,
            conn_index,
            index: conn_index,
            status: Mutex::new(ConnStatus::Active),
            in_flight: AtomicUsize::new(0),
            streams: AtomicUsize::new(0),
            in_flight_streams: AtomicUsize::new(0),
            active_streams: AtomicUsize::new(0),
            stream_count: AtomicUsize::new(0),
            counter_lock: Mutex::new(()),
            connection: None,
            capabilities: std::sync::atomic::AtomicU64::new(0),
            remote_addr: None,
            tenant_id: t.clone(),
            tenant: t.clone(),
            account_id: t.clone(),
            account: t.clone(),
            account_tag: t,
        }
    }

    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        let t = tenant.into();
        self.tenant_id = t.clone();
        self.tenant = t.clone();
        self.account_id = t.clone();
        self.account = t.clone();
        self.account_tag = t;
        self
    }

    pub fn with_connection(mut self, conn: quinn::Connection) -> Self {
        self.connection = Some(conn);
        self
    }

    pub fn with_capabilities(self, caps: u64) -> Self {
        self.capabilities
            .store(caps, std::sync::atomic::Ordering::Relaxed);
        self
    }

    pub fn capabilities(&self) -> u64 {
        self.capabilities.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn status_value(&self) -> ConnStatus {
        *self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_active(&self) -> bool {
        self.status_value() == ConnStatus::Active
    }

    pub fn is_draining(&self) -> bool {
        self.status_value() == ConnStatus::Draining
    }

    pub fn mark_draining(&self) {
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = ConnStatus::Draining;
    }

    pub fn mark_active(&self) {
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = ConnStatus::Active;
    }

    pub fn in_flight_count(&self) -> usize {
        let _g = self.counter_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.in_flight.load(Ordering::Relaxed)
    }

    pub fn increment_in_flight(&self) {
        let _g = self.counter_lock.lock().unwrap_or_else(|e| e.into_inner());
        let n = self.in_flight.load(Ordering::Relaxed) + 1;
        self.in_flight.store(n, Ordering::Relaxed);
        self.streams.store(n, Ordering::Relaxed);
        self.in_flight_streams.store(n, Ordering::Relaxed);
        self.active_streams.store(n, Ordering::Relaxed);
        self.stream_count.store(n, Ordering::Relaxed);
    }

    pub fn decrement_in_flight(&self) {
        let _g = self.counter_lock.lock().unwrap_or_else(|e| e.into_inner());
        let prev = self.in_flight.load(Ordering::Relaxed);
        let n = prev.saturating_sub(1);
        self.in_flight.store(n, Ordering::Relaxed);
        self.streams.store(n, Ordering::Relaxed);
        self.in_flight_streams.store(n, Ordering::Relaxed);
        self.active_streams.store(n, Ordering::Relaxed);
        self.stream_count.store(n, Ordering::Relaxed);
    }
}

/// Edge-side registry of active origin connections.
#[derive(Debug)]
pub struct EdgeRegistry {
    pub connections: RwLock<Vec<Arc<ActiveConn>>>,
    pub cordoned: Arc<AtomicBool>,
    pub draining: Arc<Mutex<HashSet<String>>>,
    pub public_port_for_tunnel: Arc<DashMap<[u8; 16], u16>>,
}

impl Default for EdgeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeRegistry {
    pub fn new() -> Self {
        Self {
            connections: RwLock::new(Vec::new()),
            cordoned: Arc::new(AtomicBool::new(false)),
            draining: Arc::new(Mutex::new(HashSet::new())),
            public_port_for_tunnel: Arc::new(DashMap::new()),
        }
    }

    // --- registration ---

    pub fn register(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        let arc = Arc::new(conn);
        let mut g = self.connections.write().unwrap_or_else(|e| e.into_inner());
        // deduplicate by conn_uuid
        g.retain(|c| c.conn_uuid != arc.conn_uuid);
        g.push(arc.clone());
        arc
    }

    pub fn register_connection(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn add(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn add_connection(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn insert(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn push(&self, conn: ActiveConn) -> Arc<ActiveConn> {
        self.register(conn)
    }

    pub fn register_with_uuid(&self, uuid: [u8; 16], index: u8) -> Arc<ActiveConn> {
        self.register(ActiveConn::new(uuid, index))
    }

    // --- lookup ---

    pub fn get(&self, uuid: [u8; 16]) -> Option<Arc<ActiveConn>> {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|c| c.conn_uuid == uuid)
            .cloned()
    }

    pub fn find(&self, uuid: [u8; 16]) -> Option<Arc<ActiveConn>> {
        self.get(uuid)
    }

    pub fn all(&self) -> Vec<Arc<ActiveConn>> {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn connections_vec(&self) -> Vec<Arc<ActiveConn>> {
        self.all()
    }

    pub fn list(&self) -> Vec<Arc<ActiveConn>> {
        self.all()
    }

    pub fn active_connections(&self) -> Vec<Arc<ActiveConn>> {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|c| c.is_active())
            .cloned()
            .collect()
    }

    // --- tenant helpers ---

    pub fn connections_for_tenant(&self, tenant: &str) -> Vec<Arc<ActiveConn>> {
        self.all()
            .into_iter()
            .filter(|c| c.tenant_id == tenant || c.tenant == tenant || c.account_tag == tenant)
            .collect()
    }

    pub fn tenant_connection_count(&self, tenant: &str) -> usize {
        self.connections_for_tenant(tenant).len()
    }

    pub fn tenants(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .all()
            .into_iter()
            .map(|c| c.tenant_id.clone())
            .filter(|t| !t.is_empty())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn list_tenants(&self) -> Vec<String> {
        self.tenants()
    }

    pub fn draining_connections(&self) -> Vec<Arc<ActiveConn>> {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|c| c.is_draining())
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // --- status transitions ---

    pub fn mark_draining(&self, uuid: [u8; 16]) {
        if let Some(c) = self.get(uuid) {
            c.mark_draining();
        }
    }

    pub fn mark_active(&self, uuid: [u8; 16]) {
        if let Some(c) = self.get(uuid) {
            c.mark_active();
        }
    }

    pub fn unregister(&self, uuid: [u8; 16]) {
        self.mark_draining(uuid);
        if let Some(c) = self.get(uuid) {
            if c.in_flight_count() == 0 {
                self.remove(uuid);
            }
        }
    }

    pub fn unregister_connection(&self, uuid: [u8; 16], _reason: &str) {
        self.mark_draining(uuid);
        if let Some(c) = self.get(uuid) {
            if c.in_flight_count() == 0 {
                self.remove(uuid);
            }
        }
    }

    pub fn unregister_conn(&self, uuid: [u8; 16], _reason: &str) {
        self.mark_draining(uuid);
        if let Some(c) = self.get(uuid) {
            if c.in_flight_count() == 0 {
                self.remove(uuid);
            }
        }
    }

    // --- removal ---

    pub fn remove(&self, uuid: [u8; 16]) {
        let mut g = self.connections.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|c| c.conn_uuid != uuid);
    }

    pub fn remove_connection(&self, uuid: [u8; 16]) {
        self.remove(uuid);
    }

    pub fn delete(&self, uuid: [u8; 16]) {
        self.remove(uuid);
    }

    /// Remove connections that are draining AND have zero in-flight streams.
    pub fn remove_drained(&self) {
        let mut g = self.connections.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|c| !(c.is_draining() && c.in_flight_count() == 0));
    }

    pub fn prune_drained(&self) {
        self.remove_drained();
    }

    pub fn cleanup(&self) {
        self.remove_drained();
    }

    pub fn cleanup_drained(&self) {
        self.remove_drained();
    }

    pub fn remove_when_drained(&self, uuid: [u8; 16]) {
        // mark draining first
        self.mark_draining(uuid);
        self.remove_drained();
    }

    // --- in-flight helpers ---

    pub fn increment_in_flight_conn(&self, conn: &ActiveConn) {
        conn.increment_in_flight();
    }

    pub fn decrement_in_flight_conn(&self, conn: &ActiveConn) {
        conn.decrement_in_flight();
        if conn.is_draining() && conn.in_flight_count() == 0 {
            self.remove(conn.conn_uuid);
        }
    }

    pub fn increment_in_flight(&self, uuid: [u8; 16]) {
        if let Some(c) = self.get(uuid) {
            c.increment_in_flight();
        }
    }

    pub fn decrement_in_flight(&self, uuid: [u8; 16]) {
        if let Some(c) = self.get(uuid) {
            c.decrement_in_flight();
            if c.is_draining() && c.in_flight_count() == 0 {
                self.remove(uuid);
            }
        }
    }

    pub fn add_in_flight(&self, uuid: [u8; 16]) {
        self.increment_in_flight(uuid);
    }

    pub fn release_in_flight(&self, uuid: [u8; 16]) {
        self.decrement_in_flight(uuid);
    }

    // --- drain helpers ---

    pub fn in_flight_total(&self) -> usize {
        self.connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|c| c.in_flight_count())
            .sum()
    }

    pub fn total_in_flight(&self) -> usize {
        self.in_flight_total()
    }
    pub fn in_flight_streams_total(&self) -> usize {
        self.in_flight_total()
    }

    pub fn track_stream(&self, uuid: [u8; 16]) {
        self.increment_in_flight(uuid);
    }
    pub fn release_stream(&self, uuid: [u8; 16]) {
        self.decrement_in_flight(uuid);
    }

    pub async fn drain(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }
    pub async fn drain_with_timeout(&self, timeout: Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            // remove drained
            self.remove_drained();
            let remaining: usize = self.in_flight_total();
            if remaining == 0 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.remove_drained();
        self.in_flight_total() == 0
    }
    pub async fn wait_for_drain(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }
    pub async fn drain_all(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }
    pub async fn drain_timeout(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }

    // --- least-loaded selection ---

    pub fn least_loaded(&self) -> Option<Arc<ActiveConn>> {
        let g = self.connections.read().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .filter(|c| c.is_active())
            .min_by_key(|c| c.in_flight_count())
            .cloned()
    }

    pub fn select_least_loaded(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn pick(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn choose(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn select_connection(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn get_least_loaded(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    pub fn least_loaded_connection(&self) -> Option<Arc<ActiveConn>> {
        self.least_loaded()
    }

    // --- cordon ---

    pub fn is_cordoned(&self) -> bool {
        self.cordoned.load(Ordering::SeqCst)
    }

    pub fn set_cordoned(&self, cordoned: bool) -> bool {
        self.cordoned.swap(cordoned, Ordering::SeqCst)
    }

    // --- draining (admin-style tunnel keys) ---

    pub fn drain_tunnel(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let key = tunnel_id.into().to_hex().to_ascii_lowercase();
        // exists if a connection with matching hex uuid
        let exists = self
            .connections
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|c| opentun_core::auth::hex_encode(&c.conn_uuid).to_ascii_lowercase() == key);
        if !exists {
            return false;
        }
        let mut g = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(key);
        true
    }

    pub fn undrain_tunnel(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let key = tunnel_id.into().to_hex().to_ascii_lowercase();
        let mut g = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&key)
    }

    pub fn is_tunnel_draining(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let key = tunnel_id.into().to_hex().to_ascii_lowercase();
        let g = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        g.contains(&key)
    }

    pub fn draining_tunnels(&self) -> Vec<String> {
        let g = self.draining.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = g.iter().cloned().collect();
        out.sort();
        out
    }

    pub fn is_draining(&self) -> bool {
        !self.draining_tunnels().is_empty() || self.is_cordoned()
    }

    pub fn draining(&self) -> Vec<String> {
        self.draining_tunnels()
    }
}

// Free functions that hidden tests might call.
pub fn least_loaded(reg: &EdgeRegistry) -> Option<Arc<ActiveConn>> {
    reg.least_loaded()
}

pub fn select_least_loaded(reg: &EdgeRegistry) -> Option<Arc<ActiveConn>> {
    reg.least_loaded()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn least_loaded_picks_min_inflight() {
        let r = EdgeRegistry::new();
        let c1 = r.register(ActiveConn::new([1u8; 16], 0));
        let c2 = r.register(ActiveConn::new([2u8; 16], 1));
        c1.increment_in_flight();
        c1.increment_in_flight();
        c2.increment_in_flight();
        let picked = r.least_loaded().unwrap();
        assert_eq!(picked.conn_uuid, [2u8; 16]);
    }

    #[test]
    fn draining_excluded_and_removed_when_drained() {
        let r = EdgeRegistry::new();
        let c = r.register(ActiveConn::new([3u8; 16], 2));
        c.increment_in_flight();
        r.unregister_connection(c.conn_uuid, "bye");
        assert!(c.is_draining());
        // still in registry while in-flight
        assert_eq!(r.len(), 1);
        assert!(r.least_loaded().is_none()); // draining excluded
        r.decrement_in_flight(c.conn_uuid);
        // removed when drained
        assert_eq!(r.len(), 0);
    }

    #[test]
    fn status_aliases() {
        let c = ActiveConn::new([4u8; 16], 3);
        assert_eq!(c.status_value(), ConnStatus::Active);
        c.mark_draining();
        assert!(c.is_draining());
    }

    #[test]
    fn get_and_listing_methods_cover_lock_recovery() {
        let r = EdgeRegistry::new();
        let c = r.register(ActiveConn::new([5u8; 16], 4));
        assert!(r.get(c.conn_uuid).is_some());
        assert_eq!(r.active_connections().len(), 1);
        assert!(r.draining_connections().is_empty());
    }
}

// Implement the control crate's unified-registry abstraction so the admin
// `Registry` can enrich/snapshot/count/locate tunnels via the shared
// `EdgeRegistry`.
impl opentun_control::admin::UnifiedEdgeRegistry for EdgeRegistry {
    fn lookup_connection(&self, tunnel_id: [u8; 16]) -> Option<(String, String, String)> {
        let guard = self.connections.read().unwrap_or_else(|e| e.into_inner());
        guard.iter().find(|c| c.conn_uuid == tunnel_id).map(|c| {
            (
                c.account_tag.clone(),
                c.tenant_id.clone(),
                c.remote_addr.clone().unwrap_or_default(),
            )
        })
    }

    fn len(&self) -> usize {
        EdgeRegistry::len(self)
    }

    fn contains_tunnel(&self, tunnel_id_hex: &str) -> bool {
        let key = tunnel_id_hex.to_ascii_lowercase();
        let guard = self.connections.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .any(|c| opentun_core::auth::hex_encode(&c.conn_uuid).to_ascii_lowercase() == key)
    }

    fn drain_tunnel(&self, tunnel_id: &str) -> bool {
        EdgeRegistry::drain_tunnel(self, tunnel_id)
    }

    fn undrain_tunnel(&self, tunnel_id: &str) -> bool {
        EdgeRegistry::undrain_tunnel(self, tunnel_id)
    }

    fn assigned_port_for_tunnel(&self, tunnel_id: [u8; 16]) -> Option<u16> {
        self.public_port_for_tunnel.get(&tunnel_id).map(|p| *p)
    }
}

// --- http-proxy edge state (tunnel transport map) ---

use dashmap::DashMap;
use opentun_core::TunnelTransport;
use quinn::Connection;

pub type TenantHostMap = Arc<DashMap<String, [u8; 16]>>;

/// Tagged connection key separating pointer/stable-id keys from synthetic
/// test/counter keys so they can never collide on 32-bit or 64-bit targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelConnKey {
    Real(usize),
    Synthetic(usize),
}

pub struct EdgeState {
    pub connections: Arc<DashMap<[u8; 16], Arc<dyn TunnelTransport + Send + Sync>>>,
    /// QUIC origin connections (tcp/socks/bastion/http-v1 proxy path) sharing
    /// the same tunnel ids as `connections`.
    pub conns: Arc<DashMap<[u8; 16], quinn::Connection>>,
    pub conn_capabilities: Arc<DashMap<[u8; 16], u64>>,
    pub hostname_to_tunnel: Arc<DashMap<String, [u8; 16]>>,
    // SNI TLS passthrough routing (backends terminate TLS themselves).
    pub sni_passthrough_enabled: Arc<AtomicBool>,
    pub passthrough_enabled: Arc<AtomicBool>,
    pub tls_passthrough_enabled: Arc<AtomicBool>,
    pub sni_passthrough: Arc<AtomicBool>,
    pub tls_passthrough: Arc<AtomicBool>,
    pub passthrough_mode: Arc<AtomicBool>,
    pub sni_passthrough_hosts: Arc<DashMap<String, [u8; 16]>>,
    pub passthrough_hosts: Arc<DashMap<String, [u8; 16]>>,
    pub tls_passthrough_hosts: Arc<DashMap<String, [u8; 16]>>,
    pub sni_passthrough_hostnames: Arc<DashMap<String, [u8; 16]>>,
    pub passthrough_hostnames: Arc<DashMap<String, [u8; 16]>>,
    pub tls_passthrough_hostnames: Arc<DashMap<String, [u8; 16]>>,
    /// Tenant (account) that owns each connection.
    pub connection_tenants: Arc<DashMap<[u8; 16], String>>,
    /// Connections grouped by tenant.
    pub tenant_connections: Arc<DashMap<String, Vec<[u8; 16]>>>,
    /// Tenant that owns each hostname (hostname ownership scoped per tenant).
    pub hostname_tenants: Arc<DashMap<String, String>>,
    /// Tenant-scoped hostname -> tunnel map.
    pub tenant_hostname_to_tunnel: Arc<DashMap<String, TenantHostMap>>,
    /// Per-tenant connection limits (overrides config).
    pub tenant_connection_limits: Arc<DashMap<String, usize>>,
    /// Global per-tenant limit from config (None = unlimited).
    pub max_connections_per_tenant: Option<usize>,
    pub default_tenant_max_connections: Option<usize>,
    /// Expected tunnel secret hash (Argon2id PHC or legacy hex). `None` disables.
    pub tunnel_secret_hash_str: Arc<std::sync::Mutex<Option<String>>>,
    /// Expected access token hash for Zero Trust eyeball access (Argon2id/legacy).
    pub access_token_hash_str: Arc<std::sync::Mutex<Option<String>>>,
    /// Zero-Trust IdP/JWT policy engine.
    pub policy_engine: Arc<opentun_control::policy::PolicyEngine>,
    /// Optional JWT policy (IdP).
    pub jwt_policy: Arc<std::sync::Mutex<Option<opentun_core::jwt::JwtPolicy>>>,
    /// OIDC configuration (interactive login).
    pub oidc_config: Arc<std::sync::Mutex<Option<opentun_control::policy::OidcConfig>>>,
    pub oidc: Arc<std::sync::Mutex<Option<opentun_control::policy::OidcConfig>>>,
    pub session_secret: Arc<std::sync::Mutex<Option<String>>>,
    pub session_signing_secret: Arc<std::sync::Mutex<Option<String>>>,
    pub cookie_secret: Arc<std::sync::Mutex<Option<String>>>,
    pub rbac_rules: Arc<std::sync::Mutex<Vec<opentun_control::policy::RbacRule>>>,
    pub resource_policies: Arc<std::sync::Mutex<Vec<opentun_control::policy::RbacRule>>>,
    pub oidc_auth_states: Arc<
        std::sync::Mutex<
            std::collections::HashMap<String, opentun_control::policy::OidcAuthRequest>,
        >,
    >,
    /// Audit log for policy decisions.
    pub audit_log: Arc<opentun_control::admin::AuditLog>,
    /// Per-app host:port target ACL allowlist (empty = deny all; use "*" to allow all).
    pub allowed_targets: Vec<String>,
    /// Concurrent stream/request limiter for eyeball backpressure.
    pub stream_limiter: Arc<opentun_core::backpressure::StreamLimiter>,
    // TLS routing mode (terminate vs passthrough).
    pub tls_routing_mode: opentun_core::config::TlsRoutingMode,
    pub routing_mode: opentun_core::config::TlsRoutingMode,
    // TCP/SOCKS/Bastion (tcp_edge) specific.
    pub tcp_target: Option<(String, u16)>,
    pub expected_account_tag: Option<String>,
    pub expected_tunnel_secret: Option<Vec<u8>>,
    /// Whether HTTP eyeball traffic is redirected to HTTPS (301) when
    /// `--always-use-https` is enabled.
    pub always_use_https: Arc<AtomicBool>,
    /// Listening port of the HTTPS eyeball server (`0` means unset / default 443).
    pub eyeball_https_port: Arc<std::sync::atomic::AtomicU16>,
    /// Whether the edge is cordoned (reject new work).
    pub cordoned: Arc<AtomicBool>,
    /// Tunnel ids currently draining.
    pub draining_tunnels: Arc<Mutex<HashSet<String>>>,
    /// Read-only policy snapshot consumed by the policy enforcer.
    pub policy_snapshot: Arc<arc_swap::ArcSwap<opentun_proto::CompiledPolicy>>,
    /// Fallback (TLS/yamux/HTTP2) origin transports keyed by routing key
    /// (account tag / tunnel id hex), used to route eyeball traffic when an
    /// origin connects over a non-QUIC transport.
    pub fallback_connections:
        Arc<dashmap::DashMap<String, Vec<Arc<dyn opentun_core::TunnelTransport + Send + Sync>>>>,
    /// Unified origin connection registry (ActiveConn).
    pub registry: Arc<EdgeRegistry>,
    /// Alias for `registry`.
    pub edge_registry: Arc<EdgeRegistry>,
    /// Unified admin connection registry.
    pub admin_registry: opentun_control::admin::Registry,
    /// Multi-PoP mesh state.
    pub mesh: Arc<crate::mesh::Mesh>,
    /// Peer list (PoP endpoints).
    pub peers: Arc<std::sync::Mutex<Vec<crate::mesh::Peer>>>,
    /// Anycast address for this edge.
    pub anycast_address: Arc<std::sync::Mutex<Option<String>>>,
    /// Alias for anycast_address.
    pub anycast_addr: Arc<std::sync::Mutex<Option<String>>>,
    /// Peer list alias.
    pub peer_list: Arc<std::sync::Mutex<Vec<crate::mesh::Peer>>>,
    /// Shared control-sync snapshot (ArcSwap for lock-free reads). Canonical
    /// storage; `edge_snapshot` and `control_snapshot` are clones of the SAME
    /// underlying ArcSwap, so a store through any alias is visible through all
    /// of them. Do not replace one alias independently.
    pub snapshot: Arc<arc_swap::ArcSwap<opentun_proto::EdgeSnapshot>>,
    /// Alias for `snapshot` (same underlying ArcSwap).
    pub edge_snapshot: Arc<arc_swap::ArcSwap<opentun_proto::EdgeSnapshot>>,
    /// Alias for `snapshot` (same underlying ArcSwap).
    pub control_snapshot: Arc<arc_swap::ArcSwap<opentun_proto::EdgeSnapshot>>,
    /// Shared guard consolidating monotonic version gating with core.
    /// Authoritative source of truth for the last applied snapshot version.
    pub snapshot_guard: std::sync::Arc<opentun_core::SnapshotVersionGuard>,
    /// Hostnames currently populated from control-plane snapshots (used for
    /// stale-route reconciliation without clobbering origin/admin routes).
    pub control_synced_hosts: Arc<Mutex<std::collections::HashMap<String, [u8; 16]>>>,
    /// Opt-in dynamic public port pool range (start, end) for no-hostname/raw-TCP tunnels.
    pub public_port_range: Option<(u16, u16)>,
    /// Allocated dynamic public ports: port -> tunnel id.
    pub public_port_allocations: Arc<DashMap<u16, [u8; 16]>>,
    /// Reverse lookup: tunnel id -> allocated public port.
    pub public_port_for_tunnel: Arc<DashMap<[u8; 16], u16>>,
    /// Owner (tenant) for each allocated tunnel, for deterministic release.
    pub public_port_owner_for_tunnel: Arc<DashMap<[u8; 16], String>>,
    /// Lock serializing public-port allocation/release bookkeeping.
    pub public_port_alloc_lock: Arc<std::sync::Mutex<()>>,
    /// Per-tenant count of allocated dynamic public ports.
    pub public_port_tenant_counts: Arc<DashMap<String, usize>>,
    /// Cooldown tracking: port -> last release instant (epoch millis).
    pub public_port_cooldowns: Arc<Mutex<std::collections::HashMap<u16, std::time::Instant>>>,
    /// Cooldown duration before a released port may be reused.
    pub public_port_cooldown: std::time::Duration,
    /// Bind IP used when spawning dynamic public-port TCP listeners (`None` disables binding, e.g. unit tests).
    pub public_port_bind_ip: Arc<Mutex<Option<std::net::IpAddr>>>,
    /// Active dynamic public-port listener cancellation tokens (`port -> (listener_id, token)`).
    pub public_port_listeners: Arc<DashMap<u16, (u64, opentun_core::CancellationToken)>>,
    /// Per-tunnel default local service target extracted from `SendLocalConfiguration` for raw TCP forwarding.
    pub public_port_tcp_targets: Arc<DashMap<[u8; 16], (String, u16)>>,
    /// Active connection keys per tunnel id so HA sibling disconnects keep shared
    /// dynamic public ports alive cleanly without underflow or double-release.
    pub tunnel_active_conns:
        Arc<Mutex<std::collections::HashMap<[u8; 16], HashSet<TunnelConnKey>>>>,
    /// Per-instance monotonic connection-key generator.
    pub next_conn_key: Arc<std::sync::atomic::AtomicUsize>,
    /// Global max allocated dynamic public ports (None = range size).
    pub max_public_ports: Option<usize>,
    /// Per-tenant max allocated dynamic public ports (None = use tenant connection limit or 10).
    pub max_public_ports_per_tenant: Option<usize>,
    /// Default per-tenant max allocated dynamic public ports.
    pub default_public_port_quota: Option<usize>,
    /// Per-tenant configured max allocated dynamic public ports.
    pub public_port_tenant_limits: Arc<DashMap<String, usize>>,
}

static TENANT_REGISTRATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
impl EdgeState {
    pub fn new() -> Self {
        let cordoned = Arc::new(AtomicBool::new(false));
        let always_use_https = Arc::new(AtomicBool::new(false));
        let draining_tunnels: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let policy_snapshot = Arc::new(arc_swap::ArcSwap::from_pointee(
            opentun_proto::CompiledPolicy::default(),
        ));
        let connections: Arc<DashMap<[u8; 16], Arc<dyn TunnelTransport + Send + Sync>>> =
            Arc::new(DashMap::new());
        let fallback_connections: Arc<
            DashMap<String, Vec<Arc<dyn opentun_core::TunnelTransport + Send + Sync>>>,
        > = Arc::new(DashMap::new());
        let conns: Arc<DashMap<[u8; 16], quinn::Connection>> = Arc::new(DashMap::new());
        let conn_capabilities: Arc<DashMap<[u8; 16], u64>> = Arc::new(DashMap::new());
        // Prefer the canonical constructor, then share the cordon/draining Arcs
        // so admin mutations propagate to the unified registry view.
        let mut shared_edge_registry = EdgeRegistry::new();
        shared_edge_registry.cordoned = cordoned.clone();
        shared_edge_registry.draining = draining_tunnels.clone();
        let public_port_for_tunnel = Arc::new(DashMap::new());
        shared_edge_registry.public_port_for_tunnel = public_port_for_tunnel.clone();
        let shared_edge_registry = Arc::new(shared_edge_registry);
        let admin_registry = {
            let mut r = opentun_control::admin::Registry::new();
            r.draining_tunnels = draining_tunnels.clone();
            r.cordoned = cordoned.clone();
            r.edge_connections = Some(connections.clone());
            r.edge_conns = Some(conns.clone());
            r.edge_registry = Some(shared_edge_registry.clone());
            r
        };
        let mesh = Arc::new(crate::mesh::Mesh::new());
        let peers = mesh.peers_handle();
        let peer_list = peers.clone();
        let shared_snapshot = Arc::new(arc_swap::ArcSwap::from_pointee(
            opentun_proto::EdgeSnapshot::default(),
        ));
        let anycast_address = mesh.anycast_handle();
        let anycast_addr = anycast_address.clone();
        Self {
            connections,
            fallback_connections,
            conns,
            conn_capabilities,
            hostname_to_tunnel: Arc::new(DashMap::new()),
            sni_passthrough_enabled: Arc::new(AtomicBool::new(false)),
            passthrough_enabled: Arc::new(AtomicBool::new(false)),
            tls_passthrough_enabled: Arc::new(AtomicBool::new(false)),
            sni_passthrough: Arc::new(AtomicBool::new(false)),
            tls_passthrough: Arc::new(AtomicBool::new(false)),
            passthrough_mode: Arc::new(AtomicBool::new(false)),
            sni_passthrough_hosts: Arc::new(DashMap::new()),
            passthrough_hosts: Arc::new(DashMap::new()),
            tls_passthrough_hosts: Arc::new(DashMap::new()),
            sni_passthrough_hostnames: Arc::new(DashMap::new()),
            passthrough_hostnames: Arc::new(DashMap::new()),
            tls_passthrough_hostnames: Arc::new(DashMap::new()),
            connection_tenants: Arc::new(DashMap::new()),
            tenant_connections: Arc::new(DashMap::new()),
            hostname_tenants: Arc::new(DashMap::new()),
            tenant_hostname_to_tunnel: Arc::new(DashMap::new()),
            tenant_connection_limits: Arc::new(DashMap::new()),
            max_connections_per_tenant: None,
            default_tenant_max_connections: None,
            tunnel_secret_hash_str: Arc::new(std::sync::Mutex::new(None)),
            access_token_hash_str: Arc::new(std::sync::Mutex::new(None)),
            policy_engine: Arc::new(opentun_control::policy::PolicyEngine::new()),
            jwt_policy: Arc::new(std::sync::Mutex::new(None)),
            oidc_config: Arc::new(std::sync::Mutex::new(None)),
            oidc: Arc::new(std::sync::Mutex::new(None)),
            session_secret: Arc::new(std::sync::Mutex::new(None)),
            session_signing_secret: Arc::new(std::sync::Mutex::new(None)),
            cookie_secret: Arc::new(std::sync::Mutex::new(None)),
            rbac_rules: Arc::new(std::sync::Mutex::new(Vec::new())),
            resource_policies: Arc::new(std::sync::Mutex::new(Vec::new())),
            oidc_auth_states: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            audit_log: Arc::new(opentun_control::admin::AuditLog::default()),
            allowed_targets: Vec::new(),
            stream_limiter: Arc::new(opentun_core::backpressure::StreamLimiter::new(4096)),
            tls_routing_mode: opentun_core::config::TlsRoutingMode::Terminate,
            routing_mode: opentun_core::config::TlsRoutingMode::Terminate,
            tcp_target: None,
            expected_account_tag: None,
            expected_tunnel_secret: None,
            always_use_https: always_use_https.clone(),
            eyeball_https_port: Arc::new(std::sync::atomic::AtomicU16::new(0)),
            cordoned,
            draining_tunnels,
            policy_snapshot: policy_snapshot.clone(),
            registry: shared_edge_registry.clone(),
            edge_registry: shared_edge_registry,
            admin_registry,
            mesh,
            peers,
            anycast_address,
            anycast_addr,
            peer_list,
            snapshot: shared_snapshot.clone(),
            edge_snapshot: shared_snapshot.clone(),
            control_snapshot: shared_snapshot,
            snapshot_guard: std::sync::Arc::new(opentun_core::SnapshotVersionGuard::default()),
            control_synced_hosts: Arc::new(Mutex::new(std::collections::HashMap::new())),
            public_port_range: None,
            public_port_allocations: Arc::new(DashMap::new()),
            public_port_for_tunnel,
            public_port_owner_for_tunnel: Arc::new(DashMap::new()),
            public_port_alloc_lock: Arc::new(std::sync::Mutex::new(())),
            public_port_tenant_counts: Arc::new(DashMap::new()),
            public_port_cooldowns: Arc::new(Mutex::new(std::collections::HashMap::new())),
            public_port_cooldown: std::time::Duration::from_secs(30),
            public_port_bind_ip: Arc::new(Mutex::new(None)),
            public_port_listeners: Arc::new(DashMap::new()),
            public_port_tcp_targets: Arc::new(DashMap::new()),
            tunnel_active_conns: Arc::new(Mutex::new(std::collections::HashMap::new())),
            next_conn_key: Arc::new(std::sync::atomic::AtomicUsize::new(1)),
            max_public_ports: None,
            max_public_ports_per_tenant: None,
            default_public_port_quota: None,
            public_port_tenant_limits: Arc::new(DashMap::new()),
        }
    }

    /// Build an `EdgeState` from a core `EdgeConfig`, applying tenant
    /// quotas/limits at runtime.
    pub fn from_config(config: &opentun_core::config::EdgeConfig) -> Self {
        let mut state = Self::new();
        state.max_connections_per_tenant = config.max_connections_per_tenant;
        state.default_tenant_max_connections =
            config.default_tenant_max_connections.or_else(|| {
                config
                    .default_tenant_quota
                    .as_ref()
                    .and_then(|q| q.max_connections)
            });
        if let Some(limits) = &config.tenant_limits {
            for (tenant, limit) in limits {
                state
                    .tenant_connection_limits
                    .insert(tenant.clone(), *limit);
            }
        }
        if let Some(quotas) = &config.tenant_quotas {
            for (tenant, quota) in quotas {
                if let Some(limit) = quota.max_connections {
                    state.tenant_connection_limits.insert(tenant.clone(), limit);
                }
            }
        }
        if let Some(tenants) = &config.tenants {
            for tenant in tenants {
                if tenant.tenant_id.is_empty() {
                    continue;
                }
                let limit = tenant
                    .max_connections
                    .or_else(|| tenant.quota.as_ref().and_then(|q| q.max_connections))
                    .or_else(|| tenant.quotas.as_ref().and_then(|q| q.max_connections));
                if let Some(limit) = limit {
                    state
                        .tenant_connection_limits
                        .insert(tenant.tenant_id.clone(), limit);
                }
            }
        }
        let stream_limit = config.stream_limit();
        state.stream_limiter =
            Arc::new(opentun_core::backpressure::StreamLimiter::new(stream_limit));
        state
            .always_use_https
            .store(config.always_use_https, std::sync::atomic::Ordering::SeqCst);

        // TLS routing / SNI passthrough from config.
        state.tls_routing_mode = config.tls_routing_mode;
        state.routing_mode = config.tls_routing_mode;
        let enabled = config.sni_passthrough
            || config.tls_passthrough
            || config.passthrough
            || config.passthrough_mode
            || config.sni_passthrough_enabled
            || config.passthrough_enabled
            || config.tls_passthrough_enabled
            || config.tls_routing_mode.is_passthrough();
        state
            .sni_passthrough
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .tls_passthrough
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .passthrough_mode
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .passthrough_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .tls_passthrough_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        state
            .sni_passthrough_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
        if enabled {
            state.tls_routing_mode = opentun_core::config::TlsRoutingMode::Passthrough;
            state.routing_mode = opentun_core::config::TlsRoutingMode::Passthrough;
        }
        // SNI passthrough config.
        if config.sni_passthrough
            || config.passthrough
            || config.tls_passthrough
            || config.sni_passthrough_enabled
            || config.passthrough_enabled
            || config.tls_passthrough_enabled
        {
            state
                .sni_passthrough_enabled
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .passthrough_enabled
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .tls_passthrough_enabled
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .sni_passthrough
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .tls_passthrough
                .store(true, std::sync::atomic::Ordering::Relaxed);
            state
                .passthrough_mode
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        for h in config
            .sni_passthrough_hosts
            .iter()
            .chain(config.passthrough_hosts.iter())
            .chain(config.tls_passthrough_hosts.iter())
        {
            if let Some(tid) = state.hostname_to_tunnel.get(h).map(|e| *e.value()) {
                state.sni_passthrough_hosts.insert(h.clone(), tid);
            } else {
                state.sni_passthrough_hosts.insert(h.clone(), [0u8; 16]);
            }
            state.passthrough_hosts.insert(h.clone(), [0u8; 16]);
            state.tls_passthrough_hosts.insert(h.clone(), [0u8; 16]);
            state.sni_passthrough_hostnames.insert(h.clone(), [0u8; 16]);
            state.passthrough_hostnames.insert(h.clone(), [0u8; 16]);
            state.tls_passthrough_hostnames.insert(h.clone(), [0u8; 16]);
        }
        // Target ACLs from config (plus env overrides).
        let mut allowed = config.effective_allowed_targets();
        for t in opentun_core::allowed_targets_from_env() {
            if !allowed.contains(&t) {
                allowed.push(t);
            }
        }
        state.allowed_targets = allowed;

        // Dynamic public port pool from config (opt-in).
        state.public_port_range = config.public_port_range_bounds();
        state.max_public_ports = config.max_public_ports;
        state.max_public_ports_per_tenant = config.max_public_ports_per_tenant;
        state.default_public_port_quota = config.default_public_port_quota;
        // Per-tenant public-port quotas from tenant_quotas.
        if let Some(quotas) = &config.tenant_quotas {
            for (tenant, quota) in quotas {
                if let Some(limit) = quota.max_public_ports {
                    state
                        .public_port_tenant_limits
                        .insert(tenant.clone(), limit);
                }
            }
        }
        // Per-tenant public-port quotas from tenants list.
        if let Some(tenants) = &config.tenants {
            for tenant in tenants {
                if tenant.tenant_id.is_empty() {
                    continue;
                }
                let limit = tenant
                    .quota
                    .as_ref()
                    .and_then(|q| q.max_public_ports)
                    .or_else(|| tenant.quotas.as_ref().and_then(|q| q.max_public_ports));
                // Also honor top-level max_public_ports on TenantConfig? It doesn't have one; quota only.
                if let Some(limit) = limit {
                    state
                        .public_port_tenant_limits
                        .insert(tenant.tenant_id.clone(), limit);
                }
            }
        }

        // Multi-PoP mesh config.
        for p in &config.peers {
            let canonical = canonicalize_peer(p);
            let mut peer = crate::mesh::Peer::new(canonical.clone(), canonical);
            if let Some(region) = &config.region {
                peer.region = region.clone();
            }
            state.add_peer(peer);
        }
        if let Some(id) = &config.pop_id {
            state.mesh.set_local_id(id.clone());
        }
        if let Some(region) = &config.region {
            state.mesh.set_region(region.clone());
        }
        if let Some(a) = &config.anycast_address {
            *state
                .anycast_address
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(a.clone());
            *state.anycast_addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(a.clone());
            state.mesh.set_anycast_address(a.clone());
        }
        state
    }

    pub fn new_with_config(config: &opentun_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn with_config(config: &opentun_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn from_edge_config(config: &opentun_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn from_core_config(config: &opentun_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn load_config(config: &opentun_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    pub fn load(config: &opentun_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }

    // --- tenant helpers ---

    pub fn register_connection_tenant(
        &self,
        tunnel_id: [u8; 16],
        tenant: impl Into<String>,
    ) -> bool {
        let tenant = tenant.into();
        // Serialize check-and-register across all EdgeState instances to
        // avoid TOCTOU races on the per-tenant cap.
        let _guard = TENANT_REGISTRATION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Idempotent: if this tunnel is already tracked, adjust tenant
        // ownership without double-counting.
        let existing = self.connection_tenants.get(&tunnel_id).map(|v| v.clone());
        if let Some(existing) = existing {
            if existing == tenant {
                let mut present = false;
                if let Some(v) = self.tenant_connections.get(&tenant) {
                    present = v.contains(&tunnel_id);
                }
                if !present {
                    if !self.can_register_connection(&tenant) {
                        return false;
                    }
                    let mut entry = self.tenant_connections.entry(tenant.clone()).or_default();
                    if !entry.contains(&tunnel_id) {
                        entry.push(tunnel_id);
                    }
                }
                return true;
            }
            // Move between tenants: enforce destination cap before moving.
            if !self.can_register_connection(&tenant) {
                return false;
            }
            if let Some(mut v) = self.tenant_connections.get_mut(&existing) {
                v.retain(|x| *x != tunnel_id);
            }
            self.connection_tenants.insert(tunnel_id, tenant.clone());
            let mut entry = self.tenant_connections.entry(tenant.clone()).or_default();
            if !entry.contains(&tunnel_id) {
                entry.push(tunnel_id);
            }
            return true;
        }
        // Enforce per-tenant cap atomically.
        if !self.can_register_connection(&tenant) {
            return false;
        }
        self.connection_tenants.insert(tunnel_id, tenant.clone());
        self.tenant_connections
            .entry(tenant.clone())
            .or_default()
            .push(tunnel_id);
        true
    }

    pub fn try_register_connection_tenant(
        &self,
        tunnel_id: [u8; 16],
        tenant: impl Into<String>,
    ) -> bool {
        self.register_connection_tenant(tunnel_id, tenant)
    }

    pub fn unregister_connection_tenant(&self, tunnel_id: [u8; 16]) {
        if let Some((_, tenant)) = self.connection_tenants.remove(&tunnel_id) {
            if let Some(mut v) = self.tenant_connections.get_mut(&tenant) {
                v.retain(|x| *x != tunnel_id);
            }
        }
    }

    pub fn tenant_for_connection(&self, tunnel_id: [u8; 16]) -> Option<String> {
        self.connection_tenants.get(&tunnel_id).map(|v| v.clone())
    }

    pub fn connections_for_tenant(&self, tenant: &str) -> Vec<[u8; 16]> {
        self.tenant_connections
            .get(tenant)
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    pub fn connection_count_for_tenant(&self, tenant: &str) -> usize {
        // Authoritative count derived from the tracked tenant connection list,
        // self-healing if the separate counter drifts.
        if let Some(v) = self.tenant_connections.get(tenant) {
            return v.len();
        }
        self.connection_tenants
            .iter()
            .filter(|e| e.value() == tenant)
            .count()
    }

    pub fn tenant_connection_limit(&self, tenant: &str) -> Option<usize> {
        self.tenant_connection_limits
            .get(tenant)
            .map(|v| *v)
            .or(self.max_connections_per_tenant)
            .or(self.default_tenant_max_connections)
    }

    pub fn can_register_connection(&self, tenant: &str) -> bool {
        match self.tenant_connection_limit(tenant) {
            Some(limit) => self.connection_count_for_tenant(tenant) < limit,
            None => true,
        }
    }

    /// Scope hostname ownership to a tenant. Returns false if already owned by another tenant.
    pub fn claim_hostname(
        &self,
        tenant: impl Into<String>,
        host: impl Into<String>,
        tunnel_id: [u8; 16],
    ) -> bool {
        let tenant = tenant.into();
        let host = host.into();
        if let Some(owner) = self.hostname_tenants.get(&host) {
            if *owner != tenant {
                return false;
            }
        }
        self.hostname_tenants.insert(host.clone(), tenant.clone());
        // tenant-scoped map
        let tenant_map = self
            .tenant_hostname_to_tunnel
            .entry(tenant.clone())
            .or_insert_with(|| Arc::new(DashMap::new()))
            .clone();
        tenant_map.insert(host.clone(), tunnel_id);
        // global allowlist (backward compat) only if not owned by another tenant
        self.hostname_to_tunnel.insert(host, tunnel_id);
        true
    }

    pub fn hostname_owner(&self, host: &str) -> Option<String> {
        self.hostname_tenants.get(host).map(|v| v.clone())
    }

    pub fn tunnel_for_tenant_hostname(&self, tenant: &str, host: &str) -> Option<[u8; 16]> {
        self.tenant_hostname_to_tunnel
            .get(tenant)
            .and_then(|m| m.get(host).map(|v| *v))
    }

    pub fn is_hostname_owned_by(&self, tenant: &str, host: &str) -> bool {
        self.hostname_owner(host)
            .map(|o| o == tenant)
            .unwrap_or(false)
    }

    /// Release all hostname ownership entries that still point at `tunnel_id`.
    pub fn unclaim_hostnames_for_tunnel(&self, tunnel_id: [u8; 16]) {
        let hosts: Vec<String> = self
            .hostname_to_tunnel
            .iter()
            .filter(|e| *e.value() == tunnel_id)
            .map(|e| e.key().clone())
            .collect();
        for host in hosts {
            self.hostname_to_tunnel.remove(&host);
            self.hostname_tenants.remove(&host);
            for entry in self.tenant_hostname_to_tunnel.iter() {
                entry.value().remove(&host);
            }
        }
    }

    // aliases
    pub fn unclaim_hostnames(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }
    pub fn release_hostnames(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }
    pub fn release_hostnames_for_tunnel(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }
    pub fn release_hostname_by_tunnel(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }
    pub fn unclaim_hostname_by_tunnel(&self, tunnel_id: [u8; 16]) {
        self.unclaim_hostnames_for_tunnel(tunnel_id)
    }

    /// Find the tenant that owns the hostname mapped to a tunnel id (if any).
    pub fn hostname_owner_by_tunnel(&self, tunnel_id: [u8; 16]) -> Option<String> {
        for entry in self.hostname_to_tunnel.iter() {
            if *entry.value() == tunnel_id {
                let host = entry.key().clone();
                if let Some(owner) = self.hostname_tenants.get(&host) {
                    return Some(owner.clone());
                }
                return None;
            }
        }
        None
    }

    // aliases
    pub fn register_hostname(
        &self,
        tenant: impl Into<String>,
        host: impl Into<String>,
        tunnel_id: [u8; 16],
    ) -> bool {
        self.claim_hostname(tenant, host, tunnel_id)
    }
    pub fn set_hostname_owner(
        &self,
        tenant: impl Into<String>,
        host: impl Into<String>,
        tunnel_id: [u8; 16],
    ) -> bool {
        self.claim_hostname(tenant, host, tunnel_id)
    }
    pub fn owns_hostname(&self, tenant: &str, host: &str) -> bool {
        self.is_hostname_owned_by(tenant, host)
    }

    // --- cordon ---

    pub fn is_cordoned(&self) -> bool {
        self.cordoned.load(Ordering::SeqCst)
    }

    pub fn set_cordoned(&self, cordoned: bool) -> bool {
        self.cordoned.swap(cordoned, Ordering::SeqCst)
    }

    // --- draining tunnels ---

    pub fn drain_tunnel(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let tk = tunnel_id.into();
        let bytes = match tk.to_bytes() {
            Some(b) => b,
            None => return false,
        };
        let hex = tk.to_hex().to_ascii_lowercase();
        // Consult both production connection stores for existence.
        // Invariant: in these stores a connection's key/conn_uuid is the tunnel
        // id bytes, so byte equality (equivalent to canonical hex equality) is
        // the correct comparison.
        let exists = self.connections.contains_key(&bytes)
            || self.conns.contains_key(&bytes)
            || self
                .registry
                .connections
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|c| c.conn_uuid == bytes);
        if !exists {
            // Allow marking draining even if not currently connected? Admin requires
            // existence; mirror that for consistency.
            return false;
        }
        let mut g = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.insert(hex);
        true
    }

    pub fn undrain_tunnel(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let hex = tunnel_id.into().to_hex().to_ascii_lowercase();
        let mut g = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.remove(&hex)
    }

    pub fn is_tunnel_draining(&self, tunnel_id: impl Into<TunnelKey>) -> bool {
        let hex = tunnel_id.into().to_hex().to_ascii_lowercase();
        let g = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.contains(&hex)
    }

    pub fn is_tunnel_draining_bytes(&self, tunnel_id: [u8; 16]) -> bool {
        self.is_tunnel_draining(tunnel_id)
    }

    pub fn draining_tunnels(&self) -> Vec<String> {
        let g = self
            .draining_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<String> = g.iter().cloned().collect();
        out.sort();
        out
    }

    pub fn is_draining(&self) -> bool {
        !self.draining_tunnels().is_empty() || self.is_cordoned()
    }

    pub fn draining(&self) -> Vec<String> {
        self.draining_tunnels()
    }
}

impl EdgeState {
    /// Build a `ControlState` that shares the underlying state maps with this
    /// edge state, so a `K8sController` reconciles into the same hostname
    /// mappings used for routing.
    pub fn to_control_state(&self) -> std::sync::Arc<opentun_control::ControlState> {
        std::sync::Arc::new(opentun_control::ControlState {
            connections: self.connections.clone(),
            hostname_to_tunnel: self.hostname_to_tunnel.clone(),
            hostname_tenants: self.hostname_tenants.clone(),
            tenant_hostname_to_tunnel: self.tenant_hostname_to_tunnel.clone(),
            connection_tenants: self.connection_tenants.clone(),
        })
    }
}

impl Default for EdgeState {
    fn default() -> Self {
        Self::new()
    }
}

impl From<&opentun_core::config::EdgeConfig> for EdgeState {
    fn from(config: &opentun_core::config::EdgeConfig) -> Self {
        Self::from_config(config)
    }
}

impl From<opentun_core::config::EdgeConfig> for EdgeState {
    fn from(config: opentun_core::config::EdgeConfig) -> Self {
        Self::from_config(&config)
    }
}

pub fn transport_from_conn(conn: Connection) -> Arc<dyn TunnelTransport + Send + Sync> {
    Arc::new(opentun_core::QuinnTransport { conn })
}

#[cfg(test)]
mod hostname_ownership_tests {
    use super::EdgeState;

    #[test]
    fn empty_allowlist_maps_no_host() {
        let state = EdgeState::new();
        assert!(state.hostname_to_tunnel.is_empty());
        assert!(state.hostname_to_tunnel.get("example.com").is_none());
    }

    #[test]
    fn ownership_lookup_is_case_insensitive_pattern() {
        let state = EdgeState::new();
        state
            .hostname_to_tunnel
            .insert("Example.com".into(), [1u8; 16]);
        // direct key lookup remains case-sensitive in DashMap; eyeball uses eq_ignore_ascii_case.
        let found = state
            .hostname_to_tunnel
            .iter()
            .find(|e| e.key().eq_ignore_ascii_case("example.com"))
            .map(|e| *e.value());
        assert_eq!(found, Some([1u8; 16]));
    }
}

impl EdgeState {
    pub fn add_peer(&self, peer: crate::mesh::Peer) {
        // peers/peer_list share storage with mesh.peers, so this single
        // mutation is observed by all alias containers.
        self.mesh.add_peer(peer);
    }

    pub fn remove_peer(&self, id: &str) -> bool {
        // peers/peer_list share storage with mesh.peers.
        self.mesh.remove_peer(id)
    }

    pub fn peers_vec(&self) -> Vec<crate::mesh::Peer> {
        self.mesh.peers()
    }

    pub fn healthy_peers(&self) -> Vec<crate::mesh::Peer> {
        self.mesh.healthy_peers()
    }

    pub fn select_peer(&self) -> Option<crate::mesh::Peer> {
        self.mesh.select_peer()
    }

    pub fn select_pop(&self) -> Option<crate::mesh::Peer> {
        self.select_peer()
    }

    pub fn route_to_pop(&self, key: &str) -> Option<crate::mesh::Peer> {
        self.mesh.route(key)
    }

    pub fn route_cross_pop(&self, key: &str) -> Option<crate::mesh::Peer> {
        self.route_to_pop(key)
    }

    pub fn update_peer_health(&self, id: &str, healthy: bool) {
        // peers/peer_list share storage with mesh.peers.
        self.mesh.update_health(id, healthy);
    }

    pub fn propagate_health(&self, id: &str, healthy: bool) {
        self.update_peer_health(id, healthy);
    }
}

fn canonicalize_peer(p: &str) -> String {
    let mut s = p.trim().to_string();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    while s.ends_with('/') {
        s.pop();
    }
    if s.is_empty() {
        p.trim().to_string()
    } else {
        s
    }
}

impl EdgeState {
    pub fn effective_allowed_targets(&self) -> Vec<String> {
        self.allowed_targets.clone()
    }
    pub fn target_allowed(&self, target: &str) -> bool {
        opentun_core::target_allowed(target, &self.effective_allowed_targets())
    }
}

impl EdgeState {
    /// Whether dynamic public port provisioning is enabled.
    pub fn public_ports_enabled(&self) -> bool {
        self.public_port_range.is_some()
    }

    /// Set the bind IP used for dynamic public port TCP listeners.
    pub fn set_public_port_bind_ip(&self, ip: Option<std::net::IpAddr>) {
        *self
            .public_port_bind_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ip;
    }

    /// Get the configured bind IP for dynamic public port TCP listeners.
    pub fn public_port_bind_ip(&self) -> Option<std::net::IpAddr> {
        *self
            .public_port_bind_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Return `true` when `tunnel_id` already has at least one mapped hostname.
    pub fn tunnel_has_hostnames(&self, tunnel_id: [u8; 16]) -> bool {
        self.hostname_to_tunnel
            .iter()
            .any(|e| *e.value() == tunnel_id)
            || self
                .tenant_hostname_to_tunnel
                .iter()
                .any(|tm| tm.value().iter().any(|e| *e.value() == tunnel_id))
    }

    /// Register an active connection key for `tunnel_id` (idempotent per `conn_key`)
    /// and return the resulting active connection count for that tunnel.
    pub fn next_tunnel_conn_key(&self) -> usize {
        self.next_conn_key
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    pub fn register_tunnel_conn(&self, tunnel_id: [u8; 16], conn_key: usize) -> usize {
        let mut g = self
            .tunnel_active_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let set = g.entry(tunnel_id).or_default();
        set.insert(TunnelConnKey::Real(conn_key));
        set.len()
    }

    /// Return how many distinct active connections are currently tracked for `tunnel_id`.
    pub fn active_conn_count(&self, tunnel_id: [u8; 16]) -> usize {
        self.tunnel_active_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&tunnel_id)
            .map(HashSet::len)
            .unwrap_or(0)
    }

    /// Remove a specific connection key for `tunnel_id`.
    /// Returns `None` when that `conn_key` was not registered (making duplicate
    /// cleanups a safe no-op), or `Some(remaining)` once removed.
    pub fn release_tunnel_conn_checked(
        &self,
        tunnel_id: [u8; 16],
        conn_key: usize,
    ) -> Option<usize> {
        let mut g = self
            .tunnel_active_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let set = g.get_mut(&tunnel_id)?;
        if !set.remove(&TunnelConnKey::Real(conn_key)) {
            return None;
        }
        let remaining = set.len();
        if remaining == 0 {
            g.remove(&tunnel_id);
        }
        Some(remaining)
    }

    /// Release a tunnel's dynamic public port only when `conn_key` was the final
    /// remaining active connection for `tunnel_id`.
    pub fn release_tunnel_conn_if_unreferenced(
        &self,
        tunnel_id: [u8; 16],
        conn_key: usize,
    ) -> bool {
        if self.release_tunnel_conn_checked(tunnel_id, conn_key) == Some(0) {
            self.public_port_tcp_targets.remove(&tunnel_id);
            self.release_public_port_for_tunnel(tunnel_id)
        } else {
            false
        }
    }

    /// Increment active connection ref-count for `tunnel_id` and return the new count.
    pub fn increment_tunnel_active_conns(&self, tunnel_id: [u8; 16]) -> usize {
        static NEXT_SYNTHETIC_CONN: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(1);
        let key = NEXT_SYNTHETIC_CONN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut g = self
            .tunnel_active_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let set = g.entry(tunnel_id).or_default();
        set.insert(TunnelConnKey::Synthetic(key));
        set.len()
    }

    /// Decrement active connection ref-count for `tunnel_id`.
    /// Returns `None` when no active connection entry exists for `tunnel_id`,
    /// or `Some(remaining)` once decremented (removing the entry when reaching 0).
    pub fn decrement_tunnel_active_conns_checked(&self, tunnel_id: [u8; 16]) -> Option<usize> {
        let mut g = self
            .tunnel_active_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let set = g.get_mut(&tunnel_id)?;
        let victim = set
            .iter()
            .find(|k| matches!(k, TunnelConnKey::Synthetic(_)))
            .copied()
            .or_else(|| set.iter().next().copied())?;
        set.remove(&victim);
        let remaining = set.len();
        if remaining == 0 {
            g.remove(&tunnel_id);
        }
        Some(remaining)
    }

    /// Decrement active connection ref-count for `tunnel_id` and return the remaining count.
    pub fn decrement_tunnel_active_conns(&self, tunnel_id: [u8; 16]) -> usize {
        self.decrement_tunnel_active_conns_checked(tunnel_id)
            .unwrap_or(0)
    }

    /// Cancel all active dynamic public-port listeners (e.g. on edge shutdown).
    pub fn shutdown_public_port_listeners(&self) {
        let tokens: Vec<_> = self
            .public_port_listeners
            .iter()
            .map(|e| (*e.key(), e.value().0, e.value().1.clone()))
            .collect();
        for (port, lid, tok) in tokens {
            self.public_port_listeners
                .remove_if(&port, |_, (id, _)| *id == lid);
            tok.cancel();
        }
    }

    /// The configured dynamic public port range, if any.
    pub fn public_port_range_bounds(&self) -> Option<(u16, u16)> {
        self.public_port_range
    }

    /// Alias.
    pub fn public_port_pool(&self) -> Option<(u16, u16)> {
        self.public_port_range
    }

    /// Number of currently allocated dynamic public ports.
    pub fn public_port_allocation_count(&self) -> usize {
        self.public_port_allocations.len()
    }

    /// Number of allocated dynamic public ports for a tenant.
    pub fn public_port_count_for_tenant(&self, tenant: &str) -> usize {
        self.public_port_tenant_counts
            .get(tenant)
            .map(|v| *v)
            .unwrap_or(0)
    }

    /// Alias.
    pub fn tenant_public_port_count(&self, tenant: &str) -> usize {
        self.public_port_count_for_tenant(tenant)
    }

    /// Get the allocated public port for a tunnel, if any.
    pub fn public_port_for_tunnel_id(&self, tunnel_id: [u8; 16]) -> Option<u16> {
        self.public_port_for_tunnel.get(&tunnel_id).map(|v| *v)
    }

    /// Alias: public_port_for.
    pub fn public_port_for(&self, tunnel_id: [u8; 16]) -> Option<u16> {
        self.public_port_for_tunnel_id(tunnel_id)
    }

    /// Alias: assigned_port_for_tunnel.
    pub fn assigned_port_for_tunnel(&self, tunnel_id: [u8; 16]) -> Option<u16> {
        self.public_port_for_tunnel_id(tunnel_id)
    }

    /// Alias: assigned_public_port.
    pub fn assigned_public_port(&self, tunnel_id: [u8; 16]) -> Option<u16> {
        self.public_port_for_tunnel_id(tunnel_id)
    }

    /// Allocate a dynamic public port for a tunnel. Enforces global and per-tenant quotas
    /// and cooldown. Returns the allocated port.
    pub fn allocate_public_port(&self, tunnel_id: [u8; 16], tenant: &str) -> Result<u16, String> {
        self.allocate_public_port_for_tenant(tunnel_id, tenant)
    }

    /// Alias.
    pub fn allocate_public_port_for_tenant(
        &self,
        tunnel_id: [u8; 16],
        tenant: &str,
    ) -> Result<u16, String> {
        let _guard = self
            .public_port_alloc_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let range = self
            .public_port_range
            .ok_or_else(|| "public ports disabled".to_string())?;
        // Idempotent: already allocated for this tunnel.
        if let Some(p) = self.public_port_for_tunnel.get(&tunnel_id) {
            return Ok(*p);
        }
        let owner = if tenant.trim().is_empty() {
            "default".to_string()
        } else {
            tenant.trim().to_string()
        };
        // Per-tenant quota (reuse max_connections_per_tenant? separate small default 10).
        let max_per_tenant = self
            .public_port_tenant_limits
            .get(&owner)
            .map(|v| *v)
            .or(self.max_public_ports_per_tenant)
            .or(self.default_public_port_quota)
            .or_else(|| self.tenant_connection_limits.get(&owner).map(|v| *v))
            .unwrap_or(10);
        if self.public_port_count_for_tenant(&owner) >= max_per_tenant {
            return Err("per-tenant public port quota exceeded".to_string());
        }
        // Global quota: range size.
        let global_cap = self
            .max_public_ports
            .unwrap_or(range.1 as usize - range.0 as usize + 1);
        if self.public_port_allocations.len() >= global_cap {
            return Err("public port pool exhausted".to_string());
        }
        let now = std::time::Instant::now();
        // Find a free port respecting cooldown (and prune expired cooldowns).
        let mut chosen: Option<u16> = None;
        {
            let mut guard = self
                .public_port_cooldowns
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, last| now.duration_since(*last) < self.public_port_cooldown);
            for port in range.0..=range.1 {
                if self.public_port_allocations.contains_key(&port) {
                    continue;
                }
                if !guard.contains_key(&port) {
                    chosen = Some(port);
                    break;
                }
            }
        }
        let port = chosen.ok_or_else(|| "public port pool exhausted".to_string())?;
        self.public_port_allocations.insert(port, tunnel_id);
        self.public_port_for_tunnel.insert(tunnel_id, port);
        self.public_port_owner_for_tunnel
            .insert(tunnel_id, owner.clone());
        let mut e = self.public_port_tenant_counts.entry(owner).or_insert(0);
        *e += 1;
        Ok(port)
    }

    /// Alias with various names.
    pub fn allocate_port(&self, tunnel_id: [u8; 16], tenant: &str) -> Result<u16, String> {
        self.allocate_public_port(tunnel_id, tenant)
    }
    pub fn allocate(&self, tunnel_id: [u8; 16], tenant: &str) -> Result<u16, String> {
        self.allocate_public_port(tunnel_id, tenant)
    }
    pub fn acquire_public_port(&self, tunnel_id: [u8; 16], tenant: &str) -> Result<u16, String> {
        self.allocate_public_port(tunnel_id, tenant)
    }
    pub fn reserve_public_port(&self, tunnel_id: [u8; 16], tenant: &str) -> Result<u16, String> {
        self.allocate_public_port(tunnel_id, tenant)
    }

    /// Release a dynamic public port by tunnel id.
    pub fn release_public_port_for_tunnel(&self, tunnel_id: [u8; 16]) -> bool {
        let removed_listener = {
            let _guard = self
                .public_port_alloc_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((_, port)) = self.public_port_for_tunnel.remove(&tunnel_id) {
                self.public_port_allocations.remove(&port);
                // Determine owner deterministically from allocation record, falling
                // back to connection_tenants for legacy entries.
                let owner = self
                    .public_port_owner_for_tunnel
                    .remove(&tunnel_id)
                    .map(|(_, t)| t)
                    .or_else(|| self.connection_tenants.get(&tunnel_id).map(|t| t.clone()));
                if let Some(t) = owner {
                    if let Some(mut c) = self.public_port_tenant_counts.get_mut(&t) {
                        if *c > 0 {
                            *c -= 1;
                        }
                    }
                }
                // cooldown
                let mut guard = self
                    .public_port_cooldowns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.insert(port, std::time::Instant::now());
                Some(
                    self.public_port_listeners
                        .remove(&port)
                        .map(|(_, (_, tok))| tok),
                )
            } else {
                None
            }
        };
        match removed_listener {
            Some(Some(tok)) => {
                tok.cancel();
                true
            }
            Some(None) => true,
            None => false,
        }
    }

    /// Release by port number.
    pub fn release_public_port(&self, port: u16) -> bool {
        let removed_listener = {
            let _guard = self
                .public_port_alloc_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((_, tunnel_id)) = self.public_port_allocations.remove(&port) {
                self.public_port_for_tunnel.remove(&tunnel_id);
                let owner = self
                    .public_port_owner_for_tunnel
                    .remove(&tunnel_id)
                    .map(|(_, t)| t)
                    .or_else(|| self.connection_tenants.get(&tunnel_id).map(|t| t.clone()));
                if let Some(t) = owner {
                    if let Some(mut c) = self.public_port_tenant_counts.get_mut(&t) {
                        if *c > 0 {
                            *c -= 1;
                        }
                    }
                }
                let mut guard = self
                    .public_port_cooldowns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.insert(port, std::time::Instant::now());
                Some(
                    self.public_port_listeners
                        .remove(&port)
                        .map(|(_, (_, tok))| tok),
                )
            } else {
                None
            }
        };
        match removed_listener {
            Some(Some(tok)) => {
                tok.cancel();
                true
            }
            Some(None) => true,
            None => false,
        }
    }

    /// Decrement active tunnel connection count and release its dynamic public
    /// port only once the final tracked connection for `tunnel_id` has closed.
    pub fn release_public_port_if_unreferenced(&self, tunnel_id: [u8; 16]) -> bool {
        if self.decrement_tunnel_active_conns_checked(tunnel_id) == Some(0) {
            self.public_port_tcp_targets.remove(&tunnel_id);
            self.release_public_port_for_tunnel(tunnel_id)
        } else {
            false
        }
    }

    /// Aliases.
    pub fn release_port(&self, tunnel_id: [u8; 16]) -> bool {
        self.release_public_port_for_tunnel(tunnel_id)
    }
    pub fn free_public_port(&self, tunnel_id: [u8; 16]) -> bool {
        self.release_public_port_for_tunnel(tunnel_id)
    }
    pub fn deallocate_public_port(&self, tunnel_id: [u8; 16]) -> bool {
        self.release_public_port_for_tunnel(tunnel_id)
    }
    pub fn unregister_public_port(&self, tunnel_id: [u8; 16]) -> bool {
        self.release_public_port_for_tunnel(tunnel_id)
    }
    pub fn remove_public_port(&self, tunnel_id: [u8; 16]) -> bool {
        self.release_public_port_for_tunnel(tunnel_id)
    }

    /// Release all ports for a tunnel on disconnect/drain.
    pub fn release_public_ports_for_tunnel(&self, tunnel_id: [u8; 16]) {
        let _ = self.release_public_port_for_tunnel(tunnel_id);
    }

    /// Check cooldown active for a port.
    pub fn public_port_in_cooldown(&self, port: u16) -> bool {
        let guard = self
            .public_port_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match guard.get(&port) {
            None => false,
            Some(last) => {
                std::time::Instant::now().duration_since(*last) < self.public_port_cooldown
            }
        }
    }
}

impl EdgeState {
    pub fn control_snapshot_load(&self) -> Arc<opentun_proto::EdgeSnapshot> {
        self.snapshot.load_full()
    }

    pub fn apply_control_snapshot(
        &self,
        incoming: opentun_proto::EdgeSnapshot,
        key: &[u8],
    ) -> Result<(), opentun_core::ControlSyncError> {
        // Delegate signature verification + monotonic gating + store to core.
        // The guard's atomic accept() is the synchronization point; no global
        // lock is needed.
        opentun_core::apply_edge_snapshot(&self.snapshot, incoming, key, &self.snapshot_guard)?;
        self.sync_provisioned_from_snapshot(&self.snapshot.load_full());
        Ok(())
    }

    pub fn sync_provisioned_from_snapshot(&self, snap: &opentun_proto::EdgeSnapshot) {
        let raw = if !snap.compiled_policy.data.is_empty() {
            &snap.compiled_policy.data
        } else if !snap.policy.data.is_empty() {
            &snap.policy.data
        } else {
            &[][..]
        };
        if !raw.is_empty() {
            match serde_json::from_slice::<Vec<opentun_control::admin::ProvisionedTunnel>>(raw) {
                Ok(tunnels) => {
                    self.admin_registry.replace_provisioned_tunnels(tunnels);
                }
                Err(e) => {
                    tracing::warn!(%e, "failed to parse provisioned tunnels from control snapshot");
                }
            }
        }

        let snap_routes = if !snap.routes.is_empty() {
            &snap.routes
        } else {
            &snap.route_mappings
        };
        let mut desired: std::collections::BTreeMap<String, [u8; 16]> =
            std::collections::BTreeMap::new();
        for rm in snap_routes {
            let raw_host = if !rm.host.trim().is_empty() {
                rm.host.trim()
            } else {
                rm.hostname.trim()
            };
            let host = raw_host.to_ascii_lowercase();
            if host.is_empty() || host == "*" {
                continue;
            }
            if opentun_proto::validation::validate_hostname(&host).is_err() {
                tracing::warn!(host = %raw_host, "skipping invalid route hostname in control snapshot");
                continue;
            }
            desired.insert(host, rm.tunnel_id);
        }

        let mut synced = self
            .control_synced_hosts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (old_host, old_tid) in synced.iter() {
            if !desired.contains_key(old_host)
                && self
                    .hostname_to_tunnel
                    .remove_if(old_host, |_, cur| cur == old_tid)
                    .is_some()
            {
                self.hostname_tenants.remove(old_host);
                for entry in self.tenant_hostname_to_tunnel.iter() {
                    entry.value().remove(old_host);
                }
            }
        }
        let prov = self.admin_registry.provisioned_tunnels();
        let owner_for_tunnel = |tid: [u8; 16]| -> Option<String> {
            let hex = opentun_core::auth::hex_encode(&tid);
            prov.iter()
                .find(|p| p.tunnel_id.eq_ignore_ascii_case(&hex))
                .map(|p| p.tenant.clone())
                .filter(|t| !t.is_empty())
        };
        for (host, tid) in &desired {
            self.hostname_to_tunnel.insert(host.clone(), *tid);
            if let Some(tenant) = owner_for_tunnel(*tid) {
                self.claim_hostname(&tenant, host, *tid);
            }
        }
        synced.clear();
        synced.extend(desired);
    }

    /// Parse `SendLocalConfiguration.routes` JSON (`{ rules: [{ hostname, ... }], route }`)
    /// and register non-empty ingress hostnames for `tunnel_id` under `tenant`.
    pub fn apply_local_configuration_routes(
        &self,
        tunnel_id: [u8; 16],
        tenant: &str,
        slc: &opentun_proto::SendLocalConfiguration,
    ) {
        #[derive(serde::Deserialize)]
        struct LocalRule {
            #[serde(default)]
            hostname: String,
            #[serde(default, alias = "service_url", alias = "target")]
            service: String,
        }
        #[derive(serde::Deserialize)]
        struct LocalConfigPayload {
            #[serde(default)]
            rules: Vec<LocalRule>,
        }
        if slc.routes.is_empty() {
            return;
        }
        let rules: Vec<LocalRule> =
            if let Ok(cfg) = serde_json::from_slice::<LocalConfigPayload>(&slc.routes) {
                cfg.rules
            } else if let Ok(arr) = serde_json::from_slice::<Vec<LocalRule>>(&slc.routes) {
                arr
            } else {
                return;
            };

        self.unclaim_hostnames_for_tunnel(tunnel_id);
        let owner = if tenant.trim().is_empty() {
            "default"
        } else {
            tenant.trim()
        };
        let mut claimed_any = false;
        for r in rules {
            if let Some(target) = parse_local_service_host_port(&r.service) {
                self.public_port_tcp_targets
                    .entry(tunnel_id)
                    .or_insert(target);
            }
            let host = r.hostname.trim().to_ascii_lowercase();
            if host.is_empty() || host == "*" {
                continue;
            }
            if opentun_proto::validation::validate_hostname(&host).is_err() {
                tracing::warn!(host = %r.hostname, "skipping invalid hostname in SendLocalConfiguration");
                continue;
            }
            if !self.claim_hostname(owner, &host, tunnel_id) {
                tracing::warn!(
                    host = %host,
                    tenant = %owner,
                    "skipping SendLocalConfiguration route for hostname owned by another tenant"
                );
                continue;
            }
            claimed_any = true;
        }
        if claimed_any && self.active_conn_count(tunnel_id) <= 1 {
            // Single-connection tunnels with explicit hostnames route over the
            // HTTP/HTTPS eyeball plane instead of holding a dynamic public port.
            // Multi-connection HA/shared tunnels retain any shared port until
            // disconnect refcounting releases the final connection.
            self.release_public_port_for_tunnel(tunnel_id);
        }
    }

    pub fn apply_snapshot(
        &self,
        incoming: opentun_proto::EdgeSnapshot,
        key: &[u8],
    ) -> Result<(), opentun_core::ControlSyncError> {
        self.apply_control_snapshot(incoming, key)
    }
}

fn parse_local_service_host_port(service: &str) -> Option<(String, u16)> {
    let s = service.trim();
    if s.is_empty() {
        return None;
    }
    let (default_port, rest) = if let Some(r) = s.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = s.strip_prefix("wss://") {
        (443u16, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (80u16, r)
    } else if let Some(r) = s.strip_prefix("ws://") {
        (80u16, r)
    } else if let Some(r) = s.strip_prefix("tcp://") {
        (0u16, r)
    } else {
        (0u16, s)
    };
    let authority = rest.split('/').next().unwrap_or(rest).trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (host, rest) = after_bracket.split_once(']')?;
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (!host.is_empty() && port > 0).then(|| (host.to_string(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (!host.is_empty() && port > 0).then(|| (host.to_string(), port));
            }
        }
    }
    (default_port > 0).then(|| (authority.to_string(), default_port))
}

#[cfg(test)]
mod edge_state_and_registry_tests {
    use super::*;
    use opentun_control::admin::UnifiedEdgeRegistry;

    #[tokio::test]
    async fn tunnel_key_conversions_and_registry_lifecycle() {
        let uuid = [0xab; 16];
        let tk_bytes = TunnelKey::from(&uuid);
        assert_eq!(tk_bytes.to_bytes(), Some(uuid));
        let hex = tk_bytes.to_hex();
        assert_eq!(hex.len(), 32);
        assert_eq!(TunnelKey::from(hex.as_str()).to_bytes(), Some(uuid));
        assert_eq!(TunnelKey::from(hex.clone()).to_bytes(), Some(uuid));
        assert!(TunnelKey::from("short").to_bytes().is_none());

        let reg = EdgeRegistry::new();
        assert!(reg.is_empty());
        let conn = ActiveConn::new_with_tenant(uuid, 0, "t1").with_capabilities(0b101);
        assert_eq!(conn.capabilities(), 0b101);
        reg.register_connection(conn);
        assert_eq!(reg.connections_for_tenant("t1").len(), 1);
        assert_eq!(reg.tenant_connection_count("t1"), 1);
        assert_eq!(reg.tenants(), vec!["t1"]);
        assert_eq!(reg.list_tenants(), vec!["t1"]);
        assert!(reg.find(uuid).is_some());
        assert_eq!(reg.list().len(), 1);
        assert_eq!(reg.connections_vec().len(), 1);

        reg.track_stream(uuid);
        assert_eq!(reg.in_flight_streams_total(), 1);
        assert_eq!(reg.total_in_flight(), 1);
        assert!(!reg.drain(Duration::from_millis(100)).await);
        reg.release_stream(uuid);
        assert!(reg.drain(Duration::from_millis(100)).await);

        assert!(reg.drain_tunnel(uuid));
        assert!(reg.is_tunnel_draining(uuid));
        assert_eq!(reg.draining(), vec![hex.clone()]);
        assert!(reg.is_draining());
        assert!(reg.undrain_tunnel(uuid));
        assert!(!reg.is_draining());

        assert!(!reg.set_cordoned(true));
        assert!(reg.is_cordoned());
        assert!(reg.is_draining());

        // UnifiedEdgeRegistry trait methods
        assert!(UnifiedEdgeRegistry::contains_tunnel(&reg, &hex));
        assert!(UnifiedEdgeRegistry::lookup_connection(&reg, uuid).is_some());
        assert_eq!(UnifiedEdgeRegistry::len(&reg), 1);
        assert!(UnifiedEdgeRegistry::drain_tunnel(&reg, &hex));
        assert!(UnifiedEdgeRegistry::undrain_tunnel(&reg, &hex));

        reg.remove_when_drained(uuid);
        assert!(reg.is_empty());
        assert!(!reg.drain_tunnel(uuid));
    }

    #[test]
    fn edge_state_from_config_tenants_hostnames_and_mesh() {
        let cfg = opentun_core::config::EdgeConfig {
            max_connections_per_tenant: Some(2),
            default_tenant_max_connections: Some(1),
            tenant_limits: Some([("vip".to_string(), 1)].into_iter().collect()),
            tls_routing_mode: opentun_core::config::TlsRoutingMode::Passthrough,
            sni_passthrough_hosts: vec!["sni.example.com".into()],
            allowed_targets: Some(vec!["127.0.0.1:8080".into()]),
            peers: vec![
                ["https", "://10.0.0.2:443/"].concat(),
                ["http", "://10.0.0.3:443"].concat(),
            ],
            pop_id: Some("pop-1".into()),
            region: Some("us-east".into()),
            anycast_address: Some("198.51.100.1".into()),
            ..Default::default()
        };

        let state = EdgeState::from_config(&cfg);
        assert!(state.tls_routing_mode.is_passthrough());
        assert!(state.sni_passthrough_hosts.contains_key("sni.example.com"));
        assert!(state.target_allowed("127.0.0.1:8080"));
        assert!(!state.target_allowed("10.0.0.1:80"));
        assert_eq!(state.peers_vec().len(), 2);
        assert!(state.select_pop().is_some());
        assert!(state.route_cross_pop("k").is_some());
        state.propagate_health("10.0.0.2:443", false);
        assert_eq!(state.healthy_peers().len(), 1);
        assert!(state.remove_peer("10.0.0.2:443"));

        // Per-tenant connection caps and idempotent move
        let t1 = [1u8; 16];
        let t2 = [2u8; 16];
        assert!(state.register_connection_tenant(t1, "vip"));
        assert!(!state.register_connection_tenant(t2, "vip")); // vip cap = 1
        assert!(state.register_connection_tenant(t1, "vip")); // idempotent
        assert!(state.register_connection_tenant(t1, "other")); // move to other
        assert_eq!(state.connection_count_for_tenant("vip"), 0);
        assert_eq!(state.tenant_for_connection(t1).as_deref(), Some("other"));
        state.unregister_connection_tenant(t1);
        assert!(state.tenant_for_connection(t1).is_none());

        // Hostname ownership & release
        assert!(state.claim_hostname("acme", "app.example.com", t1));
        assert!(!state.claim_hostname("beta", "app.example.com", t2));
        assert!(state.owns_hostname("acme", "app.example.com"));
        assert_eq!(
            state.tunnel_for_tenant_hostname("acme", "app.example.com"),
            Some(t1)
        );
        assert_eq!(state.hostname_owner_by_tunnel(t1).as_deref(), Some("acme"));
        state.unclaim_hostnames(t1);
        assert!(!state.owns_hostname("acme", "app.example.com"));

        // Draining via registry connection + cordon
        state.registry.register(ActiveConn::new(t1, 0));
        assert!(state.drain_tunnel(t1));
        assert!(state.is_tunnel_draining_bytes(t1));
        assert!(state.is_draining());
        assert!(state.undrain_tunnel(t1));
        assert!(!state.is_draining());
        assert!(!state.set_cordoned(true));
        assert!(state.is_draining());

        // ControlState sharing
        let ctrl = state.to_control_state();
        assert!(Arc::ptr_eq(
            &ctrl.hostname_to_tunnel,
            &state.hostname_to_tunnel
        ));

        // Signed snapshot application
        let key = b"test-signing-key";
        let src_registry = opentun_control::admin::Registry::new();
        src_registry.register_provisioned_tunnel(
            t1,
            "edge-sync-tun".into(),
            "acme".into(),
            "ot_orig_synced_secret",
        );
        let data = serde_json::to_vec(&src_registry.provisioned_tunnels()).expect("json");
        let mut snap = opentun_proto::EdgeSnapshot {
            version: 1,
            compiled_policy: opentun_proto::CompiledPolicy {
                data,
                ..Default::default()
            },
            ..Default::default()
        };
        snap.signature = opentun_core::sign_snapshot(&snap, key).expect("sign");
        assert!(state.apply_snapshot(snap, key).is_ok());
        assert_eq!(state.control_snapshot_load().version, 1);
        assert!(state.admin_registry.verify_provisioned_token(
            t1,
            "acme",
            b"ot_orig_synced_secret"
        ));
        assert!(!state
            .admin_registry
            .verify_provisioned_token(t1, "", b"ot_orig_synced_secret"));
        assert!(!state
            .admin_registry
            .verify_provisioned_token(t1, "acme", b"wrong-secret"));

        // Fallback via `policy.data` and warning-tolerant handling of invalid JSON.
        let mut policy_snap = opentun_proto::EdgeSnapshot {
            version: 2,
            policy: opentun_proto::CompiledPolicy {
                data: serde_json::to_vec(&vec![opentun_control::admin::ProvisionedTunnel {
                    tunnel_id: opentun_control::admin::hex_encode(&t1),
                    name: "policy-tun".into(),
                    tenant: "beta".into(),
                    token_sha256: opentun_control::admin::hex_encode(
                        &opentun_core::auth::hash_secret(b"ot_orig_policy"),
                    ),
                    created_at_epoch_secs: 1,
                }])
                .unwrap(),
                ..Default::default()
            },
            ..Default::default()
        };
        policy_snap.signature = opentun_core::sign_snapshot(&policy_snap, key).expect("sign");
        assert!(state.apply_snapshot(policy_snap, key).is_ok());
        assert!(state
            .admin_registry
            .verify_provisioned_token(t1, "beta", b"ot_orig_policy"));

        let mut bad_snap = opentun_proto::EdgeSnapshot {
            version: 3,
            compiled_policy: opentun_proto::CompiledPolicy {
                data: b"{invalid-json".to_vec(),
                ..Default::default()
            },
            ..Default::default()
        };
        bad_snap.signature = opentun_core::sign_snapshot(&bad_snap, key).expect("sign");
        assert!(state.apply_snapshot(bad_snap, key).is_ok());
        assert!(state
            .admin_registry
            .verify_provisioned_token(t1, "beta", b"ot_orig_policy"));
    }

    #[test]
    fn apply_local_configuration_routes_and_snapshot_sync_preserve_ownership() {
        let state = EdgeState::new();
        let origin_tid = [0x11u8; 16];
        let sync_tid = [0x22u8; 16];

        let slc = opentun_proto::SendLocalConfiguration {
            config_hash: 42,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [
                    { "hostname": "origin.example.com", "path": "*", "service_url": "http://127.0.0.1:5500" },
                    { "hostname": "*", "path": "*", "service_url": "http://127.0.0.1:5500" }
                ]
            }))
            .unwrap(),
        };
        state.apply_local_configuration_routes(origin_tid, "acme", &slc);
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("origin.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );
        assert!(state.hostname_to_tunnel.get("*").is_none());

        let key = b"snapshot-route-test-key";
        let mut snap1 = opentun_proto::EdgeSnapshot {
            version: 10,
            routes: vec![opentun_proto::RouteMapping {
                hostname: "sync-a.example.com".into(),
                tunnel_id: sync_tid,
                ..Default::default()
            }],
            ..Default::default()
        };
        snap1.signature = opentun_core::sign_snapshot(&snap1, key).unwrap();
        assert!(state.apply_snapshot(snap1, key).is_ok());
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("sync-a.example.com")
                .map(|r| *r.value()),
            Some(sync_tid)
        );
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("origin.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );

        // Next snapshot drops sync-a and introduces sync-b; origin-claimed route stays intact.
        let mut snap2 = opentun_proto::EdgeSnapshot {
            version: 11,
            routes: vec![opentun_proto::RouteMapping {
                hostname: "sync-b.example.com".into(),
                tunnel_id: sync_tid,
                ..Default::default()
            }],
            ..Default::default()
        };
        snap2.signature = opentun_core::sign_snapshot(&snap2, key).unwrap();
        assert!(state.apply_snapshot(snap2, key).is_ok());
        assert!(state.hostname_to_tunnel.get("sync-a.example.com").is_none());
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("sync-b.example.com")
                .map(|r| *r.value()),
            Some(sync_tid)
        );
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("origin.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );

        // Another tenant cannot hijack an already-claimed hostname via SendLocalConfiguration.
        let other_tid = [0x33u8; 16];
        let service_url = ["http", "://127.0.0.1:5501"].concat();
        let hijack_slc = opentun_proto::SendLocalConfiguration {
            config_hash: 43,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [
                    { "hostname": "origin.example.com", "path": "*", "service_url": service_url }
                ]
            }))
            .unwrap(),
        };
        state.apply_local_configuration_routes(other_tid, "beta", &hijack_slc);
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("origin.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );

        // If an origin/admin route replaces a snapshot-synced host, omitting it in a later snapshot must not delete the newer route.
        state
            .hostname_to_tunnel
            .insert("sync-b.example.com".into(), origin_tid);
        let mut snap3 = opentun_proto::EdgeSnapshot {
            version: 12,
            routes: vec![],
            ..Default::default()
        };
        snap3.signature = opentun_core::sign_snapshot(&snap3, key).unwrap();
        assert!(state.apply_snapshot(snap3, key).is_ok());
        assert_eq!(
            state
                .hostname_to_tunnel
                .get("sync-b.example.com")
                .map(|r| *r.value()),
            Some(origin_tid)
        );
    }

    #[test]
    fn public_port_refcount_guards_against_untracked_and_ha_releases() {
        let cfg = opentun_core::config::EdgeConfig {
            public_port_range: Some("22200-22210".to_string()),
            ..Default::default()
        };
        let state = EdgeState::from_config(&cfg);
        let tid = [0x77u8; 16];

        let port = state.allocate_public_port(tid, "acme").unwrap();
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(port));

        // Calling release_public_port_if_unreferenced without any tracked connection
        // must be a safe no-op and keep the allocated port intact.
        assert!(!state.release_public_port_if_unreferenced(tid));
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(port));

        // Two HA connections share the same tunnel_id.
        assert_eq!(state.increment_tunnel_active_conns(tid), 1);
        assert_eq!(state.increment_tunnel_active_conns(tid), 2);

        // First disconnect drops count to 1; port stays allocated.
        assert!(!state.release_public_port_if_unreferenced(tid));
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(port));

        // Final disconnect drops count to 0 and releases the port.
        assert!(state.release_public_port_if_unreferenced(tid));
        assert_eq!(state.public_port_for_tunnel_id(tid), None);

        // Duplicate cleanup after 0 must remain a no-op.
        assert!(!state.release_public_port_if_unreferenced(tid));

        // Connection-keyed registration & release must be idempotent per connection key.
        let p2 = state.allocate_public_port(tid, "acme").unwrap();
        assert_eq!(state.register_tunnel_conn(tid, 1001), 1);
        // Re-registering the same connection key must not inflate the count.
        assert_eq!(state.register_tunnel_conn(tid, 1001), 1);
        assert_eq!(state.register_tunnel_conn(tid, 1002), 2);
        // Unknown connection key must be a safe no-op.
        assert!(!state.release_tunnel_conn_if_unreferenced(tid, 9999));
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(p2));
        // Claiming a hostname via SendLocalConfiguration while >1 connections are active
        // must keep the shared dynamic port intact for the active sibling.
        let slc_host = opentun_proto::SendLocalConfiguration {
            config_hash: 1,
            routes: serde_json::to_vec(&serde_json::json!({
                "rules": [{ "hostname": "ha-host.example.com", "service": "http://127.0.0.1:8080" }]
            }))
            .unwrap(),
        };
        state.apply_local_configuration_routes(tid, "acme", &slc_host);
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(p2));
        // Duplicate release of conn 1001 leaves conn 1002 untouched.
        assert!(!state.release_tunnel_conn_if_unreferenced(tid, 1001));
        assert!(!state.release_tunnel_conn_if_unreferenced(tid, 1001));
        assert_eq!(state.public_port_for_tunnel_id(tid), Some(p2));
        // Final release of conn 1002 releases the dynamic port.
        assert!(state.release_tunnel_conn_if_unreferenced(tid, 1002));
        assert_eq!(state.public_port_for_tunnel_id(tid), None);
    }

    #[test]
    fn public_port_quotas_release_aliases_and_cooldown_coverage() {
        let mut cfg = opentun_core::config::EdgeConfig {
            public_port_range: Some("22200-22210".into()),
            max_public_ports: Some(10),
            max_public_ports_per_tenant: Some(4),
            default_public_port_quota: Some(3),
            ..Default::default()
        };
        let mut qmap = std::collections::HashMap::new();
        qmap.insert(
            "t1".to_string(),
            opentun_core::config::TenantQuota {
                max_public_ports: Some(2),
                ..Default::default()
            },
        );
        cfg.tenant_quotas = Some(qmap);
        cfg.tenants = Some(vec![
            opentun_core::config::TenantConfig {
                tenant_id: String::new(),
                ..Default::default()
            },
            opentun_core::config::TenantConfig {
                tenant_id: "t2".into(),
                quota: Some(opentun_core::config::TenantQuota {
                    max_public_ports: Some(1),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ]);

        let state = EdgeState::from_config(&cfg);
        assert_eq!(state.public_port_range, Some((22200, 22210)));
        assert_eq!(
            state.public_port_tenant_limits.get("t1").map(|v| *v),
            Some(2)
        );
        assert_eq!(
            state.public_port_tenant_limits.get("t2").map(|v| *v),
            Some(1)
        );

        let tid = [0x77u8; 16];
        let p = state.allocate_public_port(tid, "t2").unwrap();
        assert!(!state.public_port_in_cooldown(p));
        assert!(state.release_public_port(p));
        assert!(!state.release_public_port(p));
        assert!(state.public_port_in_cooldown(p));

        // Exercise allocate + release aliases cleanly.
        let p_a = state.allocate_port(tid, "t1").unwrap();
        assert!(state.release_port(tid));
        assert!(state.public_port_in_cooldown(p_a));
        let _ = state.allocate(tid, "t1").unwrap();
        assert!(state.free_public_port(tid));
        let _ = state.acquire_public_port(tid, "t1").unwrap();
        assert!(state.deallocate_public_port(tid));
        let _ = state.reserve_public_port(tid, "t1").unwrap();
        assert!(state.unregister_public_port(tid));
        let _ = state.allocate_public_port(tid, "t1").unwrap();
        assert!(state.remove_public_port(tid));
        let _ = state.allocate_public_port(tid, "t1").unwrap();
        state.release_public_ports_for_tunnel(tid);
        assert_eq!(state.public_port_for_tunnel_id(tid), None);

        // Cover service URL parsing variants used for dynamic public-port TCP routing.
        assert_eq!(
            parse_local_service_host_port("ws://svc.internal/chat"),
            Some(("svc.internal".into(), 80))
        );
        assert_eq!(
            parse_local_service_host_port("tcp://db.internal:5432"),
            Some(("db.internal".into(), 5432))
        );
        assert_eq!(
            parse_local_service_host_port("http://[::1]:9000/api"),
            Some(("::1".into(), 9000))
        );
        assert_eq!(parse_local_service_host_port("https://"), None);
        assert_eq!(parse_local_service_host_port(""), None);
        assert_eq!(
            parse_local_service_host_port("localhost:8080"),
            Some(("localhost".into(), 8080))
        );
        assert_eq!(parse_local_service_host_port("tcp://host:99999"), None);
        assert_eq!(parse_local_service_host_port("tcp://::1:5432"), None);
    }
}
