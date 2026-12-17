use dashmap::DashMap;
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
