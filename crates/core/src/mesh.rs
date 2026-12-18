//! Multi-PoP mesh / anycast gossip primitives.
//!
//! This module provides peer (PoP) descriptors, health tracking, peer selection
//! and request routing helpers used by edge instances to forward cross-PoP
//! traffic.

use std::collections::BTreeMap;

use std::sync::{Arc, Mutex};

/// Health state of a peer PoP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PeerHealth {
    #[default]
    Unknown,
    Healthy,
    Unhealthy,
}

impl PeerHealth {
    pub fn is_healthy(self) -> bool {
        matches!(self, PeerHealth::Healthy | PeerHealth::Unknown)
    }
}

/// A peer edge instance / Point of Presence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub pop: String,
    pub pop_id: String,
    pub region: String,
    pub zone: String,
    pub addr: String,
    pub address: String,
    pub url: String,
    pub endpoint: String,
    pub host: String,
    pub healthy: bool,
    pub is_healthy: bool,
    pub available: bool,
    pub up: bool,
    pub status: PeerHealth,
    pub load: usize,
    pub connections: usize,
    pub in_flight: usize,
    pub active_connections: usize,
    pub latency_ms: u64,
    pub rtt_ms: u64,
    pub last_seen: u64,
    pub weight: u32,
    pub priority: u32,
    pub capacity: u32,
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            pop: String::new(),
            pop_id: String::new(),
            region: String::new(),
            zone: String::new(),
            addr: String::new(),
            address: String::new(),
            url: String::new(),
            endpoint: String::new(),
            host: String::new(),
            healthy: true,
            is_healthy: true,
            available: true,
            up: true,
            status: PeerHealth::Healthy,
            load: 0,
            connections: 0,
            in_flight: 0,
            active_connections: 0,
            latency_ms: 0,
            rtt_ms: 0,
            last_seen: 0,
            weight: 1,
            priority: 0,
            capacity: 0,
        }
    }
}

impl Peer {
    pub fn new(id: impl Into<String>, addr: impl Into<String>) -> Self {
        let id = id.into();
        let addr = addr.into();
        Self {
            name: id.clone(),
            pop: id.clone(),
            pop_id: id.clone(),
            region: String::new(),
            zone: String::new(),
            address: addr.clone(),
            url: addr.clone(),
            endpoint: addr.clone(),
            host: addr.clone(),
            addr,
            healthy: true,
            is_healthy: true,
            available: true,
            up: true,
            status: PeerHealth::Healthy,
            load: 0,
            connections: 0,
            in_flight: 0,
            active_connections: 0,
            latency_ms: 0,
            rtt_ms: 0,
            last_seen: 0,
            weight: 1,
            priority: 0,
            capacity: 0,
            id,
        }
    }

    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();
        self
    }

    pub fn with_health(mut self, healthy: bool) -> Self {
        self.healthy = healthy;
        self.is_healthy = healthy;
        self.available = healthy;
        self.up = healthy;
        self.status = if healthy {
            PeerHealth::Healthy
        } else {
            PeerHealth::Unhealthy
        };
        self
    }

    pub fn with_load(mut self, load: usize) -> Self {
        self.load = load;
        self.connections = load;
        self.in_flight = load;
        self.active_connections = load;
        self
    }

    pub fn with_latency(mut self, latency_ms: u64) -> Self {
        self.latency_ms = latency_ms;
        self.rtt_ms = latency_ms;
        self
    }

    /// Effective health: true if any health signal says healthy.
    pub fn effective_health(&self) -> bool {
        // Require consistency across all redundant health signals so a partial
        // or stale update cannot keep an unhealthy peer selectable.
        self.healthy
            && self.is_healthy
            && self.available
            && self.up
            && matches!(self.status, PeerHealth::Healthy | PeerHealth::Unknown)
    }

    pub fn effective_load(&self) -> usize {
        // Primary load is authoritative when set; only fall back to aliases
        // when it is zero.
        if self.load > 0 {
            return self.load;
        }
        // Use the maximum alias to avoid underestimating load.
        let mut v = 0usize;
        if self.connections > v {
            v = self.connections;
        }
        if self.in_flight > v {
            v = self.in_flight;
        }
        if self.active_connections > v {
            v = self.active_connections;
        }
        v
    }

    pub fn effective_latency(&self) -> u64 {
        if self.latency_ms > 0 {
            self.latency_ms
        } else {
            self.rtt_ms
        }
    }

    pub fn matches_id(&self, candidate: &str) -> bool {
        let c = candidate.trim();
        !c.is_empty()
            && (self.id.eq_ignore_ascii_case(c)
                || self.name.eq_ignore_ascii_case(c)
                || self.pop.eq_ignore_ascii_case(c)
                || self.pop_id.eq_ignore_ascii_case(c)
                || self.addr.eq_ignore_ascii_case(c))
    }

    pub fn canonical_pop_id(&self) -> &str {
        if !self.pop_id.is_empty() {
            &self.pop_id
        } else if !self.pop.is_empty() {
            &self.pop
        } else {
            &self.id
        }
    }
}

/// HTTP header carrying the current cross-PoP forwarding hop count.
pub const HEADER_MESH_HOPS: &str = "x-opentun-hops";
/// HTTP header carrying the comma-separated list of visited PoP IDs.
pub const HEADER_MESH_VISITED: &str = "x-opentun-visited";
/// Default maximum number of cross-PoP forwarding hops allowed.
pub const DEFAULT_MAX_HOPS: u8 = 2;
/// Maximum allowed hop limit accepted by configuration validation.
pub const MAX_ALLOWED_HOPS: u8 = 16;
/// Default number of consecutive transient forwarding failures before marking a peer unhealthy.
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Normalize a configured hop limit so `0` falls back to [`DEFAULT_MAX_HOPS`].
pub const fn normalize_max_hops(max_hops: u8) -> u8 {
    if max_hops == 0 {
        DEFAULT_MAX_HOPS
    } else {
        max_hops
    }
}

/// Error returned when a cross-PoP forward violates hop or loop guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshLoopError {
    MaxHopsExceeded { hops: u8, max_hops: u8 },
    LoopDetected { pop_id: String },
}

impl std::fmt::Display for MeshLoopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MeshLoopError::MaxHopsExceeded { hops, max_hops } => {
                write!(f, "mesh max hops exceeded ({hops} >= {max_hops})")
            }
            MeshLoopError::LoopDetected { pop_id } => {
                write!(f, "mesh forwarding loop detected at pop '{pop_id}'")
            }
        }
    }
}

impl std::error::Error for MeshLoopError {}

/// Loop and hop-count guard carried across cross-PoP forwards.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MeshForwardGuard {
    pub hops: u8,
    pub max_hops: u8,
    pub visited: Vec<String>,
}

impl Default for MeshForwardGuard {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_HOPS)
    }
}

impl MeshForwardGuard {
    pub fn new(max_hops: u8) -> Self {
        Self {
            hops: 0,
            max_hops: normalize_max_hops(max_hops),
            visited: Vec::new(),
        }
    }

    /// Construct a guard from incoming HTTP headers (`X-Opentun-Hops` and `X-Opentun-Visited`).
    /// All visited PoP IDs are normalized to lowercase for consistent loop detection.
    ///
    /// If `X-Opentun-Hops` is present and non-empty but fails to parse as a `u8`, `hops` is
    /// clamped to `max_hops + 1` so `validate_inbound` fails closed instead of resetting to 0.
    pub fn from_headers(hops_hdr: Option<&str>, visited_hdr: Option<&str>, max_hops: u8) -> Self {
        let normalized_max = normalize_max_hops(max_hops);
        let hops = match hops_hdr.map(str::trim).filter(|s| !s.is_empty()) {
            None => 0,
            Some(raw) => raw
                .parse::<u8>()
                .unwrap_or_else(|_| normalized_max.saturating_add(1)),
        };
        let mut visited: Vec<String> = Vec::new();
        if let Some(s) = visited_hdr {
            for part in s.split(',') {
                let norm = part.trim().to_ascii_lowercase();
                if !norm.is_empty() && !visited.contains(&norm) {
                    visited.push(norm);
                }
            }
        }
        Self {
            hops,
            max_hops: normalized_max,
            visited,
        }
    }

    /// Validate an inbound forwarded request at `local_pop` before local serving or re-forwarding.
    ///
    /// Uses strict `>` (`hops > max_hops`): a request arriving with `hops == max_hops` has
    /// reached the terminal hop and may still be served locally, whereas `advance` uses `>=`
    /// to prevent forwarding it any further.
    pub fn validate_inbound(&self, local_pop: &str) -> Result<(), MeshLoopError> {
        if self.hops > self.max_hops {
            return Err(MeshLoopError::MaxHopsExceeded {
                hops: self.hops,
                max_hops: self.max_hops,
            });
        }
        let lp = local_pop.trim().to_ascii_lowercase();
        if !lp.is_empty() && self.visited.iter().any(|p| p.eq_ignore_ascii_case(&lp)) {
            return Err(MeshLoopError::LoopDetected { pop_id: lp });
        }
        Ok(())
    }

    /// Check hop & visited invariants and advance the guard for an outbound forward from `local_pop`.
    ///
    /// Uses `>=` (`hops >= max_hops`): forwarding increments `hops` by 1, so a request already at
    /// `max_hops` cannot take another hop (it would arrive with `hops > max_hops`).
    pub fn advance(&self, local_pop: &str) -> Result<Self, MeshLoopError> {
        let lp = local_pop.trim().to_ascii_lowercase();
        if !lp.is_empty() && self.visited.iter().any(|p| p.eq_ignore_ascii_case(&lp)) {
            return Err(MeshLoopError::LoopDetected { pop_id: lp });
        }
        if self.hops >= self.max_hops {
            return Err(MeshLoopError::MaxHopsExceeded {
                hops: self.hops,
                max_hops: self.max_hops,
            });
        }
        let mut visited: Vec<String> = self
            .visited
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        if !lp.is_empty() && !visited.contains(&lp) {
            visited.push(lp);
        }
        Ok(Self {
            hops: self.hops.saturating_add(1),
            max_hops: self.max_hops,
            visited,
        })
    }

    /// Returns true if `peer` has already been visited in this forwarding chain.
    pub fn has_visited_peer(&self, peer: &Peer) -> bool {
        self.visited.iter().any(|v| peer.matches_id(v))
    }

    /// Format visited list for `X-Opentun-Visited`.
    pub fn visited_header_value(&self) -> String {
        self.visited.join(",")
    }
}

/// Alias for `Peer`.
pub type PeerInfo = Peer;
pub type Pop = Peer;
pub type PopInfo = Peer;
pub type MeshPeer = Peer;
pub type EdgePeer = Peer;
pub type PeerNode = Peer;
pub type Node = Peer;
pub type PeerStatus = PeerHealth;

/// Default TTL (seconds) before unrefreshed remote PoP placement entries are pruned.
pub const DEFAULT_PLACEMENT_TTL_SECS: u64 = 60;

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A collection of peers with gossip/health state and tunnel-to-PoP placement directory.
#[derive(Debug, Clone)]
pub struct Mesh {
    peers: Arc<Mutex<Vec<Peer>>>,
    anycast_address: Arc<Mutex<Option<String>>>,
    local_id: Arc<Mutex<Option<String>>>,
    region: Arc<Mutex<Option<String>>>,
    /// Placement directory: `pop_id -> routing keys (tunnel_id hex or account_tag)`.
    pop_tunnels: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
    /// Remote hostname directory: `pop_id -> (normalized_host -> tunnel_id hex)`.
    pop_hosts: Arc<Mutex<BTreeMap<String, BTreeMap<String, String>>>>,
    /// Last refresh unix timestamp (seconds) per `pop_id` for TTL eviction.
    pop_updated_at: Arc<Mutex<BTreeMap<String, u64>>>,
    /// Consecutive transient forwarding failures per normalized peer identifier.
    consecutive_failures: Arc<Mutex<BTreeMap<String, u32>>>,
}

impl Mesh {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_anycast(anycast: impl Into<String>) -> Self {
        Self {
            peers: Arc::new(Mutex::new(Vec::new())),
            anycast_address: Arc::new(Mutex::new(Some(anycast.into()))),
            local_id: Arc::new(Mutex::new(None)),
            region: Arc::new(Mutex::new(None)),
            pop_tunnels: Arc::new(Mutex::new(BTreeMap::new())),
            pop_hosts: Arc::new(Mutex::new(BTreeMap::new())),
            pop_updated_at: Arc::new(Mutex::new(BTreeMap::new())),
            consecutive_failures: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn with_peers(peers: Vec<Peer>) -> Self {
        Self {
            peers: Arc::new(Mutex::new(peers)),
            anycast_address: Arc::new(Mutex::new(None)),
            local_id: Arc::new(Mutex::new(None)),
            region: Arc::new(Mutex::new(None)),
            pop_tunnels: Arc::new(Mutex::new(BTreeMap::new())),
            pop_hosts: Arc::new(Mutex::new(BTreeMap::new())),
            pop_updated_at: Arc::new(Mutex::new(BTreeMap::new())),
            consecutive_failures: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn anycast_address(&self) -> Option<String> {
        self.anycast_address
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn anycast_handle(&self) -> Arc<Mutex<Option<String>>> {
        self.anycast_address.clone()
    }

    pub fn anycast_arc(&self) -> Arc<Mutex<Option<String>>> {
        self.anycast_address.clone()
    }

    pub fn set_anycast_address(&self, addr: impl Into<String>) {
        *self
            .anycast_address
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(addr.into());
    }

    pub fn anycast(&self) -> Option<String> {
        self.anycast_address()
    }

    pub fn local_id(&self) -> Option<String> {
        self.local_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_local_id(&self, id: impl Into<String>) {
        *self.local_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(id.into());
    }

    pub fn region(&self) -> Option<String> {
        self.region
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_region(&self, region: impl Into<String>) {
        *self.region.lock().unwrap_or_else(|e| e.into_inner()) = Some(region.into());
    }

    pub fn add_peer(&self, peer: Peer) {
        let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        // replace existing by id (empty ids still replace each other)
        g.retain(|p| p.id != peer.id);
        g.push(peer);
    }

    pub fn register_peer(&self, peer: Peer) {
        self.add_peer(peer);
    }

    pub fn insert_peer(&self, peer: Peer) {
        self.add_peer(peer);
    }

    pub fn upsert_peer(&self, peer: Peer) {
        self.add_peer(peer);
    }

    pub fn remove_peer(&self, id: &str) -> bool {
        let removed_pops: Vec<String>;
        let removed_addrs: Vec<String>;
        let changed = {
            let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            let before = g.len();
            removed_pops = g
                .iter()
                .filter(|p| p.matches_id(id))
                .map(|p| p.canonical_pop_id().to_string())
                .collect();
            removed_addrs = g
                .iter()
                .filter(|p| p.matches_id(id))
                .map(|p| p.addr.clone())
                .filter(|a| !a.is_empty())
                .collect();
            g.retain(|p| !p.matches_id(id));
            g.len() != before
        };
        {
            let mut fails = self
                .consecutive_failures
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            fails.remove(&id.to_ascii_lowercase());
            for pop in &removed_pops {
                fails.remove(&pop.to_ascii_lowercase());
            }
            for addr in &removed_addrs {
                fails.remove(&addr.to_ascii_lowercase());
            }
        }
        for pop in removed_pops {
            self.remove_pop_placements(&pop);
        }
        changed
    }

    pub fn delete_peer(&self, id: &str) -> bool {
        self.remove_peer(id)
    }

    pub fn peers(&self) -> Vec<Peer> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Shared handle to the underlying peer storage, so external containers
    /// (e.g. EdgeState aliases) can read the canonical Mesh state directly.
    pub fn peers_handle(&self) -> Arc<Mutex<Vec<Peer>>> {
        self.peers.clone()
    }

    pub fn peers_arc(&self) -> Arc<Mutex<Vec<Peer>>> {
        self.peers.clone()
    }

    pub fn peer_list(&self) -> Vec<Peer> {
        self.peers()
    }

    pub fn list_peers(&self) -> Vec<Peer> {
        self.peers()
    }

    pub fn all_peers(&self) -> Vec<Peer> {
        self.peers()
    }

    pub fn healthy_peers(&self) -> Vec<Peer> {
        self.peers()
            .into_iter()
            .filter(|p| p.effective_health())
            .collect()
    }

    pub fn available_peers(&self) -> Vec<Peer> {
        self.healthy_peers()
    }

    pub fn update_health(&self, id: &str, healthy: bool) {
        let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        for p in g.iter_mut() {
            if p.id == id || p.name == id || p.pop == id || p.pop_id == id {
                p.healthy = healthy;
                p.is_healthy = healthy;
                p.available = healthy;
                p.up = healthy;
                p.status = if healthy {
                    PeerHealth::Healthy
                } else {
                    PeerHealth::Unhealthy
                };
            }
        }
    }

    pub fn set_health(&self, id: &str, healthy: bool) {
        self.update_health(id, healthy);
    }

    pub fn mark_healthy(&self, id: &str) {
        self.update_health(id, true);
    }

    pub fn mark_unhealthy(&self, id: &str) {
        self.update_health(id, false);
    }

    pub fn propagate_health(&self, id: &str, healthy: bool) {
        // Gossip: update local state; in a real impl would broadcast.
        self.update_health(id, healthy);
    }

    pub fn gossip_health(&self, id: &str, healthy: bool) {
        self.propagate_health(id, healthy);
    }

    pub fn discover_peers(&self, peers: Vec<Peer>) {
        for p in peers {
            self.add_peer(p);
        }
    }

    pub fn gossip(&self, peers: Vec<Peer>) {
        self.discover_peers(peers);
    }

    /// Select best peer by load then latency.
    pub fn select_peer(&self) -> Option<Peer> {
        select_peer(&self.peers())
    }

    pub fn select(&self) -> Option<Peer> {
        self.select_peer()
    }

    pub fn pick(&self) -> Option<Peer> {
        self.select_peer()
    }

    pub fn choose(&self) -> Option<Peer> {
        self.select_peer()
    }

    pub fn best_peer(&self) -> Option<Peer> {
        self.select_peer()
    }

    pub fn least_loaded(&self) -> Option<Peer> {
        self.select_peer()
    }

    /// Update a peer's discovered identity (`pop_id` / `region`) strictly by its mesh address.
    ///
    /// Returns `true` if the identity matches or was safely bound, or `false` if:
    /// - `addr` or `pop_id` is empty,
    /// - another peer at a different address already owns `pop_id` (anti-spoofing), or
    /// - the peer at `addr` was already bound to a different non-address `pop_id`.
    pub fn upsert_peer_identity(&self, addr: &str, pop_id: &str, region: Option<&str>) -> bool {
        let addr = addr.trim();
        let pop_id = pop_id.trim();
        if addr.is_empty() || pop_id.is_empty() {
            return false;
        }
        let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        // Reject if another peer at a different address already owns `pop_id`.
        if g.iter()
            .any(|p| !p.addr.eq_ignore_ascii_case(addr) && p.pop_id.eq_ignore_ascii_case(pop_id))
        {
            return false;
        }
        for p in g.iter_mut() {
            if p.addr.eq_ignore_ascii_case(addr) {
                // Allow initial binding when `pop_id` is empty or still equals the raw `addr`,
                // or idempotent re-confirmation of the same `pop_id`.
                let already_bound = !p.pop_id.is_empty()
                    && !p.pop_id.eq_ignore_ascii_case(&p.addr)
                    && !p.pop_id.eq_ignore_ascii_case(pop_id);
                if already_bound {
                    return false;
                }
                p.pop_id = pop_id.to_string();
                p.pop = pop_id.to_string();
                p.name = pop_id.to_string();
                if let Some(r) = region.filter(|s| !s.trim().is_empty()) {
                    p.region = r.to_string();
                }
                return true;
            }
        }
        false
    }

    /// Record an active health/RTT probe result for a peer.
    pub fn update_peer_probe(
        &self,
        id: &str,
        healthy: bool,
        rtt_ms: u64,
        load: usize,
        now_secs: u64,
    ) {
        let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        for p in g.iter_mut() {
            if p.matches_id(id) {
                p.healthy = healthy;
                p.is_healthy = healthy;
                p.available = healthy;
                p.up = healthy;
                p.status = if healthy {
                    PeerHealth::Healthy
                } else {
                    PeerHealth::Unhealthy
                };
                if healthy {
                    p.latency_ms = rtt_ms;
                    p.rtt_ms = rtt_ms;
                    p.load = load;
                    p.connections = load;
                    p.in_flight = load;
                    p.active_connections = load;
                    p.last_seen = now_secs;
                }
            }
        }
        if healthy {
            self.record_peer_success(id);
        }
    }

    /// Reset consecutive transient failure count for `id` after a successful probe or forward.
    pub fn record_peer_success(&self, id: &str) {
        let key = id.trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.consecutive_failures
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        }
    }

    /// Record a transient forwarding error for `id`. Marks the peer unhealthy only after
    /// `threshold` consecutive failures (minimum 1) to avoid flapping on transient blips.
    /// Returns `true` if the peer was marked unhealthy.
    pub fn record_peer_transient_failure(&self, id: &str, threshold: u32) -> bool {
        let key = id.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        let limit = threshold.max(1);
        let count = {
            let mut map = self
                .consecutive_failures
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        if count >= limit {
            self.record_peer_failure(id);
            true
        } else {
            false
        }
    }

    /// Passive failure detector: immediately mark a peer unhealthy on hard failure.
    pub fn record_peer_failure(&self, id: &str) {
        let mut g = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        for p in g.iter_mut() {
            if p.matches_id(id) {
                p.healthy = false;
                p.is_healthy = false;
                p.available = false;
                p.up = false;
                p.status = PeerHealth::Unhealthy;
            }
        }
    }

    /// Register a single tunnel/routing key placement on `pop_id`.
    pub fn register_placement(&self, tunnel_key: &str, pop_id: &str) {
        let key = tunnel_key.trim().to_ascii_lowercase();
        let pop = pop_id.trim().to_string();
        if key.is_empty() || pop.is_empty() {
            return;
        }
        {
            let mut g = self.pop_tunnels.lock().unwrap_or_else(|e| e.into_inner());
            let list = g.entry(pop.clone()).or_default();
            if !list.iter().any(|k| k == &key) {
                list.push(key);
            }
        }
        self.pop_updated_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pop, now_unix_secs());
    }

    /// Unregister a single tunnel/routing key placement from `pop_id`.
    pub fn unregister_placement(&self, tunnel_key: &str, pop_id: &str) {
        let key = tunnel_key.trim().to_ascii_lowercase();
        let pop = pop_id.trim();
        let mut emptied = false;
        {
            let mut g = self.pop_tunnels.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(list) = g.get_mut(pop) {
                list.retain(|k| k != &key);
                if list.is_empty() {
                    g.remove(pop);
                    emptied = true;
                }
            }
        }
        if emptied {
            let hosts_empty = !self
                .pop_hosts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(pop);
            if hosts_empty {
                self.pop_updated_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(pop);
            }
        }
    }

    /// Remove all tunnel and hostname placements associated with `pop_id`.
    pub fn remove_pop_placements(&self, pop_id: &str) {
        let pop = pop_id.trim();
        if pop.is_empty() {
            return;
        }
        self.pop_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, _| !k.eq_ignore_ascii_case(pop));
        self.pop_hosts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, _| !k.eq_ignore_ascii_case(pop));
        self.pop_updated_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, _| !k.eq_ignore_ascii_case(pop));
    }

    /// Prune placement directory entries older than `ttl_secs` relative to `now_secs`.
    /// Returns the number of stale PoP entries removed.
    pub fn prune_stale_placements(&self, now_secs: u64, ttl_secs: u64) -> usize {
        let stale_pops: Vec<String> = {
            let g = self
                .pop_updated_at
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            g.iter()
                .filter(|(_, &updated)| now_secs.saturating_sub(updated) > ttl_secs)
                .map(|(pop, _)| pop.clone())
                .collect()
        };
        let count = stale_pops.len();
        for pop in stale_pops {
            self.remove_pop_placements(&pop);
        }
        count
    }

    /// Returns true if `peer` is currently recorded as hosting `tunnel_key` in the placement directory.
    pub fn peer_owns_tunnel(&self, peer: &Peer, tunnel_key: &str) -> bool {
        let pops = self.pops_for_tunnel(tunnel_key);
        pops.iter().any(|pop| peer.matches_id(pop))
    }

    /// Atomically replace the advertised tunnel keys and hostname mappings for `pop_id`.
    pub fn replace_pop_placements(
        &self,
        pop_id: &str,
        tunnel_keys: &[String],
        hostnames: &BTreeMap<String, String>,
    ) {
        let pop = pop_id.trim().to_string();
        if pop.is_empty() {
            return;
        }
        let mut normalized_keys: Vec<String> = tunnel_keys
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        normalized_keys.sort();
        normalized_keys.dedup();
        let keys_empty = normalized_keys.is_empty();

        {
            let mut g = self.pop_tunnels.lock().unwrap_or_else(|e| e.into_inner());
            if keys_empty {
                g.remove(&pop);
            } else {
                g.insert(pop.clone(), normalized_keys);
            }
        }

        let mut normalized_hosts = BTreeMap::new();
        for (host, tid) in hostnames {
            let h = crate::strip_port(host.trim()).to_ascii_lowercase();
            let t = tid.trim().to_ascii_lowercase();
            if !h.is_empty() && !t.is_empty() {
                normalized_hosts.insert(h, t);
            }
        }
        let hosts_empty = normalized_hosts.is_empty();
        {
            let mut g = self.pop_hosts.lock().unwrap_or_else(|e| e.into_inner());
            if hosts_empty {
                g.remove(&pop);
            } else {
                g.insert(pop.clone(), normalized_hosts);
            }
        }

        let mut updated = self
            .pop_updated_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if keys_empty && hosts_empty {
            updated.remove(&pop);
        } else {
            updated.insert(pop, now_unix_secs());
        }
    }

    /// Return all `pop_id`s currently advertising `tunnel_key`.
    pub fn pops_for_tunnel(&self, tunnel_key: &str) -> Vec<String> {
        let key = tunnel_key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Vec::new();
        }
        let g = self.pop_tunnels.lock().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .filter(|(_, keys)| keys.iter().any(|k| k == &key))
            .map(|(pop, _)| pop.clone())
            .collect()
    }

    /// Return all healthy remote peers that advertise `tunnel_key`, excluding `local_id`
    /// and any PoP in `exclude_pops`, ordered by `(latency_ms, load, id)`.
    pub fn peers_for_tunnel(&self, tunnel_key: &str, exclude_pops: &[String]) -> Vec<Peer> {
        let pops = self.pops_for_tunnel(tunnel_key);
        if pops.is_empty() {
            return Vec::new();
        }
        let local = self.local_id();
        let peers = self.peers();
        let mut matched: Vec<Peer> = peers
            .into_iter()
            .filter(|p| p.effective_health())
            .filter(|p| local.as_deref().map(|l| !p.matches_id(l)).unwrap_or(true))
            .filter(|p| !exclude_pops.iter().any(|ex| p.matches_id(ex)))
            .filter(|p| pops.iter().any(|pop| p.matches_id(pop)))
            .collect();
        matched.sort_by_key(|p| {
            (
                p.effective_latency(),
                p.effective_load() as u64,
                p.id.clone(),
            )
        });
        matched
    }

    /// Resolve a hostname across gossiped remote PoP host tables (exact match, then `*.domain`).
    /// Returns `(tunnel_id_hex, healthy_peers)` sorted by RTT/load.
    pub fn resolve_host_placement(
        &self,
        host: &str,
        exclude_pops: &[String],
    ) -> Option<(String, Vec<Peer>)> {
        let norm = crate::strip_port(host.trim()).to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        let local = self.local_id();
        let hosts_guard = self.pop_hosts.lock().unwrap_or_else(|e| e.into_inner());
        let mut matched_tid: Option<String> = None;
        let mut matched_pops: Vec<String> = Vec::new();
        // Pass 1: exact match.
        for (pop, map) in hosts_guard.iter() {
            if local
                .as_deref()
                .map(|l| l.eq_ignore_ascii_case(pop))
                .unwrap_or(false)
            {
                continue;
            }
            if let Some(tid) = map.get(&norm) {
                matched_tid.get_or_insert_with(|| tid.clone());
                matched_pops.push(pop.clone());
            }
        }
        // Pass 2: single-label wildcard match (`*.domain`).
        if matched_pops.is_empty() {
            for (pop, map) in hosts_guard.iter() {
                if local
                    .as_deref()
                    .map(|l| l.eq_ignore_ascii_case(pop))
                    .unwrap_or(false)
                {
                    continue;
                }
                for (pat, tid) in map {
                    if let Some(suffix) = pat.strip_prefix("*.") {
                        if let Some(prefix) = norm.strip_suffix(suffix) {
                            if let Some(label) = prefix.strip_suffix('.') {
                                if !label.is_empty() && !label.contains('.') {
                                    matched_tid.get_or_insert_with(|| tid.clone());
                                    matched_pops.push(pop.clone());
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        drop(hosts_guard);
        let tid = matched_tid?;
        let peers = self.peers();
        let mut healthy: Vec<Peer> = peers
            .into_iter()
            .filter(|p| p.effective_health())
            .filter(|p| local.as_deref().map(|l| !p.matches_id(l)).unwrap_or(true))
            .filter(|p| !exclude_pops.iter().any(|ex| p.matches_id(ex)))
            .filter(|p| matched_pops.iter().any(|pop| p.matches_id(pop)))
            .collect();
        healthy.sort_by_key(|p| {
            (
                p.effective_latency(),
                p.effective_load() as u64,
                p.id.clone(),
            )
        });
        if healthy.is_empty() {
            None
        } else {
            Some((tid, healthy))
        }
    }

    /// Route a request/tunnel/host to a peer: prefers placement-directory matches
    /// (lowest RTT healthy peer holding the tunnel/host), falling back to
    /// consistent hashing across healthy peers when no placement is known.
    pub fn route(&self, key: &str) -> Option<Peer> {
        if let Some(peer) = self.peers_for_tunnel(key, &[]).into_iter().next() {
            return Some(peer);
        }
        if let Some((_, peers)) = self.resolve_host_placement(key, &[]) {
            if let Some(peer) = peers.into_iter().next() {
                return Some(peer);
            }
        }
        route_to_peer(key, &self.peers())
    }

    pub fn route_host(&self, host: &str) -> Option<Peer> {
        self.route(host)
    }

    pub fn route_request(&self, host: &str) -> Option<Peer> {
        self.route(host)
    }

    pub fn peer_for_host(&self, host: &str) -> Option<Peer> {
        self.route(host)
    }

    pub fn forward_target(&self, host: &str) -> Option<String> {
        self.route(host).map(|p| p.addr.clone())
    }

    pub fn len(&self) -> usize {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for Mesh {
    fn default() -> Self {
        Self {
            peers: Arc::new(Mutex::new(Vec::new())),
            anycast_address: Arc::new(Mutex::new(None)),
            local_id: Arc::new(Mutex::new(None)),
            region: Arc::new(Mutex::new(None)),
            pop_tunnels: Arc::new(Mutex::new(BTreeMap::new())),
            pop_hosts: Arc::new(Mutex::new(BTreeMap::new())),
            pop_updated_at: Arc::new(Mutex::new(BTreeMap::new())),
            consecutive_failures: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

/// Free function: select best peer.
pub fn select_peer(peers: &[Peer]) -> Option<Peer> {
    let healthy: Vec<&Peer> = peers.iter().filter(|p| p.effective_health()).collect();
    let candidates = if healthy.is_empty() {
        peers.iter().collect()
    } else {
        healthy
    };
    candidates
        .into_iter()
        .min_by_key(|p| {
            (
                p.effective_load() as u64,
                p.effective_latency(),
                p.id.clone(),
            )
        })
        .cloned()
}

pub fn select_best_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn select_least_loaded_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn pick_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn choose_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn best_peer(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

/// Free function: route a key to a peer (consistent hash).
pub fn route_to_peer(key: &str, peers: &[Peer]) -> Option<Peer> {
    let healthy: Vec<&Peer> = peers.iter().filter(|p| p.effective_health()).collect();
    let candidates = if healthy.is_empty() {
        peers.iter().collect()
    } else {
        healthy
    };
    if candidates.is_empty() {
        return None;
    }
    // Stable hash (FNV-1a 64-bit) so routing is consistent across processes.
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let idx = (hash as usize) % candidates.len();
    Some(candidates[idx].clone())
}

pub fn route_host(key: &str, peers: &[Peer]) -> Option<Peer> {
    route_to_peer(key, peers)
}

pub fn route_request(key: &str, peers: &[Peer]) -> Option<Peer> {
    route_to_peer(key, peers)
}

pub fn peer_for_host(key: &str, peers: &[Peer]) -> Option<Peer> {
    route_to_peer(key, peers)
}

pub fn forward_target(key: &str, peers: &[Peer]) -> Option<String> {
    route_to_peer(key, peers).map(|p| p.addr.clone())
}

/// Gossip message for health propagation.
#[derive(Debug, Clone, Default)]
pub struct GossipMessage {
    pub peer_id: String,
    pub healthy: bool,
    pub load: usize,
    pub latency_ms: u64,
}

pub fn gossip_update(peers: &mut [Peer], msg: &GossipMessage) {
    for p in peers.iter_mut() {
        if p.id == msg.peer_id
            || p.name == msg.peer_id
            || p.pop == msg.peer_id
            || p.pop_id == msg.peer_id
        {
            p.healthy = msg.healthy;
            p.is_healthy = msg.healthy;
            p.available = msg.healthy;
            p.up = msg.healthy;
            p.status = if msg.healthy {
                PeerHealth::Healthy
            } else {
                PeerHealth::Unhealthy
            };
            if msg.load > 0 {
                p.load = msg.load;
            }
            if msg.latency_ms > 0 {
                p.latency_ms = msg.latency_ms;
                p.rtt_ms = msg.latency_ms;
            }
        }
    }
}

/// Alias module-level type.
pub type MeshNetwork = Mesh;
pub type PeerMesh = Mesh;
pub type PopMesh = Mesh;
pub type Gossip = Mesh;
pub type PeerRegistry = Mesh;
pub type PeerSelector = Mesh;

// Free-function aliases with common names.
pub fn peer_selection(peers: &[Peer]) -> Option<Peer> {
    select_peer(peers)
}

pub fn peer_routing(key: &str, peers: &[Peer]) -> Option<Peer> {
    route_to_peer(key, peers)
}

// BTreeMap helper for determinism in tests.
pub fn peers_by_id(peers: &[Peer]) -> BTreeMap<String, Peer> {
    peers.iter().cloned().map(|p| (p.id.clone(), p)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_healthy_least_loaded() {
        let p1 = Peer::new("p1", "10.0.0.1:4433").with_load(5);
        let mut p2 = Peer::new("p2", "10.0.0.2:4433").with_load(1);
        p2.healthy = true;
        let p3 = Peer::new("p3", "10.0.0.3:4433")
            .with_load(2)
            .with_health(false);
        let peers = vec![p1, p2, p3];
        let sel = select_peer(&peers).unwrap();
        assert_eq!(sel.id, "p2");
    }

    #[test]
    fn routes_consistently() {
        let peers = vec![Peer::new("p1", "a"), Peer::new("p2", "b")];
        let r1 = route_to_peer("host.example.com", &peers).unwrap();
        let r2 = route_to_peer("host.example.com", &peers).unwrap();
        assert_eq!(r1.id, r2.id);
    }

    #[test]
    fn gossip_updates_health() {
        let mut peers = vec![Peer::new("p1", "a")];
        gossip_update(
            &mut peers,
            &GossipMessage {
                peer_id: "p1".into(),
                healthy: false,
                ..Default::default()
            },
        );
        assert!(!peers[0].effective_health());
    }

    #[test]
    fn mesh_wrapper() {
        let mesh = Mesh::new();
        mesh.add_peer(Peer::new("p1", "a"));
        assert_eq!(mesh.len(), 1);
        assert!(mesh.select_peer().is_some());
        assert!(mesh.route("host").is_some());
    }

    #[test]
    fn peer_effective_health_and_load() {
        let p = Peer::new("p", "a")
            .with_load(3)
            .with_latency(5)
            .with_health(true);
        assert!(p.effective_health());
        assert_eq!(p.effective_load(), 3);
        assert_eq!(p.effective_latency(), 5);
        let mut p2 = Peer::new("p2", "b").with_load(0);
        p2.connections = 4;
        assert_eq!(p2.effective_load(), 4);
    }

    #[test]
    fn peer_health_unknown_is_healthy() {
        assert!(PeerHealth::Unknown.is_healthy());
        assert!(PeerHealth::Healthy.is_healthy());
        assert!(!PeerHealth::Unhealthy.is_healthy());
    }

    #[test]
    fn mesh_anycast_and_region() {
        let mesh = Mesh::with_anycast("10.0.0.1");
        assert_eq!(mesh.anycast_address(), Some("10.0.0.1".to_string()));
        mesh.set_region("us-east");
        assert_eq!(mesh.region(), Some("us-east".to_string()));
        mesh.set_local_id("edge-1");
        assert_eq!(mesh.local_id(), Some("edge-1".to_string()));
    }

    #[test]
    fn mesh_add_remove_peers() {
        let mesh = Mesh::new();
        mesh.add_peer(Peer::new("p1", "a"));
        mesh.add_peer(Peer::new("p2", "b"));
        assert_eq!(mesh.len(), 2);
        assert!(mesh.remove_peer("p1"));
        assert_eq!(mesh.len(), 1);
        assert!(!mesh.remove_peer("nope"));
    }

    #[test]
    fn mesh_healthy_peers_filters_unhealthy() {
        let mesh = Mesh::new();
        mesh.add_peer(Peer::new("healthy", "a").with_health(true));
        mesh.add_peer(Peer::new("dead", "b").with_health(false));
        assert_eq!(mesh.healthy_peers().len(), 1);
        assert_eq!(mesh.healthy_peers()[0].id, "healthy");
    }

    #[test]
    fn mesh_with_peers_and_aliases() {
        let mesh = Mesh::with_peers(vec![Peer::new("p1", "a")]);
        assert_eq!(mesh.all_peers().len(), 1);
        assert_eq!(mesh.peer_list().len(), 1);
        assert_eq!(mesh.list_peers().len(), 1);
    }

    #[test]
    fn mesh_aliases_and_discover() {
        let mesh = Mesh::new();
        mesh.gossip(vec![Peer::new("p1", "a")]);
        assert_eq!(mesh.len(), 1);
        mesh.discover_peers(vec![Peer::new("p2", "b")]);
        assert_eq!(mesh.len(), 2);
        assert!(mesh.select().is_some());
        assert!(mesh.pick().is_some());
        assert!(mesh.choose().is_some());
        assert!(mesh.best_peer().is_some());
        assert!(mesh.least_loaded().is_some());
        assert!(mesh.route("host").is_some());
        assert!(mesh.route_host("host").is_some());
        assert!(mesh.route_request("host").is_some());
        assert!(mesh.peer_for_host("host").is_some());
        assert!(mesh.forward_target("host").is_some());
        assert!(!mesh.is_empty());
    }

    #[test]
    fn mesh_health_update_and_remove() {
        let mesh = Mesh::new();
        mesh.add_peer(Peer::new("p1", "a"));
        mesh.update_health("p1", false);
        assert!(!mesh.healthy_peers().iter().any(|p| p.id == "p1"));
        mesh.mark_healthy("p1");
        assert!(mesh.healthy_peers().iter().any(|p| p.id == "p1"));
        mesh.set_health("p1", false);
        assert!(!mesh.healthy_peers().iter().any(|p| p.id == "p1"));
        mesh.set_health("p1", true);
        mesh.propagate_health("p1", true);
        assert!(mesh.healthy_peers().iter().any(|p| p.id == "p1"));
        assert!(mesh.remove_peer("p1"));
    }

    #[test]
    fn free_function_aliases() {
        let peers = vec![Peer::new("p1", "a"), Peer::new("p2", "b")];
        assert!(select_best_peer(&peers).is_some());
        assert!(select_least_loaded_peer(&peers).is_some());
        assert!(pick_peer(&peers).is_some());
        assert!(choose_peer(&peers).is_some());
        assert!(best_peer(&peers).is_some());
        assert!(route_host("k", &peers).is_some());
        assert!(route_request("k", &peers).is_some());
        assert!(peer_for_host("k", &peers).is_some());
        assert!(forward_target("k", &peers).is_some());
    }

    #[test]
    fn peer_health_is_healthy_all_variants() {
        assert!(PeerHealth::Unknown.is_healthy());
        assert!(PeerHealth::Healthy.is_healthy());
        assert!(!PeerHealth::Unhealthy.is_healthy());
    }

    #[test]
    fn peer_aliases_handles_and_fallbacks() {
        let mut p = Peer::default().with_region("eu-west");
        assert_eq!(p.region, "eu-west");
        p.in_flight = 7;
        assert_eq!(p.effective_load(), 7);
        p.active_connections = 9;
        assert_eq!(p.effective_load(), 9);
        p.rtt_ms = 12;
        assert_eq!(p.effective_latency(), 12);

        let mesh = Mesh::new();
        mesh.set_anycast_address("203.0.113.1");
        assert_eq!(mesh.anycast(), Some("203.0.113.1".to_string()));
        assert_eq!(
            *mesh.anycast_handle().lock().unwrap(),
            Some("203.0.113.1".to_string())
        );
        assert_eq!(
            *mesh.anycast_arc().lock().unwrap(),
            Some("203.0.113.1".to_string())
        );

        mesh.register_peer(Peer::new("p1", "10.0.0.1:443"));
        mesh.insert_peer(Peer::new("p2", "10.0.0.2:443"));
        mesh.upsert_peer(Peer::new("p2", "10.0.0.2:8443"));
        assert_eq!(mesh.peers_handle().lock().unwrap().len(), 2);
        assert_eq!(mesh.peers_arc().lock().unwrap().len(), 2);
        assert_eq!(mesh.available_peers().len(), 2);

        mesh.mark_unhealthy("p1");
        assert_eq!(mesh.available_peers().len(), 1);
        mesh.gossip_health("p1", true);
        assert_eq!(mesh.available_peers().len(), 2);
        assert!(mesh.delete_peer("p1"));
        assert_eq!(mesh.len(), 1);

        let mut dead = vec![Peer::new("d1", "a").with_health(false)];
        gossip_update(
            &mut dead,
            &GossipMessage {
                peer_id: "d1".into(),
                healthy: false,
                load: 3,
                latency_ms: 25,
            },
        );
        assert_eq!(dead[0].load, 3);
        assert_eq!(dead[0].latency_ms, 25);
        assert_eq!(peer_selection(&dead).unwrap().id, "d1");
        assert_eq!(peer_routing("k", &dead).unwrap().id, "d1");
        assert!(route_to_peer("k", &[]).is_none());
        assert!(peers_by_id(&dead).contains_key("d1"));
    }

    #[test]
    fn mesh_forward_guard_enforces_hops_and_visited_loops() {
        let g = MeshForwardGuard::new(2);
        assert!(g.validate_inbound("pop-a").is_ok());
        let g1 = g.advance("pop-a").unwrap();
        assert_eq!(g1.hops, 1);
        assert_eq!(g1.visited, vec!["pop-a"]);
        assert_eq!(
            g1.validate_inbound("pop-a"),
            Err(MeshLoopError::LoopDetected {
                pop_id: "pop-a".into()
            })
        );
        assert!(g1.validate_inbound("pop-b").is_ok());

        let g2 = g1.advance("pop-b").unwrap();
        assert_eq!(g2.hops, 2);
        assert_eq!(g2.visited_header_value(), "pop-a,pop-b");
        assert!(g2.validate_inbound("pop-c").is_ok());
        assert_eq!(
            g2.advance("pop-c"),
            Err(MeshLoopError::MaxHopsExceeded {
                hops: 2,
                max_hops: 2
            })
        );

        let parsed = MeshForwardGuard::from_headers(Some("3"), Some("pop-a, pop-b"), 2);
        assert_eq!(
            parsed.validate_inbound("pop-c"),
            Err(MeshLoopError::MaxHopsExceeded {
                hops: 3,
                max_hops: 2
            })
        );
    }

    #[test]
    fn mesh_placement_directory_and_rtt_ordering() {
        let mesh = Mesh::new();
        mesh.set_local_id("pop-a");
        mesh.add_peer(Peer::new("10.0.0.2:7845", "10.0.0.2:7845"));
        mesh.add_peer(Peer::new("10.0.0.3:7845", "10.0.0.3:7845"));

        mesh.upsert_peer_identity("10.0.0.2:7845", "pop-b", Some("us-east"));
        mesh.upsert_peer_identity("10.0.0.3:7845", "pop-c", Some("eu-west"));
        mesh.update_peer_probe("10.0.0.2:7845", true, 40, 2, 1_700_000_000);
        mesh.update_peer_probe("10.0.0.3:7845", true, 12, 1, 1_700_000_000);

        let mut hosts = BTreeMap::new();
        hosts.insert("*.mesh.local".to_string(), "tid-1".to_string());
        mesh.replace_pop_placements("pop-b", &["tid-1".to_string()], &hosts);
        mesh.replace_pop_placements("pop-c", &["tid-1".to_string()], &hosts);

        // Lower-RTT peer (pop-c) is selected first.
        let peers = mesh.peers_for_tunnel("tid-1", &[]);
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].pop_id, "pop-c");
        assert_eq!(peers[1].pop_id, "pop-b");

        // Wildcard hostname placement resolves to pop-c first.
        let (tid, host_peers) = mesh
            .resolve_host_placement("api.mesh.local:443", &[])
            .unwrap();
        assert_eq!(tid, "tid-1");
        assert_eq!(host_peers[0].pop_id, "pop-c");

        // Excluding visited pop-c returns only pop-b.
        let excl = mesh.peers_for_tunnel("tid-1", &["pop-c".to_string()]);
        assert_eq!(excl.len(), 1);
        assert_eq!(excl[0].pop_id, "pop-b");

        // Passive failure on pop-c causes route() to pick pop-b.
        mesh.record_peer_failure("pop-c");
        assert_eq!(mesh.route("tid-1").unwrap().pop_id, "pop-b");
    }

    #[test]
    fn mesh_forward_guard_normalizes_visited_case() {
        let g = MeshForwardGuard::from_headers(Some("1"), Some("Pop-A, pop-a, PoP-B"), 3);
        assert_eq!(g.visited, vec!["pop-a", "pop-b"]);
        assert_eq!(
            g.validate_inbound("POP-A"),
            Err(MeshLoopError::LoopDetected {
                pop_id: "pop-a".into()
            })
        );
        let g2 = g.advance("Pop-C").unwrap();
        assert_eq!(g2.visited, vec!["pop-a", "pop-b", "pop-c"]);
        assert_eq!(g2.visited_header_value(), "pop-a,pop-b,pop-c");
    }

    #[test]
    fn mesh_prunes_stale_placements_and_cleans_removed_peers() {
        let mesh = Mesh::new();
        let peer_b = Peer::new("pop-b", "10.0.0.2:7845");
        let peer_c = Peer::new("pop-c", "10.0.0.3:7845");
        mesh.add_peer(peer_b.clone());
        mesh.add_peer(peer_c.clone());

        let mut hosts = BTreeMap::new();
        hosts.insert("a.mesh.local".to_string(), "tid-a".to_string());
        mesh.replace_pop_placements("pop-b", &["tid-a".to_string()], &hosts);
        mesh.register_placement("tid-c", "pop-c");

        assert!(mesh.peer_owns_tunnel(&peer_b, "tid-a"));
        assert!(!mesh.peer_owns_tunnel(&peer_b, "tid-c"));
        assert!(mesh.peer_owns_tunnel(&peer_c, "tid-c"));

        // Removing peer_b cleans up its placements.
        assert!(mesh.remove_peer("pop-b"));
        assert!(mesh.pops_for_tunnel("tid-a").is_empty());
        assert!(mesh.resolve_host_placement("a.mesh.local", &[]).is_none());

        // Pruning with a future timestamp beyond TTL evicts pop-c's stale placements.
        let future = now_unix_secs() + DEFAULT_PLACEMENT_TTL_SECS + 10;
        let pruned = mesh.prune_stale_placements(future, DEFAULT_PLACEMENT_TTL_SECS);
        assert_eq!(pruned, 1);
        assert!(mesh.pops_for_tunnel("tid-c").is_empty());
        assert!(!mesh.peer_owns_tunnel(&peer_c, "tid-c"));
    }

    #[test]
    fn upsert_peer_identity_prevents_spoofing_and_max_hops_zero_is_guarded() {
        let mesh = Mesh::new();
        mesh.add_peer(Peer::new("10.0.0.2:7845", "10.0.0.2:7845"));
        mesh.add_peer(Peer::new("10.0.0.3:7845", "10.0.0.3:7845"));

        // Initial binding by exact address succeeds.
        assert!(mesh.upsert_peer_identity("10.0.0.2:7845", "pop-b", Some("us-east")));
        // Idempotent re-confirmation succeeds.
        assert!(mesh.upsert_peer_identity("10.0.0.2:7845", "pop-b", Some("us-east")));
        // Another peer cannot spoof pop-b's identity.
        assert!(!mesh.upsert_peer_identity("10.0.0.3:7845", "pop-b", None));
        // Already-bound peer cannot silently rename itself to a different pop_id.
        assert!(!mesh.upsert_peer_identity("10.0.0.2:7845", "pop-evil", None));

        // max_hops == 0 normalizes to DEFAULT_MAX_HOPS across guard and EdgeConfig.
        let g = MeshForwardGuard::new(0);
        assert_eq!(g.max_hops, DEFAULT_MAX_HOPS);
        let g_hdr = MeshForwardGuard::from_headers(Some("0"), None, 0);
        assert_eq!(g_hdr.max_hops, DEFAULT_MAX_HOPS);

        // 0 means use default in both validation and runtime normalization; > MAX_ALLOWED_HOPS fails validation.
        let cfg_zero = crate::config::EdgeConfig {
            mesh_max_hops: Some(0),
            ..Default::default()
        };
        assert!(cfg_zero.validate_mesh_config().is_ok());
        assert_eq!(cfg_zero.resolved_mesh_max_hops(), DEFAULT_MAX_HOPS);

        let cfg_over = crate::config::EdgeConfig {
            mesh_max_hops: Some(MAX_ALLOWED_HOPS + 1),
            ..Default::default()
        };
        assert!(cfg_over.validate_mesh_config().is_err());

        // Malformed X-Opentun-Hops fails closed instead of resetting to 0.
        let malformed = MeshForwardGuard::from_headers(Some("abc"), None, 2);
        assert!(matches!(
            malformed.validate_inbound("pop-a"),
            Err(MeshLoopError::MaxHopsExceeded {
                hops: 3,
                max_hops: 2
            })
        ));

        // Transient failures require threshold consecutive hits before marking unhealthy.
        assert!(!mesh.record_peer_transient_failure("10.0.0.2:7845", DEFAULT_FAILURE_THRESHOLD));
        assert!(!mesh.record_peer_transient_failure("10.0.0.2:7845", DEFAULT_FAILURE_THRESHOLD));
        assert!(mesh.healthy_peers().iter().any(|p| p.pop_id == "pop-b"));
        mesh.record_peer_success("10.0.0.2:7845");
        assert!(!mesh.record_peer_transient_failure("10.0.0.2:7845", DEFAULT_FAILURE_THRESHOLD));
        assert!(!mesh.record_peer_transient_failure("10.0.0.2:7845", DEFAULT_FAILURE_THRESHOLD));
        assert!(mesh.record_peer_transient_failure("10.0.0.2:7845", DEFAULT_FAILURE_THRESHOLD));
        assert!(!mesh.healthy_peers().iter().any(|p| p.pop_id == "pop-b"));
    }

    #[test]
    fn peer_effective_metrics_region_and_delete_peer() {
        let mut p = Peer::new("p1", "10.0.0.1:7844");
        p.connections = 3;
        p.in_flight = 5;
        p.active_connections = 2;
        assert_eq!(p.effective_load(), 5);
        p.load = 9;
        assert_eq!(p.effective_load(), 9);

        p.rtt_ms = 42;
        assert_eq!(p.effective_latency(), 42);
        p.latency_ms = 18;
        assert_eq!(p.effective_latency(), 18);

        let mesh = Mesh::new();
        mesh.set_region("ap-south");
        assert_eq!(mesh.region().as_deref(), Some("ap-south"));
        mesh.add_peer(p);
        mesh.register_placement("tun-1", "p1");
        assert_eq!(mesh.pops_for_tunnel("tun-1"), vec!["p1".to_string()]);
        mesh.unregister_placement("tun-1", "p1");
        assert!(mesh.pops_for_tunnel("tun-1").is_empty());
        assert!(mesh.delete_peer("p1"));
        assert!(!mesh.delete_peer("p1"));
    }
}
