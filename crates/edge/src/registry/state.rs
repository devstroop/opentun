use super::conn_registry::{EdgeRegistry, TunnelKey};
use super::state_ops::canonicalize_peer;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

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
    /// Active authenticated mesh transport runtime (when enabled).
    pub mesh_runtime: Arc<arc_swap::ArcSwapOption<crate::mesh::MeshRuntime>>,
    /// Configured maximum cross-PoP forwarding hops.
    pub mesh_max_hops: Arc<std::sync::atomic::AtomicU8>,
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
    /// DNS names currently installed into `eyeball_resolver` from Control
    /// `EdgeSnapshot.certs`, tracked so retired certs can be atomically removed.
    pub control_synced_cert_hosts: Arc<Mutex<Vec<String>>>,
    /// Whether Control `EdgeSnapshot.certs` currently owns the eyeball default certificate.
    pub control_synced_cert_default: Arc<std::sync::atomic::AtomicBool>,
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
    /// Shared eyeball SNI certificate resolver (hot-reloaded from disk, ACME, or Control `EdgeSnapshot.certs`).
    pub eyeball_resolver: Arc<opentun_core::tls::SniCertResolver>,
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
            mesh_runtime: Arc::new(arc_swap::ArcSwapOption::empty()),
            mesh_max_hops: Arc::new(std::sync::atomic::AtomicU8::new(
                opentun_core::mesh::DEFAULT_MAX_HOPS,
            )),
            peers,
            anycast_address,
            anycast_addr,
            peer_list,
            snapshot: shared_snapshot.clone(),
            edge_snapshot: shared_snapshot.clone(),
            control_snapshot: shared_snapshot,
            snapshot_guard: std::sync::Arc::new(opentun_core::SnapshotVersionGuard::default()),
            control_synced_hosts: Arc::new(Mutex::new(std::collections::HashMap::new())),
            control_synced_cert_hosts: Arc::new(Mutex::new(Vec::new())),
            control_synced_cert_default: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
            eyeball_resolver: Arc::new(opentun_core::tls::SniCertResolver::new()),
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
        state.mesh_max_hops.store(
            config.resolved_mesh_max_hops(),
            std::sync::atomic::Ordering::SeqCst,
        );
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
        let mut cs = opentun_control::ControlState::new();
        cs.connections = self.connections.clone();
        cs.hostname_to_tunnel = self.hostname_to_tunnel.clone();
        cs.hostname_tenants = self.hostname_tenants.clone();
        cs.tenant_hostname_to_tunnel = self.tenant_hostname_to_tunnel.clone();
        cs.connection_tenants = self.connection_tenants.clone();
        std::sync::Arc::new(cs)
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
