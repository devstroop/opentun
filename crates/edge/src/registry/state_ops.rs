use super::state::{EdgeState, TunnelConnKey};
use std::collections::HashSet;
use std::sync::Arc;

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

    pub fn pop_location(&self) -> String {
        self.mesh
            .local_id()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "local".to_string())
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

    pub fn set_mesh_runtime(&self, runtime: Arc<crate::mesh::MeshRuntime>) {
        self.mesh_max_hops
            .store(runtime.max_hops, std::sync::atomic::Ordering::SeqCst);
        self.mesh_runtime.store(Some(runtime));
    }

    pub fn mesh_runtime(&self) -> Option<Arc<crate::mesh::MeshRuntime>> {
        self.mesh_runtime.load_full()
    }

    pub fn mesh_max_hops(&self) -> u8 {
        self.mesh_max_hops.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn set_mesh_max_hops(&self, max_hops: u8) {
        self.mesh_max_hops
            .store(max_hops, std::sync::atomic::Ordering::SeqCst);
    }
}

pub(super) fn canonicalize_peer(p: &str) -> String {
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
        drop(synced);

        self.apply_cert_bundle_from_snapshot(snap);
    }

    /// Hot-reload eyeball TLS certificates delivered by Control in
    /// `EdgeSnapshot.certs` (or its `cert_bundle` alias), atomically retiring
    /// previously control-synced certificates that are no longer in the bundle.
    pub fn apply_cert_bundle_from_snapshot(&self, snap: &opentun_proto::EdgeSnapshot) -> usize {
        let bundle = if !snap.certs.cert.is_empty() || !snap.certs.certs.is_empty() {
            Some(&snap.certs)
        } else if !snap.cert_bundle.cert.is_empty() || !snap.cert_bundle.certs.is_empty() {
            Some(&snap.cert_bundle)
        } else {
            None
        };

        let mut synced_cert_hosts = self
            .control_synced_cert_hosts
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let had_control_default = self
            .control_synced_cert_default
            .load(std::sync::atomic::Ordering::SeqCst);

        let Some(bundle) = bundle else {
            if !synced_cert_hosts.is_empty() || had_control_default {
                self.eyeball_resolver.replace_hosts_and_default(
                    &synced_cert_hosts,
                    Vec::new(),
                    None,
                    had_control_default,
                );
                synced_cert_hosts.clear();
                self.control_synced_cert_default
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                tracing::info!(
                    version = snap.version.max(snap.snapshot_version),
                    "retired all control-synced eyeball TLS certificates from empty snapshot bundle"
                );
            }
            return 0;
        };

        let mut parsed_entries = Vec::new();
        if !bundle.certs.is_empty() {
            for raw in &bundle.certs {
                match serde_json::from_slice::<opentun_control::dns_acme::ControlCertEntry>(raw) {
                    Ok(entry) => {
                        match opentun_core::tls::SniCertResolver::parse_pem_with_names(
                            &entry.cert_pem,
                            &entry.key_pem,
                            &entry.domains,
                        ) {
                            Ok(parsed) => parsed_entries.push(parsed),
                            Err(e) => {
                                tracing::warn!(
                                    %e,
                                    domains = ?entry.domains,
                                    "failed to load certificate entry from control snapshot"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            %e,
                            "skipping unrecognized certificate entry in control snapshot CertBundle.certs"
                        );
                    }
                }
            }
        }

        let mut default_key = None;
        if !bundle.cert.is_empty() && !bundle.key.is_empty() {
            match (
                std::str::from_utf8(&bundle.cert),
                std::str::from_utf8(&bundle.key),
            ) {
                (Ok(cert_pem), Ok(key_pem)) => {
                    match opentun_core::tls::SniCertResolver::parse_pem_with_names(
                        cert_pem,
                        key_pem,
                        &[],
                    ) {
                        Ok((names, key)) => {
                            default_key = Some(key.clone());
                            if parsed_entries.is_empty() {
                                parsed_entries.push((names, key));
                            }
                        }
                        Err(e) => {
                            tracing::warn!(%e, "failed to load primary CertBundle from control snapshot");
                        }
                    }
                }
                _ => {
                    tracing::warn!("control snapshot CertBundle cert/key is not valid UTF-8 PEM");
                }
            }
        }

        let loaded = parsed_entries.len();
        if loaded == 0 && default_key.is_none() {
            return 0;
        }

        let new_hosts: Vec<String> = parsed_entries
            .iter()
            .flat_map(|(names, _)| names.iter().map(|n| n.to_lowercase()))
            .collect();
        let has_default = default_key.is_some();
        self.eyeball_resolver.replace_hosts_and_default(
            &synced_cert_hosts,
            parsed_entries,
            default_key,
            had_control_default && !has_default,
        );
        *synced_cert_hosts = new_hosts;
        self.control_synced_cert_default
            .store(has_default, std::sync::atomic::Ordering::SeqCst);

        if loaded > 0 {
            tracing::info!(
                count = loaded,
                version = snap.version.max(snap.snapshot_version),
                "hot-reloaded eyeball TLS certificates from control snapshot"
            );
        }
        loaded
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

pub(super) fn parse_local_service_host_port(service: &str) -> Option<(String, u16)> {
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
