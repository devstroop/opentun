use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::info;

use opentun_core::config::{watch_config_with_notify, OriginConfig, SharedConfig};
use tokio::sync::mpsc;
use tokio::sync::Notify;

use crate::connection::OriginConnection;
use crate::ingress::SharedIngress;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConnState {
    Connecting,
    Connected,
    Draining,
    Disconnected,
}

#[derive(Debug, Clone, Default)]
pub struct ConnTracker {
    inner: Arc<Mutex<BTreeMap<u8, ConnState>>>,
    assigned_endpoint: Arc<Mutex<Option<(String, u16)>>>,
}

/// Extract the host (preserving bracketed IPv6 literals) from an edge address string.
pub fn extract_edge_host(edge_addr: &str) -> String {
    opentun_core::extract_edge_host(edge_addr)
}

impl ConnTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_assigned_endpoint(&self, edge_addr: &str, port: Option<u16>) {
        let mut g = self
            .assigned_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *g = port.map(|p| (opentun_core::extract_edge_host(edge_addr), p));
    }

    pub fn assigned_port(&self) -> Option<u16> {
        let g = self
            .assigned_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|(_, p)| *p)
    }

    pub fn public_endpoint(&self) -> Option<String> {
        let g = self
            .assigned_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.as_ref()
            .and_then(|(h, p)| opentun_core::format_host_port(h, *p))
    }

    pub fn set_state(&self, conn_index: u8, state: ConnState) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(conn_index, state);
    }

    pub fn get_state(&self, conn_index: u8) -> Option<ConnState> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&conn_index).copied()
    }

    pub fn remove(&self, conn_index: u8) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&conn_index);
    }

    pub fn snapshot(&self) -> BTreeMap<u8, ConnState> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.clone()
    }

    pub fn connected_count(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.values()
            .filter(|s| matches!(s, ConnState::Connected | ConnState::Connecting))
            .count()
    }
}

impl serde::Serialize for ConnTracker {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let map: std::collections::BTreeMap<String, ConnState> = self
            .snapshot()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        map.serialize(serializer)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReloadStatus {
    pub applied_version: i32,
    pub remotely_managed: bool,
    pub last_error: Option<String>,
    pub reload_count: u64,
}

/// Compute `(to_spawn, to_drain)` connection indices to reconcile `current`
/// active indices toward `target_ha` (clamped to at least 1).
pub fn compute_reconcile_actions(current: &[u8], target_ha: u8) -> (Vec<u8>, Vec<u8>) {
    let target = target_ha.max(1);
    let mut to_spawn = Vec::new();
    for idx in 0..target {
        if !current.contains(&idx) {
            to_spawn.push(idx);
        }
    }
    let mut to_drain: Vec<u8> = current
        .iter()
        .copied()
        .filter(|&idx| idx >= target)
        .collect();
    to_drain.sort_unstable();
    (to_spawn, to_drain)
}

pub struct OriginSupervisor {
    pub config: SharedConfig<OriginConfig>,
    pub config_path: Option<PathBuf>,
    pub edge_addr: String,
    pub server_name: String,
    pub token: CancellationToken,
    pub tracker: ConnTracker,
    pub ingress: Option<SharedIngress>,
    pub http_upstream: Option<std::net::SocketAddr>,
    pub config_notify: Arc<Notify>,
    pub reload_status: Option<Arc<Mutex<ReloadStatus>>>,
    /// PoP candidates discovered via DNS SRV (issue #22). When non-empty these
    /// take precedence over the static `edge_addr` for connection establishment.
    pub pop_candidates: Vec<opentun_core::edgediscovery::PopCandidate>,
}

impl OriginSupervisor {
    pub fn new(
        config: SharedConfig<OriginConfig>,
        edge_addr: String,
        token: CancellationToken,
    ) -> Self {
        Self {
            config,
            config_path: None,
            edge_addr,
            server_name: "localhost".to_string(),
            token,
            tracker: ConnTracker::new(),
            ingress: None,
            http_upstream: None,
            config_notify: Arc::new(Notify::new()),
            reload_status: None,
            pop_candidates: Vec::new(),
        }
    }

    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    pub fn with_tracker(mut self, tracker: ConnTracker) -> Self {
        self.tracker = tracker;
        self
    }

    pub fn with_ingress(mut self, ingress: SharedIngress) -> Self {
        self.ingress = Some(ingress);
        self
    }

    pub fn with_http_upstream(mut self, upstream: std::net::SocketAddr) -> Self {
        self.http_upstream = Some(upstream);
        self
    }

    pub fn with_reload_status(mut self, status: Arc<Mutex<ReloadStatus>>) -> Self {
        self.reload_status = Some(status);
        self
    }

    pub fn with_pop_candidates(
        mut self,
        candidates: Vec<opentun_core::edgediscovery::PopCandidate>,
    ) -> Self {
        self.pop_candidates = candidates;
        self
    }

    /// Expand healthy `pop_candidates` (ranked by priority/RTT/weight) into
    /// distinct `(edge_addr, server_name)` target pairs for round-robin fan-out.
    fn expanded_pop_targets(&self) -> Vec<(String, String)> {
        if self.pop_candidates.is_empty() {
            return Vec::new();
        }
        let healthy_with_addrs: Vec<opentun_core::edgediscovery::PopCandidate> = self
            .pop_candidates
            .iter()
            .filter(|c| c.effective_health() && !c.addresses.is_empty())
            .cloned()
            .collect();
        let healthy = if !healthy_with_addrs.is_empty() {
            healthy_with_addrs
        } else {
            self.pop_candidates
                .iter()
                .filter(|c| c.effective_health() && !c.edge_url().is_empty())
                .cloned()
                .collect()
        };
        if healthy.is_empty() {
            return Vec::new();
        }
        let ranked = opentun_core::edgediscovery::rank_candidates(healthy);
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for c in ranked {
            let sni = if !c.hostname.is_empty() {
                c.hostname.clone()
            } else if !c.target.is_empty() {
                c.target.clone()
            } else {
                self.server_name.clone()
            };
            if !c.addresses.is_empty() {
                for addr in &c.addresses {
                    let pair = (addr.to_string(), sni.clone());
                    if seen.insert(pair.clone()) {
                        out.push(pair);
                    }
                }
            } else {
                let url = c.edge_url();
                if !url.is_empty() {
                    let pair = (url, sni);
                    if seen.insert(pair.clone()) {
                        out.push(pair);
                    }
                }
            }
        }
        out
    }

    /// Select the `(edge_addr, server_name)` target for `conn_index` using
    /// round-robin distribution across healthy PoP candidates or configured
    /// edge URLs.
    pub fn select_target_for_slot(&self, conn_index: u8) -> (String, String) {
        let pop_targets = self.expanded_pop_targets();
        if !pop_targets.is_empty() {
            let (addr, sni) = &pop_targets[conn_index as usize % pop_targets.len()];
            info!(
                conn_index,
                candidate = %addr,
                server_name = %sni,
                "selected discovered PoP candidate for slot"
            );
            return (addr.clone(), sni.clone());
        }
        let cfg_urls = self.config.load().effective_edge_urls();
        if !cfg_urls.is_empty() {
            let url = cfg_urls[conn_index as usize % cfg_urls.len()].clone();
            let sni = crate::runtime::dial::edge_server_name(&url)
                .unwrap_or_else(|_| self.server_name.clone());
            return (url, sni);
        }
        (self.edge_addr.clone(), self.server_name.clone())
    }

    async fn resolved_target_count(&self) -> usize {
        let pop_len = self.expanded_pop_targets().len();
        if pop_len > 0 {
            return pop_len;
        }
        let cfg = self.config.load();
        let cfg_urls = cfg.effective_edge_urls();
        if cfg_urls.is_empty() {
            return 1;
        }
        match crate::connection::resolve_edge_targets(&cfg_urls, cfg.dev_mode).await {
            Ok(resolved) if !resolved.is_empty() => resolved.len(),
            _ => cfg_urls.len().max(1),
        }
    }

    fn spawn_conn(
        &self,
        conn_index: u8,
        tracker: &ConnTracker,
        done_tx: mpsc::UnboundedSender<u8>,
    ) -> (CancellationToken, JoinHandle<()>) {
        let cfg = Arc::clone(&self.config);
        let pin_edge_addr = !self.expanded_pop_targets().is_empty();
        let (addr, sname) = self.select_target_for_slot(conn_index);
        let child_tok = self.token.child_token();
        let tok_run = child_tok.clone();
        let tracker = tracker.clone();
        let http_upstream = self.http_upstream;
        let ingress = self.ingress.clone();
        let reload_status = self.reload_status.clone();
        let config_notify = self.config_notify.clone();
        tracker.set_state(conn_index, ConnState::Connecting);
        let handle = tokio::spawn(async move {
            let conn = OriginConnection {
                edge_addr: addr,
                server_name: sname,
                conn_index,
                config: cfg,
                token: tok_run,
                http_upstream,
                ingress,
                reload_status,
                config_notify: Some(config_notify),
            };
            conn.run_with_tracker_pinned(Some(tracker.clone()), pin_edge_addr)
                .await;
            tracker.set_state(conn_index, ConnState::Disconnected);
            let _ = done_tx.send(conn_index);
        });
        (child_tok, handle)
    }

    async fn reconcile_active(
        &self,
        active: &mut HashMap<u8, (CancellationToken, JoinHandle<()>)>,
        tracker: &ConnTracker,
        done_tx: &mpsc::UnboundedSender<u8>,
    ) {
        // Prune finished tasks.
        let finished: Vec<u8> = active
            .iter()
            .filter_map(|(&idx, (_, h))| if h.is_finished() { Some(idx) } else { None })
            .collect();
        for idx in finished {
            if let Some((_, h)) = active.remove(&idx) {
                let _ = h.await;
            }
            tracker.remove(idx);
        }

        let current: Vec<u8> = active.keys().copied().collect();
        let min_targets = self.resolved_target_count().await.min(u8::MAX as usize) as u8;
        let target = self.config.load().ha_connections.max(min_targets);
        let (to_spawn, to_drain) = compute_reconcile_actions(&current, target);

        for idx in to_spawn {
            info!(
                conn_index = idx,
                target_ha = target.max(1),
                "spawning HA origin connection"
            );
            let entry = self.spawn_conn(idx, tracker, done_tx.clone());
            active.insert(idx, entry);
        }
        for idx in to_drain {
            info!(
                conn_index = idx,
                target_ha = target.max(1),
                "draining excess HA origin connection"
            );
            tracker.set_state(idx, ConnState::Draining);
            if let Some((tok, h)) = active.remove(&idx) {
                tok.cancel();
                let _ = h.await;
            }
            tracker.remove(idx);
        }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        if let Some(ref path) = self.config_path {
            let cfg_clone = Arc::clone(&self.config);
            let tok = self.token.clone();
            let path = path.clone();
            let notify = self.config_notify.clone();
            tokio::spawn(async move {
                watch_config_with_notify(path, cfg_clone, tok, notify).await;
            });
        }

        let tracker = self.tracker.clone();
        let notify = self.config_notify.clone();
        let (done_tx, mut done_rx) = mpsc::unbounded_channel::<u8>();

        let mut active: HashMap<u8, (CancellationToken, JoinHandle<()>)> = HashMap::new();

        // Initial reconciliation (spawns connections immediately).
        self.reconcile_active(&mut active, &tracker, &done_tx).await;

        let mut safety = tokio::time::interval(std::time::Duration::from_secs(5));
        safety.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Keep a single notified future alive and registered as a waiter
        // across loop iterations. `Notify::notified()` only resolves for
        // notifications issued after the future is polled/enabled, so creating
        // it fresh inside the select arm (as `_ = notify.notified()`) can drop
        // a wakeup that fires while no arm is being polled. We enable the
        // waiter up front and recreate it only after it resolves.
        let mut notified = Box::pin(notify.notified());
        notified.as_mut().enable();

        loop {
            tokio::select! {
                _ = self.token.cancelled() => {
                    break;
                }
                _ = notified.as_mut() => {
                    // Re-arm a fresh waiter before reconciling so notifications
                    // arriving during reconcile are not lost.
                    notified = Box::pin(notify.notified());
                    notified.as_mut().enable();
                    self.reconcile_active(&mut active, &tracker, &done_tx).await;
                }
                Some(idx) = done_rx.recv() => {
                    // Guard against stale indices: a connection may have already
                    // been pruned by reconcile_active (or drained) by the time
                    // its done message is delivered. Only cancel/await/remove
                    // when the entry is still present to avoid double work.
                    if let Some((tok, h)) = active.remove(&idx) {
                        tok.cancel();
                        let _ = h.await;
                        tracker.remove(idx);
                    }
                    self.reconcile_active(&mut active, &tracker, &done_tx).await;
                }
                _ = safety.tick() => {
                    self.reconcile_active(&mut active, &tracker, &done_tx).await;
                }
            }
        }

        for (idx, (tok, h)) in active {
            tracker.set_state(idx, ConnState::Draining);
            tok.cancel();
            let _ = h.await;
            tracker.set_state(idx, ConnState::Disconnected);
        }
        Ok(())
    }
}

impl Default for OriginSupervisor {
    fn default() -> Self {
        Self {
            config: opentun_core::config::shared_config(OriginConfig::default()),
            config_path: None,
            edge_addr: String::new(),
            server_name: "localhost".to_string(),
            token: tokio_util::sync::CancellationToken::new(),
            tracker: ConnTracker::new(),
            ingress: None,
            http_upstream: None,
            config_notify: Arc::new(Notify::new()),
            reload_status: None,
            pop_candidates: Vec::new(),
        }
    }
}
// Convenience free function for spawning N connections.
pub async fn spawn_connections(
    config: SharedConfig<OriginConfig>,
    edge_addr: String,
    token: CancellationToken,
) -> anyhow::Result<()> {
    let sup = OriginSupervisor::new(config, edge_addr, token);
    sup.run().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_tracker_lifecycle_and_counts() {
        let tracker = ConnTracker::new();
        tracker.set_state(0, ConnState::Connecting);
        tracker.set_state(1, ConnState::Connected);
        assert_eq!(tracker.connected_count(), 2);
        assert_eq!(tracker.get_state(0), Some(ConnState::Connecting));

        tracker.set_state(0, ConnState::Draining);
        assert_eq!(tracker.connected_count(), 1);

        tracker.set_state(1, ConnState::Disconnected);
        assert_eq!(tracker.connected_count(), 0);
        assert_eq!(tracker.snapshot().len(), 2);
    }

    #[test]
    fn reconcile_actions_scale_up_down_and_clamp_zero() {
        // Initial 0 -> target 3 spawns 0,1,2
        let (spawn, drain) = compute_reconcile_actions(&[], 3);
        assert_eq!(spawn, vec![0, 1, 2]);
        assert!(drain.is_empty());

        // Scale up 2 -> 4 spawns 2,3
        let (spawn, drain) = compute_reconcile_actions(&[0, 1], 4);
        assert_eq!(spawn, vec![2, 3]);
        assert!(drain.is_empty());

        // Scale down 4 -> 1 drains 1,2,3
        let (spawn, drain) = compute_reconcile_actions(&[0, 1, 2, 3], 1);
        assert!(spawn.is_empty());
        assert_eq!(drain, vec![1, 2, 3]);

        // Clamp 0 -> 1 keeps index 0
        let (spawn, drain) = compute_reconcile_actions(&[0], 0);
        assert!(spawn.is_empty());
        assert!(drain.is_empty());
    }

    #[tokio::test]
    async fn supervisor_selects_targets_round_robin_across_candidates_and_config_urls() {
        let mut c1 = opentun_core::edgediscovery::PopCandidate::new("pop1.example.com", 7844);
        c1.addresses = vec!["127.0.0.1:7844".parse().unwrap()];
        c1.rtt_ms = 10;

        let mut c2 = opentun_core::edgediscovery::PopCandidate::new("pop2.example.com", 7845);
        c2.addresses = vec!["127.0.0.1:7845".parse().unwrap()];
        c2.rtt_ms = 20;

        let mut dead = opentun_core::edgediscovery::PopCandidate::new("dead.example.com", 7846);
        dead.addresses = vec!["127.0.0.1:7846".parse().unwrap()];
        dead.healthy = false;

        let sup = OriginSupervisor::new(
            opentun_core::config::shared_config(OriginConfig::default()),
            "127.0.0.1:9999".into(),
            CancellationToken::new(),
        )
        .with_pop_candidates(vec![c2, dead, c1]);

        assert_eq!(
            sup.select_target_for_slot(0),
            ("127.0.0.1:7844".into(), "pop1.example.com".into())
        );
        assert_eq!(
            sup.select_target_for_slot(1),
            ("127.0.0.1:7845".into(), "pop2.example.com".into())
        );
        assert_eq!(
            sup.select_target_for_slot(2),
            ("127.0.0.1:7844".into(), "pop1.example.com".into())
        );
        assert_eq!(sup.resolved_target_count().await, 2);

        // Without pop_candidates, round-robins across OriginConfig::edge_urls.
        let cfg = opentun_core::config::shared_config(OriginConfig {
            edge_urls: vec!["127.0.0.1:8001".into(), "127.0.0.1:8002".into()],
            ..Default::default()
        });
        let sup_cfg = OriginSupervisor::new(cfg, String::new(), CancellationToken::new());
        assert_eq!(sup_cfg.select_target_for_slot(0).0, "127.0.0.1:8001");
        assert_eq!(sup_cfg.select_target_for_slot(1).0, "127.0.0.1:8002");
        assert_eq!(sup_cfg.select_target_for_slot(2).0, "127.0.0.1:8001");
    }

    #[tokio::test]
    async fn supervisor_resolved_target_count_uses_dns_expanded_targets() {
        let cfg = opentun_core::config::shared_config(OriginConfig {
            edge_urls: vec!["127.0.0.1:8001".into(), "127.0.0.1:8002".into()],
            ha_connections: 1,
            dev_mode: true,
            ..Default::default()
        });
        let sup = OriginSupervisor::new(cfg, String::new(), CancellationToken::new());
        assert_eq!(sup.resolved_target_count().await, 2);

        // Fallback to edge_addr when config has no edge URLs and candidates are unhealthy.
        let mut dead = opentun_core::edgediscovery::PopCandidate::new("dead.example.com", 7846);
        dead.healthy = false;
        let sup_fallback = OriginSupervisor::new(
            opentun_core::config::shared_config(OriginConfig::default()),
            "127.0.0.1:9999".into(),
            CancellationToken::new(),
        )
        .with_pop_candidates(vec![dead]);
        assert_eq!(
            sup_fallback.select_target_for_slot(0),
            ("127.0.0.1:9999".into(), "localhost".into())
        );
        assert_eq!(sup_fallback.resolved_target_count().await, 1);

        // Healthy candidate without pre-resolved addresses falls back to target:port and SNI.
        let mut host_only =
            opentun_core::edgediscovery::PopCandidate::new("edge-host.example.com", 7844);
        host_only.hostname.clear();
        let sup_host = OriginSupervisor::new(
            opentun_core::config::shared_config(OriginConfig::default()),
            "127.0.0.1:9999".into(),
            CancellationToken::new(),
        )
        .with_pop_candidates(vec![host_only]);
        assert_eq!(
            sup_host.select_target_for_slot(0),
            (
                "edge-host.example.com:7844".into(),
                "edge-host.example.com".into()
            )
        );
    }
}
