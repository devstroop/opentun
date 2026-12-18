//! Edge directory, outbound Edge admin/sync client, and control-plane state persistence.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Notify;

use super::registry::ProvisionedTunnel;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeRecord {
    pub id: String,
    pub name: String,
    pub pop_id: String,
    pub admin_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at_epoch_secs: u64,
}

fn default_source() -> String {
    "manual".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EdgeRuntimeStatus {
    pub status: String,
    pub version: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub applied_snapshot_version: Option<u64>,
    pub cordoned: bool,
    pub draining: Vec<String>,
    pub tunnel_count: usize,
    pub connection_count: usize,
    pub tunnels: Vec<Value>,
    pub connections: Vec<Value>,
    pub peers: Vec<Value>,
    pub last_checked_epoch_secs: Option<u64>,
    pub last_synced_epoch_secs: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EdgeEntry {
    pub record: EdgeRecord,
    pub runtime: EdgeRuntimeStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedControlState {
    #[serde(default)]
    pub snapshot_version: u64,
    #[serde(default)]
    pub provisioned_tunnels: Vec<ProvisionedTunnel>,
    #[serde(default)]
    pub hostname_mappings: Vec<PersistedHostnameMapping>,
    #[serde(default)]
    pub edges: Vec<EdgeRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedHostnameMapping {
    pub hostname: String,
    pub tunnel_id: String,
}

#[derive(Clone)]
pub struct EdgeDirectory {
    entries: Arc<DashMap<String, EdgeEntry>>,
    write_lock: Arc<std::sync::Mutex<()>>,
    persist_lock: Arc<std::sync::Mutex<()>>,
    state_path: Arc<std::sync::Mutex<Option<PathBuf>>>,
    snapshot_version: Arc<std::sync::atomic::AtomicU64>,
    pub sync_notify: Arc<Notify>,
}

impl Default for EdgeDirectory {
    fn default() -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
            write_lock: Arc::new(std::sync::Mutex::new(())),
            persist_lock: Arc::new(std::sync::Mutex::new(())),
            state_path: Arc::new(std::sync::Mutex::new(None)),
            snapshot_version: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            sync_notify: Arc::new(Notify::new()),
        }
    }
}

static NEXT_EDGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn resolve_edge_id(raw_id: &str, pop_id: &str) -> String {
    let id = normalize_edge_id(raw_id);
    if !id.is_empty() {
        return id;
    }
    let pop = normalize_edge_id(pop_id);
    if !pop.is_empty() {
        return pop;
    }
    let seq = NEXT_EDGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("edge-{}-{seq}", now_secs())
}
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn normalize_edge_id(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

pub fn normalize_admin_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let mut parsed = reqwest::Url::parse(&candidate).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return None;
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    Some(parsed.as_str().trim_end_matches('/').to_string())
}

impl EdgeDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_state_path(&self, path: Option<PathBuf>) {
        if let Ok(mut g) = self.state_path.lock() {
            *g = path;
        }
    }

    pub fn state_path(&self) -> Option<PathBuf> {
        self.state_path.lock().ok().and_then(|g| g.clone())
    }

    pub fn next_snapshot_version(&self) -> u64 {
        self.snapshot_version
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    }

    pub fn current_snapshot_version(&self) -> u64 {
        self.snapshot_version
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn set_snapshot_version(&self, v: u64) {
        self.snapshot_version
            .store(v.max(1), std::sync::atomic::Ordering::SeqCst);
    }

    pub fn contains_id(&self, id: &str) -> bool {
        let norm = normalize_edge_id(id);
        !norm.is_empty() && self.entries.contains_key(&norm)
    }

    pub fn upsert(&self, mut record: EdgeRecord) -> EdgeEntry {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        record.id = resolve_edge_id(&record.id, &record.pop_id);
        if record.created_at_epoch_secs == 0 {
            record.created_at_epoch_secs = now_secs();
        }
        let id = record.id.clone();
        let entry = if let Some(mut existing) = self.entries.get_mut(&id) {
            existing.record = record;
            if !existing.record.enabled {
                existing.runtime.status = "disabled".to_string();
            }
            existing.clone()
        } else {
            let status = if record.enabled {
                "pending".to_string()
            } else {
                "disabled".to_string()
            };
            let created = EdgeEntry {
                record,
                runtime: EdgeRuntimeStatus {
                    status,
                    ..Default::default()
                },
            };
            self.entries.insert(id, created.clone());
            created
        };
        self.sync_notify.notify_one();
        entry
    }

    pub fn create_unique(&self, mut record: EdgeRecord) -> Result<EdgeEntry, String> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        record.id = resolve_edge_id(&record.id, &record.pop_id);
        if self.entries.contains_key(&record.id) {
            return Err(format!("edge '{}' already exists", record.id));
        }
        if record.created_at_epoch_secs == 0 {
            record.created_at_epoch_secs = now_secs();
        }
        let status = if record.enabled {
            "pending".to_string()
        } else {
            "disabled".to_string()
        };
        let created = EdgeEntry {
            record: record.clone(),
            runtime: EdgeRuntimeStatus {
                status,
                ..Default::default()
            },
        };
        self.entries.insert(record.id, created.clone());
        self.sync_notify.notify_one();
        Ok(created)
    }

    /// Restore a previously persisted edge record, normalizing its key consistently.
    pub fn restore(&self, mut record: EdgeRecord) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        record.id = resolve_edge_id(&record.id, &record.pop_id);
        let id = record.id.clone();
        let status = if record.enabled {
            "pending".to_string()
        } else {
            "disabled".to_string()
        };
        self.entries.insert(
            id,
            EdgeEntry {
                record,
                runtime: EdgeRuntimeStatus {
                    status,
                    ..Default::default()
                },
            },
        );
    }

    pub fn get(&self, id: &str) -> Option<EdgeEntry> {
        let norm = normalize_edge_id(id);
        self.entries.get(&norm).map(|e| e.clone())
    }

    pub fn remove(&self, id: &str) -> Option<EdgeEntry> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let norm = normalize_edge_id(id);
        self.entries.remove(&norm).map(|(_, v)| v)
    }

    pub fn list(&self) -> Vec<EdgeEntry> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<EdgeEntry> = self.entries.iter().map(|e| e.value().clone()).collect();
        out.sort_by(|a, b| a.record.id.cmp(&b.record.id));
        out
    }

    pub fn records(&self) -> Vec<EdgeRecord> {
        self.list().into_iter().map(|e| e.record).collect()
    }

    pub fn update_runtime(&self, id: &str, mut runtime: EdgeRuntimeStatus) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let norm = normalize_edge_id(id);
        if let Some(mut entry) = self.entries.get_mut(&norm) {
            if !entry.record.enabled {
                runtime.status = "disabled".to_string();
            }
            entry.runtime = runtime;
        }
    }

    /// Aggregate live tunnels reported across all enabled, reachable edges.
    pub fn aggregated_tunnels(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for entry in self.entries.iter() {
            if !entry.record.enabled
                || matches!(
                    entry.runtime.status.as_str(),
                    "unreachable" | "disabled" | "pending"
                )
            {
                continue;
            }
            for t in &entry.runtime.tunnels {
                out.push(t.clone());
            }
        }
        out
    }

    /// Aggregate live connections reported across all enabled, reachable edges.
    pub fn aggregated_connections(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for entry in self.entries.iter() {
            if !entry.record.enabled
                || matches!(
                    entry.runtime.status.as_str(),
                    "unreachable" | "disabled" | "pending"
                )
            {
                continue;
            }
            for c in &entry.runtime.connections {
                out.push(c.clone());
            }
        }
        out
    }

    /// Optionally auto-register discovered sibling peers as pending edges.
    pub fn register_detected_peers(&self, peers: &[Value]) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut known_urls: HashSet<String> = self
            .entries
            .iter()
            .map(|e| e.record.admin_url.clone())
            .collect();
        let mut known_ids: HashSet<String> = self.entries.iter().map(|e| e.key().clone()).collect();
        let mut to_insert = Vec::new();
        for p in peers {
            let addr = p.get("addr").and_then(|v| v.as_str()).unwrap_or("").trim();
            let Some(admin_url) = normalize_admin_url(addr) else {
                continue;
            };
            let pop_id = p
                .get("pop_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("detected")
                .to_string();
            let raw_id = p
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&pop_id);
            let id = normalize_edge_id(raw_id);
            if id.is_empty() || known_ids.contains(&id) || known_urls.contains(&admin_url) {
                continue;
            }
            known_ids.insert(id.clone());
            known_urls.insert(admin_url.clone());
            to_insert.push((
                id.clone(),
                EdgeEntry {
                    record: EdgeRecord {
                        id,
                        name: format!("{pop_id} (detected)"),
                        pop_id,
                        admin_url,
                        admin_token: None,
                        ca_pem: None,
                        source: "detected".to_string(),
                        enabled: false,
                        created_at_epoch_secs: now_secs(),
                    },
                    runtime: EdgeRuntimeStatus {
                        status: "disabled".to_string(),
                        ..Default::default()
                    },
                },
            ));
        }
        for (id, entry) in to_insert {
            self.entries.insert(id, entry);
        }
    }
}

pub fn serialize_edge_summary(entry: &EdgeEntry) -> Value {
    json!({
        "id": entry.record.id,
        "name": entry.record.name,
        "pop_id": entry.record.pop_id,
        "admin_url": entry.record.admin_url,
        "has_token": entry.record.admin_token.as_ref().is_some_and(|t| !t.is_empty()),
        "has_ca": entry.record.ca_pem.as_ref().is_some_and(|c| !c.trim().is_empty()),
        "source": entry.record.source,
        "enabled": entry.record.enabled,
        "created_at_epoch_secs": entry.record.created_at_epoch_secs,
        "status": entry.runtime.status,
        "version": entry.runtime.version,
        "uptime_seconds": entry.runtime.uptime_seconds,
        "applied_snapshot_version": entry.runtime.applied_snapshot_version,
        "cordoned": entry.runtime.cordoned,
        "draining": entry.runtime.draining,
        "tunnel_count": entry.runtime.tunnel_count,
        "connection_count": entry.runtime.connection_count,
        "last_checked_epoch_secs": entry.runtime.last_checked_epoch_secs,
        "last_synced_epoch_secs": entry.runtime.last_synced_epoch_secs,
        "last_error": entry.runtime.last_error,
    })
}

pub fn serialize_edge_detail(entry: &EdgeEntry) -> Value {
    let mut base = serialize_edge_summary(entry);
    if let Some(obj) = base.as_object_mut() {
        obj.insert(
            "tunnels".to_string(),
            Value::Array(entry.runtime.tunnels.clone()),
        );
        obj.insert(
            "connections".to_string(),
            Value::Array(entry.runtime.connections.clone()),
        );
        obj.insert(
            "peers".to_string(),
            Value::Array(entry.runtime.peers.clone()),
        );
    }
    base
}

pub fn validate_ca_pem(ca_pem: Option<&str>) -> anyhow::Result<()> {
    if let Some(pem) = ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
        if !pem.contains("-----BEGIN CERTIFICATE-----")
            || !pem.contains("-----END CERTIFICATE-----")
        {
            anyhow::bail!("ca_pem must contain a PEM-encoded CERTIFICATE block");
        }
        reqwest::Certificate::from_pem(pem.as_bytes())?;
    }
    Ok(())
}

fn build_http_client(ca_pem: Option<&str>) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5));
    if let Some(pem) = ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
        let cert = reqwest::Certificate::from_pem(pem.as_bytes())?;
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder.build()?)
}

fn apply_auth(req: reqwest::RequestBuilder, token: Option<&str>) -> reqwest::RequestBuilder {
    if let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) {
        req.bearer_auth(tok)
    } else {
        req
    }
}

fn apply_sync_response(next: &mut EdgeRuntimeStatus, v: &Value, synced_at: Option<u64>) {
    let st = v.get("status").unwrap_or(v);
    next.version = st
        .get("version")
        .and_then(|x| x.as_str())
        .map(ToString::to_string);
    next.uptime_seconds = st.get("uptime_seconds").and_then(|x| x.as_u64());
    next.applied_snapshot_version = st.get("applied_snapshot_version").and_then(|x| x.as_u64());
    next.cordoned = st
        .get("cordoned")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    next.draining = st
        .get("draining")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    next.tunnel_count = st.get("tunnels").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    next.connection_count = st.get("connections").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    if let Some(arr) = v.get("tunnels").and_then(Value::as_array) {
        next.tunnel_count = arr.len();
        next.tunnels = arr.clone();
    }
    if let Some(arr) = v.get("connections").and_then(Value::as_array) {
        next.connection_count = arr.len();
        next.connections = arr.clone();
    }
    if let Some(arr) = v.get("peers").and_then(Value::as_array) {
        next.peers = arr.clone();
    }
    next.status = if !next.draining.is_empty() {
        "draining".to_string()
    } else if next.cordoned {
        "cordoned".to_string()
    } else {
        "online".to_string()
    };
    if let Some(ts) = synced_at {
        next.last_synced_epoch_secs = Some(ts);
    }
    next.last_error = None;
}

pub async fn poll_and_sync_edge(
    entry: &EdgeEntry,
    snapshot: Option<&opentun_proto::EdgeSnapshot>,
) -> EdgeRuntimeStatus {
    let now = now_secs();
    if !entry.record.enabled {
        return EdgeRuntimeStatus {
            status: "disabled".to_string(),
            ..entry.runtime.clone()
        };
    }

    let client = match build_http_client(entry.record.ca_pem.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            return EdgeRuntimeStatus {
                status: "unreachable".to_string(),
                last_checked_epoch_secs: Some(now),
                last_error: Some(format!("tls client error: {e}")),
                ..entry.runtime.clone()
            };
        }
    };

    let base = entry.record.admin_url.trim_end_matches('/');
    let token = entry.record.admin_token.as_deref();
    let mut next = entry.runtime.clone();
    next.last_checked_epoch_secs = Some(now);

    let should_attach_snapshot = snapshot.is_some_and(|s| {
        let ver = if s.version != 0 {
            s.version
        } else {
            s.snapshot_version
        };
        match entry.runtime.applied_snapshot_version {
            Some(applied) => ver > applied,
            None => true,
        }
    });
    let payload = if should_attach_snapshot {
        json!({ "snapshot": snapshot })
    } else {
        json!({})
    };

    let sync_url = format!("{base}/_edge/v1/sync");
    let sync_res = apply_auth(client.post(&sync_url), token)
        .json(&payload)
        .send()
        .await;
    match sync_res {
        Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
            Ok(val) => apply_sync_response(&mut next, &val, should_attach_snapshot.then_some(now)),
            Err(e) => {
                tracing::warn!(edge_id = %entry.record.id, %e, "invalid JSON from edge /_edge/v1/sync");
                next.status = "unreachable".to_string();
                next.last_error = Some(format!("invalid sync JSON: {e}"));
            }
        },
        Ok(resp) if should_attach_snapshot && resp.status() == reqwest::StatusCode::CONFLICT => {
            // Edge already holds an equal or newer snapshot version; fall back to a
            // poll-only sync so we refresh `applied_snapshot_version` and live state
            // instead of falsely marking the edge unreachable and looping on 409.
            let refresh_res = apply_auth(client.post(&sync_url), token)
                .json(&json!({}))
                .send()
                .await;
            match refresh_res {
                Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                    Ok(val) => apply_sync_response(&mut next, &val, None),
                    Err(e) => {
                        next.status = "unreachable".to_string();
                        next.last_error = Some(format!("invalid sync JSON: {e}"));
                    }
                },
                Ok(r) => {
                    let code = r.status();
                    let body = r.text().await.unwrap_or_default();
                    next.status = "unreachable".to_string();
                    next.last_error = Some(if body.is_empty() {
                        format!("sync HTTP {code}")
                    } else {
                        format!("sync HTTP {code}: {body}")
                    });
                }
                Err(e) => {
                    next.status = "unreachable".to_string();
                    next.last_error = Some(e.to_string());
                }
            }
        }
        Ok(resp) => {
            let code = resp.status();
            let body = resp.text().await.unwrap_or_default();
            next.status = "unreachable".to_string();
            next.last_error = Some(if body.is_empty() {
                format!("sync HTTP {code}")
            } else {
                format!("sync HTTP {code}: {body}")
            });
        }
        Err(e) => {
            next.status = "unreachable".to_string();
            next.last_error = Some(e.to_string());
        }
    }

    next
}

pub async fn send_edge_action(entry: &EdgeEntry, path: &str, body: Value) -> anyhow::Result<Value> {
    let client = build_http_client(entry.record.ca_pem.as_deref())?;
    let base = entry.record.admin_url.trim_end_matches('/');
    let resp = apply_auth(
        client.post(format!("{base}{path}")),
        entry.record.admin_token.as_deref(),
    )
    .json(&body)
    .send()
    .await?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("edge returned HTTP {status}: {text}");
    }
    serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("invalid JSON response from edge {path}: {e}"))
}

pub fn save_persisted_state(
    path: &Path,
    registry: &super::registry::Registry,
    edge_state: Option<&crate::ControlState>,
    edges: &EdgeDirectory,
) -> anyhow::Result<()> {
    let _guard = edges.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut hostname_mappings = Vec::new();
    if let Some(es) = edge_state {
        for entry in es.hostname_to_tunnel.iter() {
            hostname_mappings.push(PersistedHostnameMapping {
                hostname: entry.key().clone(),
                tunnel_id: super::hex_encode(entry.value()),
            });
        }
    }
    hostname_mappings.sort_by(|a, b| a.hostname.cmp(&b.hostname));

    let state = PersistedControlState {
        snapshot_version: edges.current_snapshot_version(),
        provisioned_tunnels: registry.provisioned_tunnels(),
        hostname_mappings,
        edges: edges.records(),
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("tmp");
    let data = serde_json::to_vec_pretty(&state)?;
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(&data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            match std::fs::File::open(parent) {
                Ok(dir) => {
                    if let Err(e) = dir.sync_all() {
                        tracing::warn!(%e, path = %parent.display(), "failed to sync parent directory");
                    }
                }
                Err(e) => {
                    tracing::warn!(%e, path = %parent.display(), "failed to open parent directory for sync");
                }
            }
        }
    }
    Ok(())
}

pub fn load_persisted_state(
    path: &Path,
    registry: &super::registry::Registry,
    edge_state: Option<&crate::ControlState>,
    edges: &EdgeDirectory,
) -> anyhow::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let _guard = edges.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
    let raw = std::fs::read(path)?;
    let state: PersistedControlState = serde_json::from_slice(&raw)?;
    edges.set_snapshot_version(state.snapshot_version);
    let mut seen_tids = HashSet::new();
    for p in state.provisioned_tunnels {
        if seen_tids.insert(p.tunnel_id.to_ascii_lowercase()) {
            registry.restore_provisioned_tunnel(p);
        }
    }
    if let Some(es) = edge_state {
        for m in state.hostname_mappings {
            if let Some(tid) = crate::k8s::parse_tunnel_id(&m.tunnel_id) {
                es.hostname_to_tunnel.insert(m.hostname, tid);
            }
        }
    }
    for edge in state.edges {
        edges.restore(edge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_edge(id: &str, pop: &str, url: &str, enabled: bool) -> EdgeRecord {
        EdgeRecord {
            id: id.to_string(),
            name: id.to_string(),
            pop_id: pop.to_string(),
            admin_url: url.to_string(),
            admin_token: Some("tok".to_string()),
            ca_pem: None,
            source: "manual".to_string(),
            enabled,
            created_at_epoch_secs: 100,
        }
    }

    #[test]
    fn normalize_and_validate_helpers() {
        assert_eq!(normalize_edge_id("  Pop_One.EU "), "pop_one-eu");
        assert_eq!(normalize_edge_id("---"), "");

        assert_eq!(
            normalize_admin_url("10.0.0.1:9090/"),
            Some("https://10.0.0.1:9090".to_string())
        );
        assert_eq!(
            normalize_admin_url("http://127.0.0.1:9090/"),
            Some("http://127.0.0.1:9090".to_string())
        );
        assert_eq!(
            normalize_admin_url("HTTP://Edge.Internal:9090/?q=1#frag"),
            Some("http://edge.internal:9090".to_string())
        );
        assert_eq!(normalize_admin_url("ftp://edge:9090"), None);
        assert_eq!(normalize_admin_url("   "), None);

        assert!(validate_ca_pem(Some("not a pem")).is_err());
        assert!(validate_ca_pem(None).is_ok());
    }

    #[test]
    fn edge_directory_crud_and_snapshot_version() {
        let dir = EdgeDirectory::new();
        assert_eq!(dir.current_snapshot_version(), 1);
        dir.set_snapshot_version(5);
        assert_eq!(dir.current_snapshot_version(), 5);
        assert_eq!(dir.next_snapshot_version(), 5);
        assert_eq!(dir.current_snapshot_version(), 6);

        let e1 = dir
            .create_unique(mk_edge("Edge.1", "pop-1", "edge1.internal:9090", true))
            .unwrap();
        assert_eq!(e1.record.id, "edge-1");
        assert_eq!(e1.record.admin_url, "edge1.internal:9090");
        assert_eq!(e1.runtime.status, "pending");
        assert!(dir.contains_id("edge-1"));

        // Duplicate normalized ID rejected by create_unique
        assert!(dir
            .create_unique(mk_edge("edge-1", "pop-1", "edge1.internal:9090", true))
            .is_err());

        // Update via upsert preserves created_at and updates fields
        let updated = dir.upsert(mk_edge(
            "edge-1",
            "pop-1",
            "https://edge1.internal:9443",
            false,
        ));
        assert_eq!(updated.record.created_at_epoch_secs, 100);
        assert!(!updated.record.enabled);
        assert_eq!(updated.runtime.status, "disabled");

        // Remove
        assert!(dir.remove("edge-1").is_some());
        assert!(!dir.contains_id("edge-1"));
    }

    #[test]
    fn aggregated_tunnels_and_connections_skip_non_live_edges() {
        let dir = EdgeDirectory::new();
        dir.upsert(mk_edge("e-online", "pop-a", "https://a:9090", true));
        dir.upsert(mk_edge("e-unreach", "pop-b", "https://b:9090", true));
        dir.upsert(mk_edge("e-disabled", "pop-c", "https://c:9090", false));

        let mut rt_online = EdgeRuntimeStatus {
            status: "online".to_string(),
            tunnels: vec![serde_json::json!({"tunnel_id": "t1", "status": "active"})],
            connections: vec![serde_json::json!({"id": "c1", "tunnel_id": "t1"})],
            ..Default::default()
        };
        dir.update_runtime("e-online", rt_online.clone());

        rt_online.status = "unreachable".to_string();
        dir.update_runtime("e-unreach", rt_online);

        let tuns = dir.aggregated_tunnels();
        assert_eq!(tuns.len(), 1);
        assert_eq!(tuns[0]["tunnel_id"], "t1");

        let conns = dir.aggregated_connections();
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0]["id"], "c1");
    }

    #[test]
    fn register_detected_peers_dedups_and_marks_disabled() {
        let dir = EdgeDirectory::new();
        dir.upsert(mk_edge("e1", "pop-1", "https://10.0.0.1:9090", true));

        let peers = vec![
            serde_json::json!({"pop_id": "pop-1", "addr": "https://10.0.0.1:9090"}),
            serde_json::json!({"pop_id": "pop-2", "addr": "10.0.0.2:9090", "region": "eu-west"}),
            serde_json::json!({"pop_id": "pop-2", "addr": "10.0.0.2:9090"}),
        ];
        dir.register_detected_peers(&peers);
        let list = dir.list();
        assert_eq!(list.len(), 2);
        let p2 = dir.get("pop-2").unwrap();
        assert!(!p2.record.enabled);
        assert_eq!(p2.record.source, "detected");
        assert_eq!(p2.runtime.status, "disabled");
    }

    #[test]
    fn save_and_load_persisted_state_round_trips() {
        let path =
            std::env::temp_dir().join(format!("opentun-control-state-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let reg = super::super::registry::Registry::new();
        let es = crate::ControlState::new();
        let tid = [0x33u8; 16];
        reg.register_provisioned_tunnel(tid, "tun-1".into(), "acme".into(), "ot_orig_1");
        es.hostname_to_tunnel.insert("api.acme.test".into(), tid);

        let dir = EdgeDirectory::new();
        dir.set_snapshot_version(42);
        dir.upsert(mk_edge("edge-a", "pop-a", "https://a.internal:9090", true));

        save_persisted_state(&path, &reg, Some(&es), &dir).unwrap();

        let reg2 = super::super::registry::Registry::new();
        let es2 = crate::ControlState::new();
        let dir2 = EdgeDirectory::new();
        load_persisted_state(&path, &reg2, Some(&es2), &dir2).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(dir2.current_snapshot_version(), 42);
        assert!(dir2.contains_id("edge-a"));
        assert_eq!(reg2.provisioned_tunnels().len(), 1);
        assert_eq!(
            es2.hostname_to_tunnel.get("api.acme.test").map(|v| *v),
            Some(tid)
        );
    }

    #[tokio::test]
    async fn poll_and_sync_edge_handles_disabled_and_live_mock_edge() {
        let mut entry = EdgeEntry {
            record: mk_edge("e-dis", "pop-d", "https://127.0.0.1:1", false),
            runtime: EdgeRuntimeStatus::default(),
        };
        let rt_dis = poll_and_sync_edge(&entry, None).await;
        assert_eq!(rt_dis.status, "disabled");

        let snapshots_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let snapshots_seen_srv = snapshots_seen.clone();
        let app = axum::Router::new().route(
            "/_edge/v1/sync",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let seen = snapshots_seen_srv.clone();
                async move {
                    if body.get("snapshot").is_some_and(|v| !v.is_null()) {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    axum::Json(serde_json::json!({
                        "ok": true,
                        "status": {
                            "pop_id": "pop-m",
                            "version": "0.4.1",
                            "uptime_seconds": 42,
                            "cordoned": false,
                            "draining": [],
                            "tunnels": 1,
                            "connections": 1,
                            "applied_snapshot_version": 5
                        },
                        "tunnels": [{"tunnel_id": "t1"}],
                        "connections": [{"id": "c1"}],
                        "peers": []
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        entry.record.enabled = true;
        entry.record.admin_url = format!("http://{addr}");
        let snap = opentun_proto::EdgeSnapshot {
            version: 5,
            ..Default::default()
        };
        let rt = poll_and_sync_edge(&entry, Some(&snap)).await;
        assert_eq!(rt.status, "online");
        assert!(rt.last_error.is_none());
        assert_eq!(rt.tunnels.len(), 1);
        assert_eq!(rt.connections.len(), 1);
        assert_eq!(rt.applied_snapshot_version, Some(5));
        assert!(rt.last_synced_epoch_secs.is_some());
        assert_eq!(snapshots_seen.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Re-syncing with the same or older snapshot version omits `snapshot` from the payload
        entry.runtime = rt;
        let rt_same = poll_and_sync_edge(&entry, Some(&snap)).await;
        assert_eq!(rt_same.status, "online");
        assert_eq!(snapshots_seen.load(std::sync::atomic::Ordering::SeqCst), 1);

        let older_snap = opentun_proto::EdgeSnapshot {
            version: 4,
            ..Default::default()
        };
        let rt_older = poll_and_sync_edge(&entry, Some(&older_snap)).await;
        assert_eq!(rt_older.status, "online");
        assert_eq!(snapshots_seen.load(std::sync::atomic::Ordering::SeqCst), 1);

        // A newer snapshot version attaches `snapshot` again
        let newer_snap = opentun_proto::EdgeSnapshot {
            version: 6,
            ..Default::default()
        };
        let rt_newer = poll_and_sync_edge(&entry, Some(&newer_snap)).await;
        assert_eq!(rt_newer.status, "online");
        assert_eq!(snapshots_seen.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Error path: 500 status & unreachable port
        let err_app = axum::Router::new().route(
            "/_edge/v1/sync",
            axum::routing::post(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }),
        );
        let l_err = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_err = l_err.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l_err, err_app).await;
        });
        entry.record.admin_url = format!("http://{addr_err}");
        let rt_err = poll_and_sync_edge(&entry, None).await;
        assert_eq!(rt_err.status, "unreachable");
        assert!(rt_err.last_error.is_some());
    }

    #[tokio::test]
    async fn poll_and_sync_edge_recovers_from_409_conflict_by_refreshing_version() {
        let snapshots_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let snapshots_seen_srv = snapshots_seen.clone();
        let app = axum::Router::new().route(
            "/_edge/v1/sync",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let seen = snapshots_seen_srv.clone();
                async move {
                    if let Some(snap) = body.get("snapshot").filter(|v| !v.is_null()) {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let ver = snap.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
                        if ver <= 10 {
                            return (
                                axum::http::StatusCode::CONFLICT,
                                axum::Json(serde_json::json!({
                                    "ok": false,
                                    "error": "stale snapshot version",
                                    "applied_snapshot_version": 10
                                })),
                            );
                        }
                    }
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "status": {
                                "pop_id": "pop-409",
                                "version": "0.4.1",
                                "uptime_seconds": 99,
                                "cordoned": false,
                                "draining": [],
                                "tunnels": 0,
                                "connections": 0,
                                "applied_snapshot_version": 10
                            },
                            "tunnels": [],
                            "connections": [],
                            "peers": []
                        })),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Local runtime has no applied_snapshot_version yet, while edge already has v10.
        let mut entry = EdgeEntry {
            record: mk_edge("e-409", "pop-409", &format!("http://{addr}"), true),
            runtime: EdgeRuntimeStatus::default(),
        };
        let lagging_snap = opentun_proto::EdgeSnapshot {
            version: 5,
            ..Default::default()
        };
        let rt = poll_and_sync_edge(&entry, Some(&lagging_snap)).await;
        assert_eq!(rt.status, "online");
        assert!(rt.last_error.is_none());
        assert_eq!(rt.applied_snapshot_version, Some(10));
        assert_eq!(snapshots_seen.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Subsequent poll with the same lagging snapshot omits it and avoids 409.
        entry.runtime = rt;
        let rt2 = poll_and_sync_edge(&entry, Some(&lagging_snap)).await;
        assert_eq!(rt2.status, "online");
        assert_eq!(rt2.applied_snapshot_version, Some(10));
        assert_eq!(snapshots_seen.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
