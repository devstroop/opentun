//! Persistent/pluggable audit log store for control-plane events.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: u64,
    pub timestamp_secs: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: Option<String>,
}

/// Pluggable backend for audit entries.
pub trait AuditStore: Send + Sync {
    fn record(&self, actor: &str, action: &str, target: &str, detail: Option<String>)
        -> AuditEntry;

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry>;

    fn count(&self) -> usize {
        self.list(None).len()
    }

    fn clear(&self) {}
}

/// In-memory (default) audit store with bounded retention.
#[derive(Clone)]
pub struct InMemoryAuditStore {
    entries: Arc<Mutex<Vec<AuditEntry>>>,
    next_id: Arc<AtomicU64>,
    max_entries: usize,
}

impl InMemoryAuditStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            max_entries: max_entries.max(1),
        }
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self::new(max_entries)
    }

    pub fn default_capacity() -> Self {
        Self::new(512)
    }
}

impl Default for InMemoryAuditStore {
    fn default() -> Self {
        Self::new(512)
    }
}

impl AuditStore for InMemoryAuditStore {
    fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        let now = now_secs();
        let entry = AuditEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            detail,
        };
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        g.push(entry.clone());
        if g.len() > self.max_entries {
            let overflow = g.len() - self.max_entries;
            g.drain(0..overflow);
        }
        entry
    }

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        let g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<AuditEntry> = g.iter().rev().cloned().collect();
        if let Some(n) = limit {
            out.truncate(n);
        }
        out
    }

    fn clear(&self) {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        g.clear();
    }
}

/// File-backed audit store (JSONL). Loads existing entries on construction.
#[derive(Clone)]
pub struct FileAuditStore {
    path: Arc<PathBuf>,
    max_entries: usize,
    entries: Arc<Mutex<Vec<AuditEntry>>>,
    next_id: Arc<AtomicU64>,
    persist_lock: Arc<Mutex<()>>,
    persist_seq: Arc<AtomicU64>,
    last_persisted_seq: Arc<AtomicU64>,
}

impl FileAuditStore {
    pub fn new(path: impl AsRef<Path>, max_entries: usize) -> Self {
        Self::with_capacity(path, max_entries)
    }

    pub fn with_capacity(path: impl AsRef<Path>, max_entries: usize) -> Self {
        let path = path.as_ref().to_path_buf();
        let max = max_entries.max(1);
        let loaded = load_entries(&path);
        let trimmed = trim_entries(loaded, max);
        let next = trimmed.iter().map(|e| e.id).max().unwrap_or(0) + 1;
        Self {
            path: Arc::new(path),
            max_entries: max,
            entries: Arc::new(Mutex::new(trimmed)),
            next_id: Arc::new(AtomicU64::new(next)),
            persist_lock: Arc::new(Mutex::new(())),
            persist_seq: Arc::new(AtomicU64::new(0)),
            last_persisted_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Self {
        Self::with_capacity(path, 512)
    }

    pub fn load(path: impl AsRef<Path>, max_entries: usize) -> Self {
        Self::with_capacity(path, max_entries)
    }

    pub fn from_path(path: impl AsRef<Path>) -> Self {
        Self::open(path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn persist(&self, entries: &[AuditEntry]) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    tracing::warn!(error = %e, path = %parent.display(), "failed to create audit log directory");
                    return Err(e);
                }
            }
        }
        let mut buf = String::new();
        for e in entries {
            let line = serde_json::to_string(e)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            buf.push_str(&line);
            buf.push('\n');
        }
        // Atomic write: write to a temporary file, fsync it, then rename into
        // place so a partial write cannot corrupt the persisted audit log and
        // committed entries survive a crash.
        let tmp = self.path.with_extension("tmp");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(buf.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &*self.path)?;
        // Best-effort fsync of the parent directory so the rename itself is
        // durable; ignore failures on filesystems that don't support it.
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        Ok(())
    }
}

impl Default for FileAuditStore {
    fn default() -> Self {
        Self::open(std::env::temp_dir().join("opentun-audit.jsonl"))
    }
}

impl AuditStore for FileAuditStore {
    fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        let now = now_secs();
        let entry = AuditEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            detail,
        };
        let seq;
        let snapshot;
        {
            let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            g.push(entry.clone());
            if g.len() > self.max_entries {
                let overflow = g.len() - self.max_entries;
                g.drain(0..overflow);
            }
            seq = self.persist_seq.fetch_add(1, Ordering::Relaxed) + 1;
            snapshot = g.clone();
        }
        // Persist outside the entries lock to avoid blocking readers/writers
        // during disk I/O, but serialize persist calls and guard against stale
        // snapshots clobbering newer ones.
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let last = self.last_persisted_seq.load(Ordering::Relaxed);
        if seq > last {
            match self.persist(&snapshot) {
                Ok(()) => {
                    self.last_persisted_seq.store(seq, Ordering::Relaxed);
                }
                Err(e) => {
                    tracing::warn!(error = %e, path = %self.path.display(), "failed to persist audit log");
                }
            }
        }
        entry
    }

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        let g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<AuditEntry> = g.iter().rev().cloned().collect();
        if let Some(n) = limit {
            out.truncate(n);
        }
        out
    }

    fn clear(&self) {
        let seq;
        let snapshot;
        {
            let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            g.clear();
            seq = self.persist_seq.fetch_add(1, Ordering::Relaxed) + 1;
            snapshot = g.clone();
        }
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let last = self.last_persisted_seq.load(Ordering::Relaxed);
        if seq > last {
            match self.persist(&snapshot) {
                Ok(()) => {
                    self.last_persisted_seq.store(seq, Ordering::Relaxed);
                    // Only reset the id counter once the empty snapshot is durable.
                    self.next_id.store(1, Ordering::Relaxed);
                }
                Err(e) => {
                    tracing::warn!(error = %e, path = %self.path.display(), "failed to persist audit log");
                }
            }
        }
    }
}

fn load_entries(path: &Path) -> Vec<AuditEntry> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    // Try JSON array first.
    if let Ok(v) = serde_json::from_str::<Vec<AuditEntry>>(trimmed) {
        return v;
    }
    // Otherwise JSONL.
    trimmed
        .lines()
        .filter_map(|line| serde_json::from_str::<AuditEntry>(line.trim()).ok())
        .collect()
}

fn trim_entries(mut entries: Vec<AuditEntry>, max: usize) -> Vec<AuditEntry> {
    if entries.len() > max {
        let overflow = entries.len() - max;
        entries.drain(0..overflow);
    }
    entries
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Convenience alias trait for external backends.
pub trait AuditBackend: AuditStore {}
impl<T: AuditStore> AuditBackend for T {}

// Support for trait objects behind smart pointers / boxes.
impl AuditStore for Box<dyn AuditStore> {
    fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        self.as_ref().record(actor, action, target, detail)
    }

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        self.as_ref().list(limit)
    }

    fn count(&self) -> usize {
        self.as_ref().count()
    }

    fn clear(&self) {
        self.as_ref().clear();
    }
}

impl AuditStore for Box<dyn AuditBackend> {
    fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        self.as_ref().record(actor, action, target, detail)
    }

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        self.as_ref().list(limit)
    }

    fn count(&self) -> usize {
        self.as_ref().count()
    }

    fn clear(&self) {
        self.as_ref().clear();
    }
}

impl AuditStore for Arc<dyn AuditStore> {
    fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        self.as_ref().record(actor, action, target, detail)
    }

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        self.as_ref().list(limit)
    }

    fn count(&self) -> usize {
        self.as_ref().count()
    }

    fn clear(&self) {
        self.as_ref().clear();
    }
}

impl AuditStore for Arc<dyn AuditBackend> {
    fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        self.as_ref().record(actor, action, target, detail)
    }

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        self.as_ref().list(limit)
    }

    fn count(&self) -> usize {
        self.as_ref().count()
    }

    fn clear(&self) {
        self.as_ref().clear();
    }
}

// --- AuditLog wrapper (backwards compatible) ---

#[derive(Clone)]
pub struct AuditLog {
    pub store: Arc<dyn AuditStore>,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new(512usize)
    }
}

pub trait IntoAuditStore {
    fn into_audit_store(self) -> Arc<dyn AuditStore>;
}

impl IntoAuditStore for usize {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(InMemoryAuditStore::new(self))
    }
}

impl IntoAuditStore for Arc<dyn AuditStore> {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        self
    }
}

impl<T> IntoAuditStore for Arc<T>
where
    T: AuditStore + 'static,
{
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        self
    }
}

impl IntoAuditStore for InMemoryAuditStore {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(self)
    }
}

impl IntoAuditStore for FileAuditStore {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(self)
    }
}

impl IntoAuditStore for std::path::PathBuf {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(FileAuditStore::open(self))
    }
}

impl IntoAuditStore for &std::path::Path {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(FileAuditStore::open(self))
    }
}

impl IntoAuditStore for &str {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(FileAuditStore::open(self))
    }
}

impl IntoAuditStore for String {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(FileAuditStore::open(self))
    }
}

impl IntoAuditStore for Box<dyn AuditStore> {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(self) as Arc<dyn AuditStore>
    }
}

impl IntoAuditStore for Box<dyn AuditBackend> {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        Arc::new(self) as Arc<dyn AuditStore>
    }
}

impl IntoAuditStore for Arc<dyn AuditBackend> {
    fn into_audit_store(self) -> Arc<dyn AuditStore> {
        self as Arc<dyn AuditStore>
    }
}

impl AuditLog {
    pub fn new<T>(arg: T) -> Self
    where
        T: IntoAuditStore,
    {
        Self {
            store: arg.into_audit_store(),
        }
    }

    pub fn with_store(store: Arc<dyn AuditStore>) -> Self {
        Self { store }
    }

    pub fn with_backend(store: Arc<dyn AuditStore>) -> Self {
        Self { store }
    }

    pub fn from_store(store: Arc<dyn AuditStore>) -> Self {
        Self { store }
    }

    pub fn new_with_store(store: Arc<dyn AuditStore>) -> Self {
        Self { store }
    }

    pub fn new_from_store(store: Arc<dyn AuditStore>) -> Self {
        Self { store }
    }

    pub fn from_path(path: impl AsRef<std::path::Path>) -> Self {
        Self::new(FileAuditStore::open(path))
    }

    pub fn with_path(path: impl AsRef<std::path::Path>) -> Self {
        Self::from_path(path)
    }

    pub fn open(path: impl AsRef<std::path::Path>) -> Self {
        Self::from_path(path)
    }

    pub fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        self.store.record(actor, action, target, detail)
    }

    pub fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        self.store.list(limit)
    }

    pub fn clear(&self) {
        self.store.clear();
    }
}

impl AuditStore for AuditLog {
    fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        self.store.record(actor, action, target, detail)
    }

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        self.store.list(limit)
    }

    fn clear(&self) {
        self.store.clear();
    }

    fn count(&self) -> usize {
        self.store.count()
    }
}

// Aliases
pub type MemoryAuditStore = InMemoryAuditStore;
pub type MemAuditStore = InMemoryAuditStore;
pub type InMemoryAuditLog = InMemoryAuditStore;
pub type FileBackedAuditStore = FileAuditStore;
pub type PersistentAuditStore = FileAuditStore;
pub type JsonFileAuditStore = FileAuditStore;
pub type JsonlAuditStore = FileAuditStore;
pub type AuditLogStore = dyn AuditStore;
pub type AuditRepository = dyn AuditStore;
pub type AuditLogBackend = dyn AuditStore;

pub type AuditBackendStore = dyn AuditBackend;
pub type AuditBackendDyn = dyn AuditBackend;

// External backend placeholder.
//
// NOTE: This is currently an in-memory stub. `record()` assigns ids and stores
// entries locally; it does NOT perform any remote I/O against `endpoint`, so
// callers should not rely on it for durable external persistence.
#[derive(Clone)]
pub struct ExternalAuditStore {
    pub endpoint: String,
    next_id: Arc<AtomicU64>,
    entries: Arc<Mutex<Vec<AuditEntry>>>,
    max_entries: usize,
}

impl ExternalAuditStore {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self::with_capacity(endpoint, 512)
    }

    pub fn with_capacity(endpoint: impl Into<String>, max_entries: usize) -> Self {
        Self {
            endpoint: endpoint.into(),
            next_id: Arc::new(AtomicU64::new(1)),
            entries: Arc::new(Mutex::new(Vec::new())),
            max_entries: max_entries.max(1),
        }
    }
}

impl AuditStore for ExternalAuditStore {
    fn record(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: Option<String>,
    ) -> AuditEntry {
        // Best-effort: fall back to in-memory semantics? For external, just
        // construct an entry without persistence.
        let now = now_secs();
        let entry = AuditEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp_secs: now,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            detail,
        };
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        g.push(entry.clone());
        if g.len() > self.max_entries {
            let overflow = g.len() - self.max_entries;
            g.drain(0..overflow);
        }
        drop(g);
        entry
    }

    fn list(&self, limit: Option<usize>) -> Vec<AuditEntry> {
        let g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<AuditEntry> = g.iter().rev().cloned().collect();
        if let Some(n) = limit {
            out.truncate(n);
        }
        out
    }

    fn clear(&self) {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        g.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inmemory_record_list_cap_clear() {
        let store = InMemoryAuditStore::new(2);
        let e1 = store.record("a", "act1", "t1", None);
        assert_eq!(e1.id, 1);
        store.record("b", "act2", "t2", Some("d".into()));
        store.record("c", "act3", "t3", None);
        let all = store.list(None);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].action, "act3");
        assert_eq!(all[1].action, "act2");
        assert_eq!(store.count(), 2);
        store.clear();
        assert_eq!(store.count(), 0);
        assert!(store.list(None).is_empty());
    }

    #[test]
    fn inmemory_list_limit() {
        let store = InMemoryAuditStore::default();
        for i in 0..5 {
            store.record("a", &format!("act{}", i), "t", None);
        }
        assert_eq!(store.list(Some(3)).len(), 3);
    }

    #[test]
    fn file_store_persist_and_reload() {
        let dir = std::env::temp_dir().join(format!("audit-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        {
            let store = FileAuditStore::with_capacity(&path, 10);
            store.record("a", "act1", "t1", Some("d".into()));
            store.record("b", "act2", "t2", None);
        }
        // reload
        let store2 = FileAuditStore::open(&path);
        let items = store2.list(None);
        assert_eq!(items.len(), 2);
        // newest first
        assert_eq!(items[0].action, "act2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_store_trim_on_load() {
        let dir = std::env::temp_dir().join(format!("audit-trim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        // write more than max as JSONL
        let mut buf = String::new();
        for i in 0..5 {
            let e = AuditEntry {
                id: i as u64 + 1,
                timestamp_secs: 0,
                actor: "a".into(),
                action: format!("act{}", i),
                target: "t".into(),
                detail: None,
            };
            buf.push_str(&serde_json::to_string(&e).unwrap());
            buf.push('\n');
        }
        std::fs::write(&path, buf).unwrap();
        let store = FileAuditStore::with_capacity(&path, 2);
        let items = store.list(None);
        assert_eq!(items.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_log_wrapper_and_box_arc() {
        let log = AuditLog::new(4usize);
        log.record("x", "y", "z", None);
        assert_eq!(log.list(None).len(), 1);
        let b: Box<dyn AuditStore> = Box::new(InMemoryAuditStore::new(2));
        b.record("a", "b", "c", None);
        assert_eq!(b.count(), 1);
        let arc: Arc<dyn AuditStore> = Arc::new(InMemoryAuditStore::new(2));
        arc.record("a", "b", "c", None);
        assert_eq!(arc.count(), 1);
    }

    #[test]
    fn external_store_basic() {
        let s = ExternalAuditStore::with_capacity("http://x", 2);
        s.record("a", "b", "c", None);
        s.record("a", "b", "c", None);
        s.record("a", "b", "c", None);
        assert_eq!(s.count(), 2);
    }

    #[test]
    fn clear_persists_empty() {
        let dir = std::env::temp_dir().join(format!("audit-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let store = FileAuditStore::with_capacity(&path, 10);
        store.record("a", "act", "t", None);
        store.clear();
        let store2 = FileAuditStore::open(&path);
        assert!(store2.list(None).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_store_constructors_json_array_and_wrapper_methods() {
        let mem = InMemoryAuditStore::with_capacity(0);
        mem.record("a", "1", "t", None);
        mem.record("a", "2", "t", None);
        assert_eq!(mem.count(), 1);
        assert_eq!(InMemoryAuditStore::default_capacity().count(), 0);

        let dir = std::env::temp_dir().join(format!(
            "audit-json-array-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entries.json");
        let seed = vec![
            AuditEntry {
                id: 10,
                timestamp_secs: 1,
                actor: "u1".into(),
                action: "a1".into(),
                target: "t1".into(),
                detail: None,
            },
            AuditEntry {
                id: 11,
                timestamp_secs: 2,
                actor: "u2".into(),
                action: "a2".into(),
                target: "t2".into(),
                detail: Some("ok".into()),
            },
        ];
        std::fs::write(&path, serde_json::to_string(&seed).unwrap()).unwrap();

        let fstore = FileAuditStore::load(&path, 2);
        assert_eq!(fstore.path(), path.as_path());
        assert_eq!(fstore.list(Some(1)).len(), 1);
        let e = fstore.record("u3", "a3", "t3", None);
        assert_eq!(e.id, 12);
        assert_eq!(fstore.list(None).len(), 2);

        let fstore_from = FileAuditStore::from_path(&path);
        assert_eq!(fstore_from.list(None).len(), 2);
        let fstore_new = FileAuditStore::new(&path, 5);
        assert_eq!(fstore_new.list(None).len(), 2);

        // Box<dyn AuditBackend> and Arc<dyn AuditBackend> forwarding
        let bb: Box<dyn AuditBackend> = Box::new(InMemoryAuditStore::new(4));
        bb.record("a", "b", "c", None);
        assert_eq!(bb.list(Some(1)).len(), 1);
        assert_eq!(bb.count(), 1);
        bb.clear();
        assert_eq!(bb.count(), 0);

        let ab: Arc<dyn AuditBackend> = Arc::new(InMemoryAuditStore::new(4));
        ab.record("a", "b", "c", None);
        assert_eq!(ab.list(Some(1)).len(), 1);
        assert_eq!(ab.count(), 1);
        ab.clear();
        assert_eq!(ab.count(), 0);

        // AuditLog constructors & IntoAuditStore conversions
        let default_log = AuditLog::default();
        assert_eq!(AuditStore::count(&default_log), 0);
        let base: Arc<dyn AuditStore> = Arc::new(InMemoryAuditStore::new(4));
        let log1 = AuditLog::with_store(base.clone());
        let log2 = AuditLog::with_backend(base.clone());
        let log3 = AuditLog::from_store(base.clone());
        let log4 = AuditLog::new_with_store(base.clone());
        let log5 = AuditLog::new_from_store(base);
        log1.record("a", "act", "t", None);
        assert_eq!(log2.list(None).len(), 1);
        assert_eq!(AuditStore::list(&log3, Some(1)).len(), 1);
        assert_eq!(AuditStore::count(&log4), 1);
        AuditStore::clear(&log5);
        assert_eq!(log1.list(None).len(), 0);

        let _ = AuditLog::new(Arc::new(InMemoryAuditStore::new(2)));
        let _ = AuditLog::new(InMemoryAuditStore::new(2));
        let _ = AuditLog::new(FileAuditStore::open(&path));
        let _ = AuditLog::new(path.clone());
        let _ = AuditLog::new(path.as_path());
        let _ = AuditLog::new(path.to_string_lossy().as_ref());
        let _ = AuditLog::new(path.to_string_lossy().into_owned());
        let _ = AuditLog::new(Box::new(InMemoryAuditStore::new(2)) as Box<dyn AuditStore>);
        let _ = AuditLog::new(Box::new(InMemoryAuditStore::new(2)) as Box<dyn AuditBackend>);
        let _ = AuditLog::new(Arc::new(InMemoryAuditStore::new(2)) as Arc<dyn AuditBackend>);
        let _ = AuditLog::from_path(&path);
        let _ = AuditLog::with_path(&path);
        let log_open = AuditLog::open(&path);
        log_open.clear();
        assert!(log_open.list(None).is_empty());

        let ext = ExternalAuditStore::new("http://audit.local");
        ext.record("a", "b", "c", None);
        assert_eq!(ext.list(Some(1)).len(), 1);
        ext.clear();
        assert_eq!(ext.count(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
