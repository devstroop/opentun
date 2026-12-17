use crate::config::OriginConfig;
use arc_swap::ArcSwap;
use serde::Deserialize;
use std::path::Path;
use std::sync::Arc;

pub fn load_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&s)?)
}

/// Atomic, lock-free holder for a hot-reloadable config value.
pub type ConfigSwap<T> = ArcSwap<T>;
pub type SharedConfig<T> = Arc<ArcSwap<T>>;

pub fn shared_config<T>(initial: T) -> SharedConfig<T> {
    Arc::new(ArcSwap::from_pointee(initial))
}

pub fn load_shared_config<T>(path: &Path) -> anyhow::Result<SharedConfig<T>>
where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static,
{
    let cfg: T = load_toml(path)?;
    Ok(shared_config(cfg))
}

/// Best-effort hot reload: read + parse, then swap only on success.
///
/// Preservation of `applied_version`/`remotely_managed` only occurs when `T` is
/// exactly `OriginConfig`; other types (or wrappers) skip preservation.
pub fn try_reload<T>(store: &SharedConfig<T>, path: &Path) -> anyhow::Result<()>
where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::any::Any,
{
    let mut cfg: T = load_toml(path)?;
    // Preserve applied remote-config version across file reloads (OriginConfig).
    let old_guard = store.load();
    if let (Some(old), Some(new)) = (
        (&**old_guard as &dyn std::any::Any).downcast_ref::<OriginConfig>(),
        (&mut cfg as &mut dyn std::any::Any).downcast_mut::<OriginConfig>(),
    ) {
        new.applied_version = old.applied_version;
        // Preserve remote-management state across file reloads.
        new.remotely_managed = old.remotely_managed;
    }
    store.store(Arc::new(cfg));
    Ok(())
}

async fn poll_config_loop<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
    notify: Option<Arc<tokio::sync::Notify>>,
) where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    loop {
        if token.is_cancelled() {
            return;
        }
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
        }
        if token.is_cancelled() {
            return;
        }
        let _ = try_reload(&store, &path);
        if let Some(ref n) = notify {
            n.notify_waiters();
        }
    }
}

async fn watch_config_inner<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
    notify: Option<Arc<tokio::sync::Notify>>,
    mut ready: Option<tokio::sync::oneshot::Sender<()>>,
) where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    use notify::{Config as NotifyConfig, RecommendedWatcher, RecursiveMode, Watcher};
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let mut watcher: RecommendedWatcher = match RecommendedWatcher::new(tx, NotifyConfig::default())
    {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(error = %e, "failed to create config watcher; falling back to polling");
            if let Some(tx) = ready.take() {
                let _ = tx.send(());
            }
            poll_config_loop(path, store, token, notify).await;
            return;
        }
    };
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let canonical_parent = match std::fs::canonicalize(parent) {
        Ok(p) => Some(p),
        Err(e) => {
            tracing::debug!(path = %parent.display(), error = %e, "failed to canonicalize config parent dir");
            None
        }
    };
    if let Err(e) = watcher.watch(parent, RecursiveMode::NonRecursive) {
        tracing::warn!(error = %e, "failed to watch config dir; falling back to polling");
        if let Some(tx) = ready.take() {
            let _ = tx.send(());
        }
        poll_config_loop(path, store, token, notify).await;
        return;
    }
    if let Some(tx) = ready.take() {
        let _ = tx.send(());
    }
    loop {
        if token.is_cancelled() {
            return;
        }
        // Drain notify events with a short debounce.
        let mut changed = false;
        let mut canonical_path: Option<Option<std::path::PathBuf>> = None;
        while let Ok(res) = rx.try_recv() {
            if let Ok(event) = res {
                let resolved = canonical_path.get_or_insert_with(|| match std::fs::canonicalize(&path) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        tracing::debug!(path = %path.display(), error = %e, "failed to canonicalize config path");
                        None
                    }
                });
                if event.paths.iter().any(|p| {
                    let same_file = p == &path || resolved.as_deref() == Some(p.as_path());
                    let same_parent_and_name = p.file_name() == path.file_name()
                        && (p.parent() == path.parent()
                            || (canonical_parent.is_some()
                                && p.parent() == canonical_parent.as_deref()));
                    same_file || same_parent_and_name
                }) {
                    changed = true;
                }
            }
        }
        if changed {
            match try_reload(&store, &path) {
                Ok(()) => tracing::info!(path = %path.display(), "config hot-reloaded"),
                Err(e) => tracing::warn!(error = %e, "config reload failed; keeping previous"),
            }
            if let Some(ref n) = notify {
                n.notify_waiters();
            }
        }
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
        }
    }
}

/// Watch a config file and hot-reload into `store`. Runs until `token` is cancelled.
pub async fn watch_config_file<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
) where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    watch_config_inner(path, store, token, None, None).await;
}

// --- Compatibility aliases / wrappers for hot-reload ---

pub type ConfigStore<T> = SharedConfig<T>;
pub type ArcSwapConfig<T> = SharedConfig<T>;
pub type HotConfig<T> = SharedConfig<T>;

pub struct ConfigWatcher<T> {
    pub path: std::path::PathBuf,
    pub store: SharedConfig<T>,
    pub token: tokio_util::sync::CancellationToken,
}

impl<T> ConfigWatcher<T>
where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    pub fn new(
        path: std::path::PathBuf,
        store: SharedConfig<T>,
        token: tokio_util::sync::CancellationToken,
    ) -> Self {
        Self { path, store, token }
    }
    pub async fn run(self) {
        watch_config_file::<T>(self.path, self.store, self.token).await;
    }
    pub fn reload(&self) -> anyhow::Result<()> {
        try_reload(&self.store, &self.path)
    }
}

pub async fn watch_config<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
) where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    watch_config_file::<T>(path, store, token).await;
}

pub fn reload_config<T>(store: &SharedConfig<T>, path: &Path) -> anyhow::Result<()>
where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::any::Any,
{
    try_reload(store, path)
}

/// Variant of [`watch_config_file`] that notifies `notify` after a successful
/// (or attempted) reload, enabling event-driven consumers.
pub async fn watch_config_with_notify<T>(
    path: std::path::PathBuf,
    store: SharedConfig<T>,
    token: tokio_util::sync::CancellationToken,
    notify: Arc<tokio::sync::Notify>,
) where
    T: for<'de> Deserialize<'de> + Send + Sync + 'static + std::fmt::Debug + std::any::Any,
{
    watch_config_inner(path, store, token, Some(notify), None).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "opentun-{prefix}-{}-{id}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug, Clone, PartialEq, Deserialize)]
    struct SimpleCfg {
        name: String,
        #[serde(default)]
        count: u32,
    }

    #[test]
    fn load_toml_and_shared_config() {
        let dir = TempDir::new("watcher-load");
        let path = dir.path().join("cfg.toml");
        std::fs::write(&path, "name = \"alpha\"\ncount = 3\n").unwrap();

        let cfg: SimpleCfg = load_toml(&path).unwrap();
        assert_eq!(
            cfg,
            SimpleCfg {
                name: "alpha".into(),
                count: 3
            }
        );

        let store: SharedConfig<SimpleCfg> = load_shared_config(&path).unwrap();
        assert_eq!((**store.load()).name, "alpha");

        assert!(load_toml::<SimpleCfg>(&dir.path().join("missing.toml")).is_err());

        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "not valid = [toml").unwrap();
        assert!(load_toml::<SimpleCfg>(&bad).is_err());
    }

    #[test]
    fn try_reload_swaps_on_success_and_keeps_old_on_error() {
        let dir = TempDir::new("watcher-reload");
        let path = dir.path().join("cfg.toml");
        std::fs::write(&path, "name = \"v1\"\n").unwrap();

        let store: SharedConfig<SimpleCfg> = load_shared_config(&path).unwrap();
        std::fs::write(&path, "name = \"v2\"\ncount = 7\n").unwrap();
        reload_config(&store, &path).unwrap();
        assert_eq!(
            **store.load(),
            SimpleCfg {
                name: "v2".into(),
                count: 7
            }
        );

        std::fs::write(&path, "broken = [").unwrap();
        assert!(try_reload(&store, &path).is_err());
        assert_eq!((**store.load()).name, "v2");
    }

    #[test]
    fn try_reload_preserves_origin_remote_state() {
        let dir = TempDir::new("watcher-origin");
        let path = dir.path().join("origin.toml");
        std::fs::write(&path, "edge_url = \"https://edge.example\"\napplied_version = 1\n").unwrap();

        let mut initial = OriginConfig::default();
        initial.edge_url = "https://old.example".into();
        initial.applied_version = 42;
        initial.remotely_managed = true;
        let store = shared_config(initial);

        try_reload(&store, &path).unwrap();
        let reloaded = store.load();
        assert_eq!(reloaded.edge_url, "https://edge.example");
        assert_eq!(reloaded.applied_version, 42);
        assert!(reloaded.remotely_managed);
    }

    #[tokio::test]
    async fn config_watcher_reload_and_cancel() {
        let dir = TempDir::new("watcher-wrapper");
        let path = dir.path().join("cfg.toml");
        std::fs::write(&path, "name = \"initial\"\n").unwrap();

        let store: SharedConfig<SimpleCfg> = load_shared_config(&path).unwrap();
        let token = tokio_util::sync::CancellationToken::new();
        let watcher = ConfigWatcher::new(path.clone(), store.clone(), token.clone());

        std::fs::write(&path, "name = \"updated\"\n").unwrap();
        watcher.reload().unwrap();
        assert_eq!((**store.load()).name, "updated");

        token.cancel();
        watcher.run().await;

        let token2 = tokio_util::sync::CancellationToken::new();
        token2.cancel();
        watch_config(path, store, token2).await;
    }

    #[tokio::test]
    async fn watch_config_with_notify_reloads_on_change() {
        let dir = TempDir::new("watcher-notify");
        let path = dir.path().join("cfg.toml");
        std::fs::write(&path, "name = \"before\"\n").expect("write initial config file");

        let store: SharedConfig<SimpleCfg> =
            load_shared_config(&path).expect("load initial shared config");
        let token = tokio_util::sync::CancellationToken::new();
        let notify = Arc::new(tokio::sync::Notify::new());
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

        let task = tokio::spawn(watch_config_inner(
            path.clone(),
            store.clone(),
            token.clone(),
            Some(notify.clone()),
            Some(ready_tx),
        ));

        ready_rx.await.expect("watcher should signal readiness");
        std::fs::write(&path, "name = \"after\"\ncount = 9\n")
            .expect("write updated config file");

        let notified = tokio::time::timeout(Duration::from_secs(5), notify.notified())
            .await
            .is_ok();
        token.cancel();
        task.await.expect("watcher task should exit cleanly");

        assert!(notified, "expected watcher to notify on config change");
        assert_eq!((**store.load()).name, "after");
        assert_eq!((**store.load()).count, 9);
    }

    #[tokio::test]
    async fn watch_config_inner_reloads_on_atomic_rename() {
        let dir = TempDir::new("watcher-atomic");
        let path = dir.path().join("cfg.toml");
        let tmp = dir.path().join("cfg.toml.tmp");
        std::fs::write(&path, "name = \"before\"\n").expect("write initial config file");

        let store: SharedConfig<SimpleCfg> =
            load_shared_config(&path).expect("load initial shared config");
        let token = tokio_util::sync::CancellationToken::new();
        let notify = Arc::new(tokio::sync::Notify::new());
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

        let task = tokio::spawn(watch_config_inner(
            path.clone(),
            store.clone(),
            token.clone(),
            Some(notify.clone()),
            Some(ready_tx),
        ));

        ready_rx.await.expect("watcher should signal readiness");
        std::fs::write(&tmp, "name = \"renamed\"\ncount = 12\n")
            .expect("write temp config file");
        std::fs::rename(&tmp, &path).expect("atomically rename temp config into place");

        let notified = tokio::time::timeout(Duration::from_secs(5), notify.notified())
            .await
            .is_ok();
        token.cancel();
        task.await.expect("watcher task should exit cleanly");

        assert!(notified, "expected watcher to notify on atomic rename");
        assert_eq!((**store.load()).name, "renamed");
        assert_eq!((**store.load()).count, 12);
    }

    #[tokio::test]
    async fn poll_config_loop_returns_when_cancelled() {
        let dir = TempDir::new("watcher-poll");
        let path = dir.path().join("cfg.toml");
        std::fs::write(&path, "name = \"poll\"\n").unwrap();

        let store: SharedConfig<SimpleCfg> = load_shared_config(&path).unwrap();
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        poll_config_loop(path, store, token, None).await;
    }
}
