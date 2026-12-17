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
            poll_config_loop(path, store, token, notify).await;
            return;
        }
    };
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if let Err(e) = watcher.watch(parent, RecursiveMode::NonRecursive) {
        tracing::warn!(error = %e, "failed to watch config dir; falling back to polling");
        poll_config_loop(path, store, token, notify).await;
        return;
    }
    loop {
        if token.is_cancelled() {
            return;
        }
        // Drain notify events with a short debounce.
        let mut changed = false;
        while let Ok(res) = rx.try_recv() {
            if let Ok(event) = res {
                if event.paths.iter().any(|p| {
                    p == &path || (p.parent() == path.parent() && p.file_name() == path.file_name())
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
    watch_config_inner(path, store, token, None).await;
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
    watch_config_inner(path, store, token, Some(notify)).await;
}
