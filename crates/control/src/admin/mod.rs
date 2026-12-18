//! Admin REST + WebSocket API + metrics for opentun-control.

pub mod diagnostics;
pub mod edges;
pub mod registry;
pub mod routes;
#[cfg(test)]
mod tests;

pub use crate::policy;
pub use crate::policy::*;
pub use crate::ControlState;
pub use diagnostics::*;
pub use edges::*;
pub use opentun_core::encoding::hex_encode;
pub use registry::*;
pub use routes::*;

use axum::extract::{Query, Request};
use axum::http::header::{HeaderName, HeaderValue, LINK};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::{Json, Router};
use metrics_exporter_prometheus::PrometheusHandle;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

pub use opentun_core::audit::{
    AuditBackend, AuditEntry, AuditLog, AuditLogBackend, AuditLogStore, AuditRepository,
    AuditStore, ExternalAuditStore, FileAuditStore, FileBackedAuditStore, InMemoryAuditStore,
    JsonFileAuditStore, JsonlAuditStore, MemAuditStore, MemoryAuditStore, PersistentAuditStore,
};

#[derive(Clone)]
pub struct AdminState {
    pub admin_token: Option<String>,
    pub registry: Registry,
    pub metrics_handle: Option<PrometheusHandle>,
    pub loopback: bool,
    pub rate_limiter: Arc<opentun_core::auth::RateLimiter>,
    pub audit_log: Arc<AuditLog>,
    pub edge_state: Option<Arc<crate::ControlState>>,
    pub edge_addr: Option<String>,
    pub listen_addr: Option<String>,
    pub edges: EdgeDirectory,
}

fn resolve_configured_addr(explicit: Option<&str>, env_var: &str, default: &str) -> String {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var(env_var)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| default.to_string())
}

pub fn advertised_bind_addr(bind: SocketAddr) -> String {
    if bind.ip().is_unspecified() {
        match bind {
            SocketAddr::V4(v4) => format!("127.0.0.1:{}", v4.port()),
            SocketAddr::V6(v6) => format!("[::1]:{}", v6.port()),
        }
    } else {
        bind.to_string()
    }
}

pub fn resolve_advertised_admin_addr(explicit: Option<&str>, bind: SocketAddr) -> String {
    let fallback = advertised_bind_addr(bind);
    resolve_configured_addr(explicit, "OPENTUN_ADMIN_PUBLIC_ADDR", &fallback)
}

impl AdminState {
    pub fn resolved_edge_addr(&self) -> String {
        resolve_configured_addr(
            self.edge_addr.as_deref(),
            "OPENTUN_EDGE_ADDR",
            "127.0.0.1:7844",
        )
    }

    pub fn resolved_listen_addr(&self) -> String {
        resolve_configured_addr(
            self.listen_addr.as_deref(),
            "OPENTUN_ADMIN_PUBLIC_ADDR",
            "127.0.0.1:17840",
        )
    }

    pub fn public_endpoint_for_port(&self, port: u16) -> Option<String> {
        let host = edge_host_from_addr(&self.resolved_edge_addr());
        opentun_core::format_host_port(&host, port)
    }
}

/// Extract the host (preserving bracketed IPv6 literals) from an edge address string.
pub fn edge_host_from_addr(edge_addr: &str) -> String {
    opentun_core::extract_edge_host(edge_addr)
}

pub(super) static ADMIN_STARTED: std::sync::OnceLock<std::time::Instant> =
    std::sync::OnceLock::new();

#[derive(Clone)]
pub struct AdminConfig {
    pub listen: SocketAddr,
    pub admin_token: Option<String>,
    pub edge_addr: Option<String>,
    pub admin_public_addr: Option<String>,
}

pub(super) async fn local_configuration_handler(
    Extension(state): Extension<Arc<AdminState>>,
    headers: HeaderMap,
    Query(q): Query<AuthQuery>,
    client_addr: ClientAddr,
) -> Response {
    if !admin_authorized(&state, &headers, &q, client_addr) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let cfgs = state.registry.local_configurations();
    Json(json!({ "local_configurations": cfgs })).into_response()
}

fn control_api_routes() -> Router {
    Router::new()
        .route("/tunnels", get(list_tunnels).post(create_tunnel_handler))
        .route("/tunnels/{id}/drain", post(drain_tunnel_handler))
        .route("/connections", get(list_connections))
        .route("/local-configuration", get(local_configuration_handler))
        .route(
            "/hostname-mappings",
            get(list_hostname_mappings)
                .post(update_hostname_mappings)
                .put(update_hostname_mappings)
                .patch(update_hostname_mappings)
                .delete(update_hostname_mappings),
        )
        .route("/edges", get(list_edges_handler).post(create_edge_handler))
        .route(
            "/edges/{id}",
            get(get_edge_handler)
                .patch(update_edge_handler)
                .delete(delete_edge_handler),
        )
        .route("/edges/{id}/cordon", post(cordon_edge_handler))
        .route("/edges/{id}/drain", post(drain_edge_handler))
        .route("/edges/{id}/sync", post(sync_edge_handler))
        .route("/edges/{id}/discover", post(discover_edge_peers_handler))
        .route("/tenants", get(list_tenants_admin))
        .route("/usage", get(list_usage_admin))
        .route("/registry", get(registry_status))
        .route("/cordon", get(get_cordon_handler).post(post_cordon_handler))
        .route("/audit", get(list_audit_handler))
        .route("/diagnostics/bundle", get(diagnostic_bundle_handler))
        .route("/ws", get(admin_ws))
}

const CONTROL_UI_SPA_PATHS: &[&str] = &[
    "/ui",
    "/overview",
    "/tunnels",
    "/edges",
    "/routing",
    "/tenants",
    "/audit",
    "/system",
];

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const SENSITIVE_QUERY_KEY_SEGMENTS: &[&str] = &[
    "token",
    "secret",
    "password",
    "apikey",
    "authorization",
    "auth",
    "credential",
];

/// Strip `AuthQuery` fields (`token`, `access_token`, `admin_token`) and common
/// credential query parameters so secrets are never echoed into `Link` headers
/// or deprecation warning logs.
fn is_sensitive_query_key(raw: &str) -> bool {
    let mut current = raw.to_string();
    for _ in 0..8 {
        let next = percent_decode_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    let normalized: String = current
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let canonical = normalized.replace('-', "_");
    let segments: Vec<&str> = canonical.split('_').collect();
    segments
        .iter()
        .any(|seg| SENSITIVE_QUERY_KEY_SEGMENTS.contains(seg))
        || segments.windows(2).any(|w| w == ["api", "key"])
}

async fn deprecated_admin_alias_middleware(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let raw_path = req.uri().path();
    let suffix = raw_path.strip_prefix("/admin").unwrap_or(raw_path);
    let legacy_path = format!("/admin{suffix}");
    let replacement_path = if suffix == "/local_configuration" {
        "/api/v1/local-configuration".to_string()
    } else {
        format!("/api/v1{suffix}")
    };
    let safe_query: Vec<&str> = req
        .uri()
        .query()
        .map(|q| {
            q.split('&')
                .filter(|pair| {
                    let raw_key = pair.split('=').next().unwrap_or("");
                    !pair.is_empty() && !is_sensitive_query_key(raw_key)
                })
                .collect()
        })
        .unwrap_or_default();
    let replacement = if safe_query.is_empty() {
        replacement_path
    } else {
        format!("{replacement_path}?{}", safe_query.join("&"))
    };

    let mut resp = next.run(req).await;
    if resp.status().is_success() || resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        tracing::warn!(
            method = %method,
            path = %legacy_path,
            replacement = %replacement,
            "deprecated /admin/* control API route called; migrate to /api/v1/*"
        );
        let headers = resp.headers_mut();
        headers.insert(
            HeaderName::from_static("deprecation"),
            HeaderValue::from_static("true"),
        );
        if let Ok(link_val) =
            HeaderValue::from_str(&format!("<{replacement}>; rel=\"successor-version\""))
        {
            headers.insert(LINK, link_val);
        }
    }
    resp
}

pub fn build_admin_router(state: Arc<AdminState>) -> Router {
    let _ = ADMIN_STARTED.get_or_init(std::time::Instant::now);
    let deprecated_admin = control_api_routes()
        .route("/local_configuration", get(local_configuration_handler))
        .route_layer(middleware::from_fn(deprecated_admin_alias_middleware));

    // Control UI (SPA routes — HTML only, including trailing-slash deep links)
    let mut router = Router::new().route("/", get(ui_handler));
    for spa_path in CONTROL_UI_SPA_PATHS {
        router = router
            .route(spa_path, get(ui_handler))
            .route(&format!("{spa_path}/"), get(ui_handler));
    }

    router
        // Probes & observability (root)
        .route("/ping", get(ping))
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/ready", get(ready))
        .route("/readyz", get(ready))
        .route("/version", get(version))
        .route("/metrics", get(metrics_handler))
        // Canonical Control API (/api/v1/*)
        .nest("/api/v1", control_api_routes())
        // Deprecated /admin/* aliases
        .nest("/admin", deprecated_admin)
        .layer(Extension(state))
}

pub async fn serve_admin(config: AdminConfig, registry: Registry) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, None, None).await
}

pub async fn serve_admin_with_shutdown(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), None, None).await
}

pub async fn serve_admin_with_edge_state(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_state(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_edge(
    config: AdminConfig,
    registry: Registry,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_edge_state(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_state(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

pub async fn serve_admin_with_shutdown_and_edge(
    config: AdminConfig,
    registry: Registry,
    shutdown: tokio_util::sync::CancellationToken,
    edge_state: Option<Arc<crate::ControlState>>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, Some(shutdown), edge_state, None).await
}

// Audit-aware variants.
pub async fn serve_admin_with_audit_log(
    config: AdminConfig,
    registry: Registry,
    audit_log: Arc<AuditLog>,
) -> anyhow::Result<()> {
    serve_admin_inner(config, registry, None, None, Some(audit_log)).await
}

pub async fn serve_admin_with_audit_store(
    config: AdminConfig,
    registry: Registry,
    audit_store: Arc<dyn AuditStore>,
) -> anyhow::Result<()> {
    serve_admin_inner(
        config,
        registry,
        None,
        None,
        Some(Arc::new(AuditLog::with_store(audit_store))),
    )
    .await
}

pub async fn serve_admin_with_audit_store_path(
    config: AdminConfig,
    registry: Registry,
    audit_store_path: impl AsRef<std::path::Path>,
) -> anyhow::Result<()> {
    serve_admin_inner(
        config,
        registry,
        None,
        None,
        Some(Arc::new(AuditLog::from_path(audit_store_path))),
    )
    .await
}

pub async fn serve_admin_with_audit_path(
    config: AdminConfig,
    registry: Registry,
    path: impl AsRef<std::path::Path>,
) -> anyhow::Result<()> {
    serve_admin_with_audit_store_path(config, registry, path).await
}

pub async fn serve_admin_with_audit(
    config: AdminConfig,
    registry: Registry,
    audit: Arc<AuditLog>,
) -> anyhow::Result<()> {
    serve_admin_with_audit_log(config, registry, audit).await
}

async fn serve_admin_inner(
    config: AdminConfig,
    registry: Registry,
    shutdown: Option<tokio_util::sync::CancellationToken>,
    edge_state: Option<Arc<crate::ControlState>>,
    audit_log: Option<Arc<AuditLog>>,
) -> anyhow::Result<()> {
    let metrics_handle = if let Some(h) = opentun_core::metrics::get_prometheus() {
        Some(h)
    } else {
        opentun_core::metrics::install_prometheus().await
    };
    let loopback = config.listen.ip().is_loopback();
    let _ = ADMIN_STARTED.set(std::time::Instant::now());
    let state = Arc::new(AdminState {
        admin_token: config.admin_token.clone().filter(|t| !t.is_empty()),
        registry,
        metrics_handle,
        loopback,
        rate_limiter: Arc::new(opentun_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: audit_log.unwrap_or_else(|| Arc::new(AuditLog::default())),
        edge_state,
        edge_addr: config.edge_addr.clone(),
        listen_addr: Some(resolve_advertised_admin_addr(
            config.admin_public_addr.as_deref(),
            config.listen,
        )),
        edges: EdgeDirectory::new(),
    });

    let router = build_admin_router(state);

    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(addr = %config.listen, "edge admin server listening");
    if let Some(shutdown) = shutdown {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { shutdown.cancelled().await })
        .await?;
    } else {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }
    Ok(())
}
