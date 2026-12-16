//! Embedded Origin Local Connector Status Web UI (Page 10 of opentun-v2-design).

use crate::management::ManagementState;
use crate::supervisor::ConnState;
use askama::Template;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};

#[derive(Template)]
#[template(path = "origin.html")]
struct OriginUiTemplate<'a> {
    version: &'a str,
}

struct RouteRowView {
    hostname: String,
    path: String,
    service_url: String,
    methods: String,
    healthy: bool,
}

struct ConnRowView {
    index: usize,
    state: String,
    badge_cls: &'static str,
}

#[derive(Template)]
#[template(path = "partials/health.html")]
struct OriginHealthPartialTemplate {
    connector_id: String,
    hostname: String,
    cached_ip: String,
    ha_count: usize,
    conn_summary: String,
    applied_ver: i32,
    remotely_managed: bool,
    reload_count: u64,
    rules: Vec<RouteRowView>,
    conns: Vec<ConnRowView>,
    ready_cls: &'static str,
    ready_txt: &'static str,
    public_endpoint: String,
}

fn html_or_500_response(res: Result<String, askama::Error>, template_name: &str) -> Response {
    match res {
        Ok(html) => ([(header::CACHE_CONTROL, "no-store")], Html(html)).into_response(),
        Err(err) => {
            tracing::error!(error = %err, template = template_name, "failed to render askama template");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CACHE_CONTROL, "no-store")],
                "Internal Server Error",
            )
                .into_response()
        }
    }
}

pub fn try_render_origin_ui_html(authorized: bool) -> Result<String, askama::Error> {
    OriginUiTemplate {
        version: if authorized {
            env!("CARGO_PKG_VERSION")
        } else {
            "auth-required"
        },
    }
    .render()
}

pub fn render_origin_ui_html(authorized: bool) -> String {
    try_render_origin_ui_html(authorized).unwrap_or_else(|err| {
        tracing::error!(error = %err, "failed to render origin UI template");
        "Opentun Origin".to_string()
    })
}

pub fn origin_ui_response(authorized: bool) -> Response {
    html_or_500_response(try_render_origin_ui_html(authorized), "origin.html")
}

pub fn try_render_origin_health_partial(state: &ManagementState) -> Result<String, askama::Error> {
    let conns_map = state
        .conn_tracker
        .as_ref()
        .map(|t| t.snapshot())
        .unwrap_or_default();
    let draining = conns_map.values().any(|s| matches!(s, ConnState::Draining));
    let (ready_cls, ready_txt) = if draining {
        ("badge-warn", "Draining")
    } else {
        ("badge-ok", "Ready")
    };

    let rules = state
        .ingress
        .as_ref()
        .map(|ing| {
            ing.load()
                .rules
                .iter()
                .map(|r| RouteRowView {
                    hostname: r.hostname.clone(),
                    path: if r.path.is_empty() {
                        "/".to_string()
                    } else {
                        r.path.clone()
                    },
                    service_url: r.service_url.clone(),
                    methods: if r.methods.is_empty() {
                        "ANY".to_string()
                    } else {
                        r.methods.join(", ")
                    },
                    healthy: r.healthy.load(std::sync::atomic::Ordering::Relaxed),
                })
                .collect()
        })
        .unwrap_or_default();

    let ha_count = state
        .config
        .as_ref()
        .map(|c| usize::from(c.load().ha_connections))
        .unwrap_or_else(|| conns_map.len());

    let (applied_ver, remotely_managed, reload_count) = if let Some(rs) = &state.reload_status {
        let g = match rs.lock() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(error = %e, "reload_status mutex poisoned; recovering");
                e.into_inner()
            }
        };
        (g.applied_version, g.remotely_managed, g.reload_count)
    } else if let Some(cfg) = &state.config {
        let c = cfg.load();
        (c.applied_version, c.remotely_managed, 0)
    } else {
        (0, false, 0)
    };

    let conn_summary = if conns_map.is_empty() {
        "No active HA connections".to_string()
    } else {
        conns_map
            .iter()
            .map(|(k, v)| format!("#{}: {:?}", k, v))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let conns = conns_map
        .iter()
        .map(|(&index, v)| ConnRowView {
            index: usize::from(index),
            state: format!("{:?}", v),
            badge_cls: if matches!(v, ConnState::Connected) {
                "badge-ok"
            } else {
                "badge-warn"
            },
        })
        .collect();

    let public_endpoint = state
        .conn_tracker
        .as_ref()
        .and_then(|t| t.public_endpoint())
        .unwrap_or_default();

    OriginHealthPartialTemplate {
        connector_id: state.connector_id.to_string(),
        hostname: state.hostname.clone(),
        cached_ip: state.cached_ip.clone().unwrap_or_default(),
        ha_count,
        conn_summary,
        applied_ver,
        remotely_managed,
        reload_count,
        rules,
        conns,
        ready_cls,
        ready_txt,
        public_endpoint,
    }
    .render()
}

pub fn render_origin_health_partial(state: &ManagementState) -> String {
    try_render_origin_health_partial(state).unwrap_or_else(|err| {
        tracing::error!(error = %err, "failed to render origin health partial template");
        "Status unavailable".to_string()
    })
}

pub fn origin_health_partial_response(state: &ManagementState) -> Response {
    html_or_500_response(
        try_render_origin_health_partial(state),
        "partials/health.html",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IngressRule, IngressTable};
    use std::sync::Arc;

    #[test]
    fn origin_ui_renders_askama_template_with_htmx_v4() {
        let html = render_origin_ui_html(true);
        assert!(html.contains("htmx.org@4.0.2"));
        assert!(html.contains("hx-get=\"/ui/partials/health\""));
        assert!(html.contains("Opentun Origin"));
        assert!(html.contains("/logs"));
        assert!(html.contains(env!("CARGO_PKG_VERSION")));
        assert!(html.contains("for=\"token-input\""));
        assert!(html.contains("for=\"log-level\""));
        assert!(html.contains("for=\"log-target\""));
        assert!(html.contains("for=\"log-search\""));
        assert!(html.contains("MAX_LOG_LINES"));

        let unauth_html = render_origin_ui_html(false);
        assert!(unauth_html.contains("auth-required"));

        let mut rule = IngressRule::new("app.internal", "/<script>", "http://127.0.0.1:8080");
        rule.methods = vec!["GET".into(), "<img src=x onerror=alert(1)>".into()];
        let ing = Arc::new(arc_swap::ArcSwap::from_pointee(IngressTable {
            rules: vec![rule],
            ..Default::default()
        }));
        let st = ManagementState {
            ingress: Some(ing),
            ..Default::default()
        };
        let partial = render_origin_health_partial(&st);
        assert!(partial.contains("<hx-partial hx-target=\"#ready-badge\""));
        assert!(partial.contains("Published Ingress Routes"));
        assert!(!partial.contains("<img src=x"));
        assert!(!partial.contains("<script>"));
    }

    #[test]
    fn poisoned_reload_status_mutex_is_recovered() {
        let rs = Arc::new(std::sync::Mutex::new(crate::ReloadStatus {
            applied_version: 42,
            remotely_managed: true,
            reload_count: 7,
            ..Default::default()
        }));
        let rs_clone = rs.clone();
        let _ = std::thread::spawn(move || {
            let _guard = rs_clone.lock().unwrap();
            panic!("simulated poison");
        })
        .join();
        assert!(rs.is_poisoned());

        let st = ManagementState {
            reload_status: Some(rs),
            ..Default::default()
        };
        let partial = render_origin_health_partial(&st);
        assert!(partial.contains("v42"), "partial={partial}");
        assert!(partial.contains("Remotely managed"), "partial={partial}");
        assert!(partial.contains("reloads: 7"), "partial={partial}");
    }

    #[test]
    fn html_or_500_response_returns_500_on_template_error() {
        let ok_resp = origin_ui_response(true);
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(
            ok_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );

        let err_resp = html_or_500_response(Err(askama::Error::Fmt), "broken.html");
        assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            err_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }

    #[test]
    fn health_partial_covers_conn_tracker_draining_config_and_default_rule_fields() {
        let tracker = crate::supervisor::ConnTracker::new();
        tracker.set_state(0, ConnState::Connected);
        tracker.set_state(1, ConnState::Draining);
        tracker.set_assigned_endpoint("quic://edge.example.com:7844", Some(22042));

        let rule = IngressRule::new("app.internal", "", "http://127.0.0.1:8080");
        let ing = Arc::new(arc_swap::ArcSwap::from_pointee(IngressTable {
            rules: vec![rule],
            ..Default::default()
        }));

        let cfg = opentun_core::config::shared_config(opentun_core::config::OriginConfig {
            ha_connections: 4,
            applied_version: 9,
            remotely_managed: true,
            ..Default::default()
        });

        let st = ManagementState {
            cached_ip: Some("192.0.2.10".into()),
            ingress: Some(ing),
            config: Some(cfg),
            conn_tracker: Some(tracker),
            ..Default::default()
        };

        let resp = origin_health_partial_response(&st);
        assert_eq!(resp.status(), StatusCode::OK);

        let partial = render_origin_health_partial(&st);
        assert!(partial.contains("192.0.2.10"));
        assert!(partial.contains("edge.example.com:22042"));
        assert!(partial.contains("Draining"));
        assert!(partial.contains("Connected"));
        assert!(partial.contains("ANY"));
        assert!(partial.contains(">/<"));
        assert!(partial.contains("v9"));
        assert!(partial.contains("Remotely managed"));
    }
}
