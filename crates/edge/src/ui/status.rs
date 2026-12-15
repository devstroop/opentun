use super::layout::{NodeHealth, NodeKind, TopologyNode, TOKENS_CSS};
use super::{format_utc_timestamp, generate_ray_id, security_headers, wants_html};
use crate::registry::EdgeState;
use askama::Template;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Template)]
#[template(path = "status.html")]
struct StatusTemplate<'a> {
    tokens_css: &'static str,
    host: &'a str,
    pop: &'a str,
    region: &'a str,
    tls_mode: &'a str,
    status_label: &'a str,
    status_pill_cls: &'a str,
    active_connections: usize,
    healthy_peers: usize,
    ray_id: &'a str,
    timestamp_utc: &'a str,
    nodes: [TopologyNode<'a>; 3],
}

pub fn trace_response(host: &str, pop: &str) -> hyper::Response<BoxBody<Bytes, hyper::Error>> {
    let ray_id = generate_ray_id();
    let ts_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let clean_host = if host.is_empty() { "unknown" } else { host };
    let clean_pop = if pop.is_empty() { "local" } else { pop };
    let payload = format!(
        "fl=opentun-edge\nh={clean_host}\nts={ts_secs}\nvisit_scheme=https\ncolo={clean_pop}\nray={ray_id}\n"
    );
    let body = Full::new(Bytes::from(payload))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = hyper::Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    security_headers(&mut resp, &ray_id);
    resp
}

pub fn status_response(
    req_headers: &HeaderMap,
    state: &Arc<EdgeState>,
    host: &str,
) -> hyper::Response<BoxBody<Bytes, hyper::Error>> {
    let ray_id = generate_ray_id();
    let ts = format_utc_timestamp(SystemTime::now());

    let pop = state.mesh.local_id();
    let pop_str = pop.as_deref().filter(|s| !s.is_empty()).unwrap_or("local");
    let region = state.mesh.region();
    let region_str = region
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("default");

    let cordoned = state.is_cordoned();
    let draining = state.is_draining();
    let mut tunnel_ids: std::collections::HashSet<[u8; 16]> =
        state.connections.iter().map(|e| *e.key()).collect();
    tunnel_ids.extend(state.conns.iter().map(|e| *e.key()));
    let active_connections = tunnel_ids.len();
    let healthy_peers = state.healthy_peers().len();
    let tls_mode = if state.tls_routing_mode.is_passthrough() {
        "Passthrough"
    } else {
        "Terminate"
    };

    let (status_key, status_label, status_pill_cls, edge_health, edge_state) = if cordoned {
        (
            "cordoned",
            "Cordoned",
            "ot-pill--err",
            NodeHealth::Err,
            "Cordoned",
        )
    } else if draining {
        (
            "draining",
            "Draining",
            "ot-pill--warn",
            NodeHealth::Warn,
            "Draining",
        )
    } else {
        (
            "operational",
            "Operational",
            "ot-pill--ok",
            NodeHealth::Ok,
            "Operational",
        )
    };

    let (origin_health, origin_state) = if active_connections > 0 {
        (NodeHealth::Ok, "Connected")
    } else {
        (NodeHealth::Unknown, "No active origins")
    };

    if wants_html(req_headers) {
        let display_host = if host.is_empty() { "edge" } else { host };
        let nodes = [
            TopologyNode::new(
                NodeKind::Browser,
                "You",
                "Browser",
                "Connected",
                NodeHealth::Ok,
            ),
            TopologyNode::new(
                NodeKind::Edge,
                "Opentun Edge",
                pop_str,
                edge_state,
                edge_health,
            ),
            TopologyNode::new(
                NodeKind::Origin,
                "Origin Pool",
                display_host,
                origin_state,
                origin_health,
            ),
        ];
        let tpl = StatusTemplate {
            tokens_css: TOKENS_CSS,
            host: display_host,
            pop: pop_str,
            region: region_str,
            tls_mode,
            status_label,
            status_pill_cls,
            active_connections,
            healthy_peers,
            ray_id: &ray_id,
            timestamp_utc: &ts,
            nodes,
        };
        let html = tpl.render().unwrap_or_else(|_| status_label.to_string());
        let body = Full::new(Bytes::from(html))
            .map_err(|never| match never {})
            .boxed();
        let mut resp = hyper::Response::new(body);
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        security_headers(&mut resp, &ray_id);
        resp
    } else {
        let json = serde_json::json!({
            "status": status_key,
            "pop": pop_str,
            "region": region_str,
            "tls_mode": tls_mode.to_ascii_lowercase(),
            "cordoned": cordoned,
            "draining": draining,
            "active_connections": active_connections,
            "healthy_peers": healthy_peers,
            "ray_id": ray_id,
            "timestamp_utc": ts,
        })
        .to_string();
        let body = Full::new(Bytes::from(json))
            .map_err(|never| match never {})
            .boxed();
        let mut resp = hyper::Response::new(body);
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        security_headers(&mut resp, &ray_id);
        resp
    }
}
