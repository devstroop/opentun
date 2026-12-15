use super::layout::{NodeHealth, NodeKind, TopologyNode, TOKENS_CSS};
use super::{format_utc_timestamp, generate_ray_id, security_headers};
use askama::Template;
use bytes::Bytes;
use http::{HeaderValue, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use std::time::SystemTime;

struct ErrorDescriptor {
    title: &'static str,
    what_happened: &'static str,
    what_to_do: &'static str,
    edge_health: NodeHealth,
    edge_state: &'static str,
    origin_health: NodeHealth,
    origin_state: &'static str,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate<'a> {
    tokens_css: &'static str,
    status_code: u16,
    title: &'a str,
    what_happened: &'a str,
    what_to_do: &'a str,
    host: &'a str,
    ray_id: &'a str,
    pop: &'a str,
    timestamp_utc: &'a str,
    nodes: [TopologyNode<'a>; 3],
}

#[derive(Template)]
#[template(path = "quick_preview.html")]
struct QuickPreviewTemplate<'a> {
    tokens_css: &'static str,
    host: &'a str,
    proceed_url: &'a str,
    ray_id: &'a str,
    pop: &'a str,
    timestamp_utc: &'a str,
}

fn describe_error(status: StatusCode) -> ErrorDescriptor {
    match status {
        StatusCode::BAD_GATEWAY => ErrorDescriptor {
            title: "Bad gateway",
            what_happened: "The edge could not establish a valid connection to the origin server.",
            what_to_do: "Try again in a few moments. If the problem persists, verify that the origin tunnel is online.",
            edge_health: NodeHealth::Ok,
            edge_state: "Working",
            origin_health: NodeHealth::Err,
            origin_state: "Error",
        },
        StatusCode::SERVICE_UNAVAILABLE => ErrorDescriptor {
            title: "Service unavailable",
            what_happened: "The edge or origin service is temporarily unable to accept this request.",
            what_to_do: "Wait a moment and retry your request.",
            edge_health: NodeHealth::Warn,
            edge_state: "Unavailable",
            origin_health: NodeHealth::Unknown,
            origin_state: "Unknown",
        },
        StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => ErrorDescriptor {
            title: "Gateway time-out",
            what_happened: "The connection timed out while waiting for a response.",
            what_to_do: "Retry the request. If timeouts continue, check origin responsiveness.",
            edge_health: NodeHealth::Ok,
            edge_state: "Working",
            origin_health: NodeHealth::Err,
            origin_state: "Timed out",
        },
        StatusCode::NOT_FOUND => ErrorDescriptor {
            title: "Route not found",
            what_happened: "No active tunnel route is configured for the requested host.",
            what_to_do: "Check the hostname spelling or confirm that the route is published on the edge.",
            edge_health: NodeHealth::Warn,
            edge_state: "No route",
            origin_health: NodeHealth::Unknown,
            origin_state: "Unreached",
        },
        StatusCode::PAYLOAD_TOO_LARGE => ErrorDescriptor {
            title: "Payload too large",
            what_happened: "The request body exceeds the maximum size accepted by the edge.",
            what_to_do: "Reduce the request payload size and try again.",
            edge_health: NodeHealth::Warn,
            edge_state: "Rejected",
            origin_health: NodeHealth::Unknown,
            origin_state: "Unreached",
        },
        StatusCode::TOO_MANY_REQUESTS => ErrorDescriptor {
            title: "Too many requests",
            what_happened: "You have exceeded the allowed request rate for this edge endpoint.",
            what_to_do: "Wait for the retry window to elapse before sending another request.",
            edge_health: NodeHealth::Warn,
            edge_state: "Rate limited",
            origin_health: NodeHealth::Unknown,
            origin_state: "Unreached",
        },
        StatusCode::UNAUTHORIZED => ErrorDescriptor {
            title: "Authentication required",
            what_happened: "Valid authentication credentials are required to access this resource.",
            what_to_do: "Sign in or provide a valid access token and retry.",
            edge_health: NodeHealth::Warn,
            edge_state: "Unauthorized",
            origin_health: NodeHealth::Unknown,
            origin_state: "Protected",
        },
        StatusCode::FORBIDDEN => ErrorDescriptor {
            title: "Access denied",
            what_happened: "Access to this resource was blocked by edge access policy.",
            what_to_do: "Verify your account permissions or contact the site administrator.",
            edge_health: NodeHealth::Warn,
            edge_state: "Blocked",
            origin_health: NodeHealth::Unknown,
            origin_state: "Protected",
        },
        StatusCode::BAD_REQUEST => ErrorDescriptor {
            title: "Bad request",
            what_happened: "The request could not be processed due to invalid syntax or headers.",
            what_to_do: "Check the request URL and headers, then try again.",
            edge_health: NodeHealth::Warn,
            edge_state: "Invalid request",
            origin_health: NodeHealth::Unknown,
            origin_state: "Unreached",
        },
        _ => ErrorDescriptor {
            title: status.canonical_reason().unwrap_or("Unexpected error"),
            what_happened: "The edge encountered an unexpected condition while handling your request.",
            what_to_do: "Please try again in a few moments.",
            edge_health: NodeHealth::Warn,
            edge_state: "Error",
            origin_health: NodeHealth::Unknown,
            origin_state: "Unknown",
        },
    }
}

pub fn render_error_html(
    status: StatusCode,
    host: &str,
    ray_id: &str,
    pop: &str,
    timestamp_utc: &str,
) -> String {
    let desc = describe_error(status);
    let display_host = if host.is_empty() {
        "requested host"
    } else {
        host
    };
    let nodes = [
        TopologyNode::new(
            NodeKind::Browser,
            "You",
            "Browser",
            "Working",
            NodeHealth::Ok,
        ),
        TopologyNode::new(
            NodeKind::Edge,
            "Opentun Edge",
            pop,
            desc.edge_state,
            desc.edge_health,
        ),
        TopologyNode::new(
            NodeKind::Origin,
            "Origin",
            display_host,
            desc.origin_state,
            desc.origin_health,
        ),
    ];

    let tpl = ErrorTemplate {
        tokens_css: TOKENS_CSS,
        status_code: status.as_u16(),
        title: desc.title,
        what_happened: desc.what_happened,
        what_to_do: desc.what_to_do,
        host: display_host,
        ray_id,
        pop,
        timestamp_utc,
        nodes,
    };

    tpl.render().unwrap_or_else(|_| status.to_string())
}

pub fn render_quick_preview_warning_html(
    host: &str,
    proceed_url: &str,
    ray_id: &str,
    pop: &str,
    timestamp_utc: &str,
) -> String {
    let display_host = if host.is_empty() {
        "preview tunnel"
    } else {
        host
    };
    let safe_proceed = if proceed_url.is_empty() {
        "/"
    } else {
        proceed_url
    };
    let tpl = QuickPreviewTemplate {
        tokens_css: TOKENS_CSS,
        host: display_host,
        proceed_url: safe_proceed,
        ray_id,
        pop,
        timestamp_utc,
    };
    tpl.render()
        .unwrap_or_else(|_| "Temporary Tunnel Preview".to_string())
}

pub fn quick_preview_warning_response(
    host: &str,
    proceed_url: &str,
    pop: &str,
) -> hyper::Response<BoxBody<Bytes, hyper::Error>> {
    let ray_id = generate_ray_id();
    let ts = format_utc_timestamp(SystemTime::now());
    let html = render_quick_preview_warning_html(host, proceed_url, &ray_id, pop, &ts);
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
}
