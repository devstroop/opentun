pub mod auth;
pub mod errors;
pub mod layout;
pub mod status;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn wants_html(headers: &HeaderMap) -> bool {
    let Some(accept) = headers
        .get(http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };

    let mut html_q = 0.0_f32;
    let mut non_html_q = 0.0_f32;

    for raw_item in accept.split(',') {
        let mut parts = raw_item.split(';');
        let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if media.is_empty() {
            continue;
        }
        let mut q = 1.0_f32;
        for param in parts {
            if let Some((name, val)) = param.split_once('=') {
                if name.trim().eq_ignore_ascii_case("q") {
                    if let Ok(parsed) = val.trim().parse::<f32>() {
                        if parsed.is_finite() {
                            q = parsed.clamp(0.0, 1.0);
                        }
                    }
                }
            }
        }
        if media == "text/html" || media == "application/xhtml+xml" {
            if q > html_q {
                html_q = q;
            }
        } else if media == "application/json" || media == "text/plain" {
            if q > non_html_q {
                non_html_q = q;
            }
        }
    }

    html_q > 0.0 && html_q >= non_html_q
}

pub fn generate_ray_id() -> String {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    raw[..16].to_string()
}

pub fn format_utc_timestamp(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year, month, day, hour, minute, second
    )
}

// Howard Hinnant's civil-from-days algorithm (UTC epoch 1970-01-01 = day 0).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

pub(crate) fn security_headers<B>(resp: &mut hyper::Response<B>, ray_id: &str) {
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp.headers_mut().insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    if let Ok(v) = HeaderValue::from_str(ray_id) {
        resp.headers_mut().insert("x-opentun-ray", v);
    }
}

pub fn error_response_for(
    req_headers: &HeaderMap,
    status: StatusCode,
    host: &str,
    pop: &str,
) -> hyper::Response<BoxBody<Bytes, hyper::Error>> {
    let ray_id = generate_ray_id();
    let ts = format_utc_timestamp(SystemTime::now());
    let mut resp = if wants_html(req_headers) {
        let html = errors::render_error_html(status, host, &ray_id, pop, &ts);
        let body = Full::new(Bytes::from(html))
            .map_err(|never| match never {})
            .boxed();
        let mut r = hyper::Response::new(body);
        r.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        r
    } else {
        let body = Full::new(Bytes::from(status.to_string()))
            .map_err(|never| match never {})
            .boxed();
        let mut r = hyper::Response::new(body);
        r.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        r
    };

    *resp.status_mut() = status;
    security_headers(&mut resp, &ray_id);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::EdgeState;
    use std::sync::Arc;

    #[test]
    fn civil_timestamp_formats_known_epoch_date() {
        // 2026-12-15 00:00:00 UTC = 1797292800
        let ts = format_utc_timestamp(UNIX_EPOCH + std::time::Duration::from_secs(1_797_292_800));
        assert_eq!(ts, "2026-12-15 00:00:00 UTC");
    }

    #[test]
    fn content_negotiation_switches_on_accept_html() {
        let mut h = HeaderMap::new();
        assert!(!wants_html(&h));

        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        assert!(!wants_html(&h));

        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9"),
        );
        assert!(wants_html(&h));

        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json, text/html;q=0"),
        );
        assert!(!wants_html(&h));

        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json, text/html;q=0.5"),
        );
        assert!(!wants_html(&h));
    }

    #[test]
    fn error_html_escapes_untrusted_host_and_hides_internals() {
        let mut h = HeaderMap::new();
        h.insert(http::header::ACCEPT, HeaderValue::from_static("text/html"));
        let xss_host = "<script>alert(1)</script>.acme.local";
        let html = errors::render_error_html(
            StatusCode::SERVICE_UNAVAILABLE,
            xss_host,
            "a1b2c3d4e5f60718",
            "local",
            "2026-12-15 00:00:00 UTC",
        );

        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.acme.local"));

        for forbidden in [
            "is_cordoned",
            "StreamLimiter",
            "eyeball.rs",
            "MAX_FRAME_SIZE",
            "RbacRule",
            "PolicyEngine",
            "10,000",
            "pve-del",
            "Was this page helpful",
        ] {
            assert!(
                !html.contains(forbidden),
                "public HTML must not expose {forbidden}"
            );
        }

        let resp = error_response_for(&h, StatusCode::BAD_GATEWAY, "app.acme.local", "local");
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert!(resp.headers().get("x-opentun-ray").is_some());
    }

    #[test]
    fn auth_templates_escape_host_and_render_zero_trust_gate() {
        let html = auth::render_login_gate_html(
            "<img onerror=alert(1)>.acme.local",
            "idp.acme.local",
            "/auth/login?start=1&redirect=%2F",
            "a1b2c3d4e5f60718",
            "local",
            "2026-12-15 00:00:00 UTC",
        );
        assert!(!html.contains("<img "));
        assert!(html.contains("&lt;img onerror=alert(1)&gt;.acme.local"));
        assert!(html.contains("Sign in with SSO"));
        assert!(html.contains("idp.acme.local"));

        let logout = auth::render_logout_html(
            "app.acme.local",
            "a1b2c3d4e5f60718",
            "local",
            "2026-12-15 00:00:00 UTC",
        );
        assert!(logout.contains("Signed out"));
        assert!(logout.contains("app.acme.local"));
        assert_eq!(
            auth::safe_provider_label(Some("https://login.example.com/realms/main")),
            "login.example.com"
        );
    }

    #[test]
    fn status_and_trace_responses_are_public_safe() {
        let trace = status::trace_response("app.acme.local", "iad");
        assert_eq!(trace.status(), StatusCode::OK);
        assert_eq!(
            trace.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );

        let state = Arc::new(EdgeState::new());
        let json_resp = status::status_response(&HeaderMap::new(), &state, "app.acme.local");
        assert_eq!(json_resp.status(), StatusCode::OK);
        assert_eq!(
            json_resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/json; charset=utf-8"
        );

        let mut html_headers = HeaderMap::new();
        html_headers.insert(http::header::ACCEPT, HeaderValue::from_static("text/html"));
        let html_resp = status::status_response(&html_headers, &state, "app.acme.local");
        assert_eq!(html_resp.status(), StatusCode::OK);
        assert_eq!(
            html_resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
    }
}
