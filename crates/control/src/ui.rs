//! Embedded Control Plane Web UI (React SPA).

use axum::http::header;
use axum::response::{Html, IntoResponse, Response};

const CONTROL_UI_HTML: &str = include_str!("../../../ui/apps/control/dist/index.html");

/// Render the embedded React SPA shell HTML for the control plane UI.
pub fn render_control_ui_html() -> String {
    CONTROL_UI_HTML.to_string()
}

/// Render the embedded React SPA shell HTML for the control plane UI.
pub fn render_control_ui_html_for_host(_listen_addr: &str) -> String {
    CONTROL_UI_HTML.to_string()
}

/// Serve the embedded React SPA shell with `Cache-Control: no-store`.
pub fn control_ui_response() -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Html(CONTROL_UI_HTML)).into_response()
}

/// Serve the embedded React SPA shell with `Cache-Control: no-store`.
pub fn control_ui_response_for_host(_listen_addr: &str) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Html(CONTROL_UI_HTML)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn control_ui_serves_embedded_react_spa() {
        let html = render_control_ui_html();
        assert!(html.contains("<div id=\"root\"></div>"));
        assert!(html.contains("OpenTun Control Plane"));
        assert_eq!(render_control_ui_html_for_host("ctrl.internal:8443"), html);

        let resp = control_ui_response();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }
}
