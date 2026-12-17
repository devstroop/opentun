//! Embedded Origin Local Connector Status Web UI (React SPA).

use axum::http::header;
use axum::response::{Html, IntoResponse, Response};

const ORIGIN_UI_HTML: &str = include_str!("../../../ui/apps/origin/dist/index.html");

/// Render the embedded React SPA shell HTML for the origin management UI.
pub fn render_origin_ui_html(_authorized: bool) -> String {
    ORIGIN_UI_HTML.to_string()
}

/// Serve the embedded React SPA shell with `Cache-Control: no-store`.
pub fn origin_ui_response(_authorized: bool) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Html(ORIGIN_UI_HTML)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn origin_ui_serves_embedded_react_spa() {
        let html = render_origin_ui_html(true);
        assert!(html.contains("<div id=\"root\"></div>"));
        assert!(html.contains("OpenTun Origin"));

        let unauth_html = render_origin_ui_html(false);
        assert_eq!(html, unauth_html);

        let resp = origin_ui_response(true);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }
}
