use super::layout::TOKENS_CSS;
use super::{format_utc_timestamp, generate_ray_id, security_headers};
use askama::Template;
use bytes::Bytes;
use http::{HeaderValue, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use std::time::SystemTime;

#[derive(Clone, Debug)]
pub struct AuthorizedApp<'a> {
    pub name: &'a str,
    pub hostname: &'a str,
    pub kind: &'a str,
    pub description: &'a str,
    pub launch_url: &'a str,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate<'a> {
    tokens_css: &'static str,
    host: &'a str,
    provider_label: &'a str,
    sso_start_url: &'a str,
    ray_id: &'a str,
    pop: &'a str,
    timestamp_utc: &'a str,
}

#[derive(Template)]
#[template(path = "logout.html")]
struct LogoutTemplate<'a> {
    tokens_css: &'static str,
    host: &'a str,
    ray_id: &'a str,
    pop: &'a str,
    timestamp_utc: &'a str,
}

#[derive(Template)]
#[template(path = "app_launcher.html")]
struct AppLauncherTemplate<'a> {
    tokens_css: &'static str,
    user_email: &'a str,
    apps: &'a [AuthorizedApp<'a>],
    logout_url: &'a str,
    ray_id: &'a str,
    pop: &'a str,
    timestamp_utc: &'a str,
}

pub fn safe_provider_label(issuer_or_url: Option<&str>) -> String {
    let Some(raw) = issuer_or_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return "Configured Identity Provider".to_string();
    };
    let without_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let host_only = without_scheme.split('/').next().unwrap_or(without_scheme);
    if host_only.is_empty() {
        "Configured Identity Provider".to_string()
    } else {
        host_only.to_string()
    }
}

pub fn render_login_gate_html(
    host: &str,
    provider_label: &str,
    sso_start_url: &str,
    ray_id: &str,
    pop: &str,
    timestamp_utc: &str,
) -> String {
    let display_host = if host.is_empty() {
        "requested application"
    } else {
        host
    };
    let tpl = LoginTemplate {
        tokens_css: TOKENS_CSS,
        host: display_host,
        provider_label,
        sso_start_url,
        ray_id,
        pop,
        timestamp_utc,
    };
    tpl.render()
        .unwrap_or_else(|_| "Sign in required".to_string())
}

pub fn render_logout_html(host: &str, ray_id: &str, pop: &str, timestamp_utc: &str) -> String {
    let display_host = if host.is_empty() {
        "this application"
    } else {
        host
    };
    let tpl = LogoutTemplate {
        tokens_css: TOKENS_CSS,
        host: display_host,
        ray_id,
        pop,
        timestamp_utc,
    };
    tpl.render().unwrap_or_else(|_| "Signed out".to_string())
}

pub fn render_app_launcher_html(
    user_email: &str,
    apps: &[AuthorizedApp<'_>],
    logout_url: &str,
    ray_id: &str,
    pop: &str,
    timestamp_utc: &str,
) -> String {
    let display_user = if user_email.is_empty() {
        "authenticated user"
    } else {
        user_email
    };
    let safe_logout = if logout_url.is_empty() {
        "/auth/logout"
    } else {
        logout_url
    };
    let tpl = AppLauncherTemplate {
        tokens_css: TOKENS_CSS,
        user_email: display_user,
        apps,
        logout_url: safe_logout,
        ray_id,
        pop,
        timestamp_utc,
    };
    tpl.render()
        .unwrap_or_else(|_| "Authorized Applications".to_string())
}

pub fn login_gate_response(
    host: &str,
    provider_label: &str,
    sso_start_url: &str,
    pop: &str,
) -> hyper::Response<BoxBody<Bytes, hyper::Error>> {
    let ray_id = generate_ray_id();
    let ts = format_utc_timestamp(SystemTime::now());
    let html = render_login_gate_html(host, provider_label, sso_start_url, &ray_id, pop, &ts);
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

pub fn logout_html_response(
    host: &str,
    cookie_header: &str,
    pop: &str,
) -> hyper::Response<BoxBody<Bytes, hyper::Error>> {
    let ray_id = generate_ray_id();
    let ts = format_utc_timestamp(SystemTime::now());
    let html = render_logout_html(host, &ray_id, pop, &ts);
    let body = Full::new(Bytes::from(html))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = hyper::Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(cookie_header) {
        resp.headers_mut().append(http::header::SET_COOKIE, v);
    }
    security_headers(&mut resp, &ray_id);
    resp
}

pub fn app_launcher_response(
    user_email: &str,
    apps: &[AuthorizedApp<'_>],
    logout_url: &str,
    pop: &str,
) -> hyper::Response<BoxBody<Bytes, hyper::Error>> {
    let ray_id = generate_ray_id();
    let ts = format_utc_timestamp(SystemTime::now());
    let html = render_app_launcher_html(user_email, apps, logout_url, &ray_id, pop, &ts);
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
