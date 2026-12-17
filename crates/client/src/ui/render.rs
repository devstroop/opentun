use super::state::ServiceProtocol;
use opentun_core::encoding::percent_decode;
use serde::Deserialize;
use std::collections::HashMap;

const CLIENT_UI_HTML: &str = include_str!("../../../../ui/apps/client/dist/index.html");

#[derive(Deserialize)]
pub(super) struct ConnectServiceReq {
    pub(super) name: String,
    pub(super) target: String,
    pub(super) local_listen: String,
    pub(super) protocol: ServiceProtocol,
}

#[derive(Deserialize)]
pub(super) struct TogglePrivateNetworkReq {
    pub(super) enabled: bool,
}

pub fn render_client_ui_html() -> String {
    CLIENT_UI_HTML.to_string()
}

pub(super) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub(super) fn parse_form_urlencoded(body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut kv = pair.splitn(2, '=');
        let k = percent_decode(kv.next().unwrap_or(""));
        let v = percent_decode(kv.next().unwrap_or(""));
        map.insert(k, v);
    }
    map
}
