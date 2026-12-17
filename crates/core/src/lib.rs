#![allow(deprecated, clippy::while_let_loop)]
//! Shared primitives for opentun: transport trait, TLS, config, shutdown, metrics.

pub mod audit;
pub mod auth;
pub mod config;
pub mod control_sync;
pub use arc_swap::ArcSwap;
pub use control_sync::*;
pub mod dns;
pub mod encoding;
pub mod jwt;
pub use dns::*;
pub mod edgediscovery;
pub use edgediscovery as dns_srv;
pub use edgediscovery as dns_srv_discovery;
pub use edgediscovery as srv;
pub use edgediscovery as srv_discovery;
pub use edgediscovery as edge_discovery;
pub use edgediscovery as pop_discovery;
pub use edgediscovery as dns_discovery;
pub use edgediscovery as discovery;
pub use edgediscovery::*;
pub mod quick_tunnel;
pub mod validation;
pub use opentun_proto::packet;
#[cfg(feature = "acme")]
pub mod acme;
pub mod backpressure;
pub mod circuit_breaker;
pub mod diagnostic;
pub mod drain;
pub mod error;
pub mod l3;
pub mod mesh;
pub mod metrics;
pub mod reconnect;
// Consolidated aliases for the mesh module's compatibility shims.
pub use mesh as anycast;
pub use mesh as cross_pop;
pub use mesh as gossip;
pub use mesh as multi_pop;
pub use mesh as multi_pop_mesh;
pub use mesh as peer;
pub use mesh as peer_selection;
pub use mesh as peers;
pub use mesh as pop;
pub mod route;
pub mod shutdown;
pub mod tls;
#[cfg(feature = "acme")]
pub use acme::*;
pub mod tracing_init;
pub mod transport;
pub mod tun;

pub use tokio_util::sync::CancellationToken;
pub use transport::TunnelTransport;

pub use transport::http2::Http2Transport;
pub use transport::quic::QuinnTransport;
pub use transport::racing::*;
pub use transport::yamux::YamuxTransport;

pub use error::Context as ErrorContext;
pub use error::{Context, CoreError, Error};

// Re-export modules' primary types at crate root for convenience.
pub use audit::*;
pub use backpressure::*;
pub use circuit_breaker::*;
pub use diagnostic::*;
pub use drain::*;
pub use jwt::*;
pub use mesh::*;
pub use reconnect::*;

/// Strip a port (if any) from a host string, preserving bracketed IPv6 literals.
pub fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            let after = &rest[idx + 1..];
            // Only accept an optional numeric port after the closing bracket.
            if after.is_empty() {
                return &host[..idx + 2];
            }
            if let Some(port) = after.strip_prefix(':') {
                if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                    return &host[..idx + 2];
                }
            }
            // Malformed trailing data: return unchanged.
            return host;
        }
        // Malformed bracketed literal: return unchanged.
        return host;
    }
    if host.matches(':').count() == 1 {
        host.split(':').next().unwrap_or(host)
    } else {
        // Unbracketed IPv6 literals are returned unchanged; callers must
        // bracket IPv6 hosts (RFC 3986) for port stripping to apply.
        host
    }
}

/// Extract the host (preserving bracketed IPv6 literals) from an edge address or URL.
pub fn extract_edge_host(edge_addr: &str) -> String {
    let trimmed = edge_addr.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .trim();
    strip_port(authority).to_string()
}

/// Format `<host>:<port>`, returning `None` when `host` is empty/whitespace.
pub fn format_host_port(host: &str, port: u16) -> Option<String> {
    let h = host.trim();
    if h.is_empty() {
        None
    } else {
        Some(format!("{h}:{port}"))
    }
}
pub use error as errors;

#[cfg(test)]
mod tests {
    use super::strip_port;

    #[test]
    fn strip_port_ipv6() {
        assert_eq!(strip_port("[::1]"), "[::1]");
        assert_eq!(strip_port("[::1]:443"), "[::1]");
        assert_eq!(strip_port("example.com:8080"), "example.com");
        assert_eq!(strip_port("example.com"), "example.com");
    }
    #[test]
    fn strip_port_malformed() {
        assert_eq!(strip_port("[::1"), "[::1");
        assert_eq!(strip_port("::1"), "::1");
    }

    #[test]
    fn extract_edge_host_and_format_edge_cases() {
        use super::{extract_edge_host, format_host_port};
        assert_eq!(
            extract_edge_host("quic://edge.example.com:7844/path"),
            "edge.example.com"
        );
        assert_eq!(extract_edge_host("https://[::1]:8443"), "[::1]");
        assert_eq!(extract_edge_host("[::1"), "[::1");
        assert_eq!(extract_edge_host("::1"), "::1");
        assert_eq!(extract_edge_host(""), "");
        assert_eq!(
            format_host_port("edge.example.com", 22000).as_deref(),
            Some("edge.example.com:22000")
        );
        assert_eq!(
            format_host_port("[::1]", 22000).as_deref(),
            Some("[::1]:22000")
        );
        assert_eq!(format_host_port("", 22000), None);
        assert_eq!(format_host_port("   ", 22000), None);
    }
}

pub mod target_acl;
pub use target_acl::*;
