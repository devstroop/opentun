#![allow(deprecated, clippy::while_let_loop)]
//! Control plane for opentun: admin API, tenant/token authority, OIDC/RBAC/ACME, audit log, K8s sync.
pub mod admin;
pub mod dns_acme;
pub mod k8s;
pub mod policy;
pub mod ui;

use dashmap::DashMap;
use std::sync::Arc;

pub type EdgeConnectionMap =
    Arc<DashMap<[u8; 16], Arc<dyn opentun_core::TunnelTransport + Send + Sync>>>;

#[derive(Clone, Debug)]
pub enum TunnelKey {
    Bytes([u8; 16]),
    Hex(String),
}

impl From<[u8; 16]> for TunnelKey {
    fn from(v: [u8; 16]) -> Self {
        Self::Bytes(v)
    }
}
impl From<&[u8; 16]> for TunnelKey {
    fn from(v: &[u8; 16]) -> Self {
        Self::Bytes(*v)
    }
}
impl From<String> for TunnelKey {
    fn from(v: String) -> Self {
        Self::Hex(v)
    }
}
impl From<&str> for TunnelKey {
    fn from(v: &str) -> Self {
        Self::Hex(v.to_string())
    }
}
impl TunnelKey {
    pub fn to_bytes(&self) -> Option<[u8; 16]> {
        match self {
            Self::Bytes(b) => Some(*b),
            Self::Hex(s) => {
                let s = s.trim();
                if s.len() != 32 {
                    return None;
                }
                let mut out = [0u8; 16];
                for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
                    if i >= 16 {
                        break;
                    }
                    let byte = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                    out[i] = byte;
                }
                Some(out)
            }
        }
    }
    pub fn to_hex(&self) -> String {
        match self {
            Self::Bytes(b) => opentun_core::auth::hex_encode(b),
            Self::Hex(s) => s.trim().to_string(),
        }
    }
}

pub type TenantHostMap = Arc<DashMap<String, [u8; 16]>>;

#[derive(Clone)]
pub struct ControlState {
    pub connections: Arc<DashMap<[u8; 16], Arc<dyn opentun_core::TunnelTransport + Send + Sync>>>,
    pub hostname_to_tunnel: Arc<DashMap<String, [u8; 16]>>,
    pub hostname_tenants: Arc<DashMap<String, String>>,
    pub tenant_hostname_to_tunnel: Arc<DashMap<String, TenantHostMap>>,
    pub connection_tenants: Arc<DashMap<[u8; 16], String>>,
    pub cert_store: Arc<dns_acme::ControlCertStore>,
    pub(crate) hostname_reconcile_lock: Arc<tokio::sync::Mutex<()>>,
    #[cfg(feature = "acme")]
    pub dns_manager: Arc<arc_swap::ArcSwapOption<dns_acme::ControlDnsManager>>,
}

impl ControlState {
    pub fn new() -> Self {
        Self {
            connections: Arc::new(DashMap::new()),
            hostname_to_tunnel: Arc::new(DashMap::new()),
            hostname_tenants: Arc::new(DashMap::new()),
            tenant_hostname_to_tunnel: Arc::new(DashMap::new()),
            connection_tenants: Arc::new(DashMap::new()),
            cert_store: Arc::new(dns_acme::ControlCertStore::new()),
            hostname_reconcile_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(feature = "acme")]
            dns_manager: Arc::new(arc_swap::ArcSwapOption::empty()),
        }
    }

    #[cfg(feature = "acme")]
    pub fn set_dns_manager(&self, manager: Arc<dns_acme::ControlDnsManager>) {
        self.dns_manager.store(Some(manager));
    }

    #[cfg(feature = "acme")]
    pub fn dns_manager(&self) -> Option<Arc<dns_acme::ControlDnsManager>> {
        self.dns_manager.load_full()
    }
}

impl Default for ControlState {
    fn default() -> Self {
        Self::new()
    }
}

pub use k8s::*;

pub fn crate_name() -> &'static str {
    "control"
}
