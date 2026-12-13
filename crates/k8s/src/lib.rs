#![allow(deprecated, clippy::while_let_loop)]
//! Kubernetes ingress controller crate for opentun.
//!
//! Re-exports [`opentun_control::k8s`] so callers can depend on either this crate
//! or the `k8s` module of `opentun-control`.

pub use opentun_control::k8s;
pub use opentun_control::k8s::*;

pub fn crate_name() -> &'static str {
    "k8s"
}
