//! Input validation helpers for opentun core.

pub use opentun_proto::validation::*;

use opentun_proto::ProtoError;

pub fn validate_hostname(host: &str) -> Result<(), ProtoError> {
    opentun_proto::validation::validate_hostname(host)
}

pub fn validate_path(path: &str) -> Result<(), ProtoError> {
    opentun_proto::validation::validate_path(path)
}

pub fn validate_frame_size(size: usize) -> Result<(), ProtoError> {
    opentun_proto::validation::validate_frame_size(size)
}
