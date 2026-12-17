#![allow(deprecated, clippy::while_let_loop)]
//! Wire protocol types and framing for opentun.
//!
//! All messages are serialized with `postcard` and framed with a
//! length-delimited codec (see [`framing`]).

pub mod error;
pub mod framing;
pub mod messages;
pub mod packet;
pub mod validation;

pub use error as errors;
pub use framing::{
    decode, decode_datagram, encode, encode_datagram, Error, FrameCodec, ProtoError, ProtoResult,
};
pub use messages::*;
pub use packet::*;
pub use validation::*;

/// Protocol version. Bumped on incompatible wire changes.
pub const PROTOCOL_VERSION: u16 = 2;

/// Hard cap on a single frame's payload size (OOM-DoS guard).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Negotiate capabilities by intersecting peer sets.
pub fn negotiate_capabilities(a: u64, b: u64) -> u64 {
    a & b
}

/// Capability bitmask advertised by the edge.
pub const EDGE_CAPABILITIES: u64 = 0b11111;

/// Capability bit: zero-copy raw byte relay (1-shot header + raw body).
pub const ZERO_COPY: u64 = 1 << 4;
pub const ZERO_COPY_RELAY: u64 = ZERO_COPY;
pub const CAP_ZERO_COPY: u64 = ZERO_COPY;
pub const CAPABILITY_ZERO_COPY: u64 = ZERO_COPY;
pub const ZERO_COPY_CAPABILITY: u64 = ZERO_COPY;

/// Capability bitmask advertised by the origin.
pub const ORIGIN_CAPABILITIES: u64 = 0b11111;

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};
    use tokio_util::codec::Decoder;

    #[test]
    fn roundtrip_envelope() {
        let env = Envelope::new(MessageKind::Heartbeat, vec![1, 2, 3]);
        let bytes = encode(&env).unwrap();
        let dec: Envelope = decode(&bytes).unwrap();
        assert_eq!(dec.kind, MessageKind::Heartbeat);
        assert_eq!(dec.payload, vec![1, 2, 3]);
        assert_eq!(dec.version, PROTOCOL_VERSION);
    }

    #[test]
    fn frame_too_large() {
        let mut codec = framing::FrameCodec::new();
        let mut buf = BytesMut::new();
        buf.put_u32((MAX_FRAME_SIZE + 1) as u32);
        let res = codec.decode(&mut buf);
        assert!(matches!(res, Err(ProtoError::FrameTooLarge(_, _))));
    }
}

#[cfg(test)]
mod protocol_wiring_tests {
    use super::*;

    #[test]
    fn send_local_configuration_roundtrip() {
        let msg = SendLocalConfiguration {
            config_hash: 42,
            routes: vec![1, 2, 3],
        };
        let bytes = encode(&msg).unwrap();
        let dec: SendLocalConfiguration = decode(&bytes).unwrap();
        assert_eq!(dec.config_hash, 42);
        assert_eq!(dec.routes, vec![1, 2, 3]);
        let env = Envelope::new(MessageKind::SendLocalConfiguration, bytes);
        let env_bytes = encode(&env).unwrap();
        let env_dec: Envelope = decode(&env_bytes).unwrap();
        assert_eq!(env_dec.kind, MessageKind::SendLocalConfiguration);
    }

    #[test]
    fn heartbeat_envelope_roundtrip() {
        let env = Envelope::new(MessageKind::Heartbeat, vec![]);
        let bytes = encode(&env).unwrap();
        let dec: Envelope = decode(&bytes).unwrap();
        assert_eq!(dec.kind, MessageKind::Heartbeat);
        let ack = Envelope::new(MessageKind::HeartbeatAck, vec![]);
        let ack_bytes = encode(&ack).unwrap();
        let ack_dec: Envelope = decode(&ack_bytes).unwrap();
        assert_eq!(ack_dec.kind, MessageKind::HeartbeatAck);
    }

    #[test]
    fn datagram_session_roundtrip() {
        let reg = RegisterDatagramSession {
            session_id: 7,
            dst_ip: vec![127, 0, 0, 1],
            dst_port: 8080,
            close_after_idle_ms: 1000,
        };
        let bytes = encode(&reg).unwrap();
        let dec: RegisterDatagramSession = decode(&bytes).unwrap();
        assert_eq!(dec.session_id, 7);
        assert_eq!(dec.dst_port, 8080);
        let env = Envelope::new(MessageKind::RegisterDatagramSession, bytes);
        let env_bytes = encode(&env).unwrap();
        let env_dec: Envelope = decode(&env_bytes).unwrap();
        assert_eq!(env_dec.kind, MessageKind::RegisterDatagramSession);
    }
}
