use crate::MAX_FRAME_SIZE;
use bytes::{Buf, BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::codec::{Decoder, Encoder};

pub type Error = ProtoError;
pub type ProtoResult<T> = Result<T, ProtoError>;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame too large: {0} > {1}")]
    FrameTooLarge(usize, usize),
    #[error("protocol version mismatch: got {got}, expected {expected}")]
    VersionMismatch { got: u16, expected: u16 },
    #[error("unknown message kind: {0}")]
    UnknownKind(u16),
    #[error("serialization error: {0}")]
    Serde(String),
    #[error("invalid hostname: {0}")]
    InvalidHostname(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("invalid header: {0}")]
    InvalidHeader(String),
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtoError> {
    postcard::to_allocvec(value).map_err(|e| ProtoError::Serde(e.to_string()))
}

pub fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ProtoError> {
    postcard::from_bytes(bytes).map_err(|e| ProtoError::Serde(e.to_string()))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct FrameCodec {
    pub max_frame_size: usize,
}

impl FrameCodec {
    pub fn new() -> Self {
        Self {
            max_frame_size: MAX_FRAME_SIZE,
        }
    }
}

impl Decoder for FrameCodec {
    type Item = bytes::Bytes;
    type Error = ProtoError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
        if len > self.max_frame_size {
            return Err(ProtoError::FrameTooLarge(len, self.max_frame_size));
        }
        if src.len() < 4 + len {
            src.reserve(4 + len - src.len());
            return Ok(None);
        }
        src.advance(4);
        let payload = src.split_to(len).freeze();
        Ok(Some(payload))
    }
}

impl Encoder<bytes::Bytes> for FrameCodec {
    type Error = ProtoError;

    fn encode(&mut self, item: bytes::Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
        if item.len() > self.max_frame_size {
            return Err(ProtoError::FrameTooLarge(item.len(), self.max_frame_size));
        }
        dst.reserve(4 + item.len());
        dst.put_u32(item.len() as u32);
        dst.put_slice(&item);
        Ok(())
    }
}

/// Encode a QUIC/WS datagram frame: `[u64 session_id (8B BE)][payload]`.
pub fn encode_datagram(session_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode a datagram frame. Returns `(session_id, payload)`.
pub fn decode_datagram(data: &[u8]) -> Option<(u64, &[u8])> {
    if data.len() < 8 {
        return None;
    }
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&data[..8]);
    Some((u64::from_be_bytes(sid), &data[8..]))
}
