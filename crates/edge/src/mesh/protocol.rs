//! Wire protocol for authenticated edge-to-edge mesh streams.

use opentun_core::mesh::MeshForwardGuard;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum allowed size for any mesh JSON frame (1 MiB).
pub const MAX_MESH_FRAME_SIZE: usize = 1024 * 1024;
/// Maximum allowed size for mesh control/gossip/TCP-ack JSON frames (256 KiB).
pub const MAX_MESH_CONTROL_FRAME_SIZE: usize = 256 * 1024;
/// Maximum initial allocation before reading bytes from the wire (16 KiB) to prevent
/// memory exhaustion from malicious length prefixes.
const INITIAL_READ_CAP: usize = 16 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshAuth {
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MeshRequest {
    GossipProbe {
        auth: MeshAuth,
        pop_id: String,
        region: Option<String>,
        mesh_addr: Option<String>,
        load: usize,
        tunnels: Vec<String>,
        hostnames: BTreeMap<String, String>,
        peers: Vec<String>,
    },
    ForwardHttp {
        auth: MeshAuth,
        guard: MeshForwardGuard,
        tunnel_id: Option<[u8; 16]>,
        host: String,
        forwarded_proto: String,
        method: String,
        uri: String,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
        is_upgrade: bool,
    },
    ForwardTcp {
        auth: MeshAuth,
        guard: MeshForwardGuard,
        tunnel_id: Option<[u8; 16]>,
        routing_key: Option<String>,
        target_host: String,
        target_port: u16,
        /// When true, bridge raw bytes directly to the origin bi-stream (ClientOpen path).
        /// When false, perform TcpOpen/TcpAck handshake with the origin first (public port / tcp_edge path).
        raw_stream: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MeshResponse {
    GossipAck {
        pop_id: String,
        region: Option<String>,
        load: usize,
        tunnels: Vec<String>,
        hostnames: BTreeMap<String, String>,
        peers: Vec<String>,
    },
    HttpResult {
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
        is_upgrade: bool,
    },
    TcpAck {
        ok: bool,
        error: Option<String>,
    },
    Error {
        code: u16,
        message: String,
    },
}

pub async fn write_mesh_frame<W, T>(writer: &mut W, value: &T) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value)?;
    if payload.len() > MAX_MESH_FRAME_SIZE {
        anyhow::bail!(
            "mesh frame too large: {} bytes (max {})",
            payload.len(),
            MAX_MESH_FRAME_SIZE
        );
    }
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_mesh_frame<R, T>(reader: &mut R) -> anyhow::Result<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    read_mesh_frame_with_limit(reader, MAX_MESH_FRAME_SIZE).await
}

pub async fn read_mesh_frame_with_limit<R, T>(
    reader: &mut R,
    max_len: usize,
) -> anyhow::Result<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let cap = max_len.min(MAX_MESH_FRAME_SIZE);
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > cap {
        anyhow::bail!("invalid mesh frame length: {len} (max {cap})");
    }
    // Avoid upfront allocation of peer-controlled `len`: grow incrementally as bytes arrive.
    let mut buf = Vec::with_capacity(len.min(INITIAL_READ_CAP));
    let mut limited = reader.take(len as u64);
    limited.read_to_end(&mut buf).await?;
    if buf.len() != len {
        anyhow::bail!(
            "truncated mesh frame: expected {len} bytes, got {}",
            buf.len()
        );
    }
    let msg = serde_json::from_slice(&buf)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_mesh_frame_rejects_oversized_and_truncated_frames() {
        // 1. Frame length above MAX_MESH_FRAME_SIZE is rejected immediately.
        let oversized = ((MAX_MESH_FRAME_SIZE + 1) as u32).to_be_bytes();
        let mut cursor = std::io::Cursor::new(oversized.as_slice());
        let err = read_mesh_frame::<_, MeshResponse>(&mut cursor)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid mesh frame length"));

        // 2. Frame length above custom per-message control limit is rejected.
        let over_ctrl = ((MAX_MESH_CONTROL_FRAME_SIZE + 1) as u32).to_be_bytes();
        let mut cursor2 = std::io::Cursor::new(over_ctrl.as_slice());
        let err2 =
            read_mesh_frame_with_limit::<_, MeshResponse>(&mut cursor2, MAX_MESH_CONTROL_FRAME_SIZE)
                .await
                .unwrap_err();
        assert!(err2.to_string().contains("invalid mesh frame length"));

        // 3. Truncated frame claiming 128 KiB with only 4 bytes of payload fails cleanly without huge alloc.
        let mut truncated = (128 * 1024u32).to_be_bytes().to_vec();
        truncated.extend_from_slice(b"{}");
        let mut cursor3 = std::io::Cursor::new(truncated);
        let err3 = read_mesh_frame::<_, MeshResponse>(&mut cursor3)
            .await
            .unwrap_err();
        assert!(err3.to_string().contains("truncated mesh frame"));
    }
}
