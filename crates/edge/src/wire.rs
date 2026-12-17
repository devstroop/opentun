//! Shared length-delimited frame read/write helpers for edge transport streams.

use opentun_proto::{decode, encode, Envelope, ProtoError, MAX_FRAME_SIZE};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Read a single length-prefixed raw frame, enforcing `max_len`.
pub(crate) async fn read_raw_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(anyhow::anyhow!(ProtoError::FrameTooLarge(len, max_len)));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Write a single length-prefixed raw frame and flush.
pub(crate) async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> anyhow::Result<()> {
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read and postcard-decode a length-prefixed [`Envelope`].
pub(crate) async fn read_frame_envelope<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> anyhow::Result<Envelope> {
    let buf = read_raw_frame(reader, MAX_FRAME_SIZE).await?;
    let env: Envelope = decode(&buf).map_err(|e| anyhow::anyhow!(e))?;
    Ok(env)
}

/// Postcard-encode and write a length-prefixed [`Envelope`].
pub(crate) async fn write_frame_envelope<W: AsyncWrite + Unpin>(
    writer: &mut W,
    env: &Envelope,
) -> anyhow::Result<()> {
    let bytes = encode(env).map_err(|e| anyhow::anyhow!(e))?;
    write_raw_frame(writer, &bytes).await
}
