use bytes::Bytes;
use futures::SinkExt;
use opentun_proto::framing::FrameCodec;
use tokio_util::codec::Framed;

async fn read_upgraded(
    upgraded: &mut hyper::upgrade::Upgraded,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    let mut read_buf = hyper::rt::ReadBuf::new(buf);
    std::future::poll_fn(|cx| {
        match hyper::rt::Read::poll_read(
            std::pin::Pin::new(&mut *upgraded),
            cx,
            read_buf.unfilled(),
        ) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(read_buf.filled().len())),
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

async fn write_all_upgraded(
    upgraded: &mut hyper::upgrade::Upgraded,
    data: &[u8],
) -> std::io::Result<()> {
    let mut pos = 0;
    while pos < data.len() {
        let n = std::future::poll_fn(|cx| {
            hyper::rt::Write::poll_write(std::pin::Pin::new(&mut *upgraded), cx, &data[pos..])
        })
        .await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write zero",
            ));
        }
        pos += n;
    }
    Ok(())
}

async fn flush_upgraded(upgraded: &mut hyper::upgrade::Upgraded) -> std::io::Result<()> {
    std::future::poll_fn(|cx| hyper::rt::Write::poll_flush(std::pin::Pin::new(&mut *upgraded), cx))
        .await
}

async fn shutdown_upgraded(upgraded: &mut hyper::upgrade::Upgraded) -> std::io::Result<()> {
    std::future::poll_fn(|cx| {
        hyper::rt::Write::poll_shutdown(std::pin::Pin::new(&mut *upgraded), cx)
    })
    .await
}

pub(super) async fn bridge_ws_edge(
    mut upgraded: hyper::upgrade::Upgraded,
    framed: Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
) {
    use futures::StreamExt;
    use opentun_proto::{BodyChunk, BodyEnd, Envelope, MessageKind};
    let (mut sink, mut stream) = framed.split();
    let mut buf = [0u8; 8192];
    loop {
        tokio::select! {
            r = read_upgraded(&mut upgraded, &mut buf) => {
                match r {
                    Ok(0) => {
                        let payload = match opentun_proto::encode(&BodyEnd { trailers: vec![] }) {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let env = Envelope::new(MessageKind::BodyEnd, payload);
                        if let Ok(frame) = opentun_proto::encode(&env) {
                            let _ = sink.send(Bytes::from(frame)).await;
                        }
                        break;
                    }
                    Ok(n) => {
                        let chunk = BodyChunk { bytes: buf[..n].to_vec() };
                        let payload = match opentun_proto::encode(&chunk) {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let env = Envelope::new(MessageKind::BodyChunk, payload);
                        if let Ok(frame) = opentun_proto::encode(&env) {
                            if sink.send(Bytes::from(frame)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            msg = stream.next() => {
                match msg {
                    Some(Ok(b)) => {
                        if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                            if env.kind == MessageKind::BodyChunk {
                                if let Ok(c) = opentun_proto::decode::<BodyChunk>(&env.payload) {
                                    if write_all_upgraded(&mut upgraded, &c.bytes).await.is_err() {
                                        break;
                                    }
                                    let _ = flush_upgraded(&mut upgraded).await;
                                }
                            } else if env.kind == MessageKind::BodyEnd {
                                let _ = shutdown_upgraded(&mut upgraded).await;
                                break;
                            }
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
        }
    }
    let _ = shutdown_upgraded(&mut upgraded).await;
    let _ = sink.flush().await;
}

/// Bridge an upgraded HTTP/WebSocket eyeball connection directly to a raw mesh peer stream.
pub(super) async fn bridge_ws_raw_stream(
    mut upgraded: hyper::upgrade::Upgraded,
    mut peer_stream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut up_buf = [0u8; 8192];
    let mut peer_buf = [0u8; 8192];
    loop {
        tokio::select! {
            r = read_upgraded(&mut upgraded, &mut up_buf) => {
                match r {
                    Ok(0) | Err(_) => {
                        let _ = peer_stream.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        if peer_stream.write_all(&up_buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = peer_stream.flush().await;
                    }
                }
            }
            r = peer_stream.read(&mut peer_buf) => {
                match r {
                    Ok(0) | Err(_) => {
                        let _ = shutdown_upgraded(&mut upgraded).await;
                        break;
                    }
                    Ok(n) => {
                        if write_all_upgraded(&mut upgraded, &peer_buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = flush_upgraded(&mut upgraded).await;
                    }
                }
            }
        }
    }
    let _ = shutdown_upgraded(&mut upgraded).await;
    let _ = peer_stream.shutdown().await;
}
