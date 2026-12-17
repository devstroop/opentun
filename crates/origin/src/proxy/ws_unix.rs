use super::middleware::{apply_response_headers, cors_headers_for, validate_http1_head};
use super::upstream::{
    build_tls_config_for_rule, send_chunk, send_end, send_head, send_simple_error,
};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use opentun_proto::framing::FrameCodec;
use opentun_proto::{self, BodyChunk, BodyEnd, Envelope, HttpResponseHead, MessageKind};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio_util::codec::Framed;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(30);
const WS_BRIDGE_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_HTTP1_HEADER_BYTES: usize = 65536;

/// Encode an HTTP/1.1 request head without lossy UTF-8 conversion on header values.
pub(super) fn encode_http1_request_head(
    method: &str,
    path: &str,
    headers: &[(String, Vec<u8>)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

async fn read_http1_response_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, Vec<(String, Vec<u8>)>), &'static str> {
    tokio::time::timeout(UPSTREAM_IO_TIMEOUT, async {
        let mut status_buf = Vec::new();
        let n = reader
            .read_until(b'\n', &mut status_buf)
            .await
            .map_err(|_| "upstream read error")?;
        if n == 0 {
            return Err("upstream closed before status line");
        }
        let status_line =
            std::str::from_utf8(strip_crlf(&status_buf)).map_err(|_| "invalid status line")?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or("invalid status code")?;

        let mut resp_headers: Vec<(String, Vec<u8>)> = Vec::new();
        let mut total_hdr_bytes = n;
        let mut line_buf = Vec::new();
        loop {
            line_buf.clear();
            let read_n = reader
                .read_until(b'\n', &mut line_buf)
                .await
                .map_err(|_| "upstream header read error")?;
            if read_n == 0 {
                break;
            }
            total_hdr_bytes += read_n;
            if total_hdr_bytes > MAX_HTTP1_HEADER_BYTES {
                return Err("response headers too large");
            }
            let trimmed = strip_crlf(&line_buf);
            if trimmed.is_empty() {
                break;
            }
            if let Some(colon) = trimmed.iter().position(|&b| b == b':') {
                let name = String::from_utf8_lossy(&trimmed[..colon])
                    .trim()
                    .to_string();
                let mut val = &trimmed[colon + 1..];
                while let Some((&b, rest)) = val.split_first() {
                    if b == b' ' || b == b'\t' {
                        val = rest;
                    } else {
                        break;
                    }
                }
                while let Some((&b, rest)) = val.split_last() {
                    if b == b' ' || b == b'\t' {
                        val = rest;
                    } else {
                        break;
                    }
                }
                resp_headers.push((name, val.to_vec()));
            }
        }
        Ok((status, resp_headers))
    })
    .await
    .map_err(|_| "upstream header read timed out")?
}

fn strip_crlf(mut line: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = line.split_last() {
        if last == b'\r' || last == b'\n' {
            line = rest;
        } else {
            break;
        }
    }
    line
}

async fn read_chunked_http1_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_body_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| "upstream chunk size read error")?;
        if n == 0 {
            return Err("truncated chunked upstream response");
        }
        let line_str =
            std::str::from_utf8(strip_crlf(&line)).map_err(|_| "invalid chunk size line")?;
        let hex_len = line_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16).map_err(|_| "invalid chunk size")?;
        if chunk_len == 0 {
            // Drain optional trailing headers until blank line.
            loop {
                line.clear();
                let tn = reader
                    .read_until(b'\n', &mut line)
                    .await
                    .map_err(|_| "upstream chunk trailer read error")?;
                if tn == 0 || strip_crlf(&line).is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        if body.len().saturating_add(chunk_len) > max_body_bytes {
            return Err("response too large");
        }
        let prev_len = body.len();
        body.resize(prev_len + chunk_len, 0);
        reader
            .read_exact(&mut body[prev_len..])
            .await
            .map_err(|_| "truncated chunked upstream response")?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|_| "malformed chunk terminator")?;
        if &crlf != b"\r\n" {
            return Err("malformed chunk terminator");
        }
    }
}

pub(super) async fn read_http1_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    resp_headers: &mut Vec<(String, Vec<u8>)>,
    has_body: bool,
    max_body_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    if !has_body {
        return Ok(Vec::new());
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (k, v) in resp_headers.iter() {
        if k.eq_ignore_ascii_case("content-length") {
            content_length = String::from_utf8_lossy(v).trim().parse().ok();
        }
        if k.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("chunked")
        {
            chunked = true;
        }
    }
    if chunked {
        // The body returned here is fully de-chunked before wrapping into
        // BodyChunk envelopes, so drop Transfer-Encoding from response headers.
        resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding"));
    }

    tokio::time::timeout(UPSTREAM_IO_TIMEOUT, async {
        if chunked {
            read_chunked_http1_body(reader, max_body_bytes).await
        } else if let Some(cl) = content_length {
            if cl > max_body_bytes {
                return Err("response too large");
            }
            let mut body = vec![0u8; cl];
            reader
                .read_exact(&mut body)
                .await
                .map_err(|_| "truncated upstream response")?;
            Ok(body)
        } else {
            let mut body = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len().saturating_add(n) > max_body_bytes {
                            return Err("response too large");
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
            Ok(body)
        }
    })
    .await
    .map_err(|_| "upstream body read timed out")?
}

fn finalize_response_headers(
    resp_headers: &mut Vec<(String, Vec<u8>)>,
    headers_cfgs: &[opentun_core::config::OriginHeaderRewriteConfig],
    cors_cfgs: &[opentun_core::config::OriginCorsConfig],
    req_headers: &[(String, Vec<u8>)],
) {
    for cfg in headers_cfgs {
        apply_response_headers(resp_headers, cfg);
    }
    for cfg in cors_cfgs {
        for (k, v) in cors_headers_for(req_headers, cfg, false) {
            resp_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            resp_headers.push((k, v));
        }
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn forward_unix(
    framed: &mut Framed<
        Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    sock_path: &str,
    method: &str,
    full_path: &str,
    upstream_headers: &[(String, Vec<u8>)],
    req_body: &[u8],
    headers_cfgs: &[opentun_core::config::OriginHeaderRewriteConfig],
    cors_cfgs: &[opentun_core::config::OriginCorsConfig],
    req_headers: &[(String, Vec<u8>)],
) {
    let mut stream = match tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        tokio::net::UnixStream::connect(sock_path),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::error!(%e, "unix socket connect");
            let resp_head = HttpResponseHead {
                status: 502,
                headers: vec![],
                has_body: true,
            };
            if send_head(framed, resp_head).await.is_ok() {
                let _ = send_chunk(
                    framed,
                    BodyChunk {
                        bytes: e.to_string().into_bytes(),
                    },
                )
                .await;
                let _ = send_end(framed).await;
            }
            return;
        }
        Err(_) => {
            send_simple_error(framed, 504, b"unix upstream connect timed out").await;
            return;
        }
    };

    let fwd_path = if full_path == "*" {
        "/".to_string()
    } else {
        full_path.to_string()
    };

    let mut hdrs: Vec<(String, Vec<u8>)> = upstream_headers.to_vec();
    if !hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && !req_body.is_empty()
    {
        hdrs.push((
            "content-length".to_string(),
            req_body.len().to_string().into_bytes(),
        ));
    }
    if !hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
    {
        hdrs.push(("connection".to_string(), b"close".to_vec()));
    }

    if !validate_http1_head(method, &fwd_path, &hdrs) {
        send_simple_error(framed, 400, b"invalid http request").await;
        return;
    }

    let req_bytes = encode_http1_request_head(method, &fwd_path, &hdrs);
    let write_res = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, async {
        stream.write_all(&req_bytes).await?;
        if !req_body.is_empty() {
            stream.write_all(req_body).await?;
        }
        stream.flush().await
    })
    .await;
    if !matches!(write_res, Ok(Ok(()))) {
        send_simple_error(framed, 502, b"unix upstream write error").await;
        return;
    }

    let mut reader = BufReader::new(stream);
    let (status, mut resp_headers) = match read_http1_response_head(&mut reader).await {
        Ok(v) => v,
        Err(msg) => {
            send_simple_error(framed, 502, msg.as_bytes()).await;
            return;
        }
    };

    let has_body = !(status == 204 || status == 304 || (100..=199).contains(&status));
    let body = match read_http1_body(
        &mut reader,
        &mut resp_headers,
        has_body,
        opentun_proto::MAX_FRAME_SIZE,
    )
    .await
    {
        Ok(b) => b,
        Err(msg) => {
            send_simple_error(framed, 502, msg.as_bytes()).await;
            return;
        }
    };

    finalize_response_headers(&mut resp_headers, headers_cfgs, cors_cfgs, req_headers);

    let resp_head = HttpResponseHead {
        status,
        headers: resp_headers,
        has_body,
    };
    if send_head(framed, resp_head).await.is_err() {
        return;
    }
    if has_body {
        let _ = send_chunk(framed, BodyChunk { bytes: body }).await;
    }
    let _ = send_end(framed).await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn forward_ws(
    mut framed: Framed<Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
    rule: &crate::ingress::IngressRule,
    service_url: &str,
    method: &str,
    full_path: &str,
    upstream_headers: &[(String, Vec<u8>)],
    req_body: &[u8],
    headers_cfgs: &[opentun_core::config::OriginHeaderRewriteConfig],
    cors_cfgs: &[opentun_core::config::OriginCorsConfig],
    req_headers: &[(String, Vec<u8>)],
) {
    // Parse ws/wss URL.
    let tls = service_url.starts_with("wss://");
    let rest = service_url
        .trim_start_matches("wss://")
        .trim_start_matches("ws://");
    let (hostport, url_path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = hostport.rsplit_once(':') {
        if h.contains(':') && !h.starts_with('[') {
            (hostport.to_string(), if tls { 443 } else { 80 })
        } else {
            (
                h.to_string(),
                p.parse().unwrap_or(if tls { 443 } else { 80 }),
            )
        }
    } else {
        (hostport.to_string(), if tls { 443 } else { 80 })
    };
    let connect_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host);

    let fwd_path = if full_path == "*" {
        "/".to_string()
    } else {
        full_path.to_string()
    };
    let request_path = if url_path.is_empty() || url_path == "/" {
        fwd_path.clone()
    } else {
        format!(
            "{}{}",
            url_path.trim_end_matches('/'),
            if fwd_path.starts_with('/') {
                fwd_path.clone()
            } else {
                format!("/{}", fwd_path)
            }
        )
    };
    let request_path = if request_path.is_empty() {
        "/".to_string()
    } else {
        request_path
    };

    let tcp = match tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect((connect_host, port)),
    )
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            send_simple_error(&mut framed, 502, b"ws upstream connect error").await;
            tracing::error!(%e, "ws connect");
            return;
        }
        Err(_) => {
            send_simple_error(&mut framed, 504, b"ws upstream connect timed out").await;
            return;
        }
    };

    let mut upstream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin> = if tls {
        let cfg = build_tls_config_for_rule(rule);
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let sni_host = rule
            .origin_server_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(connect_host);
        let server_name = match rustls::pki_types::ServerName::try_from(sni_host.to_string()) {
            Ok(s) => s,
            Err(_) => {
                send_simple_error(&mut framed, 502, b"invalid server name").await;
                return;
            }
        };
        match tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            connector.connect(server_name, tcp),
        )
        .await
        {
            Ok(Ok(t)) => Box::new(t),
            Ok(Err(e)) => {
                tracing::error!(%e, "ws tls connect");
                send_simple_error(&mut framed, 502, b"ws tls connect error").await;
                return;
            }
            Err(_) => {
                send_simple_error(&mut framed, 504, b"ws tls connect timed out").await;
                return;
            }
        }
    } else {
        Box::new(tcp)
    };

    let mut hdrs: Vec<(String, Vec<u8>)> = upstream_headers.to_vec();
    if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        hdrs.push(("host".to_string(), host.clone().into_bytes()));
    }
    if !hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && !req_body.is_empty()
    {
        hdrs.push((
            "content-length".to_string(),
            req_body.len().to_string().into_bytes(),
        ));
    }
    if !hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
    {
        hdrs.push(("connection".to_string(), b"Upgrade".to_vec()));
    }
    if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("upgrade")) {
        hdrs.push(("upgrade".to_string(), b"websocket".to_vec()));
    }
    if !validate_http1_head(method, &request_path, &hdrs) {
        send_simple_error(&mut framed, 400, b"invalid http request").await;
        return;
    }

    let req_bytes = encode_http1_request_head(method, &request_path, &hdrs);
    let write_res = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, async {
        upstream.write_all(&req_bytes).await?;
        if !req_body.is_empty() {
            upstream.write_all(req_body).await?;
        }
        upstream.flush().await
    })
    .await;
    if !matches!(write_res, Ok(Ok(()))) {
        send_simple_error(&mut framed, 502, b"ws upstream write error").await;
        return;
    }

    let mut reader = BufReader::new(upstream);
    let (status, mut resp_headers) = match read_http1_response_head(&mut reader).await {
        Ok(v) => v,
        Err(msg) => {
            send_simple_error(&mut framed, 502, msg.as_bytes()).await;
            return;
        }
    };

    if status == 101 {
        finalize_response_headers(&mut resp_headers, headers_cfgs, cors_cfgs, req_headers);
        let resp_head = HttpResponseHead {
            status,
            headers: resp_headers,
            has_body: false,
        };
        if send_head(&mut framed, resp_head).await.is_err() {
            return;
        }
        let prebuffered = reader.buffer().to_vec();
        if !prebuffered.is_empty()
            && send_chunk(&mut framed, BodyChunk { bytes: prebuffered })
                .await
                .is_err()
        {
            return;
        }
        let mut upstream = reader.into_inner();
        let (mut sink, mut stream) = framed.split();
        let mut buf = [0u8; 8192];
        loop {
            tokio::select! {
                r = tokio::time::timeout(WS_BRIDGE_IDLE_TIMEOUT, upstream.read(&mut buf)) => {
                    match r {
                        Ok(Ok(0)) => {
                            let payload = match opentun_proto::encode(&BodyEnd { trailers: vec![] }) { Ok(p)=>p, Err(_)=>break };
                            let env = Envelope::new(MessageKind::BodyEnd, payload);
                            if let Ok(frame) = opentun_proto::encode(&env) { let _ = sink.send(Bytes::from(frame)).await; }
                            break;
                        }
                        Ok(Ok(n)) => {
                            let chunk = BodyChunk { bytes: buf[..n].to_vec() };
                            let payload = match opentun_proto::encode(&chunk) { Ok(p)=>p, Err(_)=>break };
                            let env = Envelope::new(MessageKind::BodyChunk, payload);
                            if let Ok(frame) = opentun_proto::encode(&env) {
                                if sink.send(Bytes::from(frame)).await.is_err() { break; }
                            }
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
                msg = futures::StreamExt::next(&mut stream) => {
                    match msg {
                        Some(Ok(b)) => {
                            if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                                if env.kind == MessageKind::BodyChunk {
                                    if let Ok(c) = opentun_proto::decode::<BodyChunk>(&env.payload) {
                                        let wr = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, async {
                                            upstream.write_all(&c.bytes).await?;
                                            upstream.flush().await
                                        }).await;
                                        if !matches!(wr, Ok(Ok(()))) { break; }
                                    }
                                } else if env.kind == MessageKind::BodyEnd {
                                    break;
                                }
                            }
                        }
                        Some(Err(_)) | None => break,
                    }
                }
            }
        }
        let _ = upstream.shutdown().await;
        let _ = sink.flush().await;
        return;
    }

    let has_body = !(status == 204 || status == 304 || (100..=199).contains(&status));
    let body = match read_http1_body(
        &mut reader,
        &mut resp_headers,
        has_body,
        opentun_proto::MAX_FRAME_SIZE,
    )
    .await
    {
        Ok(b) => b,
        Err(msg) => {
            send_simple_error(&mut framed, 502, msg.as_bytes()).await;
            return;
        }
    };

    finalize_response_headers(&mut resp_headers, headers_cfgs, cors_cfgs, req_headers);
    let resp_head = HttpResponseHead {
        status,
        headers: resp_headers,
        has_body,
    };
    if send_head(&mut framed, resp_head).await.is_err() {
        return;
    }
    if has_body {
        let _ = send_chunk(&mut framed, BodyChunk { bytes: body }).await;
    }
    let _ = send_end(&mut framed).await;
}
