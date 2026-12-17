use super::middleware::{apply_response_headers, cors_headers_for, validate_http1_head};
use super::upstream::{send_chunk, send_end, send_head, send_simple_error};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use opentun_proto::framing::FrameCodec;
use opentun_proto::{self, BodyChunk, BodyEnd, Envelope, HttpResponseHead, MessageKind};
use tokio_util::codec::Framed;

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
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    let mut stream = match tokio::net::UnixStream::connect(sock_path).await {
        Ok(s) => s,
        Err(e) => {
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
    };

    let fwd_path = if full_path == "*" {
        "/".to_string()
    } else {
        full_path.to_string()
    };

    let mut hdrs: Vec<(String, Vec<u8>)> = upstream_headers.to_vec();
    let has_cl = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !has_cl && !req_body.is_empty() {
        hdrs.push((
            "content-length".to_string(),
            req_body.len().to_string().into_bytes(),
        ));
    }
    let has_conn = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    if !has_conn {
        hdrs.push(("connection".to_string(), b"close".to_vec()));
    }

    if !validate_http1_head(method, &fwd_path, &hdrs) {
        send_simple_error(framed, 400, b"invalid http request").await;
        return;
    }

    let mut req = format!("{} {} HTTP/1.1\r\n", method, fwd_path);
    for (k, v) in &hdrs {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(&String::from_utf8_lossy(v));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    if stream.write_all(req.as_bytes()).await.is_err() {
        send_simple_error(framed, 502, b"unix upstream write error").await;
        return;
    }
    if !req_body.is_empty() && stream.write_all(req_body).await.is_err() {
        send_simple_error(framed, 502, b"unix upstream write error").await;
        return;
    }
    let _ = stream.flush().await;

    let mut reader = tokio::io::BufReader::new(stream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).await.is_err() {
        send_simple_error(framed, 502, b"unix upstream read error").await;
        return;
    }
    let mut status = 502u16;
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() >= 2 {
        status = parts[1].parse().unwrap_or(502);
    }
    let mut resp_headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_hdr_bytes = status_line.len();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(n) => {
                total_hdr_bytes += n;
                if total_hdr_bytes > 65536 {
                    send_simple_error(framed, 502, b"response headers too large").await;
                    return;
                }
                if line == "\r\n" || line == "\n" || line.trim().is_empty() {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if let Some((k, v)) = trimmed.split_once(':') {
                    resp_headers.push((k.trim().to_string(), v.trim().as_bytes().to_vec()));
                }
            }
            Err(_) => break,
        }
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (k, v) in &resp_headers {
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

    const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
    let mut body = Vec::new();
    if !(status == 204 || status == 304 || (100..=199).contains(&status)) {
        if chunked {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            send_simple_error(framed, 502, b"response too large").await;
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        } else if let Some(cl) = content_length {
            if cl > MAX_BODY_BYTES {
                send_simple_error(framed, 502, b"response too large").await;
                return;
            }
            body.resize(cl, 0);
            if reader.read_exact(&mut body).await.is_err() {
                send_simple_error(framed, 502, b"truncated upstream response").await;
                return;
            }
        } else {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            send_simple_error(framed, 502, b"response too large").await;
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        }
    }

    for cfg in headers_cfgs {
        apply_response_headers(&mut resp_headers, cfg);
    }
    for cfg in cors_cfgs {
        for (k, v) in cors_headers_for(req_headers, cfg, false) {
            resp_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            resp_headers.push((k, v));
        }
    }

    let has_body = !(status == 204 || status == 304 || (100..=199).contains(&status));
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
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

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
    // Handle bracketed IPv6 with port.
    let (host, port) = if host.starts_with('[') {
        // already? keep simple
        (host, port)
    } else {
        (host, port)
    };

    let fwd_path = if full_path == "*" {
        "/".to_string()
    } else {
        full_path.to_string()
    };
    // Combine service path with request path.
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

    // Connect.
    let tcp = match tokio::net::TcpStream::connect((host.as_str(), port)).await {
        Ok(t) => t,
        Err(e) => {
            send_simple_error(&mut framed, 502, b"ws upstream connect error").await;
            tracing::error!(%e, "ws connect");
            return;
        }
    };

    // TLS if wss.
    let mut upstream: Box<dyn opentun_core::transport::AsyncReadWrite + Send + Unpin> = if tls {
        // Build rustls client config.
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let server_name = match rustls::pki_types::ServerName::try_from(host.clone()) {
            Ok(s) => s,
            Err(_) => {
                send_simple_error(&mut framed, 502, b"invalid server name").await;
                return;
            }
        };
        match connector.connect(server_name, tcp).await {
            Ok(t) => Box::new(t),
            Err(e) => {
                tracing::error!(%e, "ws tls connect");
                send_simple_error(&mut framed, 502, b"ws tls connect error").await;
                return;
            }
        }
    } else {
        Box::new(tcp)
    };

    // Write HTTP request.
    let mut hdrs: Vec<(String, Vec<u8>)> = upstream_headers.to_vec();
    let has_host = hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        hdrs.push(("host".to_string(), host.clone().into_bytes()));
    }
    let has_cl = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !has_cl && !req_body.is_empty() {
        hdrs.push((
            "content-length".to_string(),
            req_body.len().to_string().into_bytes(),
        ));
    }
    let has_conn = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    if !has_conn {
        hdrs.push(("connection".to_string(), b"Upgrade".to_vec()));
    }
    let has_upgrade = hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("upgrade"));
    if !has_upgrade {
        hdrs.push(("upgrade".to_string(), b"websocket".to_vec()));
    }
    if !validate_http1_head(method, &request_path, &hdrs) {
        send_simple_error(&mut framed, 400, b"invalid http request").await;
        return;
    }
    let mut req = format!("{} {} HTTP/1.1\r\n", method, request_path);
    for (k, v) in &hdrs {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(&String::from_utf8_lossy(v));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    if upstream.write_all(req.as_bytes()).await.is_err() {
        send_simple_error(&mut framed, 502, b"ws upstream write error").await;
        return;
    }
    if !req_body.is_empty() && upstream.write_all(req_body).await.is_err() {
        send_simple_error(&mut framed, 502, b"ws upstream write error").await;
        return;
    }
    let _ = upstream.flush().await;

    // Read response status + headers.
    let mut reader = BufReader::new(upstream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).await.is_err() {
        send_simple_error(&mut framed, 502, b"ws upstream read error").await;
        return;
    }
    let mut status = 502u16;
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() >= 2 {
        status = parts[1].parse().unwrap_or(502);
    }
    let mut resp_headers: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_hdr_bytes = status_line.len();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(n) => {
                total_hdr_bytes += n;
                if total_hdr_bytes > 65536 {
                    send_simple_error(&mut framed, 502, b"response headers too large").await;
                    return;
                }
                if line == "\r\n" || line == "\n" || line.trim().is_empty() {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if let Some((k, v)) = trimmed.split_once(':') {
                    resp_headers.push((k.trim().to_string(), v.trim().as_bytes().to_vec()));
                }
            }
            Err(_) => break,
        }
    }

    for cfg in headers_cfgs {
        apply_response_headers(&mut resp_headers, cfg);
    }
    for cfg in cors_cfgs {
        for (k, v) in cors_headers_for(req_headers, cfg, false) {
            resp_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            resp_headers.push((k, v));
        }
    }

    let has_body = !(status == 204 || status == 304 || (100..=199).contains(&status));
    // For 101, has_body false for head.
    let head_has_body = if status == 101 { false } else { has_body };

    let resp_head = HttpResponseHead {
        status,
        headers: resp_headers.clone(),
        has_body: head_has_body,
    };
    if send_head(&mut framed, resp_head).await.is_err() {
        return;
    }

    if status == 101 {
        // Bridge. Need get back the upstream reader/writer. reader owns upstream.
        // Extract inner upstream from BufReader.
        let mut upstream = reader.into_inner();
        let (mut sink, mut stream) = framed.split();
        let mut buf = [0u8; 8192];
        loop {
            // Use tokio select between upstream read and tunnel stream.
            // We'll do sequential-ish: try read upstream with timeout? Better select.
            tokio::select! {
                r = upstream.read(&mut buf) => {
                    match r {
                        Ok(0) => {
                            // send BodyEnd
                            let payload = match opentun_proto::encode(&BodyEnd { trailers: vec![] }) { Ok(p)=>p, Err(_)=>break };
                            let env = Envelope::new(MessageKind::BodyEnd, payload);
                            if let Ok(frame) = opentun_proto::encode(&env) { let _ = sink.send(Bytes::from(frame)).await; }
                            break;
                        }
                        Ok(n) => {
                            let chunk = BodyChunk { bytes: buf[..n].to_vec() };
                            let payload = match opentun_proto::encode(&chunk) { Ok(p)=>p, Err(_)=>break };
                            let env = Envelope::new(MessageKind::BodyChunk, payload);
                            if let Ok(frame) = opentun_proto::encode(&env) {
                                if sink.send(Bytes::from(frame)).await.is_err() { break; }
                            }
                        }
                        Err(_) => break,
                    }
                }
                msg = futures::StreamExt::next(&mut stream) => {
                    match msg {
                        Some(Ok(b)) => {
                            if let Ok(env) = opentun_proto::decode::<Envelope>(&b) {
                                if env.kind == MessageKind::BodyChunk {
                                    if let Ok(c) = opentun_proto::decode::<BodyChunk>(&env.payload) {
                                        if upstream.write_all(&c.bytes).await.is_err() { break; }
                                        let _ = upstream.flush().await;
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

    // Non-101: read body.
    // Reconstruct reader? We already have reader. Need read body from reader.
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (k, v) in &resp_headers {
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
    const MAX_BODY_BYTES: usize = opentun_proto::MAX_FRAME_SIZE;
    let mut body = Vec::new();
    if has_body {
        if chunked {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            send_simple_error(&mut framed, 502, b"response too large").await;
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        } else if let Some(cl) = content_length {
            if cl > MAX_BODY_BYTES {
                send_simple_error(&mut framed, 502, b"response too large").await;
                return;
            }
            body.resize(cl, 0);
            if reader.read_exact(&mut body).await.is_err() {
                send_simple_error(&mut framed, 502, b"truncated upstream response").await;
                return;
            }
        } else {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if body.len() + n > MAX_BODY_BYTES {
                            send_simple_error(&mut framed, 502, b"response too large").await;
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        }
    }
    if has_body {
        let _ = send_chunk(&mut framed, BodyChunk { bytes: body }).await;
    }
    let _ = send_end(&mut framed).await;
}
