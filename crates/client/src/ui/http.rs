use tokio::io::AsyncReadExt;

pub(super) const MAX_HEADER_BYTES: usize = 64 * 1024;
pub(super) const MAX_BODY_BYTES: usize = 1024 * 1024;
pub(super) const HTTP_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub(super) struct ParsedHttpRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) query: String,
    pub(super) body: String,
}

#[derive(Debug)]
pub(super) enum HttpReadError {
    Closed,
    Status(&'static str, &'static str),
}

pub(super) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(super) async fn read_more_bytes(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> Result<usize, HttpReadError> {
    let mut tmp = [0u8; 4096];
    let n = tokio::time::timeout(HTTP_READ_TIMEOUT, stream.read(&mut tmp))
        .await
        .map_err(|_| HttpReadError::Status("408 Request Timeout", "Request Timeout"))?
        .map_err(|_| HttpReadError::Closed)?;
    if n > 0 {
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(n)
}

pub(super) async fn read_chunked_body(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, HttpReadError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if buf.len() - pos > MAX_HEADER_BYTES {
                return Err(HttpReadError::Status(
                    "400 Bad Request",
                    "Invalid chunk size",
                ));
            }
            if read_more_bytes(stream, buf).await? == 0 {
                return Err(HttpReadError::Status(
                    "400 Bad Request",
                    "Incomplete chunked body",
                ));
            }
        };
        let line = std::str::from_utf8(&buf[pos..line_end])
            .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid chunk size"))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid chunk size"))?;
        pos = line_end + 2;

        if chunk_len == 0 {
            loop {
                if buf.len() >= pos + 2 && &buf[pos..pos + 2] == b"\r\n" {
                    return Ok(out);
                }
                if let Some(rel) = find_header_end(&buf[pos..]) {
                    if rel + 4 > MAX_HEADER_BYTES {
                        return Err(HttpReadError::Status(
                            "431 Request Header Fields Too Large",
                            "Trailers Too Large",
                        ));
                    }
                    return Ok(out);
                }
                if buf.len().saturating_sub(pos) > MAX_HEADER_BYTES {
                    return Err(HttpReadError::Status(
                        "431 Request Header Fields Too Large",
                        "Trailers Too Large",
                    ));
                }
                if read_more_bytes(stream, buf).await? == 0 {
                    return Err(HttpReadError::Status(
                        "400 Bad Request",
                        "Incomplete chunked trailers",
                    ));
                }
            }
        }

        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err(HttpReadError::Status(
                "413 Payload Too Large",
                "Payload Too Large",
            ));
        }

        while buf.len() < pos + chunk_len + 2 {
            if read_more_bytes(stream, buf).await? == 0 {
                return Err(HttpReadError::Status(
                    "400 Bad Request",
                    "Incomplete chunked body",
                ));
            }
        }
        out.extend_from_slice(&buf[pos..pos + chunk_len]);
        if &buf[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(HttpReadError::Status(
                "400 Bad Request",
                "Malformed chunk terminator",
            ));
        }
        pos += chunk_len + 2;
        if pos > 4096 {
            buf.drain(..pos);
            pos = 0;
        }
    }
}

pub(super) async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Result<ParsedHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(idx) = find_header_end(&buf) {
            if idx + 4 > MAX_HEADER_BYTES {
                return Err(HttpReadError::Status(
                    "431 Request Header Fields Too Large",
                    "Headers Too Large",
                ));
            }
            break idx;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpReadError::Status(
                "431 Request Header Fields Too Large",
                "Headers Too Large",
            ));
        }
        let n = read_more_bytes(stream, &mut buf).await?;
        if n == 0 {
            if buf.is_empty() {
                return Err(HttpReadError::Closed);
            }
            return Err(HttpReadError::Status(
                "400 Bad Request",
                "Incomplete request",
            ));
        }
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid headers"))?;
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_target = parts.next().unwrap_or("/");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };
    if method.is_empty() || parts.next().is_none() {
        return Err(HttpReadError::Status(
            "400 Bad Request",
            "Malformed request line",
        ));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let val = val.trim();
        if name_lower == "content-length" {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid Content-Length"))?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(HttpReadError::Status(
                        "400 Bad Request",
                        "Conflicting Content-Length",
                    ));
                }
            }
            content_length = Some(parsed);
        } else if name_lower == "transfer-encoding"
            && val
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        {
            is_chunked = true;
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(HttpReadError::Status(
            "400 Bad Request",
            "Conflicting Transfer-Encoding and Content-Length",
        ));
    }

    let mut body_buf = buf.split_off(header_end + 4);
    let body_bytes = if is_chunked {
        read_chunked_body(stream, &mut body_buf).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(HttpReadError::Status(
                "413 Payload Too Large",
                "Payload Too Large",
            ));
        }
        while body_buf.len() < len {
            if read_more_bytes(stream, &mut body_buf).await? == 0 {
                return Err(HttpReadError::Status(
                    "400 Bad Request",
                    "Incomplete request body",
                ));
            }
        }
        body_buf.truncate(len);
        body_buf
    } else {
        Vec::new()
    };

    let body = String::from_utf8(body_bytes)
        .map_err(|_| HttpReadError::Status("400 Bad Request", "Invalid UTF-8 body"))?;
    Ok(ParsedHttpRequest {
        method,
        path,
        query,
        body,
    })
}

pub(super) fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b':' | b'('
                        | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}

pub(super) fn format_http_response_headers(
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    content_length: usize,
) -> String {
    use std::fmt::Write;
    let mut header =
        format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\n");
    for (name, value) in extra_headers {
        let trimmed_name = name.trim();
        let trimmed_val = value.trim();
        let has_ctl = trimmed_val.chars().any(|c| c.is_control() && c != '\t');
        if !is_valid_header_name(trimmed_name) || has_ctl {
            tracing::warn!(
                header_name = trimmed_name,
                "rejecting malformed HTTP response header"
            );
            continue;
        }
        let _ = write!(header, "{trimmed_name}: {trimmed_val}\r\n");
    }
    let _ = write!(
        header,
        "Content-Length: {content_length}\r\nConnection: close\r\n\r\n"
    );
    header
}
