use crate::encoding::base64url_encode;

pub(crate) fn load_or_create_acme_account_key(
    account_key_path: Option<&std::path::Path>,
) -> anyhow::Result<aws_lc_rs::signature::EcdsaKeyPair> {
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    if let Some(path) = account_key_path {
        if path.exists() {
            let pem = std::fs::read(path)?;
            let mut reader = std::io::BufReader::new(pem.as_slice());
            match rustls_pemfile::private_key(&mut reader)? {
                Some(rustls::pki_types::PrivateKeyDer::Pkcs8(der)) => {
                    return EcdsaKeyPair::from_pkcs8(
                        &ECDSA_P256_SHA256_FIXED_SIGNING,
                        der.secret_pkcs8_der(),
                    )
                    .map_err(|e| anyhow::anyhow!("load ACME account key: {e:?}"));
                }
                Some(rustls::pki_types::PrivateKeyDer::Sec1(sec1)) => {
                    let pkcs8 = wrap_sec1_p256_to_pkcs8(sec1.secret_sec1_der());
                    return EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
                        .map_err(|e| anyhow::anyhow!("load SEC1 P-256 ACME account key: {e:?}"));
                }
                Some(_) => {
                    anyhow::bail!(
                        "existing ACME account key {} uses an unsupported key format; refusing to overwrite",
                        path.display()
                    );
                }
                None => {
                    anyhow::bail!(
                        "existing ACME account key {} contains no private key; refusing to overwrite",
                        path.display()
                    );
                }
            }
        }
    }
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|e| anyhow::anyhow!("generate ACME account key: {e:?}"))?;
    if let Some(path) = account_key_path {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                anyhow::anyhow!(
                    "create ACME account key directory {}: {e}",
                    parent.display()
                )
            })?;
        }
        let pem = encode_pem_block("PRIVATE KEY", pkcs8.as_ref());
        write_private_file(path, pem.as_bytes())?;
    }
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .map_err(|e| anyhow::anyhow!("parse generated ACME account key: {e:?}"))
}

pub(super) fn wrap_sec1_p256_to_pkcs8(sec1_der: &[u8]) -> Vec<u8> {
    fn push_der_tlv(buf: &mut Vec<u8>, tag: u8, content: &[u8]) {
        buf.push(tag);
        let len = content.len();
        if len < 0x80 {
            buf.push(len as u8);
        } else if len <= 0xff {
            buf.push(0x81);
            buf.push(len as u8);
        } else {
            buf.push(0x82);
            buf.push((len >> 8) as u8);
            buf.push((len & 0xff) as u8);
        }
        buf.extend_from_slice(content);
    }

    // PKCS#8 PrivateKeyInfo for EC P-256:
    // version INTEGER 0 || AlgorithmIdentifier (id-ecPublicKey + prime256v1) || OCTET STRING(sec1_der)
    const VERSION_0: &[u8] = &[0x02, 0x01, 0x00];
    const P256_ALG_ID: &[u8] = &[
        0x30, 0x13, // SEQUENCE (19)
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
    ];
    let mut inner = Vec::with_capacity(VERSION_0.len() + P256_ALG_ID.len() + 4 + sec1_der.len());
    inner.extend_from_slice(VERSION_0);
    inner.extend_from_slice(P256_ALG_ID);
    push_der_tlv(&mut inner, 0x04, sec1_der);

    let mut pkcs8 = Vec::with_capacity(4 + inner.len());
    push_der_tlv(&mut pkcs8, 0x30, &inner);
    pkcs8
}

pub(crate) fn acme_jwk(
    key: &aws_lc_rs::signature::EcdsaKeyPair,
) -> anyhow::Result<serde_json::Value> {
    use aws_lc_rs::signature::KeyPair as _;
    let raw = key.public_key().as_ref();
    if raw.len() != 65 || raw[0] != 0x04 {
        anyhow::bail!("unexpected P-256 public key encoding");
    }
    let x = base64url_encode(&raw[1..33]);
    let y = base64url_encode(&raw[33..65]);
    Ok(serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y,
    }))
}

pub(crate) fn acme_jwk_thumbprint(
    key: &aws_lc_rs::signature::EcdsaKeyPair,
) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    let jwk = acme_jwk(key)?;
    let crv = jwk["crv"].as_str().unwrap_or("");
    let kty = jwk["kty"].as_str().unwrap_or("");
    let x = jwk["x"].as_str().unwrap_or("");
    let y = jwk["y"].as_str().unwrap_or("");
    let canonical = format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}","y":"{y}"}}"#);
    Ok(base64url_encode(&Sha256::digest(canonical.as_bytes())))
}

pub(crate) async fn fetch_acme_nonce(
    client: &reqwest::Client,
    new_nonce_url: &str,
) -> anyhow::Result<String> {
    let resp = client
        .head(new_nonce_url)
        .send()
        .await?
        .error_for_status()?;
    resp.headers()
        .get("replay-nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("ACME newNonce missing Replay-Nonce header"))
}

pub(crate) async fn acme_signed_post(
    client: &reqwest::Client,
    url: &str,
    new_nonce_url: &str,
    key: &aws_lc_rs::signature::EcdsaKeyPair,
    kid: Option<&str>,
    payload: Option<&serde_json::Value>,
    nonce: &mut String,
) -> anyhow::Result<reqwest::Response> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let payload_b64 = match payload {
        Some(v) => base64url_encode(&serde_json::to_vec(v)?),
        None => String::new(),
    };
    for attempt in 0..2 {
        let mut protected = serde_json::json!({
            "alg": "ES256",
            "nonce": nonce.as_str(),
            "url": url,
        });
        if let Some(k) = kid {
            protected["kid"] = serde_json::json!(k);
        } else {
            protected["jwk"] = acme_jwk(key)?;
        }
        let protected_b64 = base64url_encode(&serde_json::to_vec(&protected)?);
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig = key
            .sign(&rng, signing_input.as_bytes())
            .map_err(|e| anyhow::anyhow!("sign ACME JWS: {e:?}"))?;
        anyhow::ensure!(
            sig.as_ref().len() == 64,
            "unexpected ACME ES256 signature length: {}",
            sig.as_ref().len()
        );
        let body = serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": base64url_encode(sig.as_ref()),
        });
        let resp = client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
            .json(&body)
            .send()
            .await?;
        if let Some(next_nonce) = resp
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
        {
            *nonce = next_nonce.to_string();
        }
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if attempt == 0 && text.contains("badNonce") {
            *nonce = fetch_acme_nonce(client, new_nonce_url).await?;
            continue;
        }
        anyhow::bail!("ACME request {url} failed ({status}): {text}");
    }
    anyhow::bail!("ACME request {url} exhausted nonce retries")
}

pub(crate) fn encode_pem_block(label: &str, der: &[u8]) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= der.len() {
        let n = ((der[i] as u32) << 16) | ((der[i + 1] as u32) << 8) | (der[i + 2] as u32);
        b64.push(B64[((n >> 18) & 63) as usize] as char);
        b64.push(B64[((n >> 12) & 63) as usize] as char);
        b64.push(B64[((n >> 6) & 63) as usize] as char);
        b64.push(B64[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = der.len() - i;
    if rem == 1 {
        let n = (der[i] as u32) << 16;
        b64.push(B64[((n >> 18) & 63) as usize] as char);
        b64.push(B64[((n >> 12) & 63) as usize] as char);
        b64.push('=');
        b64.push('=');
    } else if rem == 2 {
        let n = ((der[i] as u32) << 16) | ((der[i + 1] as u32) << 8);
        b64.push(B64[((n >> 18) & 63) as usize] as char);
        b64.push(B64[((n >> 12) & 63) as usize] as char);
        b64.push(B64[((n >> 6) & 63) as usize] as char);
        b64.push('=');
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(crate) fn write_private_file(path: &std::path::Path, data: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        // Tighten permissions on the open fd before writing new key material.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(data)?;
        f.flush()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)?;
        Ok(())
    }
}

pub(crate) fn parse_cert_not_after_unix(cert_der: &[u8]) -> Option<i64> {
    fn tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
        if data.is_empty() {
            return None;
        }
        let tag = data[0];
        let b1 = *data.get(1)?;
        let (len, hlen) = if b1 & 0x80 == 0 {
            (b1 as usize, 1usize)
        } else {
            let num = (b1 & 0x7f) as usize;
            if num == 0 || num > std::mem::size_of::<usize>() || data.len() < 2 + num {
                return None;
            }
            let mut l = 0usize;
            for i in 0..num {
                l = (l << 8) | (*data.get(2 + i)? as usize);
            }
            (l, 1 + num)
        };
        let start = 1usize.checked_add(hlen)?;
        let end = start.checked_add(len)?;
        Some((tag, data.get(start..end)?, end))
    }
    let (tag, outer, _) = tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs, _) = tlv(outer)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    let mut seq_idx = 0usize;
    while pos < tbs.len() {
        let (t, c, total) = tlv(&tbs[pos..])?;
        pos += total;
        if t == 0x30 {
            seq_idx += 1;
            // TBSCertificate SEQUENCE children: [algorithmId, issuer, validity, ...]
            // Verify child tags are UTCTime (0x17) / GeneralizedTime (0x18).
            if seq_idx >= 3 {
                if let Some((t1, _, p1)) = tlv(c) {
                    if matches!(t1, 0x17 | 0x18) {
                        if let Some((t2, not_after_bytes, _)) = tlv(&c[p1..]) {
                            return parse_asn1_time(t2, not_after_bytes);
                        }
                    }
                }
            }
        }
    }
    None
}

pub(super) fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let (year, rest): (i32, &str) = match tag {
        0x17 if s.len() >= 13 => {
            let yy: i32 = s[..2].parse().ok()?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, &s[2..])
        }
        0x18 if s.len() >= 15 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let month: u8 = rest.get(0..2)?.parse().ok()?;
    let day: u8 = rest.get(2..4)?.parse().ok()?;
    let hour: u8 = rest.get(4..6)?.parse().ok()?;
    let min: u8 = rest.get(6..8)?.parse().ok()?;
    let sec: u8 = rest.get(8..10)?.parse().ok()?;
    let date =
        time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let dt = date.with_hms(hour, min, sec).ok()?.assume_utc();
    Some(dt.unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_pem_block_handles_all_padding_remainders() {
        // rem == 0 (3 bytes)
        let p0 = encode_pem_block("TEST", b"abc");
        assert_eq!(p0, "-----BEGIN TEST-----\nYWJj\n-----END TEST-----\n");
        // rem == 1 (4 bytes)
        let p1 = encode_pem_block("TEST", b"abcd");
        assert_eq!(p1, "-----BEGIN TEST-----\nYWJjZA==\n-----END TEST-----\n");
        // rem == 2 (5 bytes)
        let p2 = encode_pem_block("TEST", b"abcde");
        assert_eq!(p2, "-----BEGIN TEST-----\nYWJjZGU=\n-----END TEST-----\n");
    }

    #[test]
    fn parse_asn1_time_handles_utc_and_generalized() {
        // 2025-01-02T03:04:05Z
        assert_eq!(parse_asn1_time(0x17, b"250102030405Z"), Some(1_735_787_045));
        // 1999-12-31T23:59:59Z (yy >= 50 -> 19xx)
        assert_eq!(parse_asn1_time(0x17, b"991231235959Z"), Some(946_684_799));
        // GeneralizedTime: 2055-06-07T08:09:10Z
        assert_eq!(
            parse_asn1_time(0x18, b"20550607080910Z"),
            Some(2_695_968_550)
        );
        // Invalid tag / truncated bytes
        assert_eq!(parse_asn1_time(0x16, b"250102030405Z"), None);
        assert_eq!(parse_asn1_time(0x17, b"2501"), None);
    }

    #[cfg(unix)]
    #[test]
    fn write_private_file_creates_and_tightens_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "opentun-private-key-test-{}.pem",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        // New file should be created with 0o600.
        write_private_file(&path, b"first").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"first");

        // Existing world-readable file must be tightened to 0o600 before writing.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&path, b"second").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"second");

        let _ = std::fs::remove_file(&path);
    }

    #[cfg(not(unix))]
    #[test]
    fn write_private_file_creates_and_overwrites() {
        let path = std::env::temp_dir().join(format!(
            "opentun-private-key-test-{}.pem",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        write_private_file(&path, b"first").expect("write initial private file");
        assert_eq!(std::fs::read(&path).expect("read initial file"), b"first");

        write_private_file(&path, b"second").expect("overwrite private file");
        assert_eq!(
            std::fs::read(&path).expect("read overwritten file"),
            b"second"
        );

        let _ = std::fs::remove_file(&path);
    }
}
