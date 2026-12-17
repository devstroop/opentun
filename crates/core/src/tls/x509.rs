use rustls::pki_types::CertificateDer;

/// Extract dNSName entries from a DER-encoded X.509 certificate.
pub fn extract_cert_dns_names(cert_der: &[u8]) -> Vec<String> {
    extract_san_dns_names(cert_der)
}

/// Alias for [`extract_cert_dns_names`].
pub fn extract_san_dns_names(cert_der: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // Parse outer certificate SEQUENCE.
    let Some((tag, cert_content, _)) = read_der_tlv(cert_der) else {
        return out;
    };
    if tag != 0x30 {
        return out;
    }
    // First element: TBSCertificate SEQUENCE.
    let Some((tbs_tag, tbs_content, _)) = read_der_tlv(cert_content) else {
        return out;
    };
    if tbs_tag != 0x30 {
        return out;
    }

    let mut pos = 0usize;
    // Skip fields until extensions [3] (0xa3) is found.
    while pos < tbs_content.len() {
        let Some((tag, content, total)) = read_der_tlv(&tbs_content[pos..]) else {
            break;
        };
        if tag == 0xa3 {
            // Unwrap explicit tagging if content wraps an Extensions SEQUENCE.
            let exts_content = if let Some((st, sc, _)) = read_der_tlv(content) {
                if st == 0x30 {
                    sc
                } else {
                    content
                }
            } else {
                content
            };
            // Iterate extensions.
            let mut epos = 0usize;
            while epos < exts_content.len() {
                let Some((ext_tag, ext_content, ext_total)) = read_der_tlv(&exts_content[epos..])
                else {
                    break;
                };
                epos += ext_total;
                if ext_tag != 0x30 {
                    continue;
                }
                // Extension: OID, optional critical, extnValue OCTET STRING.
                let mut fpos = 0usize;
                let Some((oid_tag, oid_content, oid_total)) = read_der_tlv(&ext_content[fpos..])
                else {
                    continue;
                };
                fpos += oid_total;
                if oid_tag != 0x06 || oid_content != [0x55, 0x1d, 0x11] {
                    continue;
                }
                // optional critical boolean
                if fpos < ext_content.len() && ext_content[fpos] == 0x01 {
                    if let Some((_, _, t)) = read_der_tlv(&ext_content[fpos..]) {
                        fpos += t;
                    }
                }
                let Some((oct_tag, oct_content, _)) = read_der_tlv(&ext_content[fpos..]) else {
                    continue;
                };
                if oct_tag != 0x04 {
                    continue;
                }
                // oct_content contains SubjectAltName SEQUENCE.
                let san_seq_content = if let Some((st, sc, _)) = read_der_tlv(oct_content) {
                    if st == 0x30 {
                        sc
                    } else {
                        oct_content
                    }
                } else {
                    oct_content
                };
                let mut gpos = 0usize;
                while gpos < san_seq_content.len() {
                    let Some((gt, gc, gt_total)) = read_der_tlv(&san_seq_content[gpos..]) else {
                        break;
                    };
                    gpos += gt_total;
                    // dNSName is context-specific [2] => tag 0x82
                    if gt == 0x82 {
                        if let Ok(s) = std::str::from_utf8(gc) {
                            let s = s.to_string();
                            if !out.iter().any(|x| x == &s) {
                                out.push(s);
                            }
                        }
                    }
                }
            }
            break;
        } else {
            pos += total;
        }
    }
    out
}

/// Read a DER TLV. Returns `(tag, content slice, total consumed bytes)`.
pub(crate) fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
    if data.is_empty() {
        return None;
    }
    let tag = data[0];
    let (len, header_len) = parse_der_length(&data[1..])?;
    let content_start = 1usize.checked_add(header_len)?;
    let end = content_start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[content_start..end], end))
}

fn parse_der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] & 0x80 == 0 {
        Some((bytes[0] as usize, 1))
    } else {
        let num = (bytes[0] & 0x7f) as usize;
        if num == 0 || num > std::mem::size_of::<usize>() || bytes.len() < 1 + num {
            return None;
        }
        let mut len = 0usize;
        for i in 0..num {
            len = len.checked_shl(8)? | (bytes[1 + i] as usize);
        }
        Some((len, 1 + num))
    }
}

/// Extract dNSName SAN entries from a certificate file (PEM or DER).
pub fn extract_cert_dns_names_from_path(path: &std::path::Path) -> Vec<String> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };
    // Try PEM first (leaf certificate only so intermediate/CA SANs are ignored).
    if data.windows(11).any(|w| w == b"-----BEGIN ") {
        use std::io::BufReader;
        let mut reader = BufReader::new(data.as_slice());
        let certs: Vec<CertificateDer<'static>> =
            match rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>() {
                Ok(c) => c,
                Err(_) => return Vec::new(),
            };
        if let Some(leaf) = certs.first() {
            return extract_cert_dns_names(leaf.as_ref());
        }
        return Vec::new();
    }
    // Treat as DER.
    extract_cert_dns_names(&data)
}

// Additional aliases for SAN extraction.
pub fn extract_sans(cert_der: &[u8]) -> Vec<String> {
    extract_cert_dns_names(cert_der)
}
pub fn san_dns_names(cert_der: &[u8]) -> Vec<String> {
    extract_cert_dns_names(cert_der)
}
pub fn cert_dns_names(cert_der: &[u8]) -> Vec<String> {
    extract_cert_dns_names(cert_der)
}
pub fn extract_san_names(cert_der: &[u8]) -> Vec<String> {
    extract_cert_dns_names(cert_der)
}
pub fn cert_san_dns_names(path: &std::path::Path) -> Vec<String> {
    extract_cert_dns_names_from_path(path)
}
pub fn extract_dns_names(path: &std::path::Path) -> Vec<String> {
    extract_cert_dns_names_from_path(path)
}
