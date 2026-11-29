//! RFC 9261 wire codecs for the handshake messages that make up an Exported
//! Authenticator (RFC 8446 §4.4 `Certificate` / `CertificateVerify` /
//! `Finished`, handshake-message framing only — type octet + u24 length + body,
//! NO TLS record layer and no encryption).
//!
//! All parsers are strict and fail closed: the message type must match, every
//! length field must consume the buffer exactly (no truncation, no trailing
//! bytes), the certificate_list and its entries must be non-empty, per-entry
//! extensions must be empty (RFC 9261 §5.2.1), and Finished `verify_data`
//! must be exactly an authenticator hash length (32 or 48).

use crate::error::EaError;

pub const HS_CERTIFICATE: u8 = 11;
pub const HS_CERTIFICATE_VERIFY: u8 = 15;
pub const HS_FINISHED: u8 = 20;

const MAX_U24: usize = 0xFF_FFFF;

/// `HandshakeType type; u24 length; opaque body[length];`
pub fn encode_handshake_message(msg_type: u8, body: &[u8]) -> Result<Vec<u8>, EaError> {
    if body.len() > MAX_U24 {
        return Err(EaError::Mint(format!(
            "handshake body too long: {} bytes",
            body.len()
        )));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    Ok(out)
}

/// Strictly parse ONE handshake message: the buffer must contain exactly the
/// framed message and nothing else.
fn split_handshake_message(bytes: &[u8], expected_type: u8) -> Result<&[u8], EaError> {
    if bytes.len() < 4 {
        return Err(EaError::Codec(format!(
            "handshake message truncated: {} bytes",
            bytes.len()
        )));
    }
    let msg_type = bytes[0];
    if msg_type != expected_type {
        return Err(EaError::Codec(format!(
            "unexpected handshake type {msg_type}, expected {expected_type}"
        )));
    }
    let len = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) as usize;
    if bytes.len() != 4 + len {
        return Err(EaError::Codec(format!(
            "handshake message length mismatch: header says {len}, got {}",
            bytes.len().saturating_sub(4)
        )));
    }
    Ok(&bytes[4..])
}

fn need(buf: &[u8], n: usize, what: &str) -> Result<(), EaError> {
    if buf.len() < n {
        return Err(EaError::Codec(format!(
            "{what}: need {n} bytes, have {}",
            buf.len()
        )));
    }
    Ok(())
}

fn u24_at<'a>(buf: &'a [u8], what: &str) -> Result<(usize, &'a [u8]), EaError> {
    need(buf, 3, what)?;
    let n = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
    Ok((n, &buf[3..]))
}

// ---------------------------------------------------------------------------
// Certificate (RFC 8446 §4.4.2)
//   opaque certificate_request_context<0..2^8-1>;
//   CertificateEntry certificate_list<0..2^24-1>;
//   CertificateEntry: opaque cert_data<1..2^24-1>; Extension extensions<0..2^16-1>;
// ---------------------------------------------------------------------------

/// A parsed TLS 1.3 `Certificate` handshake message. `chain` entries are raw
/// DER certificates (opaque to this codec).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCertificate {
    pub certificate_request_context: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
}

// CertificateEntry extensions are rejected non-empty: RFC 9261 §5.2.1 limits
// them to values from the request/ClientHello and the KubeTEE slice accepts
// none, so the strict parser fails closed on any entry extension bytes.

/// Encode the full `Certificate` handshake message (type + length + body).
/// The per-entry `extensions` fields are encoded empty (RFC 9261 §5.2.1:
/// extensions must come from the request or ClientHello; the spontaneous
/// KubeTEE slice sends none).
pub fn encode_certificate_message(
    certificate_request_context: &[u8],
    chain: &[Vec<u8>],
) -> Result<Vec<u8>, EaError> {
    if certificate_request_context.len() > 255 {
        return Err(EaError::Mint(format!(
            "certificate_request_context too long: {} bytes (max 255)",
            certificate_request_context.len()
        )));
    }
    if chain.is_empty() {
        return Err(EaError::Mint(
            "certificate chain must be non-empty".to_string(),
        ));
    }
    let mut entries = Vec::new();
    for cert in chain {
        if cert.is_empty() {
            return Err(EaError::Mint(
                "empty certificate entry (cert_data<1..2^24-1>)".to_string(),
            ));
        }
        if cert.len() > MAX_U24 {
            return Err(EaError::Mint(format!(
                "certificate too long: {} bytes",
                cert.len()
            )));
        }
        entries.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        entries.extend_from_slice(cert);
        entries.extend_from_slice(&0u16.to_be_bytes()); // no extensions
    }
    if entries.len() > MAX_U24 {
        return Err(EaError::Mint(format!(
            "certificate_list too long: {} bytes",
            entries.len()
        )));
    }
    let mut body = Vec::new();
    body.push(certificate_request_context.len() as u8);
    body.extend_from_slice(certificate_request_context);
    body.extend_from_slice(&(entries.len() as u32).to_be_bytes()[1..]);
    body.extend_from_slice(&entries);
    encode_handshake_message(HS_CERTIFICATE, &body)
}

/// Strict parse of one `Certificate` handshake message.
pub fn parse_certificate_message(handshake_message: &[u8]) -> Result<ParsedCertificate, EaError> {
    let body = split_handshake_message(handshake_message, HS_CERTIFICATE)?;
    need(body, 1, "certificate_request_context length")?;
    let ctx_len = body[0] as usize;
    need(body, 1 + ctx_len, "certificate_request_context")?;
    let certificate_request_context = body[1..1 + ctx_len].to_vec();
    let rest = &body[1 + ctx_len..];

    let (list_len, mut rest) = u24_at(rest, "certificate_list length")?;
    if rest.len() != list_len {
        return Err(EaError::Codec(format!(
            "certificate_list length mismatch: header says {list_len}, got {}",
            rest.len()
        )));
    }
    if list_len == 0 {
        // Fail closed: a zero-entry certificate_list carries no leaf for the
        // CertificateVerify key to bind to (RFC 8446 §4.4.2 allows the empty
        // list on the wire, but an Exported Authenticator must carry its
        // identity).
        return Err(EaError::EmptyChain);
    }
    let mut chain = Vec::new();
    while !rest.is_empty() {
        let (cert_len, tail) = u24_at(rest, "cert_data length")?;
        if cert_len == 0 {
            return Err(EaError::Codec("empty cert_data entry".to_string()));
        }
        need(tail, cert_len + 2, "cert_data + extensions")?;
        chain.push(tail[..cert_len].to_vec());
        let ext_len = u16::from_be_bytes([tail[cert_len], tail[cert_len + 1]]) as usize;
        if ext_len != 0 {
            return Err(EaError::Codec(format!(
                "certificate_entry extensions must be empty (RFC 9261 §5.2.1): got {ext_len} bytes"
            )));
        }
        let exts = &tail[cert_len + 2..];
        need(exts, ext_len, "certificate extensions")?;
        rest = &exts[ext_len..];
    }
    Ok(ParsedCertificate {
        certificate_request_context,
        chain,
    })
}

// ---------------------------------------------------------------------------
// CertificateVerify (RFC 8446 §4.4.3 / RFC 9261 §5.2.2)
//   SignatureScheme algorithm; opaque signature<0..2^16-1>;
// ---------------------------------------------------------------------------

/// Encode the full `CertificateVerify` handshake message.
pub fn encode_certificate_verify(
    signature_scheme: u16,
    signature: &[u8],
) -> Result<Vec<u8>, EaError> {
    if signature.is_empty() || signature.len() > 0xFFFF {
        return Err(EaError::Mint(format!(
            "CertificateVerify signature length {} out of range (1..65535)",
            signature.len()
        )));
    }
    let mut body = Vec::with_capacity(4 + signature.len());
    body.extend_from_slice(&signature_scheme.to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(signature);
    encode_handshake_message(HS_CERTIFICATE_VERIFY, &body)
}

/// Strict parse of one `CertificateVerify` handshake message. Returns
/// `(signature_scheme, signature)`.
pub fn parse_certificate_verify(handshake_message: &[u8]) -> Result<(u16, Vec<u8>), EaError> {
    let body = split_handshake_message(handshake_message, HS_CERTIFICATE_VERIFY)?;
    need(body, 4, "CertificateVerify header")?;
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if sig_len == 0 {
        return Err(EaError::Codec(
            "empty CertificateVerify signature".to_string(),
        ));
    }
    if body.len() != 4 + sig_len {
        return Err(EaError::Codec(format!(
            "CertificateVerify signature length mismatch: header says {sig_len}, got {}",
            body.len() - 4
        )));
    }
    Ok((scheme, body[4..].to_vec()))
}

// ---------------------------------------------------------------------------
// Finished (RFC 8446 §4.4.4 / RFC 9261 §5.2.3)
//   opaque verify_data[Hash.length];  (32 or 48 for the TLS 1.3 hashes)
// ---------------------------------------------------------------------------

/// Encode the full `Finished` handshake message. `verify_data` must be
/// exactly an authenticator hash length.
pub fn encode_finished(verify_data: &[u8]) -> Result<Vec<u8>, EaError> {
    if !matches!(verify_data.len(), 32 | 48) {
        return Err(EaError::Mint(format!(
            "Finished verify_data length {} (must be 32 or 48)",
            verify_data.len()
        )));
    }
    encode_handshake_message(HS_FINISHED, verify_data)
}

/// Strict parse of one `Finished` handshake message; returns `verify_data`.
pub fn parse_finished(handshake_message: &[u8]) -> Result<Vec<u8>, EaError> {
    let body = split_handshake_message(handshake_message, HS_FINISHED)?;
    if !matches!(body.len(), 32 | 48) {
        return Err(EaError::Codec(format!(
            "Finished verify_data length {} (must be 32 or 48)",
            body.len()
        )));
    }
    Ok(body.to_vec())
}
