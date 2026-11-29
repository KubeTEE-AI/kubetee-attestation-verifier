//! RFC 9261 §5.2 authenticator construction and verification.
//!
//! An authenticator is the concatenation of the TLS 1.3 `Certificate`,
//! `CertificateVerify` and `Finished` handshake messages:
//!
//! ```text
//! Authenticator = Certificate || CertificateVerify || Finished
//! ```
//!
//! * CertificateVerify signature input (RFC 9261 §5.2.2):
//!   `64×0x20 || "Exported Authenticator" || 0x00 || Hash(transcript)` where
//!   `transcript = Handshake Context || request || Certificate` and the
//!   request is omitted (zero-length) for a spontaneous server authenticator.
//! * Finished (RFC 9261 §5.2.3):
//!   `HMAC(Finished MAC Key, Hash(Handshake Context || request || Certificate
//!   || CertificateVerify))`.
//!
//! Verification is fail-closed and enforces the §5.2 `certificate_request_context`
//! uniqueness requirement per connection scope via
//! [`ConnectionAuthenticatorState`] (replay rejection).

use std::collections::HashSet;

use hmac::{Hmac, Mac};
use sha2::digest::KeyInit as _;
use sha2::{Digest, Sha256, Sha384};

use crate::error::EaError;
use crate::keys::AuthenticatorKeys;
use crate::messages::{
    encode_certificate_message, encode_certificate_verify, encode_finished,
    parse_certificate_message, parse_certificate_verify, parse_finished,
};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;

/// TLS 1.3 `SignatureScheme` for ECDSA P-256 + SHA-256 (RFC 8446 §4.2.3).
pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
/// TLS 1.3 `SignatureScheme` for Ed25519 (RFC 8446 §4.2.3).
pub const ED25519: u16 = 0x0807;

/// Signs the CertificateVerify input with the authenticator's signature
/// scheme. Implementations MUST return the exact wire encoding for their
/// scheme (DER for ECDSA schemes).
pub trait AuthenticatorSigner {
    fn signature_scheme(&self) -> u16;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EaError>;
}

/// Verifies a CertificateVerify signature under the authenticator's pinned
/// signature scheme.
pub trait AuthenticatorVerifier {
    fn signature_scheme(&self) -> u16;
    fn verify_signature(&self, message: &[u8], signature: &[u8]) -> Result<(), EaError>;
    /// The DER `SubjectPublicKeyInfo` this verifier pins. Verification
    /// requires the authenticator's LEAF certificate to carry exactly this
    /// SPKI: the CertificateVerify signer must be the key the presented leaf
    /// certificate actually binds, not merely a key the caller accepts (an
    /// authenticator carrying certificate A must not verify just because it
    /// was signed under a separately pinned key B).
    fn expected_spki_der(&self) -> Result<Vec<u8>, EaError>;
}

impl AuthenticatorSigner for p256::ecdsa::SigningKey {
    fn signature_scheme(&self) -> u16 {
        ECDSA_SECP256R1_SHA256
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EaError> {
        use p256::ecdsa::signature::Signer;
        let signature: p256::ecdsa::Signature = Signer::sign(self, message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

impl AuthenticatorVerifier for p256::ecdsa::VerifyingKey {
    fn signature_scheme(&self) -> u16 {
        ECDSA_SECP256R1_SHA256
    }
    fn verify_signature(&self, message: &[u8], signature: &[u8]) -> Result<(), EaError> {
        use p256::ecdsa::signature::Verifier;
        let signature =
            p256::ecdsa::Signature::from_der(signature).map_err(|_| EaError::SignatureInvalid)?;
        Verifier::verify(self, message, &signature).map_err(|_| EaError::SignatureInvalid)
    }
    fn expected_spki_der(&self) -> Result<Vec<u8>, EaError> {
        use p256::pkcs8::EncodePublicKey;
        self.to_public_key_der()
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|e| EaError::Certificate(format!("verifier expected SPKI DER encoding: {e}")))
    }
}

/// Extract the leaf certificate's DER `SubjectPublicKeyInfo`. Fail closed on
/// any parse/encoding error — the SPKI binding is only meaningful for a
/// certificate that parses.
fn leaf_spki_der(leaf_cert_der: &[u8]) -> Result<Vec<u8>, EaError> {
    use x509_cert::der::{Decode, Encode};
    let leaf = x509_cert::Certificate::from_der(leaf_cert_der)
        .map_err(|e| EaError::Certificate(format!("leaf certificate parse: {e}")))?;
    leaf.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| EaError::Certificate(format!("leaf SPKI DER: {e}")))
}

/// Per-connection authenticator state: enforces RFC 9261 §5.2
/// `certificate_request_context` uniqueness within the scope of a connection.
/// Create ONE instance per TLS connection and pass it to every verification
/// on that connection; the first sight of a context records it, so a replayed
/// authenticator (or a second authenticator reusing a context) is rejected
/// fail-closed even if the first verification failed.
#[derive(Debug, Default)]
pub struct ConnectionAuthenticatorState {
    seen_contexts: HashSet<Vec<u8>>,
}

impl ConnectionAuthenticatorState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record and check a `certificate_request_context`. Fails closed on an
    /// empty context or any repeat within this connection scope.
    pub fn check_and_record(&mut self, certificate_request_context: &[u8]) -> Result<(), EaError> {
        if certificate_request_context.is_empty() {
            return Err(EaError::EmptyContext);
        }
        if !self
            .seen_contexts
            .insert(certificate_request_context.to_vec())
        {
            return Err(EaError::ContextReplay);
        }
        Ok(())
    }
}

/// A verified authenticator's parsed contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuthenticator {
    pub certificate_request_context: Vec<u8>,
    /// Raw DER certificate chain (leaf first), entries opaque to this crate.
    pub chain: Vec<Vec<u8>>,
    pub signature_scheme: u16,
}

fn check_keys(keys: &AuthenticatorKeys) -> Result<(), EaError> {
    if !matches!(keys.hash_len, 32 | 48) {
        return Err(EaError::UnsupportedHashLen(keys.hash_len));
    }
    if keys.handshake_context.len() != keys.hash_len || keys.finished_mac_key.len() != keys.hash_len
    {
        return Err(EaError::Mint(format!(
            "authenticator key lengths must equal hash_len {}: handshake_context {}, finished_mac_key {}",
            keys.hash_len,
            keys.handshake_context.len(),
            keys.finished_mac_key.len()
        )));
    }
    Ok(())
}

/// Hash (the "authenticator hash") over the concatenated parts. Only the
/// TLS 1.3 hash lengths 32 (SHA-256) and 48 (SHA-384) exist — anything else
/// is rejected fail-closed.
fn hash_concat(hash_len: usize, parts: &[&[u8]]) -> Result<Vec<u8>, EaError> {
    match hash_len {
        32 => {
            let mut h = Sha256::new();
            for p in parts {
                h.update(p);
            }
            Ok(h.finalize().to_vec())
        }
        48 => {
            let mut h = Sha384::new();
            for p in parts {
                h.update(p);
            }
            Ok(h.finalize().to_vec())
        }
        n => Err(EaError::UnsupportedHashLen(n)),
    }
}

fn hmac_over(hash_len: usize, key: &[u8], message: &[u8]) -> Result<Vec<u8>, EaError> {
    match hash_len {
        32 => {
            let mut mac = HmacSha256::new_from_slice(key)
                .map_err(|e| EaError::Mint(format!("HMAC key: {e}")))?;
            mac.update(message);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        48 => {
            let mut mac = HmacSha384::new_from_slice(key)
                .map_err(|e| EaError::Mint(format!("HMAC key: {e}")))?;
            mac.update(message);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        n => Err(EaError::UnsupportedHashLen(n)),
    }
}

/// RFC 9261 §5.2.2 hashed authenticator transcript:
/// `Hash(Handshake Context || authenticator request || Certificate)` — the
/// request is omitted (zero-length) when absent.
///
/// The exact octet string the CertificateVerify signature covers:
/// `64×0x20 || "Exported Authenticator" || 0x00 || Hash(transcript)`
/// (RFC 9261 §5.2.2 — same pattern as TLS 1.3 CertificateVerify).
pub fn certificate_verify_input(
    handshake_context: &[u8],
    request: Option<&[u8]>,
    certificate_message: &[u8],
    hash_len: usize,
) -> Result<Vec<u8>, EaError> {
    let empty: &[u8] = b"";
    let request = request.unwrap_or(empty);
    let transcript = hash_concat(hash_len, &[handshake_context, request, certificate_message])?;
    let mut out = vec![0x20u8; 64];
    out.extend_from_slice(b"Exported Authenticator");
    out.push(0x00); // separator (RFC 9261 §5.2.2)
    out.extend_from_slice(&transcript);
    Ok(out)
}

/// RFC 9261 §5.2.3 Finished MAC:
/// `HMAC(Finished MAC Key, Hash(Handshake Context || request || Certificate
/// || CertificateVerify))`.
pub fn finished_mac(
    finished_mac_key: &[u8],
    handshake_context: &[u8],
    request: Option<&[u8]>,
    certificate_message: &[u8],
    certificate_verify_message: &[u8],
    hash_len: usize,
) -> Result<Vec<u8>, EaError> {
    let empty: &[u8] = b"";
    let request = request.unwrap_or(empty);
    let transcript = hash_concat(
        hash_len,
        &[
            handshake_context,
            request,
            certificate_message,
            certificate_verify_message,
        ],
    )?;
    hmac_over(hash_len, finished_mac_key, &transcript)
}

/// Mint a spontaneous server authenticator (RFC 9261 §3 "Spontaneous Server
/// Authentication"): `request = None`, `certificate_request_context` chosen
/// by the server (MUST be unique within the connection scope and
/// unpredictable to the peer — non-empty is enforced here; uniqueness is
/// enforced by the verifier's [`ConnectionAuthenticatorState`]).
///
/// Returns `Certificate || CertificateVerify || Finished` as concatenated
/// handshake messages.
pub fn mint_server_authenticator(
    keys: &AuthenticatorKeys,
    request: Option<&[u8]>,
    certificate_request_context: &[u8],
    chain: &[Vec<u8>],
    signer: &impl AuthenticatorSigner,
) -> Result<Vec<u8>, EaError> {
    check_keys(keys)?;
    if certificate_request_context.is_empty() {
        return Err(EaError::EmptyContext);
    }
    if let Some(r) = request
        && r.is_empty()
    {
        return Err(EaError::EmptyRequest);
    }

    let certificate_message = encode_certificate_message(certificate_request_context, chain)?;
    let input = certificate_verify_input(
        &keys.handshake_context,
        request,
        &certificate_message,
        keys.hash_len,
    )?;
    let signature = signer.sign(&input)?;
    if signature.is_empty() || signature.len() > 0xFFFF {
        return Err(EaError::Mint(format!(
            "signature length {} out of range (1..65535)",
            signature.len()
        )));
    }
    let certificate_verify_message =
        encode_certificate_verify(signer.signature_scheme(), &signature)?;
    let verify_data = finished_mac(
        &keys.finished_mac_key,
        &keys.handshake_context,
        request,
        &certificate_message,
        &certificate_verify_message,
        keys.hash_len,
    )?;
    let finished_message = encode_finished(&verify_data)?;

    let mut out = certificate_message;
    out.extend_from_slice(&certificate_verify_message);
    out.extend_from_slice(&finished_message);
    Ok(out)
}

/// Split one handshake message off `bytes` (framed message, rest). Framing
/// only — the strict type/body checks happen in the `messages` parsers.
fn next_handshake_message(bytes: &[u8]) -> Result<(&[u8], &[u8]), EaError> {
    if bytes.len() < 4 {
        return Err(EaError::Codec(format!(
            "authenticator truncated: {} bytes left",
            bytes.len()
        )));
    }
    let len = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) as usize;
    if bytes.len() < 4 + len {
        return Err(EaError::Codec(format!(
            "authenticator message truncated: header says {len}, {} available",
            bytes.len() - 4
        )));
    }
    Ok((&bytes[..4 + len], &bytes[4 + len..]))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify a server authenticator (spontaneous or request-bound) against the
/// connection-derived keys, fail-closed:
///
/// 1. The stream must be exactly `Certificate || CertificateVerify ||
///    Finished` (no truncation, no trailing bytes), and the Certificate
///    message must carry a non-empty `certificate_list`.
/// 2. The `certificate_request_context` must be non-empty and unused within
///    this connection scope ([`ConnectionAuthenticatorState`]).
/// 3. The LEAF certificate's SubjectPublicKeyInfo must equal the verifier's
///    [`AuthenticatorVerifier::expected_spki_der`] — the CertificateVerify
///    signer must be the key the presented leaf actually carries, not merely
///    a key the caller accepts.
/// 4. The CertificateVerify signature scheme must equal the verifier's
///    pinned scheme and the signature must verify over the RFC 9261 input.
/// 5. The Finished MAC must match under the connection's Finished MAC Key.
///
/// `request` must be `None` exactly when the authenticator was minted
/// spontaneous — the request presence is covered by the transcript hashes.
pub fn verify_server_authenticator(
    keys: &AuthenticatorKeys,
    request: Option<&[u8]>,
    authenticator: &[u8],
    verifier: &impl AuthenticatorVerifier,
    state: &mut ConnectionAuthenticatorState,
) -> Result<VerifiedAuthenticator, EaError> {
    check_keys(keys)?;
    if let Some(r) = request
        && r.is_empty()
    {
        return Err(EaError::EmptyRequest);
    }

    // 1. Strict framing for the Certificate message first — the per-connection
    //    context rules must fire even on a truncated stream (fail closed
    //    before any cryptographic decision).
    let (certificate_message, rest) = next_handshake_message(authenticator)?;
    let certificate = parse_certificate_message(certificate_message)?;
    state.check_and_record(&certificate.certificate_request_context)?;

    // 2. The verifier key is BOUND to the leaf certificate: parse the leaf's
    //    SPKI and require byte-exact equality with the pinned SPKI (fail
    //    closed on an unparseable leaf and on any mismatch).
    let leaf = certificate.chain.first().ok_or(EaError::EmptyChain)?;
    let expected_spki = verifier.expected_spki_der()?;
    let leaf_spki = leaf_spki_der(leaf)?;
    if !ct_eq(&leaf_spki, &expected_spki) {
        return Err(EaError::LeafSpkiMismatch);
    }

    // 3. CertificateVerify and Finished: strict framing, no trailing bytes.
    let (certificate_verify_message, rest) = next_handshake_message(rest)?;
    let (finished_message, rest) = next_handshake_message(rest)?;
    if !rest.is_empty() {
        return Err(EaError::Codec(format!(
            "trailing bytes after Finished: {}",
            rest.len()
        )));
    }

    // 4. CertificateVerify.
    let (scheme, signature) = parse_certificate_verify(certificate_verify_message)?;
    if scheme != verifier.signature_scheme() {
        return Err(EaError::SignatureSchemeMismatch {
            message: scheme,
            verifier: verifier.signature_scheme(),
        });
    }
    let input = certificate_verify_input(
        &keys.handshake_context,
        request,
        certificate_message,
        keys.hash_len,
    )?;
    verifier.verify_signature(&input, &signature)?;

    // 5. Finished.
    let expected = finished_mac(
        &keys.finished_mac_key,
        &keys.handshake_context,
        request,
        certificate_message,
        certificate_verify_message,
        keys.hash_len,
    )?;
    let verify_data = parse_finished(finished_message)?;
    if !ct_eq(&expected, &verify_data) {
        return Err(EaError::FinishedMismatch);
    }

    Ok(VerifiedAuthenticator {
        certificate_request_context: certificate.certificate_request_context,
        chain: certificate.chain,
        signature_scheme: scheme,
    })
}
