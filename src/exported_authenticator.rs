//! RFC 9261 Exported Authenticator verification, wired to the
//! `kubetee.attestation.v2` request binding.
//!
//! **Additive module boundary** — nothing in the default verification
//! pipeline changes; callers opt in through this module. The buyer-facing
//! gateway TLS terminates inside the SNP guest at Granian/rustls and is NOT
//! touched by this slice.
//!
//! The connection-binding story: the TLS exporter secrets prove the
//! authenticator was minted on THIS connection (a relay to another connection
//! fails closed — see `kubetee-ea`), while the v2 binding proves the
//! authenticator's leaf key is the per-boot key the hardware quote bound:
//!
//!   1. [`kubetee_ea::authenticator::verify_server_authenticator`] —
//!      Certificate/CertificateVerify/Finished under the RFC 9261 §5.1 keys
//!      exported from the connection, with per-connection
//!      `certificate_request_context` replay rejection.
//!   2. [`verify_ea_v2_binding`] — the verified leaf certificate's SPKI must
//!      be exactly the `pkix_pubkey_b64url` committed by the served
//!      `report_data_statement`, the statement's `keyset_digest` must equal
//!      the caller's independently pinned `expected_keyset_digest` exactly,
//!      the context must name that same digest, the statement must re-derive
//!      byte-exact (JCS), and
//!      `SHA-384(tag ‖ framed(pkix) ‖ framed(nonce) ‖
//!      framed(context)) ‖ 16 zeros` must reproduce the quote `report_data`.
//!
//! Every step fails closed; there is no fallback and no downgrade path.

use serde_json::Value;
use x509_cert::der::{Decode, Encode};

use crate::binding::{self, BindingError, PURPOSE_V2};

pub use kubetee_ea::EaError;
pub use kubetee_ea::authenticator::{
    AuthenticatorSigner, AuthenticatorVerifier, ConnectionAuthenticatorState,
    ECDSA_SECP256R1_SHA256, ED25519, VerifiedAuthenticator, certificate_verify_input, finished_mac,
    mint_server_authenticator, verify_server_authenticator,
};
pub use kubetee_ea::keys::{
    AuthenticatorKeys, EXPORTER_CONTEXT, KeyingMaterialExporter, SERVER_FINISHED_KEY_LABEL,
    SERVER_HANDSHAKE_CONTEXT_LABEL, derive_server_authenticator_keys,
};
pub use kubetee_ea::messages::{
    ParsedCertificate, encode_certificate_message, encode_certificate_verify, encode_finished,
    parse_certificate_message, parse_certificate_verify, parse_finished,
};

/// Combined fail-closed error for [`verify_server_authenticator_v2`].
#[derive(Debug, thiserror::Error)]
pub enum EaV2Error {
    #[error(transparent)]
    Authenticator(#[from] EaError),
    #[error(transparent)]
    Binding(#[from] BindingError),
}

fn spki_der(leaf_cert_der: &[u8]) -> Result<Vec<u8>, BindingError> {
    let leaf = x509_cert::Certificate::from_der(leaf_cert_der)
        .map_err(|e| BindingError::TlsPossession(format!("EA leaf certificate: {e}")))?;
    leaf.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| BindingError::TlsPossession(format!("EA leaf SPKI DER: {e}")))
}

fn nonce_bytes(nonce_hex: &str) -> Result<[u8; 32], BindingError> {
    let normalized = binding::normalize_nonce(nonce_hex)?;
    let mut out = [0u8; 32];
    for (i, chunk) in normalized.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| BindingError::Mismatch("nonce hex utf8".to_string()))?;
        out[i] = u8::from_str_radix(s, 16)
            .map_err(|e| BindingError::Mismatch(format!("nonce hex: {e}")))?;
    }
    Ok(out)
}

/// Verify a verified Exported Authenticator's leaf certificate against a
/// served `kubetee.attestation.v2` report-data statement, the quote
/// `report_data`, and the caller's INDEPENDENTLY pinned `expected_keyset_digest`,
/// fail-closed:
///
///   1. The statement's `purpose` is exactly `kubetee.attestation.v2`.
///   2. The statement's `nonce` normalizes to `nonce_hex`.
///   3. The statement re-derives byte-exact from its own fields (JCS,
///      anti-downgrade — same rule as `binding::verify_binding`).
///   4. The caller's pin must itself be canonical `sha256:<64 lowercase hex>`,
///      with the statement's `keyset_digest` equal to it EXACTLY (a canonically
///      re-serialized statement with a substituted well-formed digest passes
///      steps 1–3 and 6–7 on its own — only an independently pinned digest closes that).
///   5. The statement's `context` is exactly
///      `llm.kubetee.ai/tls-possession/<expected_keyset_digest>`, derived from
///      the independently pinned digest rather than trusted statement data.
///   6. The statement's `pkix_pubkey_b64url` decodes to EXACTLY the EA leaf
///      certificate's SPKI DER (the authenticator carries the quote-bound
///      per-boot key, not an operator key).
///   7. `report_data` equals
///      `SHA-384(tag ‖ framed(pkix) ‖ framed(nonce) ‖ framed(context)) ‖
///      16 zero bytes` (the existing v2 binding derivation).
pub fn verify_ea_v2_binding(
    leaf_cert_der: &[u8],
    nonce_hex: &str,
    report_data: &[u8; 64],
    report_data_statement: &str,
    expected_keyset_digest: &str,
) -> Result<(), BindingError> {
    if report_data_statement.is_empty() {
        return Err(BindingError::Mismatch(
            "report_data_statement is empty".to_string(),
        ));
    }

    // The independent pin is itself a protocol-form identifier. Validate it
    // before deriving a context from it; never case-fold it into an alternative.
    if !binding::is_canonical_sha256_digest(expected_keyset_digest) {
        return Err(BindingError::Mismatch(
            "expected keyset_digest must be canonical sha256:<64 lowercase hex>".to_string(),
        ));
    }

    let spki = spki_der(leaf_cert_der)?;

    let v: Value = serde_json::from_str(report_data_statement)
        .map_err(|e| BindingError::Mismatch(format!("v2 statement is not JSON: {e}")))?;
    let purpose = v
        .get("purpose")
        .and_then(Value::as_str)
        .ok_or_else(|| BindingError::Mismatch("v2 statement missing purpose".to_string()))?;
    if purpose != PURPOSE_V2 {
        return Err(BindingError::BadVersion(format!(
            "EA binding only accepts {PURPOSE_V2}; statement says {purpose:?}"
        )));
    }
    let pkix_b64 = v
        .get("pkix_pubkey_b64url")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            BindingError::Mismatch("v2 statement missing pkix_pubkey_b64url".to_string())
        })?;
    let context = v
        .get("context")
        .and_then(Value::as_str)
        .ok_or_else(|| BindingError::Mismatch("v2 statement missing context".to_string()))?;
    let stmt_nonce = v
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| BindingError::Mismatch("v2 statement missing nonce".to_string()))?;
    let keyset_digest = v
        .get("keyset_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| BindingError::Mismatch("v2 statement missing keyset_digest".to_string()))?;

    if binding::normalize_nonce(stmt_nonce)? != binding::normalize_nonce(nonce_hex)? {
        return Err(BindingError::Mismatch(
            "v2 statement nonce != challenge nonce".to_string(),
        ));
    }

    // The keyset digest must equal the INDEPENDENTLY pinned expected digest
    // exactly. The JCS recomputation below only proves the served statement
    // is self-consistent; a substituted well-formed digest re-serializes
    // canonically and would otherwise pass.
    if keyset_digest != expected_keyset_digest {
        return Err(BindingError::Mismatch(format!(
            "v2 statement keyset_digest != expected keyset digest: statement {keyset_digest}, expected {expected_keyset_digest}"
        )));
    }

    // The context is bound to the caller's independently pinned keyset digest,
    // exactly as in binding::verify_binding_v2_inner. Deriving otherwise-valid
    // statement/report_data bytes for an arbitrary context must not authorize it.
    let expected_context = format!("llm.kubetee.ai/tls-possession/{expected_keyset_digest}");
    if context != expected_context {
        return Err(BindingError::Mismatch(format!(
            "v2 context must be {expected_context:?}, got {context:?}"
        )));
    }

    // Anti-downgrade: the served statement must be the exact JCS form of its
    // own fields (recomputed, not trusted).
    let computed = binding::report_data_statement_v2(keyset_digest, nonce_hex, pkix_b64, context)?;
    if computed != report_data_statement {
        return Err(BindingError::Mismatch(format!(
            "v2 report_data_statement mismatch:\n  computed {computed}\n  served   {report_data_statement}"
        )));
    }

    // The EA leaf must carry the quote-bound per-boot key.
    let pkix = binding::decode_pkix_pubkey(pkix_b64)?;
    if pkix != spki {
        return Err(BindingError::Mismatch(
            "EA leaf SPKI is not the v2-bound pkix_pubkey".to_string(),
        ));
    }

    // And the v2 report-data derivation must reproduce the quote field.
    let expected = binding::report_data_v2(&spki, &nonce_bytes(nonce_hex)?, context)?;
    if &expected != report_data {
        return Err(BindingError::Mismatch(
            "report_data != SHA-384(tag||framed(pkix)||framed(nonce)||framed(context))||16-zeros"
                .to_string(),
        ));
    }
    Ok(())
}

/// The wired entry point: verify a spontaneous server Exported Authenticator
/// on `keys`' connection (RFC 9261 "Spontaneous Server Authentication" — no
/// authenticator request) AND tie its leaf certificate to the served
/// `kubetee.attestation.v2` report-data statement and the caller's pinned
/// keyset digest. Both layers must pass; either failing is an error (fail
/// closed).
#[allow(clippy::too_many_arguments)] // verifier API: every input is a distinct pinned fact
pub fn verify_server_authenticator_v2(
    keys: &AuthenticatorKeys,
    authenticator: &[u8],
    verifier: &impl AuthenticatorVerifier,
    state: &mut ConnectionAuthenticatorState,
    nonce_hex: &str,
    report_data: &[u8; 64],
    report_data_statement: &str,
    expected_keyset_digest: &str,
) -> Result<VerifiedAuthenticator, EaV2Error> {
    let verified = verify_server_authenticator(keys, None, authenticator, verifier, state)?;
    let leaf = verified.chain.first().ok_or_else(|| {
        EaV2Error::Binding(BindingError::Mismatch(
            "authenticator carried an empty certificate chain".to_string(),
        ))
    })?;
    verify_ea_v2_binding(
        leaf,
        nonce_hex,
        report_data,
        report_data_statement,
        expected_keyset_digest,
    )?;
    Ok(verified)
}
