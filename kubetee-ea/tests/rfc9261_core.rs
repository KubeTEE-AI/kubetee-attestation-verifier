//! RFC 9261 (Exported Authenticators in TLS) core tests for `kubetee-ea`.
//!
//! TDD contract for the KubeTEE connection-binding slice:
//!   * golden codec vectors (hand-derived from RFC 8446 §4.4 / RFC 9261 §5.2
//!     wire layouts, cross-checked against an independent Python reference),
//!   * exporter key derivation under the exact RFC 9261 §5.1 server labels
//!     with EMPTY exporter context and length = authenticator hash,
//!   * fail-closed rejection classes: tamper, cross-connection relay,
//!     `certificate_request_context` replay, empty/missing exporter,
//!     request-presence polarity, and malformed encodings.
//!
//! Everything here is SYNTHETIC: deterministic test keys and marker values.
//! No production evidence or production identities are used.

use hmac::{Hmac, KeyInit, Mac};
use kubetee_ea::EaError;
use kubetee_ea::authenticator::{
    AuthenticatorSigner, ConnectionAuthenticatorState, ECDSA_SECP256R1_SHA256, ED25519,
    certificate_verify_input, finished_mac, mint_server_authenticator, verify_server_authenticator,
};
use kubetee_ea::keys::{
    AuthenticatorKeys, EXPORTER_CONTEXT, KeyingMaterialExporter, SERVER_FINISHED_KEY_LABEL,
    SERVER_HANDSHAKE_CONTEXT_LABEL, derive_server_authenticator_keys,
};
use kubetee_ea::messages::{
    encode_certificate_message, encode_certificate_verify, encode_finished,
    parse_certificate_message, parse_certificate_verify, parse_finished,
};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Deterministic mock exporter. The expansion below mirrors the independent
// Python reference used to derive the golden keying-material vectors:
//   out = concat(HMAC-SHA256("EXPORTER-TEST-KEY",
//                            label || 0x00 || context || u32be(counter)))[:n]
// Every (label, context, length) call is recorded so the tests can assert the
// exact RFC 9261 §5.1 call pattern (labels, EMPTY context, hash-length).
// ---------------------------------------------------------------------------
struct MockExporter {
    key: &'static [u8],
    calls: Vec<(Vec<u8>, Vec<u8>, usize)>,
}

fn mock_exporter() -> MockExporter {
    MockExporter {
        key: b"EXPORTER-TEST-KEY",
        calls: Vec::new(),
    }
}

/// A different connection => different connection secrets => different
/// exporter output. Modeled by keying the mock with a different marker.
fn mock_exporter_other_connection() -> MockExporter {
    MockExporter {
        key: b"EXPORTER-TEST-KEY-CONNECTION-B",
        calls: Vec::new(),
    }
}

impl KeyingMaterialExporter for MockExporter {
    fn export_keying_material(
        &mut self,
        output: &mut [u8],
        context: &[u8],
        label: &[u8],
    ) -> Result<(), EaError> {
        self.calls
            .push((label.to_vec(), context.to_vec(), output.len()));
        let mut out = Vec::new();
        let mut counter: u32 = 0;
        while out.len() < output.len() {
            let mut mac = HmacSha256::new_from_slice(self.key).unwrap();
            mac.update(label);
            mac.update(&[0u8]);
            mac.update(context);
            mac.update(&counter.to_be_bytes());
            out.extend_from_slice(&mac.finalize().into_bytes());
            counter += 1;
        }
        output.copy_from_slice(&out[..output.len()]);
        Ok(())
    }
}

/// An exporter that is present but FAILS (e.g. export_keying_material before
/// handshake completion) — the "missing exporter" class.
struct FailingExporter;

impl KeyingMaterialExporter for FailingExporter {
    fn export_keying_material(
        &mut self,
        _output: &mut [u8],
        _context: &[u8],
        _label: &[u8],
    ) -> Result<(), EaError> {
        Err(EaError::ExporterUnavailable(
            "synthetic: exporter unavailable".to_string(),
        ))
    }
}

/// An exporter that "succeeds" but yields nothing but zeros — must be
/// rejected fail-closed, never used as keying material.
struct ZeroExporter;

impl KeyingMaterialExporter for ZeroExporter {
    fn export_keying_material(
        &mut self,
        output: &mut [u8],
        _context: &[u8],
        _label: &[u8],
    ) -> Result<(), EaError> {
        output.fill(0);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Deterministic synthetic identity keys (RFC 6979 deterministic ECDSA, so the
// full-authenticator regression vector is reproducible).
// ---------------------------------------------------------------------------
fn test_signing_key(seed: u8) -> p256::ecdsa::SigningKey {
    let mut scalar = [seed | 1; 32];
    scalar[0] = 0x01;
    let field: p256::FieldBytes = scalar.into();
    p256::ecdsa::SigningKey::from_bytes(&field).unwrap()
}

fn test_verifying_key(seed: u8) -> p256::ecdsa::VerifyingKey {
    p256::ecdsa::VerifyingKey::from(&test_signing_key(seed))
}

/// A signer that mislabels its signature scheme (claims ED25519) — must be
/// rejected by a verifier that pins ECDSA_SECP256R1_SHA256.
struct LyingSigner {
    inner: p256::ecdsa::SigningKey,
}

impl AuthenticatorSigner for LyingSigner {
    fn signature_scheme(&self) -> u16 {
        ED25519
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EaError> {
        <p256::ecdsa::SigningKey as AuthenticatorSigner>::sign(&self.inner, message)
    }
}

// ---------------------------------------------------------------------------
// Fixed synthetic inputs shared across tests.
// ---------------------------------------------------------------------------
const GOLDEN_CERT_MSG: &str = "0b00001d05a1a2a3a4a50000140000040badc0de0000000006cafebabe11220000";
const GOLDEN_CV_MSG: &str = "0f00000d04030009010203040506070809";
const GOLDEN_FINISHED_MSG: &str =
    "14000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const GOLDEN_CV_INPUT: &str = "202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020204578706f727465642041757468656e74696361746f720043323b4e3d8544ff1145693e8bfccdfbadc656a3b7530f9325e68d000825bd03";
const GOLDEN_FINISHED_MAC: &str =
    "05958a1a7f14594127f599bbfec54dcdc2b34044e6c580c37a334cb2a9662269";
const GOLDEN_DERIVED_HC: &str = "c4635051681637f39fd018b2a6bf76886873d048f4476e4d9296270a7f398b08";
const GOLDEN_DERIVED_FMK: &str = "da311c7cab2002dd7bb452fe840b52389b866bb6be7308a51997224e86f15e37";
const GOLDEN_DERIVED_HC48: &str = "c4635051681637f39fd018b2a6bf76886873d048f4476e4d9296270a7f398b086f4804f2227bec2c026f72df9529dfc6";
const GOLDEN_DERIVED_FMK48: &str = "da311c7cab2002dd7bb452fe840b52389b866bb6be7308a51997224e86f15e378b5412b3e138d63d6ed5a070d862eeab";
const GOLDEN_AUTHENTICATOR_HEX: &str = "0b00005a1f6b7562657465652d65612d73796e7468657469632d636f6e746578742d303100003700001a73796e7468657469632d6c6561662d636572742d6d61726b6572000000001373796e7468657469632d63612d6d61726b657200000f00004b04030047304502206be195cf5c174664deae32bde57d283b2f5caabf7e8aeb262a7c3ca9b1d18296022100e934ccd0a7a4cffd04b4979f51fb937944eb98826ad501bd05e6ba79877df0481400002052c405b9307359914519ecc42ff41d398dc1aa16fc8461bcd0be768bebae91e3";

/// Fixed inputs matching the Python reference that produced the goldens.
fn golden_inputs() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>, Vec<u8>) {
    let ctx = hex("a1a2a3a4a5");
    let chain = vec![hex("0badc0de"), hex("cafebabe1122")];
    let handshake_context = vec![0x42u8; 32];
    let finished_mac_key = vec![0x24u8; 32];
    (ctx, chain, handshake_context, finished_mac_key)
}

// ===========================================================================
// 1. Golden codec vectors
// ===========================================================================

#[test]
fn golden_certificate_message_vector() {
    let (ctx, chain, _, _) = golden_inputs();
    let msg = encode_certificate_message(&ctx, &chain).unwrap();
    assert_eq!(to_hex(&msg), GOLDEN_CERT_MSG);

    let parsed = parse_certificate_message(&msg).unwrap();
    assert_eq!(parsed.certificate_request_context, ctx);
    assert_eq!(parsed.chain, chain);
}

#[test]
fn golden_certificate_verify_message_vector() {
    let sig = hex("010203040506070809");
    let msg = encode_certificate_verify(ECDSA_SECP256R1_SHA256, &sig).unwrap();
    assert_eq!(to_hex(&msg), GOLDEN_CV_MSG);

    let (scheme, parsed_sig) = parse_certificate_verify(&msg).unwrap();
    assert_eq!(scheme, ECDSA_SECP256R1_SHA256);
    assert_eq!(parsed_sig, sig);
}

#[test]
fn golden_finished_message_vector() {
    let verify_data = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let msg = encode_finished(&verify_data).unwrap();
    assert_eq!(to_hex(&msg), GOLDEN_FINISHED_MSG);

    let parsed = parse_finished(&msg).unwrap();
    assert_eq!(parsed, verify_data);
}

#[test]
fn golden_certificate_verify_input_vector() {
    // 64 spaces || "Exported Authenticator" || 0x00 separator ||
    // Hash(handshake_context || request(empty) || Certificate)
    let (_, _, handshake_context, _) = golden_inputs();
    let cert_msg = hex(GOLDEN_CERT_MSG);
    let input = certificate_verify_input(&handshake_context, None, &cert_msg, 32).unwrap();
    assert_eq!(to_hex(&input), GOLDEN_CV_INPUT);
}

#[test]
fn golden_finished_mac_vector() {
    // HMAC(Finished MAC Key, Hash(ctx || request(empty) || Certificate || CertificateVerify))
    let (_, _, handshake_context, finished_mac_key) = golden_inputs();
    let cert_msg = hex(GOLDEN_CERT_MSG);
    let cv_msg = hex(GOLDEN_CV_MSG);
    let mac = finished_mac(
        &finished_mac_key,
        &handshake_context,
        None,
        &cert_msg,
        &cv_msg,
        32,
    )
    .unwrap();
    assert_eq!(to_hex(&mac), GOLDEN_FINISHED_MAC);
}

// ===========================================================================
// 2. Exporter derivation (RFC 9261 §5.1)
// ===========================================================================

#[test]
fn golden_exporter_derivation_vectors() {
    let mut exporter = mock_exporter();
    let keys = derive_server_authenticator_keys(&mut exporter, 32).unwrap();
    assert_eq!(to_hex(&keys.handshake_context), GOLDEN_DERIVED_HC);
    assert_eq!(to_hex(&keys.finished_mac_key), GOLDEN_DERIVED_FMK);
    assert_eq!(keys.hash_len, 32);

    // The exact RFC 9261 call pattern: server labels, EMPTY exporter
    // context, length = authenticator hash.
    assert_eq!(
        exporter.calls,
        vec![
            (
                SERVER_HANDSHAKE_CONTEXT_LABEL.to_vec(),
                EXPORTER_CONTEXT.to_vec(),
                32
            ),
            (
                SERVER_FINISHED_KEY_LABEL.to_vec(),
                EXPORTER_CONTEXT.to_vec(),
                32
            ),
        ]
    );
    assert_eq!(
        SERVER_HANDSHAKE_CONTEXT_LABEL,
        b"EXPORTER-server authenticator handshake context"
    );
    assert_eq!(
        SERVER_FINISHED_KEY_LABEL,
        b"EXPORTER-server authenticator finished key"
    );
    assert!(EXPORTER_CONTEXT.is_empty());
}

#[test]
fn golden_exporter_derivation_vectors_sha384() {
    let mut exporter = mock_exporter();
    let keys = derive_server_authenticator_keys(&mut exporter, 48).unwrap();
    assert_eq!(to_hex(&keys.handshake_context), GOLDEN_DERIVED_HC48);
    assert_eq!(to_hex(&keys.finished_mac_key), GOLDEN_DERIVED_FMK48);
    assert_eq!(keys.hash_len, 48);
}

// ===========================================================================
// 3. Fail-closed: empty / missing exporter
// ===========================================================================

#[test]
fn missing_exporter_rejected_fail_closed() {
    let mut exporter = FailingExporter;
    let err = derive_server_authenticator_keys(&mut exporter, 32).unwrap_err();
    assert!(
        matches!(err, EaError::ExporterUnavailable(_)),
        "got {err:?}"
    );
}

#[test]
fn zero_exporter_rejected_fail_closed() {
    let mut exporter = ZeroExporter;
    let err = derive_server_authenticator_keys(&mut exporter, 32).unwrap_err();
    assert!(matches!(err, EaError::ExporterEmpty), "got {err:?}");
}

#[test]
fn bad_hash_len_rejected_fail_closed() {
    for hash_len in [0usize, 16, 31, 49, 64, 128] {
        let mut exporter = mock_exporter();
        let err = derive_server_authenticator_keys(&mut exporter, hash_len).unwrap_err();
        assert!(
            matches!(err, EaError::UnsupportedHashLen(_)),
            "hash_len {hash_len}: got {err:?}"
        );
    }
}

// ===========================================================================
// 4. Fail-closed: codec malformations
// ===========================================================================

#[test]
fn codec_rejects_truncated_and_trailing_bytes() {
    let (ctx, chain, _, _) = golden_inputs();
    let msg = encode_certificate_message(&ctx, &chain).unwrap();

    // Truncation at every byte boundary must fail closed.
    for cut in 0..msg.len() {
        assert!(
            parse_certificate_message(&msg[..cut]).is_err(),
            "truncation at {cut} parsed"
        );
    }
    // Trailing garbage after a valid message must fail closed.
    let mut plus_junk = msg.clone();
    plus_junk.push(0x00);
    assert!(parse_certificate_message(&plus_junk).is_err());

    let cv = encode_certificate_verify(ECDSA_SECP256R1_SHA256, &hex("010203040506070809")).unwrap();
    let mut cv_junk = cv.clone();
    cv_junk.push(0xff);
    assert!(parse_certificate_verify(&cv_junk).is_err());

    let fin = encode_finished(&hex(GOLDEN_FINISHED_MSG)[4..]).unwrap();
    let mut fin_junk = fin.clone();
    fin_junk.push(0xff);
    assert!(parse_finished(&fin_junk).is_err());
}

#[test]
fn codec_rejects_wrong_types_and_bad_lengths() {
    // Wrong handshake type for each parser.
    let cert = hex(GOLDEN_CERT_MSG);
    let cv = hex(GOLDEN_CV_MSG);
    let fin = hex(GOLDEN_FINISHED_MSG);
    assert!(parse_certificate_verify(&cert).is_err());
    assert!(parse_finished(&cv).is_err());
    assert!(parse_certificate_message(&fin).is_err());

    // Empty certificate entry (cert_data<1..2^24-1> must be non-empty).
    let (ctx, _, _, _) = golden_inputs();
    assert!(encode_certificate_message(&ctx, &[Vec::new()]).is_err());

    // certificate_list length off-by-one (u24 at bytes 10..13).
    let mut bad = cert.clone();
    let idx = 12; // last byte of the certificate_list u24 length
    bad[idx] = bad[idx].wrapping_add(1);
    assert!(parse_certificate_message(&bad).is_err());

    // Signature length off-by-one.
    let mut bad_cv = cv.clone();
    let sig_len_idx = 4 + 2; // type(1)+len(3)+scheme(2)
    bad_cv[sig_len_idx + 1] = bad_cv[sig_len_idx + 1].wrapping_add(1);
    assert!(parse_certificate_verify(&bad_cv).is_err());

    // Finished verify_data must be exactly an authenticator hash length.
    assert!(encode_finished(&[]).is_err());
    assert!(encode_finished(&[0u8; 31]).is_err());
    assert!(encode_finished(&[0u8; 33]).is_err());

    // Context longer than 255 octets cannot be encoded.
    assert!(encode_certificate_message(&[0u8; 256], &[hex("0badc0de")]).is_err());
}

// ===========================================================================
// 5. Mint / verify round-trip and tamper rejection
// ===========================================================================

fn roundtrip_keys() -> AuthenticatorKeys {
    derive_server_authenticator_keys(&mut mock_exporter(), 32).unwrap()
}

#[test]
fn spontaneous_server_authenticator_roundtrip_and_tamper_rejected() {
    let keys = roundtrip_keys();
    // Real synthetic leaf: the verifier now parses the leaf SPKI and binds it
    // to the CertificateVerify key (opaque marker "certs" no longer verify —
    // that acceptance was review finding (1)).
    let (leaf_cert, signer) = synthetic_identity_cert(0x31);
    let verifier = test_verifying_key(0x31);
    let context = b"kubetee-ea-synthetic-context-01";
    let chain = vec![leaf_cert];

    let authenticator = mint_server_authenticator(&keys, None, context, &chain, &signer).unwrap();

    let mut state = ConnectionAuthenticatorState::new();
    let verified =
        verify_server_authenticator(&keys, None, &authenticator, &verifier, &mut state).unwrap();
    assert_eq!(verified.certificate_request_context, context);
    assert_eq!(verified.chain, chain);
    assert_eq!(verified.signature_scheme, ECDSA_SECP256R1_SHA256);

    // Tampering with ANY covered component must fail closed.
    let mut flipped_cert = authenticator.clone();
    flipped_cert[10] ^= 0x01;
    assert!(
        verify_server_authenticator(
            &keys,
            None,
            &flipped_cert,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_err()
    );

    let cv_start = {
        // Locate the CertificateVerify message: it follows the first framed
        // handshake message (Certificate), whose u24 length is at bytes 1..4.
        let cert_len =
            u32::from_be_bytes([0, authenticator[1], authenticator[2], authenticator[3]]) as usize;
        4 + cert_len
    };
    let mut flipped_sig = authenticator.clone();
    flipped_sig[cv_start + 10] ^= 0x01;
    assert!(
        verify_server_authenticator(
            &keys,
            None,
            &flipped_sig,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_err()
    );

    let mut flipped_finished = authenticator.clone();
    let last = flipped_finished.len() - 1;
    flipped_finished[last] ^= 0x01;
    assert!(
        verify_server_authenticator(
            &keys,
            None,
            &flipped_finished,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_err()
    );

    // Truncation / extension of the authenticator stream must fail closed.
    for cut in 0..authenticator.len() {
        assert!(
            verify_server_authenticator(
                &keys,
                None,
                &authenticator[..cut],
                &verifier,
                &mut ConnectionAuthenticatorState::new()
            )
            .is_err(),
            "truncation at {cut} verified"
        );
    }
    let mut extended = authenticator.clone();
    extended.push(0x00);
    assert!(
        verify_server_authenticator(
            &keys,
            None,
            &extended,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_err()
    );

    // A signer that mislabels its signature scheme must not be accepted.
    let liar = LyingSigner {
        inner: test_signing_key(0x31),
    };
    let bad = mint_server_authenticator(&keys, None, context, &chain, &liar).unwrap();
    let err = verify_server_authenticator(
        &keys,
        None,
        &bad,
        &verifier,
        &mut ConnectionAuthenticatorState::new(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        EaError::SignatureSchemeMismatch {
            message: ED25519,
            verifier: ECDSA_SECP256R1_SHA256
        }
    ));
}

// ===========================================================================
// 6. Cross-connection relay rejection
// ===========================================================================

#[test]
fn authenticator_minted_on_connection_a_fails_on_connection_b() {
    let keys_a = roundtrip_keys();
    let keys_b =
        derive_server_authenticator_keys(&mut mock_exporter_other_connection(), 32).unwrap();
    assert_ne!(keys_a.handshake_context, keys_b.handshake_context);

    let (leaf_cert, signer) = synthetic_identity_cert(0x32);
    let verifier = test_verifying_key(0x32);
    let authenticator = mint_server_authenticator(
        &keys_a,
        None,
        b"kubetee-ea-relay-marker",
        &[leaf_cert],
        &signer,
    )
    .unwrap();

    // Verifying A's authenticator under B's connection-derived keys must fail
    // closed (CertificateVerify covers B's Handshake Context).
    let err = verify_server_authenticator(
        &keys_b,
        None,
        &authenticator,
        &verifier,
        &mut ConnectionAuthenticatorState::new(),
    )
    .unwrap_err();
    assert!(
        matches!(err, EaError::SignatureInvalid | EaError::FinishedMismatch),
        "got {err:?}"
    );

    // Same authenticator on its OWN connection still verifies (control).
    assert!(
        verify_server_authenticator(
            &keys_a,
            None,
            &authenticator,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_ok()
    );
}

// ===========================================================================
// 7. certificate_request_context replay rejection
// ===========================================================================

#[test]
fn certificate_request_context_replay_rejected_per_connection() {
    let keys = roundtrip_keys();
    let (leaf_cert, signer) = synthetic_identity_cert(0x33);
    let verifier = test_verifying_key(0x33);
    let context = b"kubetee-ea-replay-marker";

    let authenticator = mint_server_authenticator(
        &keys,
        None,
        context,
        std::slice::from_ref(&leaf_cert),
        &signer,
    )
    .unwrap();

    let mut state = ConnectionAuthenticatorState::new();
    assert!(
        verify_server_authenticator(&keys, None, &authenticator, &verifier, &mut state).is_ok()
    );
    // Second use of the same certificate_request_context on the same
    // connection scope must fail closed.
    let err = verify_server_authenticator(&keys, None, &authenticator, &verifier, &mut state)
        .unwrap_err();
    assert!(matches!(err, EaError::ContextReplay), "got {err:?}");

    // A FRESH context on the same connection is accepted (uniqueness, not
    // one-authenticator-per-connection).
    let authenticator2 = mint_server_authenticator(
        &keys,
        None,
        b"kubetee-ea-replay-marker-2",
        &[leaf_cert],
        &signer,
    )
    .unwrap();
    assert!(
        verify_server_authenticator(&keys, None, &authenticator2, &verifier, &mut state).is_ok()
    );
}

#[test]
fn empty_context_rejected_fail_closed() {
    let keys = roundtrip_keys();
    let signer = test_signing_key(0x34);
    let verifier = test_verifying_key(0x34);

    // Minting with an empty certificate_request_context must fail closed.
    let err = mint_server_authenticator(&keys, None, b"", &[b"synthetic-leaf".to_vec()], &signer)
        .unwrap_err();
    assert!(matches!(err, EaError::EmptyContext), "got {err:?}");

    // And so must verifying an authenticator whose Certificate carries one.
    let mut fake_context = Vec::new();
    fake_context.extend_from_slice(&{
        let cert_body = {
            let mut b = vec![0u8]; // context length 0
            b.extend_from_slice(&6u32.to_be_bytes()[1..]); // cert_list len = 6 (one entry)
            b.extend_from_slice(&[0, 0, 1, 0x2a, 0, 0]); // one entry: 1-byte cert, no ext
            b
        };
        let mut m = vec![11u8];
        m.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
        m.extend_from_slice(&cert_body);
        m
    });
    // (hand-built Certificate with empty context; remaining messages are
    // irrelevant because verification must fail before reaching them)
    let err = verify_server_authenticator(
        &keys,
        None,
        &fake_context,
        &verifier,
        &mut ConnectionAuthenticatorState::new(),
    )
    .unwrap_err();
    assert!(matches!(err, EaError::EmptyContext), "got {err:?}");

    // Context longer than 255 octets cannot be minted.
    let err = mint_server_authenticator(
        &keys,
        None,
        &[0x41u8; 256],
        &[b"synthetic-leaf".to_vec()],
        &signer,
    )
    .unwrap_err();
    assert!(matches!(err, EaError::Mint(_)), "got {err:?}");
}

// ===========================================================================
// 8. Authenticator-request presence is covered (spontaneous = no request)
// ===========================================================================

#[test]
fn request_polarity_fail_closed() {
    let keys = roundtrip_keys();
    let (leaf_cert, signer) = synthetic_identity_cert(0x35);
    let verifier = test_verifying_key(0x35);
    let request = b"synthetic-client-certificate-request-marker";

    let spontaneous = mint_server_authenticator(
        &keys,
        None,
        b"ctx-a",
        std::slice::from_ref(&leaf_cert),
        &signer,
    )
    .unwrap();
    let solicited = mint_server_authenticator(
        &keys,
        Some(request),
        b"ctx-b",
        std::slice::from_ref(&leaf_cert),
        &signer,
    )
    .unwrap();

    // Minted spontaneous, verified as if a request was present -> fail.
    assert!(
        verify_server_authenticator(
            &keys,
            Some(request),
            &spontaneous,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_err()
    );
    // Minted with a request, verified as spontaneous -> fail.
    assert!(
        verify_server_authenticator(
            &keys,
            None,
            &solicited,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_err()
    );
    // Matching polarity verifies on both sides (control).
    assert!(
        verify_server_authenticator(
            &keys,
            None,
            &spontaneous,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_ok()
    );
    assert!(
        verify_server_authenticator(
            &keys,
            Some(request),
            &solicited,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_ok()
    );

    // A present-but-EMPTY request is rejected on both sides (it must be
    // OMITTED to mean "spontaneous", never sent empty).
    assert!(matches!(
        mint_server_authenticator(&keys, Some(b""), b"ctx-c", &[leaf_cert], &signer),
        Err(EaError::EmptyRequest)
    ));
    assert!(matches!(
        verify_server_authenticator(
            &keys,
            Some(b""),
            &spontaneous,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        ),
        Err(EaError::EmptyRequest)
    ));
}

// ===========================================================================
// 9. Key material consistency (fail closed on malformed key sets)
// ===========================================================================

#[test]
fn malformed_key_sets_rejected() {
    let signer = test_signing_key(0x36);
    let verifier = test_verifying_key(0x36);
    let good = roundtrip_keys();

    // Handshake context / finished key lengths must match hash_len.
    let mut short_ctx = good.clone();
    short_ctx.handshake_context.truncate(16);
    assert!(
        mint_server_authenticator(
            &short_ctx,
            None,
            b"ctx",
            &[b"synthetic-leaf".to_vec()],
            &signer
        )
        .is_err()
    );

    let mut short_key = good.clone();
    short_key.finished_mac_key.clear();
    assert!(
        mint_server_authenticator(
            &short_key,
            None,
            b"ctx",
            &[b"synthetic-leaf".to_vec()],
            &signer
        )
        .is_err()
    );

    let bad_len = AuthenticatorKeys {
        handshake_context: vec![1u8; 32],
        finished_mac_key: vec![2u8; 32],
        hash_len: 16,
    };
    assert!(
        mint_server_authenticator(
            &bad_len,
            None,
            b"ctx",
            &[b"synthetic-leaf".to_vec()],
            &signer
        )
        .is_err()
    );
    let authenticator =
        mint_server_authenticator(&good, None, b"ctx", &[b"synthetic-leaf".to_vec()], &signer)
            .unwrap();
    assert!(
        verify_server_authenticator(
            &bad_len,
            None,
            &authenticator,
            &verifier,
            &mut ConnectionAuthenticatorState::new()
        )
        .is_err()
    );

    // Empty certificate chains cannot be minted.
    assert!(mint_server_authenticator(&good, None, b"ctx", &[], &signer).is_err());
}

/// Regression vector: the FULL spontaneous server authenticator over fixed
/// synthetic inputs (mock-exporter keys, deterministic RFC 6979 ECDSA P-256
/// key from seed 0x31). Generated once from this implementation and frozen —
/// the structural codec goldens above are independently derived; this one
/// pins the whole construction against silent drift.
#[test]
fn golden_full_authenticator_regression_vector() {
    let keys = roundtrip_keys();
    let signer = test_signing_key(0x31);
    let chain = vec![
        b"synthetic-leaf-cert-marker".to_vec(),
        b"synthetic-ca-marker".to_vec(),
    ];
    let authenticator = mint_server_authenticator(
        &keys,
        None,
        b"kubetee-ea-synthetic-context-01",
        &chain,
        &signer,
    )
    .unwrap();
    assert_eq!(to_hex(&authenticator), GOLDEN_AUTHENTICATOR_HEX);
}

// ===========================================================================
// 10. Review regressions: leaf-SPKI binding, empty chains, entry extensions
// ===========================================================================

/// A synthetic self-signed X.509 identity whose SPKI is the deterministic
/// per-seed P-256 test key (rcgen; synthetic only — no production identities).
fn synthetic_identity_cert(seed: u8) -> (Vec<u8>, p256::ecdsa::SigningKey) {
    use p256::pkcs8::EncodePrivateKey as _;
    let signing = test_signing_key(seed);
    let pkcs8 = signing.to_pkcs8_der().unwrap();
    let key_pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec()),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .expect("synthetic identity key parses");
    let params = rcgen::CertificateParams::new(vec!["kubetee-ea-synthetic.invalid".to_string()])
        .expect("synthetic identity params");
    let cert = params
        .self_signed(&key_pair)
        .expect("synthetic identity cert");
    (cert.der().to_vec(), signing)
}

/// Review finding (1): the CertificateVerify verifier key must be BOUND to the
/// leaf certificate's SPKI. An authenticator that carries certificate A but is
/// signed by a different key B must NOT verify even when the caller pins B.
#[test]
fn verifier_key_must_match_leaf_certificate_spki() {
    let keys = roundtrip_keys();

    // Cert A carries key A's SPKI; the authenticator is SIGNED by key B and
    // the caller pins B. Signature-under-B alone must not be enough.
    let (cert_a, _key_a) = synthetic_identity_cert(0x41);
    let signer_b = test_signing_key(0x42);
    let verifier_b = test_verifying_key(0x42);
    let authenticator = mint_server_authenticator(
        &keys,
        None,
        b"kubetee-ea-spki-binding-ctx-01",
        std::slice::from_ref(&cert_a),
        &signer_b,
    )
    .unwrap();
    let err = verify_server_authenticator(
        &keys,
        None,
        &authenticator,
        &verifier_b,
        &mut ConnectionAuthenticatorState::new(),
    )
    .expect_err("cert A signed by key B must not verify under pinned key B");
    assert!(matches!(err, EaError::LeafSpkiMismatch), "got {err:?}");

    // Same attack with the impostor key prepended as a second entry: the LEAF
    // (first entry) still carries A -> fail closed.
    let (cert_b, signer_b_real) = synthetic_identity_cert(0x42);
    let authenticator = mint_server_authenticator(
        &keys,
        None,
        b"kubetee-ea-spki-binding-ctx-02",
        &[cert_a, cert_b.clone()],
        &signer_b_real,
    )
    .unwrap();
    let err = verify_server_authenticator(
        &keys,
        None,
        &authenticator,
        &verifier_b,
        &mut ConnectionAuthenticatorState::new(),
    )
    .expect_err("impostor chain (leaf A, signer B) must not verify");
    assert!(matches!(err, EaError::LeafSpkiMismatch), "got {err:?}");

    // Control: a chain whose leaf actually carries the signing key verifies.
    let authenticator = mint_server_authenticator(
        &keys,
        None,
        b"kubetee-ea-spki-binding-ctx-03",
        std::slice::from_ref(&cert_b),
        &signer_b_real,
    )
    .unwrap();
    let verified = verify_server_authenticator(
        &keys,
        None,
        &authenticator,
        &verifier_b,
        &mut ConnectionAuthenticatorState::new(),
    )
    .expect("cert B signed by key B verifies");
    assert_eq!(verified.chain, vec![cert_b]);
}

/// Review finding (3): a zero-entry `certificate_list` must be rejected
/// fail-closed by the base parser AND the base verifier (not only by the v2
/// wrapper).
#[test]
fn empty_certificate_chain_rejected_fail_closed() {
    // Hand-built Certificate message with an empty certificate_list.
    let mut body = vec![3u8, b'c', b't', b'x']; // context "ctx"
    body.extend_from_slice(&[0, 0, 0]); // certificate_list length 0
    let mut cert_msg = vec![11u8];
    cert_msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    cert_msg.extend_from_slice(&body);

    // Parser level: fail closed.
    let err = parse_certificate_message(&cert_msg)
        .expect_err("zero-entry certificate_list must not parse");
    assert!(matches!(err, EaError::EmptyChain), "got {err:?}");

    // Verifier level: a FULL authenticator (valid signature + Finished over
    // the empty-chain Certificate message) must still fail closed.
    let keys = roundtrip_keys();
    let signer = test_signing_key(0x43);
    let verifier = test_verifying_key(0x43);
    let input =
        certificate_verify_input(&keys.handshake_context, None, &cert_msg, keys.hash_len).unwrap();
    let signature = signer.sign(&input).unwrap();
    let cv_msg = encode_certificate_verify(signer.signature_scheme(), &signature).unwrap();
    let verify_data = finished_mac(
        &keys.finished_mac_key,
        &keys.handshake_context,
        None,
        &cert_msg,
        &cv_msg,
        keys.hash_len,
    )
    .unwrap();
    let fin_msg = encode_finished(&verify_data).unwrap();
    let mut authenticator = cert_msg;
    authenticator.extend_from_slice(&cv_msg);
    authenticator.extend_from_slice(&fin_msg);

    let err = verify_server_authenticator(
        &keys,
        None,
        &authenticator,
        &verifier,
        &mut ConnectionAuthenticatorState::new(),
    )
    .expect_err("authenticator with empty certificate chain must not verify");
    assert!(matches!(err, EaError::EmptyChain), "got {err:?}");
}

/// Low-risk hardening in the same review area: non-empty per-entry
/// `extensions` in a `Certificate` message are rejected (the KubeTEE slice
/// mints empty extensions only; RFC 9261 §5.2.1 extensions must come from the
/// request/ClientHello and none are accepted here).
#[test]
fn certificate_entry_extensions_rejected_fail_closed() {
    // One entry: 1-byte cert 0x2a, extensions length 2 with two junk bytes.
    let mut body = vec![3u8, b'c', b't', b'x']; // context "ctx"
    body.extend_from_slice(&[0, 0, 8]); // certificate_list length 8
    body.extend_from_slice(&[0, 0, 1]); // cert_data length 1
    body.push(0x2a); // cert_data
    body.extend_from_slice(&[0, 2, 0xff, 0xff]); // extensions length 2 + junk
    let mut cert_msg = vec![11u8];
    cert_msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    cert_msg.extend_from_slice(&body);

    let err = parse_certificate_message(&cert_msg)
        .expect_err("non-empty certificate_entry extensions must not parse");
    assert!(matches!(err, EaError::Codec(_)), "got {err:?}");

    // The mint side writes empty extensions only (round-trip control).
    let (ctx, chain, _, _) = golden_inputs();
    let msg = encode_certificate_message(&ctx, &chain).unwrap();
    assert!(parse_certificate_message(&msg).is_ok());
}
