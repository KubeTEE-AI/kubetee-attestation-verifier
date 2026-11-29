//! tokio-rustls loopback harness for the RFC 9261 exported-authenticator
//! connection-binding slice (KubeTEE).
//!
//! A real TLS 1.3 loopback (tokio + tokio-rustls over TCP on 127.0.0.1) mints
//! and verifies a spontaneous server authenticator whose leaf certificate is
//! bound to a SYNTHETIC `kubetee.attestation.v2` report_data_statement, and
//! proves the fail-closed classes end-to-end:
//!
//!   * exporter symmetry: client- and server-side derived RFC 9261 keys match
//!     on one connection (they are connection secrets),
//!   * cross-connection relay rejection: an authenticator minted on
//!     connection A fails on connection B,
//!   * `certificate_request_context` replay rejection within a connection,
//!   * empty/missing exporter rejection (pre-handshake rustls connection),
//!   * v2 binding fail-closed: tampered statement, wrong report_data, wrong
//!     identity key, wrong purpose.
//!
//! All certificates are synthetic rcgen self-signed certs and all values are
//! marker values — no production evidence or identities.

use std::sync::Arc;

use base64::Engine as _;
use sha2::Digest as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use kubetee_attestation_verifier::binding::{
    BindingError, report_data_statement_v2, report_data_v2,
};
use kubetee_attestation_verifier::exported_authenticator::{
    AuthenticatorKeys, ConnectionAuthenticatorState, EaError, EaV2Error,
    derive_server_authenticator_keys, mint_server_authenticator, verify_ea_v2_binding,
    verify_server_authenticator_v2,
};

const SYNTHETIC_NONCE: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const SYNTHETIC_V2_CONTEXT: &str = "kubetee.ea.loopback.synthetic.v1";
const SYNTHETIC_KEYSET_MARKER: &[u8] = b"kubetee-ea-synthetic-keyset-marker";
const EA_CONTEXT: &[u8] = b"kubetee-ea-loopback-context-01";
const TLS_SERVER_NAME: &str = "kubetee-ea-tls.invalid";

// ---------------------------------------------------------------------------
// Synthetic identities (rcgen self-signed; deterministic P-256 EA key).
// ---------------------------------------------------------------------------

fn deterministic_signing_key(seed: u8) -> p256::ecdsa::SigningKey {
    let mut scalar = [seed | 1; 32];
    scalar[0] = 0x01;
    let field: p256::FieldBytes = scalar.into();
    p256::ecdsa::SigningKey::from_bytes(&field).unwrap()
}

/// A synthetic self-signed identity certificate whose SPKI is the given
/// deterministic per-boot P-256 key (the key the v2 statement binds).
fn synthetic_identity(seed: u8) -> (Vec<u8>, p256::ecdsa::SigningKey) {
    use p256::pkcs8::EncodePrivateKey as _;
    let signing = deterministic_signing_key(seed);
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

/// A throwaway self-signed cert for the TLS transport itself.
fn synthetic_tls_material() -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let certified =
        rcgen::generate_simple_self_signed(vec![TLS_SERVER_NAME.to_string()]).expect("tls cert");
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    (cert, rustls::pki_types::PrivateKeyDer::Pkcs8(key))
}

fn spki_der(cert_der: &[u8]) -> Vec<u8> {
    use x509_cert::der::{Decode, Encode};
    let cert = x509_cert::Certificate::from_der(cert_der).expect("synthetic cert parses");
    cert.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("synthetic SPKI DER")
}

/// The synthetic `kubetee.attestation.v2` report-data statement + quote
/// report_data + keyset digest for an identity certificate (the existing v2
/// binding derivation, over synthetic markers).
fn synthetic_v2_binding(leaf_cert_der: &[u8]) -> (String, [u8; 64], String) {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let spki = spki_der(leaf_cert_der);
    let keyset_digest = format!(
        "sha256:{}",
        hex::encode(sha2::Sha256::digest(SYNTHETIC_KEYSET_MARKER))
    );
    let pkix_b64url = URL_SAFE_NO_PAD.encode(&spki);
    let statement = report_data_statement_v2(
        &keyset_digest,
        SYNTHETIC_NONCE,
        &pkix_b64url,
        SYNTHETIC_V2_CONTEXT,
    )
    .expect("synthetic v2 statement");
    let nonce: Vec<u8> = hex::decode(SYNTHETIC_NONCE).expect("synthetic nonce hex");
    let report_data =
        report_data_v2(&spki, &nonce, SYNTHETIC_V2_CONTEXT).expect("synthetic v2 report_data");
    (statement, report_data, keyset_digest)
}

// ---------------------------------------------------------------------------
// TLS 1.3 configs (explicit provider; server pinned to TLS 1.3 — the RFC 9261
// exporter rule; client accepts the synthetic self-signed server cert).
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct AcceptSyntheticServer;

impl rustls::client::danger::ServerCertVerifier for AcceptSyntheticServer {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

fn server_config(
    cert: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Arc<rustls::ServerConfig> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 only")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("synthetic server cert installs"),
    )
}

fn client_config() -> Arc<rustls::ClientConfig> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 only")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptSyntheticServer))
            .with_no_client_auth(),
    )
}

fn server_name() -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from(TLS_SERVER_NAME.to_string()).expect("server name")
}

// ---------------------------------------------------------------------------
// Loopback plumbing.
// ---------------------------------------------------------------------------

/// Server side of one loopback connection: handshake, derive the RFC 9261
/// keys from the connection's exporter, optionally mint + send a spontaneous
/// server authenticator over the connection. Returns the derived keys so the
/// test can assert exporter symmetry.
async fn server_once(
    listener: Arc<TcpListener>,
    cfg: Arc<rustls::ServerConfig>,
    identity_cert: Vec<u8>,
    identity_key: p256::ecdsa::SigningKey,
    send_authenticator: bool,
) -> (AuthenticatorKeys, Option<Vec<u8>>) {
    let (stream, _) = listener.accept().await.expect("accept");
    let mut tls = TlsAcceptor::from(cfg)
        .accept(stream)
        .await
        .expect("tls accept");
    let keys = derive_server_authenticator_keys(tls.get_mut().1, 32).expect("server exporter");
    if !send_authenticator {
        return (keys, None);
    }
    let authenticator = mint_server_authenticator(
        &keys,
        None,
        EA_CONTEXT,
        std::slice::from_ref(&identity_cert),
        &identity_key,
    )
    .expect("mint spontaneous server authenticator");
    let (statement, report_data, _keyset_digest) = synthetic_v2_binding(&identity_cert);
    let mut buf = Vec::new();
    for frame in [
        authenticator.as_slice(),
        statement.as_bytes(),
        report_data.as_slice(),
    ] {
        buf.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        buf.extend_from_slice(frame);
    }
    tls.write_all(&buf).await.expect("send authenticator");
    tls.flush().await.expect("flush");
    (keys, Some(authenticator))
}

async fn read_frame(tls: &mut tokio_rustls::client::TlsStream<TcpStream>) -> Vec<u8> {
    let mut len = [0u8; 4];
    tls.read_exact(&mut len).await.expect("frame length");
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    tls.read_exact(&mut buf).await.expect("frame body");
    buf
}

struct Loopback {
    keys_a: AuthenticatorKeys,
    keys_b: AuthenticatorKeys,
    authenticator: Vec<u8>,
    statement: String,
    report_data: [u8; 64],
    keyset_digest: String,
    identity_cert: Vec<u8>,
    verifier: p256::ecdsa::VerifyingKey,
}

/// Two real TLS 1.3 loopback connections: A mints the authenticator, B is a
/// distinct connection used for the relay-rejection check.
async fn loopback() -> Loopback {
    let (identity_cert, identity_key) = synthetic_identity(0x51);
    let (statement, report_data, keyset_digest) = synthetic_v2_binding(&identity_cert);
    let (tls_cert, tls_key) = synthetic_tls_material();
    let cfg = server_config(tls_cert, tls_key);
    let client_cfg = client_config();
    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.expect("bind"));

    // Connection A.
    let server_a = tokio::spawn(server_once(
        listener.clone(),
        cfg.clone(),
        identity_cert.clone(),
        identity_key.clone(),
        true,
    ));
    let stream_a = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .expect("connect A");
    let mut tls_a = TlsConnector::from(client_cfg.clone())
        .connect(server_name(), stream_a)
        .await
        .expect("tls connect A");
    let keys_a =
        derive_server_authenticator_keys(tls_a.get_mut().1, 32).expect("client A exporter");
    let authenticator = read_frame(&mut tls_a).await;
    let statement_received = String::from_utf8(read_frame(&mut tls_a).await).expect("statement");
    let report_frame = read_frame(&mut tls_a).await;
    let (server_keys_a, minted) = server_a.await.unwrap();
    assert_eq!(
        Some(authenticator.clone()),
        minted,
        "server-minted == client-received"
    );
    assert_eq!(statement_received, statement);
    let mut report = [0u8; 64];
    report.copy_from_slice(&report_frame);
    assert_eq!(report, report_data);

    // Connection B (fresh handshake -> different connection secrets).
    let server_b = tokio::spawn(server_once(
        listener.clone(),
        cfg.clone(),
        identity_cert.clone(),
        identity_key.clone(),
        false,
    ));
    let stream_b = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .expect("connect B");
    let mut tls_b = TlsConnector::from(client_cfg)
        .connect(server_name(), stream_b)
        .await
        .expect("tls connect B");
    let keys_b =
        derive_server_authenticator_keys(tls_b.get_mut().1, 32).expect("client B exporter");
    let (server_keys_b, _) = server_b.await.unwrap();

    // Exporter symmetry: both peers on one connection derive the same keys.
    assert_eq!(keys_a, server_keys_a);
    assert_eq!(keys_b, server_keys_b);
    assert_ne!(
        keys_a, keys_b,
        "distinct connections must export distinct keys"
    );

    let verifier = p256::ecdsa::VerifyingKey::from(&deterministic_signing_key(0x51));
    Loopback {
        keys_a,
        keys_b,
        authenticator,
        statement,
        report_data,
        keyset_digest,
        identity_cert,
        verifier,
    }
}

// ===========================================================================
// Tests
// ===========================================================================

/// The core slice end-to-end: a spontaneous server authenticator minted on
/// connection A verifies on connection A against the synthetic
/// `kubetee.attestation.v2` report_data_statement; the SAME authenticator
/// fails on connection B (cross-connection relay rejection) and fails on a
/// second use of connection A (`certificate_request_context` replay).
#[tokio::test]
async fn loopback_mint_verify_v2_binding_and_reject_relay_and_replay() {
    let lb = loopback().await;

    let mut state = ConnectionAuthenticatorState::new();
    let verified = verify_server_authenticator_v2(
        &lb.keys_a,
        &lb.authenticator,
        &lb.verifier,
        &mut state,
        SYNTHETIC_NONCE,
        &lb.report_data,
        &lb.statement,
        &lb.keyset_digest,
    )
    .expect("authenticator minted on A verifies on A");
    assert_eq!(verified.certificate_request_context, EA_CONTEXT);
    assert_eq!(verified.chain, vec![lb.identity_cert.clone()]);

    // Cross-connection relay: minted on A, presented on B -> fail closed.
    let err = verify_server_authenticator_v2(
        &lb.keys_b,
        &lb.authenticator,
        &lb.verifier,
        &mut ConnectionAuthenticatorState::new(),
        SYNTHETIC_NONCE,
        &lb.report_data,
        &lb.statement,
        &lb.keyset_digest,
    )
    .expect_err("authenticator from A must fail on B");
    assert!(
        matches!(
            err,
            EaV2Error::Authenticator(EaError::SignatureInvalid | EaError::FinishedMismatch)
        ),
        "got {err:?}"
    );

    // Replay on the same connection scope -> fail closed.
    let err = verify_server_authenticator_v2(
        &lb.keys_a,
        &lb.authenticator,
        &lb.verifier,
        &mut state,
        SYNTHETIC_NONCE,
        &lb.report_data,
        &lb.statement,
        &lb.keyset_digest,
    )
    .expect_err("certificate_request_context replay must fail");
    assert!(
        matches!(err, EaV2Error::Authenticator(EaError::ContextReplay)),
        "got {err:?}"
    );
}

/// The v2 binding layer fails closed on every tamper class while the
/// untouched synthetic binding verifies (control).
#[tokio::test]
async fn v2_binding_tamper_fail_closed() {
    let lb = loopback().await;

    // Control: the untouched binding verifies against the authenticator leaf.
    let mut state = ConnectionAuthenticatorState::new();
    assert!(
        verify_server_authenticator_v2(
            &lb.keys_a,
            &lb.authenticator,
            &lb.verifier,
            &mut state,
            SYNTHETIC_NONCE,
            &lb.report_data,
            &lb.statement,
            &lb.keyset_digest,
        )
        .is_ok()
    );

    let leaf = lb.identity_cert.clone();

    // Tampered statement (a character of the bound pkix) -> fail.
    let tampered = lb.statement.replace('A', "B");
    assert!(tampered != lb.statement, "tamper must change the statement");
    assert!(
        verify_ea_v2_binding(
            &leaf,
            SYNTHETIC_NONCE,
            &lb.report_data,
            &tampered,
            &lb.keyset_digest
        )
        .is_err()
    );

    // Wrong quote report_data -> fail.
    let mut wrong_report = lb.report_data;
    wrong_report[0] ^= 0x01;
    assert!(
        verify_ea_v2_binding(
            &leaf,
            SYNTHETIC_NONCE,
            &wrong_report,
            &lb.statement,
            &lb.keyset_digest
        )
        .is_err()
    );

    // Wrong identity key (another synthetic identity) -> fail.
    let (other_cert, _) = synthetic_identity(0x52);
    assert!(
        verify_ea_v2_binding(
            &other_cert,
            SYNTHETIC_NONCE,
            &lb.report_data,
            &lb.statement,
            &lb.keyset_digest
        )
        .is_err()
    );

    // Wrong challenge nonce -> fail.
    let other_nonce = "02".repeat(32);
    assert!(
        verify_ea_v2_binding(
            &leaf,
            &other_nonce,
            &lb.report_data,
            &lb.statement,
            &lb.keyset_digest
        )
        .is_err()
    );

    // Empty / missing statement -> fail.
    assert!(
        verify_ea_v2_binding(
            &leaf,
            SYNTHETIC_NONCE,
            &lb.report_data,
            "",
            &lb.keyset_digest
        )
        .is_err()
    );

    // Wrong purpose (a v1-labelled statement) -> fail.
    let v1_statement = lb
        .statement
        .replace("kubetee.attestation.v2", "kubetee.attestation.v1");
    assert!(v1_statement != lb.statement);
    assert!(
        verify_ea_v2_binding(
            &leaf,
            SYNTHETIC_NONCE,
            &lb.report_data,
            &v1_statement,
            &lb.keyset_digest
        )
        .is_err()
    );
}

/// The existing v2 binding derivation itself fails closed on missing inputs
/// (no silent fallback): empty pkix, empty nonce, empty context are errors,
/// and the derived report_data has the frozen `…|| 16 zero bytes` shape.
#[test]
fn v2_report_data_derivation_fail_closed_synthetic() {
    let (identity_cert, _) = synthetic_identity(0x53);
    let spki = spki_der(&identity_cert);
    let nonce: Vec<u8> = hex::decode(SYNTHETIC_NONCE).unwrap();

    assert!(report_data_v2(&[], &nonce, SYNTHETIC_V2_CONTEXT).is_err());
    assert!(report_data_v2(&spki, &[], SYNTHETIC_V2_CONTEXT).is_err());
    assert!(report_data_v2(&spki, &nonce, "").is_err());

    let report = report_data_v2(&spki, &nonce, SYNTHETIC_V2_CONTEXT).unwrap();
    assert!(
        report[48..].iter().all(|b| *b == 0),
        "v2 report_data keeps the 16-zero suffix"
    );
    // A different context must not collide.
    assert_ne!(
        report,
        report_data_v2(&spki, &nonce, "kubetee.ea.loopback.synthetic.v2").unwrap()
    );
}

/// Empty/missing exporter rejection over the real TLS stack: exporting before
/// the handshake completes must fail closed and yield no key material.
#[tokio::test]
async fn pre_handshake_exporter_rejected_fail_closed() {
    let cfg = client_config();
    let conn = rustls::ClientConnection::new(cfg, server_name()).expect("client conn");
    let err = derive_server_authenticator_keys(&mut { conn }, 32)
        .expect_err("pre-handshake exporter must fail closed");
    assert!(
        matches!(err, EaError::ExporterUnavailable(_)),
        "got {err:?}"
    );
}

/// Review finding (2): the statement's `keyset_digest` must equal an
/// INDEPENDENTLY supplied expected digest. A canonically re-serialized (JCS)
/// statement with a substituted well-formed `keyset_digest` re-derives
/// byte-exact from its own fields and does not touch the report_data
/// derivation — only the caller's pin closes that gap.
#[test]
fn ea_v2_binding_rejects_substituted_keyset_digest() {
    let (identity_cert, _) = synthetic_identity(0x54);
    let (statement, report_data, keyset_digest) = synthetic_v2_binding(&identity_cert);

    // The substituted digest: well-formed `sha256:<64 hex>`, different value.
    let substituted_digest = format!(
        "sha256:{}",
        hex::encode(sha2::Sha256::digest(b"kubetee-ea-substituted-keyset"))
    );
    let spki = spki_der(&identity_cert);
    let pkix_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&spki);
    let substituted_statement = report_data_statement_v2(
        &substituted_digest,
        SYNTHETIC_NONCE,
        &pkix_b64url,
        SYNTHETIC_V2_CONTEXT,
    )
    .expect("substituted statement is well-formed");
    assert_ne!(substituted_statement, statement);

    // Control: the untouched binding verifies against the pinned digest.
    assert!(
        verify_ea_v2_binding(
            &identity_cert,
            SYNTHETIC_NONCE,
            &report_data,
            &statement,
            &keyset_digest
        )
        .is_ok()
    );

    // THE REGRESSION: the substituted statement is self-consistent (JCS
    // re-derivation and report_data derivation both pass) but its
    // keyset_digest != the pinned expected digest -> fail closed.
    let err = verify_ea_v2_binding(
        &identity_cert,
        SYNTHETIC_NONCE,
        &report_data,
        &substituted_statement,
        &keyset_digest,
    )
    .expect_err("substituted keyset_digest must be rejected against the pinned digest");
    assert!(matches!(err, BindingError::Mismatch(_)), "got {err:?}");

    // Pinning the substituted digest is a DIFFERENT (caller-chosen) trust
    // root and verifies — the pin, not the served statement, is what binds.
    assert!(
        verify_ea_v2_binding(
            &identity_cert,
            SYNTHETIC_NONCE,
            &report_data,
            &substituted_statement,
            &substituted_digest
        )
        .is_ok()
    );
}
