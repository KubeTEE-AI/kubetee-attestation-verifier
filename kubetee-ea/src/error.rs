//! Errors — every rejection path is explicit and fail-closed.

/// Error type for RFC 9261 exported-authenticator minting, verification and
/// key derivation. Any error means "do not trust this authenticator".
#[derive(Debug, thiserror::Error)]
pub enum EaError {
    /// The connection's `export_keying_material` exporter is unavailable or
    /// failed (e.g. called before the handshake completed).
    #[error("TLS exporter unavailable or failed: {0}")]
    ExporterUnavailable(String),
    /// The exporter "succeeded" but yielded empty/all-zero keying material.
    #[error("exporter produced empty or all-zero keying material (fail closed)")]
    ExporterEmpty,
    /// Unsupported authenticator hash length. RFC 9261 §5.1 requires the
    /// exported value length to equal the ciphersuite hash length: 32
    /// (SHA-256) or 48 (SHA-384) for TLS 1.3.
    #[error("unsupported authenticator hash length {0} (RFC 9261: 32 or 48)")]
    UnsupportedHashLen(usize),
    /// Exported authenticators require TLS 1.3 (or DTLS 1.2 + extended master
    /// secret); this connection negotiated something else.
    #[error("connection did not negotiate TLS 1.3 (RFC 9261 exporter rules)")]
    NotTls13,
    /// Malformed wire encoding (truncated, trailing bytes, wrong handshake
    /// type, inconsistent lengths, empty certificate entry, ...).
    #[error("codec: {0}")]
    Codec(String),
    /// Minting inputs are invalid (empty/oversized certificate_request_context,
    /// empty chain, empty request body, malformed key set, ...).
    #[error("mint: {0}")]
    Mint(String),
    /// The authenticator's CertificateVerify labels a signature scheme the
    /// verifier does not accept for this connection.
    #[error("signature scheme mismatch: message {message:#06x}, verifier {verifier:#06x}")]
    SignatureSchemeMismatch { message: u16, verifier: u16 },
    /// The CertificateVerify signature does not verify.
    #[error("CertificateVerify signature does not verify")]
    SignatureInvalid,
    /// The Finished MAC does not verify.
    #[error("Finished MAC does not verify")]
    FinishedMismatch,
    /// The `certificate_request_context` was already used within this
    /// connection scope (RFC 9261 §5.2 uniqueness requirement).
    #[error("certificate_request_context replay within the connection scope")]
    ContextReplay,
    /// Empty `certificate_request_context` (must be unique AND unpredictable
    /// per connection; empty is rejected fail-closed).
    #[error("empty certificate_request_context")]
    EmptyContext,
    /// An authenticator request was present but empty; "spontaneous" is
    /// expressed by OMITTING the request (zero-length in the hash), never by
    /// sending an empty one.
    #[error("authenticator request present but empty (fail closed: omit it instead)")]
    EmptyRequest,
    /// The authenticator's `Certificate` message carried an empty
    /// `certificate_list` — there is no leaf to bind the signature to, so the
    /// chain is rejected fail-closed (RFC 8446 §4.4.2 allows zero entries on
    /// the wire, but an Exported Authenticator with no certificate carries no
    /// identity).
    #[error("empty certificate chain (certificate_list has no entries)")]
    EmptyChain,
    /// The leaf certificate failed to parse or its SubjectPublicKeyInfo could
    /// not be extracted/encoded.
    #[error("certificate: {0}")]
    Certificate(String),
    /// The leaf certificate's SubjectPublicKeyInfo does not equal the SPKI
    /// the verifier pinned: the CertificateVerify signer must BE the key the
    /// presented leaf certificate actually carries, not merely a key the
    /// caller accepts (signature-under-pinned-key alone is not enough).
    #[error("leaf certificate SPKI does not match the verifier's expected SPKI")]
    LeafSpkiMismatch,
}
