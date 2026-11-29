//! `kubetee-ea` — RFC 9261 Exported Authenticator core for KubeTEE
//! connection binding.
//!
//! This crate is the reusable core behind the KubeTEE client-side
//! "connection binding" slice:
//!
//!   * [`messages`] — RFC 9261 wire codecs for the TLS 1.3 `Certificate`,
//!     `CertificateVerify` and `Finished` handshake messages that make up an
//!     Exported Authenticator (`Certificate || CertificateVerify || Finished`,
//!     handshake-message framing only — no TLS record layer). Parsing is
//!     strict and fails closed on truncation, trailing bytes, wrong types and
//!     length mismatches.
//!   * [`keys`] — the RFC 9261 §5.1 authenticator keys: Handshake Context and
//!     Finished MAC Key exported from the (D)TLS connection via
//!     `export_keying_material` with the server labels and an EMPTY exporter
//!     context, length = the authenticator hash (32 for SHA-256 suites,
//!     48 for SHA-384). A blanket impl adapts `rustls::ConnectionCommon`
//!     (TLS 1.3 only).
//!   * [`authenticator`] — minting and verifying a spontaneous server
//!     authenticator. CertificateVerify covers
//!     `64×0x20 || "Exported Authenticator" || 0x00 ||
//!     Hash(Handshake Context || request || Certificate)` and Finished is
//!     `HMAC(Finished MAC Key,
//!     Hash(Handshake Context || request || Certificate || CertificateVerify))`.
//!     Verification is fail-closed and enforces per-connection
//!     `certificate_request_context` uniqueness (replay rejection).
//!
//! Everything fails closed: a malformed message, a missing/failed exporter,
//! a replayed context, a mislabelled signature scheme, or a mismatch on any
//! covered component is an error, never a pass.

pub mod authenticator;
pub mod error;
pub mod keys;
pub mod messages;

pub use error::EaError;
