//! RFC 9261 §5.1 authenticator keys — Handshake Context and Finished MAC Key
//! derived from the (D)TLS connection's exporter.
//!
//! Both values are exported with the SERVER labels (the sender role), an
//! EMPTY exporter context, and length equal to the ciphersuite hash length
//! ("authenticator hash": 32 for SHA-256, 48 for SHA-384 in TLS 1.3).

use crate::error::EaError;

/// RFC 9261 §5.1 label for the server-sent authenticator Handshake Context.
pub const SERVER_HANDSHAKE_CONTEXT_LABEL: &[u8] =
    b"EXPORTER-server authenticator handshake context";
/// RFC 9261 §5.1 label for the server-sent authenticator Finished MAC Key.
pub const SERVER_FINISHED_KEY_LABEL: &[u8] = b"EXPORTER-server authenticator finished key";
/// RFC 9261 §5.1: "The context_value used for the exporter is empty (zero
/// length) for all four values." Enforced, never parameterized.
pub const EXPORTER_CONTEXT: &[u8] = b"";

/// Minimal adapter over the TLS library's `export_keying_material`
/// (RFC 5705 / RFC 8446 §7.5). Implementations MUST fail (never return
/// zero-filled output) when the exporter is unavailable.
pub trait KeyingMaterialExporter {
    fn export_keying_material(
        &mut self,
        output: &mut [u8],
        context: &[u8],
        label: &[u8],
    ) -> Result<(), EaError>;
}

/// Blanket adapter for any rustls connection (client or server). Fails closed
/// before the handshake completes and refuses anything that is not TLS 1.3
/// (RFC 9261 §7: exporters MUST fail on older versions; TLS 1.2 additionally
/// requires the extended master secret, which is not checked here, so only
/// TLS 1.3 is accepted).
impl<Data> KeyingMaterialExporter for rustls::ConnectionCommon<Data> {
    fn export_keying_material(
        &mut self,
        output: &mut [u8],
        context: &[u8],
        label: &[u8],
    ) -> Result<(), EaError> {
        if self.is_handshaking() {
            return Err(EaError::ExporterUnavailable(
                "handshake not complete".to_string(),
            ));
        }
        if self.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(EaError::NotTls13);
        }
        // rustls 0.23 signature: (output, label, Option<context>). Passing
        // `Some(b"")` is exactly the RFC 9261 zero-length exporter context
        // (rustls hashes `context.unwrap_or(&[])`, so `None` is identical).
        rustls::ConnectionCommon::export_keying_material(self, output, label, Some(context))
            .map(|_| ())
            .map_err(|e| EaError::ExporterUnavailable(e.to_string()))
    }
}

/// rustls wraps `ConnectionCommon` in `ClientConnection` / `ServerConnection`;
/// forward so either can be passed directly.
impl KeyingMaterialExporter for rustls::ClientConnection {
    fn export_keying_material(
        &mut self,
        output: &mut [u8],
        context: &[u8],
        label: &[u8],
    ) -> Result<(), EaError> {
        KeyingMaterialExporter::export_keying_material(&mut **self, output, context, label)
    }
}

impl KeyingMaterialExporter for rustls::ServerConnection {
    fn export_keying_material(
        &mut self,
        output: &mut [u8],
        context: &[u8],
        label: &[u8],
    ) -> Result<(), EaError> {
        KeyingMaterialExporter::export_keying_material(&mut **self, output, context, label)
    }
}

/// The two RFC 9261 §5.1 server-authenticator secrets plus the authenticator
/// hash length they were derived with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorKeys {
    /// Exporter value under `EXPORTER-server authenticator handshake context`.
    pub handshake_context: Vec<u8>,
    /// Exporter value under `EXPORTER-server authenticator finished key`.
    pub finished_mac_key: Vec<u8>,
    /// The authenticator hash length (32 or 48).
    pub hash_len: usize,
}

/// Derive the server-authenticator keys from a connection's exporter.
///
/// Fail-closed: an unavailable/failed exporter, empty or all-zero exported
/// material, or a hash length other than 32/48 is an error — never a default.
pub fn derive_server_authenticator_keys(
    exporter: &mut impl KeyingMaterialExporter,
    hash_len: usize,
) -> Result<AuthenticatorKeys, EaError> {
    if !matches!(hash_len, 32 | 48) {
        return Err(EaError::UnsupportedHashLen(hash_len));
    }
    let mut handshake_context = vec![0u8; hash_len];
    exporter.export_keying_material(
        &mut handshake_context,
        EXPORTER_CONTEXT,
        SERVER_HANDSHAKE_CONTEXT_LABEL,
    )?;
    let mut finished_mac_key = vec![0u8; hash_len];
    exporter.export_keying_material(
        &mut finished_mac_key,
        EXPORTER_CONTEXT,
        SERVER_FINISHED_KEY_LABEL,
    )?;
    if handshake_context.iter().all(|b| *b == 0) || finished_mac_key.iter().all(|b| *b == 0) {
        return Err(EaError::ExporterEmpty);
    }
    Ok(AuthenticatorKeys {
        handshake_context,
        finished_mac_key,
        hash_len,
    })
}
