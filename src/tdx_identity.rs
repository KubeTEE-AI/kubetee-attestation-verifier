//! Intel TDX Platform Instance ID (PIID) policy over authenticated records.
//!
//! This module does not parse or verify Intel certificates or quotes. Its
//! collateral input is a typed capability supplied by the caller only after an
//! actual TDX/PCK verification path has authenticated that metadata.

use crate::registry::{Record, RegistryError};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest as _, Sha256};

pub const TDX_MACHINE_IDENTITY_SCHEMA: &str = "kubetee.tdx-instance-identities/1";
pub const TDX_PLATFORM_INSTANCE_ID_TYPE: &str = "intel-tdx-platform-instance-id";
pub const TDX_IDENTITY_CAPTURE_SOURCE: &str = "verified-intel-pck-collateral";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TdxPckCa {
    PlatformCa,
    ProcessorCa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TdxCollateralVerifier {
    IntelDcap,
    IntelTrustAuthority,
}

/// Current metadata returned by an external, already-successful Intel TDX/PCK path.
/// `quote_sha256` is the digest of the exact fresh raw quote presented on THIS
/// connection; the verifier independently recomputes that raw-byte binding.
/// The stable PIID is matched to signed active[] entries. Neither value is an
/// equality check against the producer's historical discovery quote hash.
///
/// Construction is a trust-boundary assertion by the caller, not a
/// certificate-chain or quote-signature verification operation. No boolean
/// `verified` marker, host label, or raw relay claims can stand in for it.
#[derive(Debug, Clone)]
pub struct VerifiedTdxCollateral {
    pck_ca: TdxPckCa,
    platform_instance_id: Option<String>,
    quote_sha256: String,
    verifier: TdxCollateralVerifier,
}

fn collateral_metadata_error(message: impl Into<String>) -> RegistryError {
    RegistryError::Rejected(format!("tdx-collateral-metadata: {}", message.into()))
}

fn is_lowercase_hex(value: &str, hex_chars: usize) -> bool {
    value.len() == hex_chars
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl VerifiedTdxCollateral {
    /// Convert metadata emitted by an actual Intel TDX/PCK verification path
    /// into the policy input. This function validates representation and CA/PIID
    /// consistency; it does not itself cryptographically verify Intel evidence.
    pub fn from_verified_intel_pck(
        pck_ca: TdxPckCa,
        platform_instance_id: Option<&str>,
        quote_sha256: &str,
        verifier: TdxCollateralVerifier,
    ) -> Result<Self, RegistryError> {
        match (pck_ca, platform_instance_id) {
            (TdxPckCa::PlatformCa, None) => {
                return Err(collateral_metadata_error(
                    "platform_instance_id is required for Platform CA PCK collateral",
                ));
            }
            (TdxPckCa::ProcessorCa, Some(_)) => {
                return Err(collateral_metadata_error(
                    "platform_instance_id must be absent for Processor CA PCK collateral",
                ));
            }
            (_, Some(piid)) if !is_lowercase_hex(piid, 32) => {
                return Err(collateral_metadata_error(
                    "platform_instance_id must be 32 lowercase hex characters (16 bytes)",
                ));
            }
            _ => {}
        }
        let quote_digest = quote_sha256.strip_prefix("sha256:").unwrap_or("");
        if !is_lowercase_hex(quote_digest, 64) {
            return Err(collateral_metadata_error(
                "quote_sha256 must be sha256: followed by 64 lowercase hex characters",
            ));
        }
        Ok(Self {
            pck_ca,
            platform_instance_id: platform_instance_id.map(str::to_string),
            quote_sha256: quote_sha256.to_string(),
            verifier,
        })
    }

    pub fn quote_sha256(&self) -> &str {
        &self.quote_sha256
    }

    pub fn verifier(&self) -> TdxCollateralVerifier {
        self.verifier
    }
}

/// Extract PIID metadata from the typed post-verification collateral boundary.
/// The returned absence is only the Intel-defined Processor CA no-PIID case;
/// this extraction performs no cryptographic verification of its own.
pub fn extract_tdx_platform_instance_id(
    collateral: &VerifiedTdxCollateral,
) -> Result<Option<String>, RegistryError> {
    Ok(collateral.platform_instance_id.clone())
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxMachineIdentity {
    pub schema: String,
    pub policy: TdxIdentityPolicy,
    pub active: Vec<TdxActiveIdentity>,
    pub revoked: Vec<TdxRevokedIdentity>,
    pub capture: TdxIdentityCapture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TdxIdentityPolicy {
    Required,
    Optional,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxActiveIdentity {
    #[serde(rename = "type")]
    pub identity_type: String,
    pub platform_instance_id: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxRevokedIdentity {
    #[serde(rename = "type")]
    pub identity_type: String,
    pub platform_instance_id: String,
    pub revoked_at: String,
    pub reason: String,
}

/// Signed producer-side discovery metadata. `quote_sha256` and `verifier`
/// record the exact verified quote and Intel path used when the operator
/// originally discovered the stable PIID. They prove signed discovery
/// provenance, not replay of that quote on the current connection; therefore
/// the verifier validates their format/provenance but does not compare them to
/// current collateral. `pck_ca` remains bound to current verified collateral.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxIdentityCapture {
    pub captured_at: String,
    pub source: String,
    pub pck_ca: TdxPckCa,
    pub quote_sha256: String,
    pub verifier: TdxCollateralVerifier,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxMachineCustody {
    pub custodian: String,
    pub inventory_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TdxIdentityMatch {
    Unpinned,
    Pinned { platform_instance_id: String },
    Unavailable,
}

fn identity_error(message: impl Into<String>) -> RegistryError {
    RegistryError::Rejected(format!("tdx-machine-identity: {}", message.into()))
}

fn custody_error(message: impl Into<String>) -> RegistryError {
    RegistryError::Rejected(format!("tdx-machine-custody: {}", message.into()))
}

fn numeric_host_candidate(host: &str) -> bool {
    let without_dot = host.strip_suffix('.').unwrap_or(host);
    let last = without_dot.rsplit('.').next().unwrap_or("");
    !last.is_empty()
        && (last.bytes().all(|byte| byte.is_ascii_digit())
            || last
                .get(..2)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x"))
                && last[2..].bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn validate_uri_authority(scheme: &str, remainder: &str) -> bool {
    let special = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https");
    let hierarchical = remainder.strip_prefix("//");
    if special && hierarchical.is_none() {
        return false;
    }
    let Some(remainder) = hierarchical else {
        return true;
    };
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some(close) = bracketed.find(']') else {
            return false;
        };
        let host = &bracketed[..close];
        let suffix = &bracketed[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else if let Some(port) = suffix.strip_prefix(':') {
            Some(port)
        } else {
            return false;
        };
        if host.contains('%') || host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (host, port)
    } else {
        if host_port.matches(':').count() > 1 {
            return false;
        }
        let (host, port) = host_port
            .rsplit_once(':')
            .map_or((host_port, None), |(host, port)| (host, Some(port)));
        if host.contains('%')
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            return false;
        }
        if numeric_host_candidate(host) {
            let Ok(address) = host.parse::<std::net::Ipv4Addr>() else {
                return false;
            };
            if address.to_string() != host {
                return false;
            }
        }
        (host, port)
    };
    !(host.is_empty()
        || port.is_some_and(|port| {
            port.is_empty()
                || !port.bytes().all(|byte| byte.is_ascii_digit())
                || port.parse::<u16>().is_err()
        }))
}

fn validate_absolute_uri(value: &str) -> Result<(), RegistryError> {
    let error = || custody_error("inventory_ref must be a valid absolute URI");
    // Validate the signed raw string BEFORE Url::parse can trim, percent-encode,
    // normalize a host, or otherwise repair an input the website rejects.
    if !value.is_ascii()
        || value
            .bytes()
            .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'\\')
    {
        return Err(error());
    }
    let Some((scheme, remainder)) = value.split_once(':') else {
        return Err(error());
    };
    let mut scheme_bytes = scheme.bytes();
    if remainder.is_empty()
        || !scheme_bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        || !scheme_bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-'))
    {
        return Err(error());
    }
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 3 > bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(error());
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    if !validate_uri_authority(scheme, remainder) {
        return Err(error());
    }
    let parsed = url::Url::parse(value).map_err(|error| {
        custody_error(format!(
            "inventory_ref must be a valid absolute URI: {error}"
        ))
    })?;
    if (parsed.scheme().eq_ignore_ascii_case("http")
        || parsed.scheme().eq_ignore_ascii_case("https"))
        && parsed.host().is_none()
    {
        return Err(error());
    }
    // URL parsing has already rejected invalid/out-of-range ports. Reading the
    // typed port here keeps that validation explicit rather than string-only.
    let _ = parsed.port();
    Ok(())
}

fn validate_rfc3339(value: &str, field: &str) -> Result<(), RegistryError> {
    let bytes = value.as_bytes();
    let numeric_offset = bytes.len() >= 6
        && matches!(bytes[bytes.len() - 6], b'+' | b'-')
        && bytes[bytes.len() - 3] == b':';
    if bytes.len() < 20
        || bytes.get(10) != Some(&b'T')
        || (!value.ends_with('Z') && !numeric_offset)
    {
        return Err(identity_error(format!(
            "{field} must be RFC3339 with T separator and Z or numeric timezone offset"
        )));
    }
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|error| identity_error(format!("{field} must be RFC3339: {error}")))?;
    Ok(())
}

fn validate_identity_entries(identity: &TdxMachineIdentity) -> Result<(), RegistryError> {
    for entry in &identity.active {
        if entry.identity_type != TDX_PLATFORM_INSTANCE_ID_TYPE {
            return Err(identity_error(format!(
                "active type must be {TDX_PLATFORM_INSTANCE_ID_TYPE}: {}",
                entry.identity_type
            )));
        }
        if !is_lowercase_hex(&entry.platform_instance_id, 32) {
            return Err(identity_error(
                "active platform_instance_id must be 32 lowercase hex characters (16 bytes)",
            ));
        }
    }
    for entry in &identity.revoked {
        if entry.identity_type != TDX_PLATFORM_INSTANCE_ID_TYPE {
            return Err(identity_error(format!(
                "revoked type must be {TDX_PLATFORM_INSTANCE_ID_TYPE}: {}",
                entry.identity_type
            )));
        }
        if !is_lowercase_hex(&entry.platform_instance_id, 32) {
            return Err(identity_error(
                "revoked platform_instance_id must be 32 lowercase hex characters (16 bytes)",
            ));
        }
        validate_rfc3339(&entry.revoked_at, "revoked_at")?;
        if entry.reason.trim().is_empty() {
            return Err(identity_error("reason must be nonempty"));
        }
    }
    Ok(())
}

pub(crate) fn required_tdx_identity_values(
    record: &Record,
) -> Result<(&serde_json::Value, &serde_json::Value), RegistryError> {
    if record.attestation.is_some() {
        return Err(identity_error(
            "malformed: machine_identity and machine_custody must be direct records[] fields, not entry.attestation",
        ));
    }
    let identity_value = record.machine_identity.as_ref();
    let custody_value = record.machine_custody.as_ref();
    match (identity_value, custody_value) {
        (Some(identity), Some(custody)) => Ok((identity, custody)),
        (None, None) => Err(identity_error(format!(
            "active record {}: machine_identity and machine_custody are required for production v2 verification",
            record.id
        ))),
        _ => Err(identity_error(
            "machine_custody and machine_identity must both be present",
        )),
    }
}

pub(crate) fn validate_required_tdx_record_metadata(
    record: &Record,
) -> Result<TdxMachineIdentity, RegistryError> {
    let (identity_value, custody_value) = required_tdx_identity_values(record)?;
    let identity: TdxMachineIdentity = serde_json::from_value(identity_value.clone())
        .map_err(|error| identity_error(format!("malformed: {error}")))?;
    let custody: TdxMachineCustody = serde_json::from_value(custody_value.clone())
        .map_err(|error| custody_error(format!("malformed: {error}")))?;
    if identity.schema != TDX_MACHINE_IDENTITY_SCHEMA {
        return Err(identity_error(format!(
            "schema must be {TDX_MACHINE_IDENTITY_SCHEMA}: {}",
            identity.schema
        )));
    }
    if identity.policy != TdxIdentityPolicy::Required {
        return Err(identity_error(format!(
            "active record {}: policy must be required for production v2 verification",
            record.id
        )));
    }
    if identity.active.is_empty() {
        return Err(identity_error(format!(
            "active record {}: active PIID list must be nonempty",
            record.id
        )));
    }
    if identity.capture.pck_ca != TdxPckCa::PlatformCa {
        return Err(identity_error(format!(
            "active record {}: production PIID identities require capture.pck_ca=platform-ca",
            record.id
        )));
    }
    validate_identity_entries(&identity)?;
    if custody.custodian.trim().is_empty() {
        return Err(custody_error("custodian must be nonempty"));
    }
    if custody.inventory_ref.trim().is_empty() {
        return Err(custody_error("inventory_ref must be nonempty"));
    }
    validate_absolute_uri(&custody.inventory_ref)?;
    validate_rfc3339(&identity.capture.captured_at, "capture.captured_at")?;
    if identity.capture.source != TDX_IDENTITY_CAPTURE_SOURCE {
        return Err(identity_error(format!(
            "capture.source must be {TDX_IDENTITY_CAPTURE_SOURCE}: {}",
            identity.capture.source
        )));
    }
    let captured_quote = identity
        .capture
        .quote_sha256
        .strip_prefix("sha256:")
        .unwrap_or("");
    if !is_lowercase_hex(captured_quote, 64) {
        return Err(identity_error(
            "capture.quote_sha256 must be sha256: followed by 64 lowercase hex characters",
        ));
    }
    Ok(identity)
}

/// Match a selected registry record against typed, already-verified collateral.
/// The caller must first authenticate the registry signature and select the
/// record with the active measurement matcher. This matcher never authenticates
/// registry JSON or Intel evidence itself.
pub fn match_tdx_machine_identity(
    record: &Record,
    tdx_evidence: &serde_json::Value,
    collateral: Option<&VerifiedTdxCollateral>,
) -> Result<TdxIdentityMatch, RegistryError> {
    let identity = validate_required_tdx_record_metadata(record)?;
    let collateral = collateral
        .ok_or_else(|| identity_error("verified Intel PCK collateral is required (fail-closed)"))?;
    if identity.capture.pck_ca != collateral.pck_ca {
        return Err(identity_error(format!(
            "capture.pck_ca does not match verified collateral: {:?} != {:?}",
            identity.capture.pck_ca, collateral.pck_ca
        )));
    }
    // The signed capture records how the operator discovered the stable PIID;
    // its quote digest and verifier describe that historical operation only.
    // Fresh caller nonces make the current quote bytes/digest differ, and a
    // different Intel verification service may authenticate this connection.
    // Only the exact raw-quote field on the selected TDX evidence node is
    // authoritative. Parsed claims/register JSON is never a quote preimage.
    let raw_quote = tdx_evidence
        .get("quote")
        .and_then(serde_json::Value::as_str)
        .filter(|encoded| !encoded.is_empty())
        .ok_or_else(|| {
            identity_error(
                "raw TDX quote base64 is required at evidence.quote for identity-bearing records",
            )
        })?;
    let raw_quote = STANDARD
        .decode(raw_quote)
        .map_err(|error| identity_error(format!("raw TDX quote base64 is malformed: {error}")))?;
    if raw_quote.is_empty() {
        return Err(identity_error("raw TDX quote bytes must be nonempty"));
    }
    let presented_quote = format!("sha256:{}", hex::encode(Sha256::digest(&raw_quote)));
    if presented_quote != collateral.quote_sha256 {
        return Err(identity_error(
            "raw TDX quote SHA-256 does not match verified collateral",
        ));
    }
    let Some(piid) = extract_tdx_platform_instance_id(collateral)? else {
        if identity.policy == TdxIdentityPolicy::Optional
            && collateral.pck_ca == TdxPckCa::ProcessorCa
        {
            return Ok(TdxIdentityMatch::Unavailable);
        }
        return Err(identity_error(
            "required policy needs an active matching PIID",
        ));
    };
    if identity
        .revoked
        .iter()
        .any(|entry| entry.platform_instance_id == piid)
    {
        return Err(identity_error(format!(
            "revoked platform_instance_id presented: {piid}"
        )));
    }
    if identity
        .active
        .iter()
        .any(|entry| entry.platform_instance_id == piid)
    {
        Ok(TdxIdentityMatch::Pinned {
            platform_instance_id: piid,
        })
    } else {
        Err(identity_error(format!(
            "platform_instance_id no match in active allowlist: {piid}"
        )))
    }
}
