//! Client-facing reference measurement registry (`.well-known`).
//!
//! Two signed documents:
//!   * `tee-measurements-registry.json` — the multi-record allowlist
//!     (`records[]`, schema `kubetee.tee-measurements-registry/1`) used for
//!     TDX backends. Matches ANY active (non-expired) record.
//!   * `tee-measurements.json` — the SNP reference (schema
//!     `kubetee.tee-measurements/2`). Its signed `release_measurements`
//!     allowlist admits a report whose launch measurement and HOST_DATA
//!     equal exactly one entry (staging and both rollout generations are
//!     entries); a document without the list is matched against its single
//!     current tuple (`snp.launch_measurement.sha384`, `snp.host_data.*`).
//!
//! Both are Ed25519-signed over the RFC 8785 (JCS) serialization of the
//! document **minus its `signature` member** (`canonicalization`:
//! `RFC8785-without-signature-member`). The pinned public key is in
//! `tee-measurements-signing-key-2026.json`; a verifier MUST check it.

use crate::envelope::{SnpReport, jcs};
use crate::tdx_dcap::VerifiedTdxQuote;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256, Sha384};

/// Hash the gateway's `vm_config.initdata_toml` exactly as served and compare
/// it with HOST_DATA inside the SNP report. The caller must have verified the
/// report's AMD signature: that signature is what makes HOST_DATA a hardware
/// measurement. The served `vm_config.host_data` is an unsigned copy; it proves
/// nothing, and one that differs from the report is refused.
pub fn verify_deployment_config(
    raw: &serde_json::Value,
    report: &SnpReport,
) -> Result<(), RegistryError> {
    let evidence = raw
        .get("evidence")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            RegistryError::Rejected("deployment-config: full evidence.evidence absent".into())
        })?;
    let vm = evidence
        .get("vm_config")
        .ok_or_else(|| absent("evidence.vm_config"))?;
    let served = vm
        .get("host_data")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| absent("evidence.vm_config.host_data"))?;
    // The SNP firmware receives only the first 32 bytes of the SHA-384
    // InitData digest: a full TOML is the authoritative preimage.
    let document = verbatim(vm, "initdata_toml")?;
    if Sha384::digest(document.as_bytes())[..32] != report.host_data {
        return Err(RegistryError::Rejected(
            "snp.host_data != sha384(initdata_toml)[..32]".into(),
        ));
    }
    if !expected_hex(served, 32).eq_ignore_ascii_case(&hex::encode(report.host_data)) {
        return Err(RegistryError::Rejected(
            "vm_config.host_data is not snp.host_data of the report".into(),
        ));
    }
    Ok(())
}

/// Hash a relayed TDX node's `vm_config.initdata_toml` exactly as served and
/// compare it with MRCONFIGID of the quote that passed Intel DCAP. The node's
/// JSON `mr_config_id` must agree as well, but it is not signed.
pub fn verify_backend_deployment_config(
    node: &serde_json::Value,
    quote: &VerifiedTdxQuote,
) -> Result<(), RegistryError> {
    let digest = backend_initdata_digest(node)?;
    if quote.registers.get("mrconfigid") != Some(&digest) {
        return Err(RegistryError::Rejected(
            "MRCONFIGID of the verified quote != sha384(backend.initdata_toml)".into(),
        ));
    }
    Ok(())
}

/// SHA-384 of a relayed TDX node's InitData, after comparing it with the
/// `mr_config_id` the node states in JSON. Whoever serves the node chooses
/// both, so an `Ok` here is a consistency check and never a proof.
pub(crate) fn backend_initdata_digest(node: &serde_json::Value) -> Result<String, RegistryError> {
    let vm = node
        .get("vm_config")
        .ok_or_else(|| absent("backend.vm_config"))?;
    let document = verbatim(vm, "initdata_toml")?;
    let digest = hex::encode(Sha384::digest(document.as_bytes()));
    let body = node.get("regs").or_else(|| {
        node.get("claims")
            .and_then(|c| c.get("quote"))
            .and_then(|q| q.get("body"))
    });
    let got = body
        .and_then(|b| b.get("mr_config_id"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| absent("backend.regs.mr_config_id"))?;
    if !expected_hex(got, 48).eq_ignore_ascii_case(&digest) {
        return Err(RegistryError::Rejected(
            "tdx.mrconfigid != sha384(backend.initdata_toml)".into(),
        ));
    }
    Ok(digest)
}

fn absent(field: &str) -> RegistryError {
    RegistryError::Rejected(format!("deployment-config: {field} absent"))
}
fn verbatim<'a>(vm: &'a serde_json::Value, field: &str) -> Result<&'a str, RegistryError> {
    vm.get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| absent(field))
}
fn expected_hex(value: &str, length: usize) -> &str {
    let value = value.strip_prefix("hex:").unwrap_or(value);
    if value.len() == 2 * length && value.chars().all(|character| character.is_ascii_hexdigit()) {
        value
    } else {
        ""
    }
}

/// Extract TDX registers from the LIVE byte-level document (including nested
/// backend forms). Do not trust a record merely because its image reference
/// names a valid digest: measured InitData has its own hardware binding.
pub fn tdx_evidence_node(raw: &serde_json::Value) -> Option<serde_json::Value> {
    let evidence = raw.get("evidence")?;
    for key in ["backend", "tdx"] {
        if let Some(node) = evidence.get(key).filter(|v| !v.is_null()) {
            return Some(node.clone());
        }
    }
    evidence
        .get("attestation_evidence")
        .and_then(|list| list.as_array())
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("tee").and_then(serde_json::Value::as_str) == Some("tdx"))
                .cloned()
        })
}

pub const REGISTRY_SCHEMA: &str = "kubetee.tee-measurements-registry/1";
pub const REFERENCE_SCHEMA: &str = "kubetee.tee-measurements/2";

/// The pinned KubeTEE measurements signing key (public — not a secret).
/// Matches `tee-measurements-signing-key-2026.json` `public_key.x` (32 bytes).
/// SPKI SHA-256: `046b732aa6bb0695a15c00af9d58d64661e5e27ec3d169851ea77dc0bbf6f530`.
pub const DEFAULT_SIGNING_KEY_B64URL: &str = "FekS2fBdTq91Xe6IIUoGWot_ig7uybpX9vhO5WN_1Wc";

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("invalid registry JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("registry signature invalid: {0}")]
    Signature(String),
    #[error("registry rejected: {0}")]
    Rejected(String),
}

/// Verify the registry's Ed25519 `signature` over `jcs(doc minus signature)`.
pub fn verify_registry_signature(
    doc: &serde_json::Value,
    signing_key_b64url: &str,
) -> Result<(), RegistryError> {
    let sig_block = doc
        .get("signature")
        .and_then(|s| s.as_object())
        .ok_or_else(|| RegistryError::Signature("registry has no signature member".to_string()))?;
    let sig_b64 = sig_block
        .get("sig")
        .and_then(|s| s.as_str())
        .ok_or_else(|| RegistryError::Signature("signature.sig missing".to_string()))?;
    let alg = sig_block.get("alg").and_then(|s| s.as_str()).unwrap_or("");
    if !alg.eq_ignore_ascii_case("ed25519") {
        return Err(RegistryError::Signature(format!("unsupported alg {alg:?}")));
    }

    let key_bytes = URL_SAFE_NO_PAD
        .decode(signing_key_b64url)
        .map_err(|e| RegistryError::Signature(format!("signing key: {e}")))?;
    let pk: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| RegistryError::Signature("signing key is not 32 bytes".to_string()))?;
    let vk = VerifyingKey::from_bytes(&pk)
        .map_err(|e| RegistryError::Signature(format!("signing key: {e}")))?;

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| RegistryError::Signature(format!("signature: {e}")))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| RegistryError::Signature(format!("signature: {e}")))?;

    // Preimage = the doc with the `signature` member removed, JCS-canonicalized.
    let mut unsigned = doc.clone();
    if let serde_json::Value::Object(ref mut map) = unsigned {
        map.remove("signature");
    }
    let preimage = jcs(&unsigned);

    vk.verify(preimage.as_bytes(), &sig)
        .map_err(|_| RegistryError::Signature("Ed25519 signature does NOT verify".to_string()))
}

/// A measurement record from `tee-measurements-registry.json`.
#[derive(Debug, Clone)]
pub struct Record {
    pub id: String,
    pub tee: String,
    pub status: String,
    pub valid_until: Option<String>,
    /// Register name -> hex expectation (lowercased, `hex:` prefix stripped).
    pub measurements: std::collections::BTreeMap<String, String>,
    /// Canonical direct per-record TDX machine identity metadata. Presence and
    /// nullness are preserved so malformed blocks cannot downgrade to UNPINNED.
    pub machine_identity: Option<serde_json::Value>,
    /// Canonical direct custody metadata, inseparable from `machine_identity`.
    pub machine_custody: Option<serde_json::Value>,
    /// Legacy nested attestation container, retained only to reject obsolete
    /// identity placement rather than silently treating it as absent.
    pub attestation: Option<serde_json::Value>,
}

fn parse_rfc3339(value: &str) -> Option<time::OffsetDateTime> {
    let bytes = value.as_bytes();
    let numeric_offset = bytes.len() >= 6
        && matches!(bytes[bytes.len() - 6], b'+' | b'-')
        && bytes[bytes.len() - 3] == b':';
    if bytes.len() < 20
        || bytes.get(10) != Some(&b'T')
        || (!value.ends_with('Z') && !numeric_offset)
    {
        return None;
    }
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
}

/// Parse every `records[]` entry before measurement selection. A malformed
/// record is an error rather than an item to silently discard: dropping an
/// identity-bearing record could otherwise select a same-measurement legacy
/// record and downgrade the result to UNPINNED.
pub fn registry_records(doc: &serde_json::Value) -> Result<Vec<Record>, RegistryError> {
    let arr = doc
        .get("records")
        .and_then(|r| r.as_array())
        .ok_or_else(|| {
            RegistryError::Rejected("registry-records: records must be an array".to_string())
        })?;
    arr.iter()
        .enumerate()
        .map(|(index, r)| {
            let obj = r.as_object().ok_or_else(|| {
                RegistryError::Rejected(format!(
                    "registry-records: records[{index}] must be an object"
                ))
            })?;
            let id = obj
                .get("id")
                .and_then(|value| value.as_str())
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    RegistryError::Rejected(format!(
                        "registry-records: records[{index}].id must be a nonempty string"
                    ))
                })?
                .to_string();
            let tee = obj
                .get("tee")
                .and_then(|value| value.as_str())
                .filter(|tee| *tee == "tdx")
                .ok_or_else(|| {
                    RegistryError::Rejected(format!(
                        "registry-records: records[{index}].tee must be exactly 'tdx'"
                    ))
                })?
                .to_string();
            let status = obj
                .get("status")
                .and_then(|value| value.as_str())
                .filter(|status| {
                    matches!(*status, "active" | "deprecated" | "revoked" | "retired")
                })
                .ok_or_else(|| {
                    RegistryError::Rejected(format!(
                        "registry-records: records[{index}].status must be one of active, deprecated, revoked, retired"
                    ))
                })?
                .to_string();
            let valid_until = match obj.get("valid_until") {
                None => None,
                Some(value) => {
                    let value = value
                        .as_str()
                        .filter(|value| !value.is_empty() && parse_rfc3339(value).is_some())
                        .ok_or_else(|| {
                            RegistryError::Rejected(format!(
                                "registry-records: records[{index}].valid_until must be absent or a nonempty RFC3339 string"
                            ))
                        })?;
                    Some(value.to_string())
                }
            };
            let measurement_values = obj
                .get("measurements")
                .and_then(|value| value.as_object())
                .filter(|measurements| !measurements.is_empty())
                .ok_or_else(|| {
                    RegistryError::Rejected(format!(
                        "registry-records: records[{index}].measurements must be a nonempty object"
                    ))
                })?;
            let mut measurements = std::collections::BTreeMap::new();
            for (name, value) in measurement_values {
                let expectation = value
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        RegistryError::Rejected(format!(
                            "registry-records: records[{index}].measurements.{name} must be a nonempty string"
                        ))
                    })?;
                let normalized = expectation.strip_prefix("hex:").unwrap_or(expectation);
                if !name.starts_with('_')
                    && (expectation.trim().is_empty() || normalized.trim().is_empty())
                {
                    return Err(RegistryError::Rejected(format!(
                        "registry-records: records[{index}].measurements.{name} must have a non-whitespace value after one optional 'hex:' prefix"
                    )));
                }
                measurements.insert(name.clone(), normalized.to_lowercase());
            }
            Ok(Record {
                machine_identity: obj.get("machine_identity").cloned(),
                machine_custody: obj.get("machine_custody").cloned(),
                attestation: obj.get("attestation").cloned(),
                id,
                tee,
                status,
                valid_until,
                measurements,
            })
        })
        .collect()
}

fn is_active(rec: &Record, now: time::OffsetDateTime) -> Result<bool, RegistryError> {
    let valid_until = match &rec.valid_until {
        Some(until) => Some(parse_rfc3339(until).ok_or_else(|| {
            RegistryError::Rejected(format!(
                "record {}: valid_until must be an RFC3339 timestamp",
                rec.id
            ))
        })?),
        None => None,
    };
    let status = rec.status.to_lowercase();
    if matches!(status.as_str(), "deprecated" | "revoked" | "retired") {
        return Ok(false);
    }
    Ok(match valid_until {
        Some(until) => until > now,
        None => true,
    })
}

/// Match live TDX registers against ANY active record and return that exact
/// record, including its identity metadata. `regs` maps
/// `mrtd|rtmr0..3|mrconfigid` -> hex. A record matches
/// when every field it declares is present and equal. Records outside their
/// `valid_until` window are deprecated and skipped (90-day lifecycle).
///
/// Fail-closed (CVE-2026-92702 / CVE-2026-100833 class): an empty or `_`-prefixed
/// expectation is an ERROR (not a silent skip), so a record can never "match"
/// on zero compared fields. Zero matching records → `Rejected`, never accept.
pub fn match_any_active_record_with_identity<'a>(
    regs: &std::collections::BTreeMap<String, String>,
    records: &'a [Record],
    now_iso: &str,
) -> Result<&'a Record, RegistryError> {
    let now = parse_rfc3339(now_iso).ok_or_else(|| {
        RegistryError::Rejected(
            "registry-invalid-now: now must be an RFC3339 timestamp".to_string(),
        )
    })?;
    let mut active_checked = 0;
    let mut matches = Vec::new();
    for rec in records {
        if !is_active(rec, now)? {
            continue;
        }
        active_checked += 1;
        let mut compared = 0;
        let mut mismatches = Vec::new();
        for (name, expected) in &rec.measurements {
            if name.starts_with('_') {
                // Metadata key (capture notes) — not an expectation.
                continue;
            }
            if expected.is_empty() {
                return Err(RegistryError::Rejected(format!(
                    "record {}: empty expectation for {name} (fail-closed: a blank expectation must not be skipped)",
                    rec.id
                )));
            }
            match regs.get(name) {
                Some(got) if !got.is_empty() && got == expected => compared += 1,
                Some(got) if got.is_empty() => {
                    return Err(RegistryError::Rejected(format!(
                        "observed register {name} is empty (fail-closed: zero-length input must not match)"
                    )));
                }
                Some(got) => {
                    compared += 1;
                    mismatches.push(format!(
                        "{name}-drift: got {}.. expected {}..",
                        &got[..got.len().min(16)],
                        &expected[..expected.len().min(16)]
                    ));
                }
                None => mismatches.push(format!("{name}-absent")),
            }
        }
        if compared > 0 && mismatches.is_empty() {
            matches.push(rec);
        }
    }
    if let Some(first) = matches.first() {
        if matches.iter().skip(1).any(|record| {
            record.machine_identity != first.machine_identity
                || record.machine_custody != first.machine_custody
                || record.attestation != first.attestation
        }) {
            return Err(RegistryError::Rejected(format!(
                "registry-ambiguous-match: {} active measurement-matching records carry different identity/custody metadata",
                matches.len()
            )));
        }
        return Ok(first);
    }
    if active_checked == 0 {
        return Err(RegistryError::Rejected(
            "registry-no-active-record: every record is deprecated/expired".to_string(),
        ));
    }
    Err(RegistryError::Rejected(format!(
        "registry-no-match: live registers match no active record ({active_checked} active checked)"
    )))
}

/// Compatibility wrapper returning only the selected record id. New identity
/// consumers should use `match_any_active_record_with_identity` so the exact
/// signature-covered identity metadata travels with the measurement match.
pub fn match_any_active_record(
    regs: &std::collections::BTreeMap<String, String>,
    records: &[Record],
    now_iso: &str,
) -> Result<String, RegistryError> {
    match_any_active_record_with_identity(regs, records, now_iso).map(|record| record.id.clone())
}

/// Extract the TDX registers from a relayed backend evidence node
/// (`evidence.tdx.regs` or `evidence.claims.quote.body.*`). Returns empty when
/// absent (an SNP backend has no TDX registers).
pub fn tdx_regs(evidence: &serde_json::Value) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let body = evidence.get("tdx").and_then(|t| t.get("regs")).or_else(|| {
        evidence
            .get("claims")
            .and_then(|c| c.get("quote"))
            .and_then(|q| q.get("body"))
    });
    let Some(body) = body.and_then(|b| b.as_object()) else {
        return out;
    };
    for (src, dst) in [
        ("mr_td", "mrtd"),
        ("rt_mr0", "rtmr0"),
        ("rt_mr1", "rtmr1"),
        ("rt_mr2", "rtmr2"),
        ("rt_mr3", "rtmr3"),
        ("mr_config_id", "mrconfigid"),
    ] {
        if let Some(v) = body.get(src).and_then(|x| x.as_str()) {
            let v = v.trim().to_lowercase();
            if v.chars().all(|c| c.is_ascii_hexdigit()) && !v.is_empty() {
                out.insert(dst.to_string(), v);
            }
        }
    }
    out
}

pub const SNP_MACHINE_IDENTITY_SCHEMA: &str = "kubetee.snp-instance-identities/1";
pub const SNP_CHIP_ID_TYPE: &str = "amd-sev-snp-chip-id";
pub const SNP_IDENTITY_CAPTURE_SOURCE: &str = "authenticated-snp-attestation-report";

/// Versioned optional SNP machine-identity pin (`kubetee.snp-instance-identities/1`,
/// documented in `kubetee-subnet/docs/ATTESTATION-SPEC-v2.md` §5). Custody is a
/// separate provenance object and never supplies the cryptographic CHIP_ID.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpMachineIdentity {
    pub schema: String,
    pub policy: String,
    pub active: Vec<SnpActiveIdentity>,
    pub revoked: Vec<SnpRevokedIdentity>,
    pub capture: SnpIdentityCapture,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpActiveIdentity {
    #[serde(rename = "type")]
    pub identity_type: String,
    pub chip_id: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpRevokedIdentity {
    #[serde(rename = "type")]
    pub identity_type: String,
    pub chip_id: String,
    pub revoked_at: String,
    pub reason: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpIdentityCapture {
    pub captured_at: String,
    pub source: String,
    pub report_sha256: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpMachineCustody {
    pub custodian: String,
    pub inventory_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnpIdentityMatch {
    Unpinned,
    Pinned { chip_id: String },
}

/// How a signed SNP reference admitted an authenticated report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnpReleaseMatch {
    /// The document has no `release_measurements`: the report matches its
    /// single current tuple (the original contract).
    Current,
    /// The report's launch measurement and HOST_DATA equal exactly one entry
    /// of the signed `release_measurements` allowlist, which names this image.
    Release { image_ref: String },
}

const RELEASE_IMAGE_REPOSITORY: &str = "ghcr.io/kubetee-ai/litellm-database:";
const RELEASE_ENTRY_FIELDS: [&str; 5] = [
    "image_ref",
    "measurement",
    "host_data",
    "measured_at",
    "pods",
];
const RELEASE_DERIVATION_FIELDS: [&str; 8] = [
    "kind",
    "staging_host_data",
    "staging_measured_at",
    "fleet_repository",
    "fleet_commit",
    "initdata_path",
    "website_run_id",
    "derived_at",
];
const RELEASE_DERIVATION_KIND: &str = "production-initdata-from-staging-measurement";
const RELEASE_DERIVATION_FLEET_REPOSITORY: &str = "pamanseau/fleet-kubetee";
const RELEASE_DERIVATION_INITDATA_PATH: &str =
    "infrastructure/kubetee/infrastructure/litellm/production/initdata-litellm.toml";

/// One validated `release_measurements` entry: the admission tuple and the
/// image it names.
struct ReleaseEntry<'a> {
    image_ref: &'a str,
    measurement: &'a str,
    host_data: &'a str,
}

fn release_error(message: impl Into<String>) -> RegistryError {
    RegistryError::Rejected(format!("release_measurements: {}", message.into()))
}

fn release_text<'a>(
    entry: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<&'a str, RegistryError> {
    entry
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| release_error(format!("{field} must be a string")))
}

/// The publisher's timestamp grammar (`[Tt]`, `[Zz]` or a numeric offset).
fn release_time_is_valid(value: &str) -> bool {
    parse_rfc3339(&value.to_ascii_uppercase()).is_some()
}

fn is_release_image_ref(value: &str) -> bool {
    let Some((tag, digest)) = value
        .strip_prefix(RELEASE_IMAGE_REPOSITORY)
        .and_then(|rest| rest.split_once("@sha256:"))
    else {
        return false;
    };
    !tag.is_empty()
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
        && is_lowercase_hex(digest, 64)
}

fn is_release_pod_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2
        && (bytes[0].is_ascii_digit() || bytes[0].is_ascii_lowercase())
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_digit() || byte.is_ascii_lowercase() || matches!(byte, b'.' | b'-')
        })
}

fn validate_release_pods(value: Option<&serde_json::Value>) -> Result<(), RegistryError> {
    let pods = value
        .and_then(serde_json::Value::as_array)
        .filter(|pods| !pods.is_empty())
        .ok_or_else(|| release_error("pods must be a non-empty array"))?;
    let names = pods
        .iter()
        .map(|pod| pod.as_str().filter(|name| is_release_pod_name(name)))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| release_error("pods must name valid pod identities"))?;
    if names
        .iter()
        .enumerate()
        .any(|(index, name)| names[..index].contains(name))
    {
        return Err(release_error("pods must be distinct"));
    }
    Ok(())
}

/// A derived production entry, held to the publisher's derivation contract.
fn validate_release_derivation(
    value: &serde_json::Value,
    host_data: &str,
    measured_at: &str,
) -> Result<(), RegistryError> {
    let derivation = value
        .as_object()
        .filter(|derivation| {
            derivation.len() == RELEASE_DERIVATION_FIELDS.len()
                && RELEASE_DERIVATION_FIELDS
                    .iter()
                    .all(|field| derivation.contains_key(*field))
        })
        .ok_or_else(|| {
            release_error(format!(
                "derivation must contain exactly {}",
                RELEASE_DERIVATION_FIELDS.join(", ")
            ))
        })?;
    if release_text(derivation, "kind")? != RELEASE_DERIVATION_KIND {
        return Err(release_error("unknown derivation kind"));
    }
    let staging_host_data = release_text(derivation, "staging_host_data")?;
    if !is_lowercase_hex(staging_host_data, 64) {
        return Err(release_error(
            "staging_host_data must be 64 lowercase hexadecimal characters",
        ));
    }
    if staging_host_data == host_data {
        return Err(release_error(
            "a derived entry must not repeat the staging host_data",
        ));
    }
    let staging_measured_at = release_text(derivation, "staging_measured_at")?;
    if !release_time_is_valid(staging_measured_at) || staging_measured_at != measured_at {
        return Err(release_error(
            "a derived entry keeps the staging measured_at",
        ));
    }
    if !release_time_is_valid(release_text(derivation, "derived_at")?) {
        return Err(release_error("derived_at must be an RFC 3339 timestamp"));
    }
    if release_text(derivation, "fleet_repository")? != RELEASE_DERIVATION_FLEET_REPOSITORY {
        return Err(release_error(
            "derivation names an unexpected Fleet repository",
        ));
    }
    if !is_lowercase_hex(release_text(derivation, "fleet_commit")?, 40) {
        return Err(release_error("fleet_commit must be a 40-hex commit id"));
    }
    if release_text(derivation, "initdata_path")? != RELEASE_DERIVATION_INITDATA_PATH {
        return Err(release_error(
            "derivation names an unexpected InitData path",
        ));
    }
    if !derivation
        .get("website_run_id")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|run_id| run_id >= 1)
    {
        return Err(release_error("website_run_id must be a positive integer"));
    }
    Ok(())
}

/// Validate the WHOLE signed allowlist before any selection: a malformed or
/// repeated entry rejects the document instead of being skipped.
fn release_entries(value: &serde_json::Value) -> Result<Vec<ReleaseEntry<'_>>, RegistryError> {
    let items = value
        .as_array()
        .filter(|items| !items.is_empty())
        .ok_or_else(|| release_error("must be a non-empty array"))?;
    let mut entries: Vec<ReleaseEntry<'_>> = Vec::with_capacity(items.len());
    for item in items {
        let entry = item
            .as_object()
            .filter(|entry| {
                RELEASE_ENTRY_FIELDS
                    .iter()
                    .all(|field| entry.contains_key(*field))
                    && entry.keys().all(|key| {
                        RELEASE_ENTRY_FIELDS.contains(&key.as_str()) || key == "derivation"
                    })
            })
            .ok_or_else(|| {
                release_error(
                    "entries must contain only image_ref, measurement, host_data, measured_at, \
                     pods and an optional derivation",
                )
            })?;
        let image_ref = release_text(entry, "image_ref")?;
        if !is_release_image_ref(image_ref) {
            return Err(release_error(
                "image_ref must name the full LiteLLM tag and digest",
            ));
        }
        let measurement = release_text(entry, "measurement")?;
        if !is_lowercase_hex(measurement, 96) {
            return Err(release_error(
                "measurement must be 96 lowercase hexadecimal characters",
            ));
        }
        let host_data = release_text(entry, "host_data")?;
        if !is_lowercase_hex(host_data, 64) {
            return Err(release_error(
                "host_data must be 64 lowercase hexadecimal characters",
            ));
        }
        let measured_at = release_text(entry, "measured_at")?;
        if !release_time_is_valid(measured_at) {
            return Err(release_error("measured_at must be an RFC 3339 timestamp"));
        }
        validate_release_pods(entry.get("pods"))?;
        if let Some(derivation) = entry.get("derivation") {
            validate_release_derivation(derivation, host_data, measured_at)?;
        }
        if entries.iter().any(|seen| {
            seen.image_ref == image_ref
                && seen.measurement == measurement
                && seen.host_data == host_data
        }) {
            return Err(release_error("an entry repeats a release identity"));
        }
        entries.push(ReleaseEntry {
            image_ref,
            measurement,
            host_data,
        });
    }
    Ok(entries)
}

fn match_report_version(report: &SnpReport, snp: &serde_json::Value) -> Result<(), RegistryError> {
    if let Some(rv) = snp.get("report_version").and_then(|x| x.as_u64())
        && rv != u64::from(report.version)
    {
        return Err(RegistryError::Rejected(format!(
            "snp.report_version mismatch: got {}, expected {rv}",
            report.version
        )));
    }
    Ok(())
}

/// Admit an authenticated report against a signed SNP reference.
///
/// When the document carries `release_measurements`, that signed allowlist
/// is the admission contract: the report's launch measurement and HOST_DATA
/// must equal exactly one entry, whatever the document's current tuple is.
/// Staging releases and both generations of a production rollout are
/// entries of the same list. A document without the list keeps the original
/// contract and must match its single current tuple. Callers must
/// authenticate the AMD report and the document signature first.
pub fn match_snp_release(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<SnpReleaseMatch, RegistryError> {
    let Some(allowlist) = reference.get("release_measurements") else {
        match_current_tuple(report, reference)?;
        return Ok(SnpReleaseMatch::Current);
    };
    let entries = release_entries(allowlist)?;
    let snp = reference
        .get("snp")
        .ok_or_else(|| RegistryError::Rejected("reference has no snp member".to_string()))?;
    match_report_version(report, snp)?;
    let measurement = hex::encode(report.measurement);
    let host_data = hex::encode(report.host_data);
    let mut members = entries
        .iter()
        .filter(|entry| entry.measurement == measurement && entry.host_data == host_data);
    match (members.next(), members.next()) {
        (Some(entry), None) => Ok(SnpReleaseMatch::Release {
            image_ref: entry.image_ref.to_string(),
        }),
        (None, _) => Err(RegistryError::Rejected(format!(
            "no signed release entry lists launch measurement {measurement} with host_data {host_data}"
        ))),
        (Some(_), Some(_)) => Err(RegistryError::Rejected(format!(
            "ambiguous: several signed release entries list launch measurement {measurement} \
             with host_data {host_data}"
        ))),
    }
}

/// Match the launch measurements independently of the optional identity pin.
pub(crate) fn match_snp_measurements(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<(), RegistryError> {
    match_snp_release(report, reference).map(|_| ())
}

/// The original single-tuple contract, for documents without an allowlist.
fn match_current_tuple(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<(), RegistryError> {
    let snp = reference
        .get("snp")
        .ok_or_else(|| RegistryError::Rejected("reference has no snp member".to_string()))?;

    let expected_m = snp
        .get("launch_measurement")
        .and_then(|l| l.get("sha384"))
        .and_then(|x| x.as_str())
        .ok_or_else(|| {
            RegistryError::Rejected("reference has no snp.launch_measurement.sha384".to_string())
        })?
        .trim_start_matches("sha384:")
        .to_lowercase();
    let got_m = hex::encode(report.measurement);
    if got_m != expected_m {
        return Err(RegistryError::Rejected(format!(
            "snp.launch_measurement drift: got {got_m}, expected {expected_m}"
        )));
    }

    let expected_hd = snp
        .get("host_data")
        .and_then(|h| h.get("sha384_uncompressed_initdata_toml_prefix32"))
        .and_then(|x| x.as_str())
        .ok_or_else(|| {
            RegistryError::Rejected("reference has no snp.host_data prefix32".to_string())
        })?
        .trim_start_matches("sha384:")
        .to_lowercase();
    let got_hd = hex::encode(report.host_data);
    if got_hd != expected_hd {
        return Err(RegistryError::Rejected(format!(
            "snp.host_data drift: got {got_hd}, expected {expected_hd}"
        )));
    }

    match_report_version(report, snp)
}

// ---------------------------------------------------------------------------
// SNP guest policy, VMPL and TCB minimum (signed `snp.policy`, `snp.vmpl`,
// `snp.tcb`). The AMD report signature covers the report's `policy`, `vmpl`
// and `reported_tcb`; these checks compare them with the signed reference.
// ---------------------------------------------------------------------------

/// SNP guest policy bits (SEV-SNP Firmware ABI, GUEST_POLICY).
pub const POLICY_SMT: u64 = 1 << 16;
pub const POLICY_MIGRATE_MA: u64 = 1 << 18;
pub const POLICY_DEBUG: u64 = 1 << 19;

fn platform_error(check: &str, message: impl Into<String>) -> RegistryError {
    RegistryError::Rejected(format!("{check}: {}", message.into()))
}

/// The report-only guest invariants, enforced with or without a reference:
/// the debug bit and the migration-agent bit must be clear, and the report
/// must come from VMPL 0. A debug guest lets the host read and change guest
/// memory, so it is never a confidential guest whatever else matches.
pub fn check_snp_guest_invariants(report: &SnpReport) -> Result<(), RegistryError> {
    if report.policy & POLICY_DEBUG != 0 {
        return Err(platform_error(
            "snp-guest-policy",
            format!(
                "report policy 0x{:016x} allows debugging (bit 19 set)",
                report.policy
            ),
        ));
    }
    if report.policy & POLICY_MIGRATE_MA != 0 {
        return Err(platform_error(
            "snp-guest-policy",
            format!(
                "report policy 0x{:016x} allows a migration agent (bit 18 set)",
                report.policy
            ),
        ));
    }
    if report.vmpl != 0 {
        return Err(platform_error(
            "snp-vmpl",
            format!("report vmpl {} is not 0", report.vmpl),
        ));
    }
    Ok(())
}

fn policy_bool(
    policy: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<bool, RegistryError> {
    policy
        .get(key)
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| {
            platform_error(
                "snp-guest-policy",
                format!("reference snp.policy.{key} is not a boolean"),
            )
        })
}

fn policy_byte(
    policy: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u64, RegistryError> {
    policy
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .filter(|value| *value <= 0xff)
        .ok_or_else(|| {
            platform_error(
                "snp-guest-policy",
                format!("reference snp.policy.{key} is not an integer 0..=255"),
            )
        })
}

/// Compare the report's guest policy with the signed `snp.policy`.
///
/// The reference must describe one exact policy: `guest_policy` as `0x` and
/// 16 lowercase hex digits, with `debug_allowed` and `migrate_ma_allowed`
/// false and every descriptive field equal to the bit it names. The report's
/// policy must equal `guest_policy`. Returns that policy.
pub fn match_snp_guest_policy(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<u64, RegistryError> {
    let policy = reference
        .pointer("/snp/policy")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            platform_error(
                "snp-guest-policy",
                "reference has no snp.policy object (fail-closed)",
            )
        })?;
    const FIELDS: [&str; 6] = [
        "debug_allowed",
        "migrate_ma_allowed",
        "smt_allowed",
        "guest_abi_major",
        "guest_abi_minor",
        "guest_policy",
    ];
    if policy.len() != FIELDS.len() || !FIELDS.iter().all(|key| policy.contains_key(*key)) {
        return Err(platform_error(
            "snp-guest-policy",
            "reference snp.policy must have exactly debug_allowed, migrate_ma_allowed, \
             smt_allowed, guest_abi_major, guest_abi_minor and guest_policy",
        ));
    }
    let text = policy
        .get("guest_policy")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            platform_error(
                "snp-guest-policy",
                "reference snp.policy.guest_policy is not a string",
            )
        })?;
    let digits = text
        .strip_prefix("0x")
        .filter(|digits| is_lowercase_hex(digits, 16))
        .ok_or_else(|| {
            platform_error(
                "snp-guest-policy",
                "reference snp.policy.guest_policy is not 0x and 16 lowercase hex digits",
            )
        })?;
    let expected = u64::from_str_radix(digits, 16).map_err(|_| {
        platform_error(
            "snp-guest-policy",
            "reference snp.policy.guest_policy is not hex",
        )
    })?;
    let debug = policy_bool(policy, "debug_allowed")?;
    let migrate = policy_bool(policy, "migrate_ma_allowed")?;
    let smt = policy_bool(policy, "smt_allowed")?;
    let major = policy_byte(policy, "guest_abi_major")?;
    let minor = policy_byte(policy, "guest_abi_minor")?;
    if debug || migrate {
        return Err(platform_error(
            "snp-guest-policy",
            "reference snp.policy allows debugging or a migration agent (fail-closed)",
        ));
    }
    let consistent = (expected & POLICY_DEBUG != 0) == debug
        && (expected & POLICY_MIGRATE_MA != 0) == migrate
        && (expected & POLICY_SMT != 0) == smt
        && (expected >> 8) & 0xff == major
        && expected & 0xff == minor;
    if !consistent {
        return Err(platform_error(
            "snp-guest-policy",
            format!("reference snp.policy fields disagree with guest_policy 0x{expected:016x}"),
        ));
    }
    if report.policy != expected {
        return Err(platform_error(
            "snp-guest-policy",
            format!(
                "report policy 0x{:016x} != signed guest_policy 0x{expected:016x}",
                report.policy
            ),
        ));
    }
    Ok(expected)
}

/// Compare the report's VMPL with the signed `snp.vmpl`, which must be 0.
pub fn match_snp_vmpl(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<u32, RegistryError> {
    let expected = reference
        .pointer("/snp/vmpl")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            platform_error(
                "snp-vmpl",
                "reference has no integer snp.vmpl (fail-closed)",
            )
        })?;
    if expected != 0 {
        return Err(platform_error(
            "snp-vmpl",
            format!("reference snp.vmpl {expected} is not 0 (fail-closed)"),
        ));
    }
    if u64::from(report.vmpl) != expected {
        return Err(platform_error(
            "snp-vmpl",
            format!("report vmpl {} != signed vmpl {expected}", report.vmpl),
        ));
    }
    Ok(report.vmpl)
}

/// The signed TCB minimum (`snp.tcb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnpTcbMinimum {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

/// Compare every TCB version in the report with the minimum `snp.tcb`.
///
/// `reported_tcb` is the TCB the VCEK was derived for, and
/// `snp::verify_vcek_binds_report` has bound it to the certificate, so a
/// platform cannot raise it above what its firmware runs. `committed_tcb`,
/// `launch_tcb` and `current_tcb` are covered by the same AMD signature and
/// are held to the same minimum: a guest launched under older firmware and
/// then hot-updated has a `launch_tcb` below it. The reference must carry
/// exactly `source`, `bootloader`, `tee`, `snp` and `microcode`; each SPL of
/// each TCB version must be at least the minimum, compared component by
/// component. A report that carries an `fmc` SPL (Turin) in any of them fails
/// closed: the reference format has no minimum for it.
pub fn match_snp_tcb_minimum(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<SnpTcbMinimum, RegistryError> {
    let tcb = reference
        .pointer("/snp/tcb")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            platform_error(
                "snp-tcb-minimum",
                "reference has no snp.tcb object (fail-closed)",
            )
        })?;
    const FIELDS: [&str; 5] = ["source", "bootloader", "tee", "snp", "microcode"];
    if tcb.len() != FIELDS.len() || !FIELDS.iter().all(|key| tcb.contains_key(*key)) {
        return Err(platform_error(
            "snp-tcb-minimum",
            "reference snp.tcb must have exactly source, bootloader, tee, snp and microcode",
        ));
    }
    if !tcb.get("source").is_some_and(serde_json::Value::is_string) {
        return Err(platform_error(
            "snp-tcb-minimum",
            "reference snp.tcb.source is not a string",
        ));
    }
    let spl = |key: &str| -> Result<u8, RegistryError> {
        tcb.get(key)
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u8::try_from(value).ok())
            .ok_or_else(|| {
                platform_error(
                    "snp-tcb-minimum",
                    format!("reference snp.tcb.{key} is not an integer 0..=255"),
                )
            })
    };
    let minimum = SnpTcbMinimum {
        bootloader: spl("bootloader")?,
        tee: spl("tee")?,
        snp: spl("snp")?,
        microcode: spl("microcode")?,
    };
    let versions = [
        ("reported_tcb", report.reported_tcb),
        ("committed_tcb", report.committed_tcb),
        ("launch_tcb", report.launch_tcb),
        ("current_tcb", report.current_tcb),
    ];
    for (name, tcb) in versions {
        if tcb.fmc.is_some() {
            return Err(platform_error(
                "snp-tcb-minimum",
                format!(
                    "report {name} carries an fmc SPL but the reference publishes no fmc minimum (fail-closed)"
                ),
            ));
        }
        let present = |value: Option<u8>, key: &str| -> Result<u8, RegistryError> {
            value.ok_or_else(|| {
                platform_error("snp-tcb-minimum", format!("report {name} has no {key}"))
            })
        };
        let pairs = [
            (
                "bootloader",
                present(tcb.bootloader, "bootloader")?,
                minimum.bootloader,
            ),
            ("tee", tcb.tee, minimum.tee),
            ("snp", tcb.snp, minimum.snp),
            (
                "microcode",
                present(tcb.microcode, "microcode")?,
                minimum.microcode,
            ),
        ];
        for (key, got, floor) in pairs {
            if got < floor {
                return Err(platform_error(
                    "snp-tcb-minimum",
                    format!("report {name} {key} {got} is below the minimum {floor}"),
                ));
            }
        }
    }
    Ok(minimum)
}

/// The authenticated reference document's own version and validity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceFreshness {
    pub version: u64,
    pub not_before: String,
}

/// Check `tee-measurements.json`'s own header: `schema` is
/// `kubetee.tee-measurements/2`, `status` is `active`, `not_before` is an
/// RFC 3339 instant at or before `now`, and `version` is a u64 at or above the
/// caller's floor (the highest reference version it has accepted before).
/// The floor is what rejects an older, validly signed document served again.
pub fn verify_reference_freshness(
    reference: &serde_json::Value,
    min_version: Option<u64>,
    now_iso: &str,
) -> Result<ReferenceFreshness, RegistryError> {
    let fail = |message: String| platform_error("reference-anti-rollback", message);
    if reference.get("schema").and_then(serde_json::Value::as_str) != Some(REFERENCE_SCHEMA) {
        return Err(fail(format!("reference schema is not {REFERENCE_SCHEMA}")));
    }
    match reference.get("status").and_then(serde_json::Value::as_str) {
        Some("active") => {}
        _ => return Err(fail("reference status is not active".to_string())),
    }
    let version = reference
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| fail("reference version is not a u64 integer".to_string()))?;
    let not_before_text = reference
        .get("not_before")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| fail("reference not_before is not a string".to_string()))?;
    let not_before = parse_rfc3339(not_before_text)
        .ok_or_else(|| fail("reference not_before is not an RFC 3339 timestamp".to_string()))?;
    let now = parse_rfc3339(now_iso)
        .ok_or_else(|| fail("verification time is not an RFC 3339 timestamp".to_string()))?;
    if not_before > now {
        return Err(fail(format!(
            "reference not_before {not_before_text} is after the verification time {now_iso}"
        )));
    }
    if let Some(floor) = min_version
        && version < floor
    {
        return Err(fail(format!(
            "reference version {version} is below the verifier's accepted floor {floor}"
        )));
    }
    Ok(ReferenceFreshness {
        version,
        not_before: not_before_text.to_string(),
    })
}

fn identity_error(message: impl Into<String>) -> RegistryError {
    RegistryError::Rejected(format!("snp-machine-identity: {}", message.into()))
}

fn custody_error(message: impl Into<String>) -> RegistryError {
    RegistryError::Rejected(format!("snp-machine-custody: {}", message.into()))
}

/// Strict lowercase-hex validation shared by the identity pin fields
/// (`chip_id` 128 hex chars / 64 bytes, `capture.report_sha256` 64 hex chars /
/// 32 bytes). Uppercase hex is rejected, never normalized.
fn is_lowercase_hex(value: &str, hex_chars: usize) -> bool {
    value.len() == hex_chars
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_chip_id(chip_id: &str, collection: &str) -> Result<(), RegistryError> {
    if !is_lowercase_hex(chip_id, 128) {
        return Err(identity_error(format!(
            "{collection} chip_id must be 128 lowercase hex characters (64 bytes)"
        )));
    }
    Ok(())
}

fn validate_identity_type(identity_type: &str, collection: &str) -> Result<(), RegistryError> {
    if identity_type != SNP_CHIP_ID_TYPE {
        return Err(identity_error(format!(
            "{collection} type must be {SNP_CHIP_ID_TYPE}: {identity_type}"
        )));
    }
    Ok(())
}

fn validate_identity_metadata(
    identity: &SnpMachineIdentity,
    custody: &SnpMachineCustody,
) -> Result<(), RegistryError> {
    if identity.schema != SNP_MACHINE_IDENTITY_SCHEMA {
        return Err(identity_error(format!(
            "schema mismatch: {}",
            identity.schema
        )));
    }
    if identity.policy != "required" {
        return Err(identity_error(format!(
            "policy must be required: {}",
            identity.policy
        )));
    }
    if identity.active.is_empty() {
        return Err(identity_error("has no active entries"));
    }
    for entry in &identity.active {
        validate_identity_type(&entry.identity_type, "active")?;
        validate_chip_id(&entry.chip_id, "active")?;
    }
    for entry in &identity.revoked {
        validate_identity_type(&entry.identity_type, "revoked")?;
        validate_chip_id(&entry.chip_id, "revoked")?;
        if entry.revoked_at.trim().is_empty() {
            return Err(identity_error("revoked_at must be nonempty"));
        }
        if entry.reason.trim().is_empty() {
            return Err(identity_error("reason must be nonempty"));
        }
    }
    if identity.capture.captured_at.trim().is_empty() {
        return Err(identity_error("capture.captured_at must be nonempty"));
    }
    if identity.capture.source != SNP_IDENTITY_CAPTURE_SOURCE {
        return Err(identity_error(format!(
            "capture.source must name an authenticated report: {}",
            identity.capture.source
        )));
    }
    let digest = identity
        .capture
        .report_sha256
        .strip_prefix("sha256:")
        .unwrap_or("");
    if !is_lowercase_hex(digest, 64) {
        return Err(identity_error(
            "capture.report_sha256 must be sha256 plus 64 lowercase hex characters",
        ));
    }
    if custody.custodian.trim().is_empty() {
        return Err(custody_error("custodian must be nonempty"));
    }
    if custody.inventory_ref.trim().is_empty() {
        return Err(custody_error("inventory_ref must be nonempty"));
    }
    Ok(())
}

/// Match an authenticated report against the optional machine-identity pin.
/// The two legacy-absent fields are explicitly unpinned; present identity and
/// custody are coupled and fully validated before any CHIP_ID comparison.
///
/// Callers must authenticate BOTH inputs before invoking this: the report via
/// the AMD chain + report signature, and the reference document via its
/// Ed25519 signature against an externally pinned key. This function cannot
/// tell whether its `reference` argument was authenticated (see `verify()` in
/// `lib.rs`, which gates on both).
pub fn match_snp_machine_identity(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<SnpIdentityMatch, RegistryError> {
    let attestation = reference
        .get("attestation")
        .and_then(serde_json::Value::as_object);
    let identity_value = attestation.and_then(|value| value.get("machine_identity"));
    let custody_value = attestation.and_then(|value| value.get("machine_custody"));
    let (Some(identity_value), Some(custody_value)) = (identity_value, custody_value) else {
        if identity_value.is_none() && custody_value.is_none() {
            return Ok(SnpIdentityMatch::Unpinned);
        }
        return Err(custody_error(
            "and machine_identity must either both be present or both be absent",
        ));
    };
    let identity: SnpMachineIdentity = serde_json::from_value(identity_value.clone())
        .map_err(|error| identity_error(format!("malformed: {error}")))?;
    let custody: SnpMachineCustody = serde_json::from_value(custody_value.clone())
        .map_err(|error| custody_error(format!("malformed: {error}")))?;
    validate_identity_metadata(&identity, &custody)?;

    let got_chip_id = hex::encode(report.chip_id);
    if identity
        .revoked
        .iter()
        .any(|entry| entry.chip_id == got_chip_id)
    {
        return Err(identity_error(format!(
            "revoked CHIP_ID presented: {got_chip_id}"
        )));
    }
    if identity
        .active
        .iter()
        .any(|entry| entry.chip_id == got_chip_id)
    {
        Ok(SnpIdentityMatch::Pinned {
            chip_id: got_chip_id,
        })
    } else {
        Err(identity_error(format!(
            "chip_id no match in active allowlist: {got_chip_id}"
        )))
    }
}

/// Match measurements and return whether the machine identity was pinned.
pub fn match_snp_reference_with_identity(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<SnpIdentityMatch, RegistryError> {
    match_snp_measurements(report, reference)?;
    match_snp_machine_identity(report, reference)
}

/// Match a live SNP report against its measurements and optional identity.
/// Callers must authenticate the AMD report before invoking this composite
/// check; absence of `attestation.machine_identity` is explicitly unpinned.
pub fn match_snp_reference(
    report: &SnpReport,
    reference: &serde_json::Value,
) -> Result<(), RegistryError> {
    match_snp_reference_with_identity(report, reference).map(|_| ())
}

// ---------------------------------------------------------------------------
// §3.2 registry anti-rollback: signed transition-hash chain (Contrast-style
// manifest history) + monotonic revision floor.
//
// Each published record-set is additionally bound to a `chain` member:
//     chain.content_hash           = sha256(jcs(doc-without-signature-and-chain))
//     chain.previous_transition    = the previous doc's `chain.transition_hash`
//                                    (genesis = 64 zeros)
//     chain.transition_hash        = sha256("kubetee.registry.transition/1"
//                                          ‖ framed(content_hash)
//                                          ‖ framed(previous_transition))
// The Ed25519 `signature` covers the doc minus `signature` (i.e. INCLUDING
// `chain`), so an attacker cannot splice a different history onto a signed
// record-set. A verifier that has ever seen revision N rejects anything with
// `version < N` and verifies each served revision's chain end-to-end.
// ---------------------------------------------------------------------------

/// Domain-separation tag for the registry transition hash.
pub const TRANSITION_TAG: &[u8] = b"kubetee.registry.transition/1";

/// The genesis `previous_transition_hash` (64 hex zeros).
pub const GENESIS_PREVIOUS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Compute `chain.content_hash` = `sha256(jcs(doc minus signature and chain))`.
pub fn content_hash(doc: &serde_json::Value) -> String {
    let mut unsigned = doc.clone();
    if let serde_json::Value::Object(ref mut map) = unsigned {
        map.remove("signature");
        map.remove("chain");
    }
    let mut hasher = Sha256::new();
    hasher.update(jcs(&unsigned).as_bytes());
    hex::encode(hasher.finalize())
}

/// Compute `chain.transition_hash` = `sha256(tag ‖ framed(content_hash) ‖
/// framed(previous_transition))` (hex, 64 chars).
pub fn transition_hash(content_hash_hex: &str, previous_transition_hex: &str) -> String {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(TRANSITION_TAG);
    for part in [
        content_hash_hex.as_bytes(),
        previous_transition_hex.as_bytes(),
    ] {
        preimage.extend_from_slice(&(part.len() as u64).to_be_bytes());
        preimage.extend_from_slice(part);
    }
    let mut hasher = Sha256::new();
    hasher.update(&preimage);
    hex::encode(hasher.finalize())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Verify one document's internal chain (if it carries one) and return its
/// `(content_hash, transition_hash, previous_transition_hash)`.
///
/// Fail-closed: a present-but-malformed `chain` member (missing/blank/wrong
/// length hash fields, or a transition_hash that doesn't reproduce) is an
/// error — never silently treated as "no chain" (that would be a downgrade
/// to the un-chained form, CVE-2026-100833 class).
pub fn verify_chain_links(
    doc: &serde_json::Value,
) -> Result<(String, String, String), RegistryError> {
    let Some(chain) = doc.get("chain").and_then(|c| c.as_object()) else {
        return Err(RegistryError::Rejected(
            "expectation-absent: registry has no chain member (anti-rollback chain required)"
                .to_string(),
        ));
    };
    let get = |k: &str| -> Result<&str, RegistryError> {
        chain
            .get(k)
            .and_then(|v| v.as_str())
            .filter(|s| is_hex64(s))
            .ok_or_else(|| {
                RegistryError::Rejected(format!("chain.{k} missing or not 64 hex chars"))
            })
    };
    let served_content = get("content_hash")?;
    let served_prev = get("previous_transition_hash")?;
    let served_transition = get("transition_hash")?;

    let computed_content = content_hash(doc);
    if computed_content != served_content {
        return Err(RegistryError::Rejected(format!(
            "chain.content_hash mismatch: computed {computed_content}, served {served_content}"
        )));
    }
    let computed_transition = transition_hash(served_content, served_prev);
    if computed_transition != served_transition {
        return Err(RegistryError::Rejected(format!(
            "chain.transition_hash mismatch: computed {computed_transition}, served {served_transition}"
        )));
    }
    Ok((
        computed_content,
        served_transition.to_string(),
        served_prev.to_string(),
    ))
}

/// Verify a served history of registry revisions (newest last or first —
/// ordered internally by `version`), enforcing:
///   1. Each revision's `chain` links `previous_transition_hash` to the
///      PREVIOUS revision's `transition_hash` (by ascending `version`),
///      genesis revision's `previous` == `GENESIS_PREVIOUS`.
///   2. **Monotonic floor**: if `min_revision` is set (the highest `version`
///      this verifier has ever accepted), every served revision with a lower
///      `version` is rejected outright — closing the "serve an old registry
///      to a revoked-record's verifier" hole.
///   3. The latest revision's chain terminates the verified run.
///
/// Returns the verified latest `(version, content_hash, transition_hash)`.
/// The content and transition digests identify the exact latest document;
/// callers selecting records from a separate `registry` input MUST bind that
/// input to all three values rather than comparing only its version.
pub fn verify_history(
    docs: &[&serde_json::Value],
    min_revision: Option<u64>,
) -> Result<(u64, String, String), RegistryError> {
    if docs.is_empty() {
        return Err(RegistryError::Rejected(
            "history-empty: no registry revisions served (fail-closed)".to_string(),
        ));
    }
    let mut keyed: Vec<(u64, &serde_json::Value)> = Vec::with_capacity(docs.len());
    for d in docs {
        let v = d
            .get("version")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| RegistryError::Rejected("revision missing version".to_string()))?;
        keyed.push((v, *d));
    }
    keyed.sort_by_key(|(v, _)| *v);

    // Monotonic floor: nothing below the verifier's high-water mark.
    if let Some(min) = min_revision {
        for (v, _) in &keyed {
            if *v < min {
                return Err(RegistryError::Rejected(format!(
                    "anti-rollback: served revision {v} is below the verifier's accepted floor {min}"
                )));
            }
        }
    }

    // Genesis check + sequential link check.
    let (first_version, first_doc) = keyed.first().expect("non-empty");
    let (first_content, first_transition, first_prev) = verify_chain_links(first_doc)?;
    if *first_version == 1 && first_prev != GENESIS_PREVIOUS {
        return Err(RegistryError::Rejected(
            "chain.genesis: revision 1 must chain from 64 zeros".to_string(),
        ));
    }
    let mut prev_content = first_content;
    let mut prev_transition = first_transition;
    let mut prev_version = *first_version;
    for (v, d) in keyed.iter().skip(1) {
        let (content, transition, prev) = verify_chain_links(d)?;
        if *v == prev_version {
            return Err(RegistryError::Rejected(format!(
                "duplicate revision {v} in served history"
            )));
        }
        if prev != prev_transition {
            return Err(RegistryError::Rejected(format!(
                "anti-rollback: revision {v} chains from {prev}, but revision {prev_version} transitioned to {prev_transition} (history spliced)"
            )));
        }
        prev_content = content;
        prev_transition = transition;
        prev_version = *v;
    }
    Ok((prev_version, prev_content, prev_transition))
}

/// Build the observed-registry `now` in the same `YYYY-MM-DDTHH:MM:SSZ` form
/// the registry's `valid_until` uses (UTC, second precision).
pub fn now_iso_utc() -> String {
    // Minimal UTC formatter without chrono (keeps the dependency tree lean).
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days as i64 + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mth <= 2 { y + 1 } else { y };
    format!("{y:04}-{mth:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}
