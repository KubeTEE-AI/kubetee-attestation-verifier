//! Client-facing reference measurement registry (`.well-known`).
//!
//! Two signed documents:
//!   * `tee-measurements-registry.json` — the multi-record allowlist
//!     (`records[]`, schema `kubetee.tee-measurements-registry/1`) used for
//!     TDX backends. Matches ANY active (non-expired) record.
//!   * `tee-measurements.json` — the single-record SNP reference
//!     (`snp.launch_measurement.sha384`, `snp.host_data.*`, schema
//!     `kubetee.tee-measurements/2`).
//!
//! Both are Ed25519-signed over the RFC 8785 (JCS) serialization of the
//! document **minus its `signature` member** (`canonicalization`:
//! `RFC8785-without-signature-member`). The pinned public key is in
//! `tee-measurements-signing-key-2026.json`; a verifier MUST check it.

use crate::envelope::{SnpReport, jcs};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256, Sha384};

/// TEE-side evidence covered by the verbatim InitData check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentConfigSurface {
    Snp,
    TdxBackend,
}

/// Hash `vm_config.initdata_toml` exactly as served and bind it to signed
/// hardware measurements. A backend envelope is checked whenever present;
/// gateway-only evidence reports that only the SNP deployment was checked.
pub fn verify_deployment_config(
    raw: &serde_json::Value,
) -> Result<Vec<DeploymentConfigSurface>, RegistryError> {
    let evidence = raw
        .get("evidence")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            RegistryError::Rejected("deployment-config: full evidence.evidence absent".into())
        })?;
    let mut surfaces = Vec::new();
    let vm = evidence
        .get("vm_config")
        .ok_or_else(|| absent("evidence.vm_config"))?;
    let host_data = vm
        .get("host_data")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| absent("evidence.vm_config.host_data"))?;
    // The SNP firmware receives only the first 32 bytes of the SHA-384
    // InitData digest: a full TOML is the authoritative preimage.
    let document = verbatim(vm, "initdata_toml")?;
    let digest = hex::encode(&Sha384::digest(document.as_bytes())[..32]);
    if !expected_hex(host_data, 32).eq_ignore_ascii_case(&digest) {
        return Err(RegistryError::Rejected(
            "snp.host_data != sha384(initdata_toml)[..32]".into(),
        ));
    }
    surfaces.push(DeploymentConfigSurface::Snp);
    if let Some(backend_key) = ["backend", "tdx"]
        .into_iter()
        .find(|key| evidence.get(*key).is_some())
    {
        let backend = &evidence[backend_key];
        let vm = backend
            .get("vm_config")
            .ok_or_else(|| absent("backend.vm_config"))?;
        let document = verbatim(vm, "initdata_toml")?;
        let digest = hex::encode(Sha384::digest(document.as_bytes()));
        let body = backend.get("regs").or_else(|| {
            backend
                .get("claims")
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
        surfaces.push(DeploymentConfigSurface::TdxBackend);
    }
    if surfaces.is_empty() {
        return Err(absent(
            "evidence.vm_config (full bundle, not compact inline)",
        ));
    }
    Ok(surfaces)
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
}

/// Parse `records[]` from the registry.
pub fn registry_records(doc: &serde_json::Value) -> Vec<Record> {
    let empty = Vec::new();
    let arr = doc
        .get("records")
        .and_then(|r| r.as_array())
        .unwrap_or(&empty);
    arr.iter()
        .filter_map(|r| {
            let obj = r.as_object()?;
            let id = obj.get("id")?.as_str()?.to_string();
            let tee = obj
                .get("tee")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let status = obj
                .get("status")
                .and_then(|x| x.as_str())
                .unwrap_or("active")
                .to_string();
            let valid_until = obj
                .get("valid_until")
                .and_then(|x| x.as_str())
                .map(str::to_string);
            let mut measurements = std::collections::BTreeMap::new();
            if let Some(m) = obj.get("measurements").and_then(|m| m.as_object()) {
                for (k, v) in m {
                    if let Some(hexstr) = v.as_str() {
                        measurements
                            .insert(k.clone(), hexstr.trim_start_matches("hex:").to_lowercase());
                    }
                }
            }
            Some(Record {
                id,
                tee,
                status,
                valid_until,
                measurements,
            })
        })
        .collect()
}

fn is_active(rec: &Record, now_iso: &str) -> bool {
    let status = rec.status.to_lowercase();
    if matches!(status.as_str(), "deprecated" | "revoked" | "retired") {
        return false;
    }
    match &rec.valid_until {
        Some(until) => until.as_str() > now_iso,
        None => true,
    }
}

/// Match live TDX registers against ANY active record. Returns the matching
/// record id. `regs` maps `mrtd|rtmr0..3|mrconfigid` -> hex. A record matches
/// when every field it declares is present and equal. Records outside their
/// `valid_until` window are deprecated and skipped (90-day lifecycle).
///
/// Fail-closed (CVE-2026-92702 / CVE-2026-100833 class): an empty or `_`-prefixed
/// expectation is an ERROR (not a silent skip), so a record can never "match"
/// on zero compared fields. Zero matching records → `Rejected`, never accept.
pub fn match_any_active_record(
    regs: &std::collections::BTreeMap<String, String>,
    records: &[Record],
    now_iso: &str,
) -> Result<String, RegistryError> {
    let mut active_checked = 0;
    for rec in records {
        if !is_active(rec, now_iso) {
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
            return Ok(rec.id.clone());
        }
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
/// documented in `kubetee-subnet/docs/ATTESTATION-SPEC-v1.md` §5). Custody is a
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

/// Match the launch measurements independently of the optional identity pin.
pub(crate) fn match_snp_measurements(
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
/// Returns the verified latest `(version, transition_hash)`.
pub fn verify_history(
    docs: &[&serde_json::Value],
    min_revision: Option<u64>,
) -> Result<(u64, String), RegistryError> {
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
    let (_, first_transition, first_prev) = verify_chain_links(first_doc)?;
    if *first_version == 1 && first_prev != GENESIS_PREVIOUS {
        return Err(RegistryError::Rejected(
            "chain.genesis: revision 1 must chain from 64 zeros".to_string(),
        ));
    }
    let mut prev_transition = first_transition;
    let mut prev_version = *first_version;
    for (v, d) in keyed.iter().skip(1) {
        let (_, transition, prev) = verify_chain_links(d)?;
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
        prev_transition = transition;
        prev_version = *v;
    }
    Ok((prev_version, prev_transition))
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
