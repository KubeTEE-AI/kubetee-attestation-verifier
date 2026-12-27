//! The backend evidence a KubeTEE gateway returns with a request.
//!
//! A client that sends `X-KubeTEE-Nonce: <64 hex>` with a request gets the
//! serving TDX backend's fresh evidence back in the response header
//! `X-KubeTEE-Backend-Evidence`: a base64url JSON object with the schema
//! `kubetee.tdx-evidence/1` (the raw quote, the event log, the statement the
//! quote commits and the keyset). [`verify_backend_evidence`] checks it:
//!
//!   1. the raw quote against Intel collateral ([`crate::tdx_dcap`]);
//!   2. the evidence against that quote: `report_data` is
//!      `SHA-256(statement) || nonce` for the nonce the caller sent, the
//!      statement's purpose and keyset digest, the event log replay;
//!   3. the launch registers, read from the verified quote and never from a
//!      JSON member, against the signed registry;
//!   4. the PIID of the quote's PCK certificate against the matched record's
//!      `machine_identity`, when the record pins one.
//!
//! Nothing is matched against the registry before the quote has verified, and
//! there is no path without Intel collateral.
//!
//! The result is a [`BackendVerdict`]. It separates three outcomes: a check
//! failed; no check failed and nothing was left open; no check failed and
//! some property was not shown ([`BackendVerdict::not_proven`]) or the caller
//! accepted a weaker Intel TCB status. Only the second is
//! [`BackendVerdict::complete`].

use crate::evidence_headers::{HeaderError, header_value};
use crate::registry::{self, RegistryError};
use crate::tdx_dcap::{self, IntelQuoteCollateral, TdxQuotePolicy, TdxTcbStatus, VerifiedTdxQuote};
use crate::tdx_identity::{TdxIdentityMatch, match_tdx_machine_identity};
use crate::{authenticate_registry, tdx_quote_step};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha384};

/// The request header that carries the caller's nonce (64 hex characters).
pub const NONCE_HEADER: &str = "X-KubeTEE-Nonce";
/// The response header that carries the backend evidence.
pub const BACKEND_EVIDENCE_HEADER: &str = "X-KubeTEE-Backend-Evidence";
/// The `schema` of the evidence object.
pub const TDX_EVIDENCE_SCHEMA: &str = "kubetee.tdx-evidence/1";
/// Largest header value [`decode_backend_evidence`] reads.
pub const MAX_BACKEND_EVIDENCE_LEN: usize = 1 << 20;
/// Process exit code of `verify-backend` when every check passed and nothing
/// was left open.
pub const EXIT_COMPLETE: i32 = 0;
/// Exit code when a check failed.
pub const EXIT_FAIL: i32 = 1;
/// Exit code when no check failed, but the run left a property unproven or
/// passed on an Intel TCB status the caller chose to accept. The verdict line
/// says which. It is not 0, so a caller that tests for success alone does not
/// take a partial result for a complete one.
pub const EXIT_NOT_PROVEN: i32 = 3;

/// The result of [`verify_backend_evidence`].
#[derive(Debug, Clone)]
pub struct BackendVerdict {
    /// No check failed. This alone does not say that everything was shown:
    /// see [`BackendVerdict::complete`].
    pub pass: bool,
    /// What the run did not prove, as named on the verdict line. Never empty
    /// today: this verifier has no GPU verification path, so "GPU evidence"
    /// is always listed.
    pub not_proven: Vec<String>,
    /// The Intel TCB status of the verified quote, when it is not `UpToDate`
    /// and passed only because the caller's policy accepts it.
    pub accepted_tcb_status: Option<String>,
    pub lines: Vec<String>,
}

impl BackendVerdict {
    pub fn report(&self) -> String {
        self.lines.join("\n")
    }

    /// No check failed, nothing was left unproven, and the platform's Intel
    /// TCB status is `UpToDate`.
    pub fn complete(&self) -> bool {
        self.pass && self.not_proven.is_empty() && self.accepted_tcb_status.is_none()
    }

    /// The exit code `verify-backend` returns for this verdict.
    pub fn exit_code(&self) -> i32 {
        if !self.pass {
            EXIT_FAIL
        } else if self.complete() {
            EXIT_COMPLETE
        } else {
            EXIT_NOT_PROVEN
        }
    }
}

/// The last line of a report. A pass that is not complete says why inside
/// the parenthesis: first what the caller accepted, then what was not proven.
fn verdict_line(
    pass: bool,
    quote_status: Option<TdxTcbStatus>,
    also_accepted: &[TdxTcbStatus],
    not_proven: &[String],
) -> String {
    if !pass {
        return "VERDICT FAIL backend-evidence".to_string();
    }
    let mut notes = Vec::new();
    match quote_status {
        Some(status) if status != TdxTcbStatus::UpToDate => {
            notes.push(format!("Intel TCB status {status} accepted by the caller"))
        }
        _ if !also_accepted.is_empty() => notes.push(format!(
            "the caller also accepts Intel TCB status {}, this quote is UpToDate",
            also_accepted
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )),
        _ => {}
    }
    if !not_proven.is_empty() {
        notes.push(format!("not proven: {}", not_proven.join(", ")));
    }
    if notes.is_empty() {
        "VERDICT PASS backend-evidence".to_string()
    } else {
        format!("VERDICT PASS backend-evidence ({})", notes.join("; "))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BackendEvidenceError {
    #[error("the backend evidence is empty")]
    Empty,
    #[error("the backend evidence is {0} bytes, more than {MAX_BACKEND_EVIDENCE_LEN}")]
    TooLong(usize),
    #[error("the backend evidence is not base64url: {0}")]
    Base64(String),
    #[error("the backend evidence is not JSON: {0}")]
    Json(String),
    #[error("the backend evidence is not a JSON object")]
    NotObject,
    #[error(transparent)]
    Headers(#[from] HeaderError),
    #[error("the response headers carry no {BACKEND_EVIDENCE_HEADER}")]
    NoHeader,
}

/// Decode an `X-KubeTEE-Backend-Evidence` value: base64url (padding optional)
/// of a JSON object. The decoded JSON object itself is accepted too, and so is
/// the whole header line (`X-KubeTEE-Backend-Evidence: <value>`). Text of more
/// than one line is read as the saved response headers, in which the value may
/// come in parts ([`crate::evidence_headers`]).
pub fn decode_backend_evidence(value: &str) -> Result<serde_json::Value, BackendEvidenceError> {
    let joined;
    let mut text = value.trim();
    if !text.starts_with('{') && text.lines().count() > 1 {
        joined = header_value(value, BACKEND_EVIDENCE_HEADER)?;
        text = joined.as_deref().ok_or(BackendEvidenceError::NoHeader)?;
    }
    if let Some((name, rest)) = text.split_once(':')
        && name.trim().eq_ignore_ascii_case(BACKEND_EVIDENCE_HEADER)
    {
        text = rest.trim();
    }
    if text.is_empty() {
        return Err(BackendEvidenceError::Empty);
    }
    if text.len() > MAX_BACKEND_EVIDENCE_LEN {
        return Err(BackendEvidenceError::TooLong(text.len()));
    }
    let document: serde_json::Value = if text.starts_with('{') {
        serde_json::from_str(text).map_err(|e| BackendEvidenceError::Json(e.to_string()))?
    } else {
        let bytes = URL_SAFE_NO_PAD
            .decode(text.trim_end_matches('='))
            .map_err(|e| BackendEvidenceError::Base64(e.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|e| BackendEvidenceError::Json(e.to_string()))?
    };
    if !document.is_object() {
        return Err(BackendEvidenceError::NotObject);
    }
    Ok(document)
}

/// Intel collateral for the backend quote.
#[derive(Clone, Copy)]
pub enum IntelCollateralInput<'a> {
    /// From Intel PCS or from a file: every document is checked against the
    /// pinned Intel root, wherever it came from.
    Collateral(&'a IntelQuoteCollateral),
    /// None could be obtained; the reason is reported and `tdx-quote` FAILS.
    /// There is no unverified pass.
    Unavailable(&'a str),
}

pub struct BackendEvidenceInput<'a> {
    /// The decoded evidence object ([`decode_backend_evidence`]).
    pub evidence: &'a serde_json::Value,
    /// The nonce the caller sent in `X-KubeTEE-Nonce`, 64 hex characters. It
    /// must be the caller's own record of what it sent, not a value read from
    /// the response.
    pub nonce_hex: &'a str,
    pub collateral: IntelCollateralInput<'a>,
    /// Accepted Intel TCB statuses (`UpToDate` only by default).
    pub policy: &'a TdxQuotePolicy,
    /// The signed TDX registry (`tee-measurements-registry.json`).
    pub registry: &'a serde_json::Value,
    /// Additional served registry revisions, as in [`crate::VerifyInput`].
    pub registry_history: Option<&'a [&'a serde_json::Value]>,
    /// Monotonic registry floor, as in [`crate::VerifyInput`].
    pub min_revision: Option<u64>,
    /// The pinned measurements signing key. Required: this path has no
    /// unsigned mode.
    pub signing_key_b64url: &'a str,
    /// Fail when the matched record pins no machine (`UNPINNED` otherwise).
    pub require_machine_identity: bool,
    /// The `now` used for record expiry and collateral validity (defaults to
    /// wall-clock UTC).
    pub now_iso: Option<&'a str>,
}

fn text<'a>(node: &'a serde_json::Value, member: &str) -> Option<&'a str> {
    node.get(member).and_then(serde_json::Value::as_str)
}

/// The members that say what the object is. They are not signed; a value that
/// names another format or TEE is refused before anything else is read.
fn check_format(node: &serde_json::Value) -> Result<(), String> {
    if !node.is_object() {
        return Err("the evidence is not a JSON object".to_string());
    }
    let schema = text(node, "schema");
    if schema != Some(TDX_EVIDENCE_SCHEMA) {
        return Err(format!(
            "schema is {schema:?}, expected {TDX_EVIDENCE_SCHEMA:?}"
        ));
    }
    let tee = text(node, "tee");
    if tee != Some("tdx") {
        return Err(format!("tee is {tee:?}, expected \"tdx\""));
    }
    Ok(())
}

/// Members that repeat a value the quote or its statement already fixes. They
/// are not signed, so each one that is present must equal the signed value.
/// Returns the statement's `issued_at`, when it names one.
fn check_repeated_members(
    node: &serde_json::Value,
    verified: &VerifiedTdxQuote,
) -> Result<Option<String>, String> {
    // The binding check has already established that the statement is a JSON
    // object whose SHA-256 the quote commits.
    let statement: serde_json::Value = text(node, "report_data_statement")
        .and_then(|statement| serde_json::from_str(statement).ok())
        .ok_or_else(|| "report_data_statement is not JSON".to_string())?;
    if let Some(member) = node.get("report_data").filter(|member| !member.is_null()) {
        let decoded = member
            .as_str()
            .and_then(|encoded| STANDARD.decode(encoded).ok());
        if decoded.as_deref() != Some(&verified.report_data[..]) {
            return Err("the report_data member is not the quote's report data".to_string());
        }
    }
    if let Some(epoch) = node.get("epoch").filter(|epoch| !epoch.is_null()) {
        if !epoch.is_object() {
            return Err("the epoch member is not an object".to_string());
        }
        for (member, bound) in [("id", "epoch_id"), ("issued_at", "issued_at")] {
            let Some(value) = epoch.get(member).filter(|value| !value.is_null()) else {
                continue;
            };
            if value.as_str().is_none() || value.as_str() != text(&statement, bound) {
                return Err(format!(
                    "epoch.{member} is not the {bound} of the quote-bound statement"
                ));
            }
        }
    }
    Ok(text(&statement, "issued_at").map(str::to_string))
}

/// Whether the evidence brings its own InitData document, and whether it is
/// the one the verified quote measures.
enum DeploymentConfig {
    /// `vm_config.initdata_toml` hashes to the quote's MRCONFIGID.
    Bound,
    /// The evidence carries no `vm_config`.
    Absent,
}

fn check_deployment_config(
    node: &serde_json::Value,
    verified: &VerifiedTdxQuote,
) -> Result<DeploymentConfig, String> {
    let Some(vm) = node.get("vm_config").filter(|vm| !vm.is_null()) else {
        return Ok(DeploymentConfig::Absent);
    };
    let document = text(vm, "initdata_toml")
        .filter(|document| !document.is_empty())
        .ok_or_else(|| "vm_config carries no initdata_toml".to_string())?;
    let digest = hex::encode(Sha384::digest(document.as_bytes()));
    if verified.registers.get("mrconfigid") != Some(&digest) {
        return Err(
            "sha384(vm_config.initdata_toml) is not MRCONFIGID of the verified quote".to_string(),
        );
    }
    Ok(DeploymentConfig::Bound)
}

/// One line for the `gpu` block. Nothing in it is covered by the TDX quote
/// and the per-GPU reports are not in the evidence, so it is never a PASS.
/// The block is unsigned, so its absence shows nothing either: a relay can
/// drop it. Present or absent, the caller keeps "GPU evidence" open.
fn gpu_line(node: &serde_json::Value, nonce_hex: &str) -> String {
    let Some(gpu) = node.get("gpu").filter(|gpu| !gpu.is_null()) else {
        return "UNPROVEN gpu-evidence the evidence carries no gpu block: the block is not signed, \
                so its absence does not show that this backend has no GPUs, and nothing about \
                its GPUs was verified"
            .to_string();
    };
    if !gpu.is_object() {
        return "FAIL gpu-evidence: the gpu member is not an object".to_string();
    }
    if let Some(echoed) = gpu.get("nonce_echoed").filter(|echoed| !echoed.is_null())
        && echoed.as_str().map(str::to_ascii_lowercase) != Some(nonce_hex.to_ascii_lowercase())
    {
        return "FAIL gpu-evidence: gpu.nonce_echoed is not the nonce of this request".to_string();
    }
    let show = |member: &str| match gpu.get(member) {
        Some(serde_json::Value::String(value)) => value.clone(),
        Some(value) if !value.is_null() => value.to_string(),
        _ => "absent".to_string(),
    };
    format!(
        "UNVERIFIED gpu-evidence present and not verified: count={} arch={} evidence_digest={}; \
         the per-GPU reports are not in the evidence and the TDX quote does not cover this block",
        show("count"),
        show("arch"),
        show("evidence_digest")
    )
}

/// Verify the backend evidence returned with a request. Every line is one
/// check; `pass` is false as soon as one line is a FAIL.
///
/// The verdict covers the backend evidence only. It says nothing about the
/// gateway that relayed it: verify the gateway with [`crate::verify`].
pub fn verify_backend_evidence(input: &BackendEvidenceInput<'_>) -> BackendVerdict {
    let mut lines = Vec::new();
    let node = input.evidence;
    let now = input
        .now_iso
        .map(str::to_string)
        .unwrap_or_else(registry::now_iso_utc);
    // What a PASS leaves open, named again on the verdict line.
    let mut open: Vec<&str> = Vec::new();
    // The statuses the caller accepts beyond UpToDate.
    let also_accepted: Vec<TdxTcbStatus> = input
        .policy
        .accepted_tcb_statuses
        .iter()
        .copied()
        .filter(|status| !matches!(status, TdxTcbStatus::UpToDate | TdxTcbStatus::Revoked))
        .collect();

    match check_format(node) {
        Ok(()) => lines.push(format!(
            "PASS backend-evidence-format schema {TDX_EVIDENCE_SCHEMA} tee tdx"
        )),
        Err(e) => lines.push(format!("FAIL backend-evidence-format: {e}")),
    }

    // The registry is authenticated before any record in it is read.
    let registry_authenticated = authenticate_registry(
        input.registry,
        input.registry_history,
        input.min_revision,
        Some(input.signing_key_b64url),
        &mut lines,
    );

    // (14) The quote, against Intel collateral. Always: there is no branch
    // that reads a register from a quote that did not verify.
    let quote = match input.collateral {
        IntelCollateralInput::Collateral(collateral) => {
            tdx_quote_step(node, collateral, input.policy, &now, &mut lines).ok()
        }
        IntelCollateralInput::Unavailable(reason) => {
            lines.push(format!(
                "FAIL tdx-quote: no Intel collateral: {reason} (fail-closed)"
            ));
            None
        }
    };

    // (15) The evidence, against the quote and the caller's nonce.
    let bound = match &quote {
        None => {
            lines.push("SKIP tdx-evidence-binding tdx-quote-unverified".to_string());
            false
        }
        Some(verified) => {
            match tdx_dcap::verify_tdx_evidence_binding(node, verified, input.nonce_hex)
                .map_err(|e| e.to_string())
                .and_then(|()| check_repeated_members(node, verified))
            {
                Ok(issued_at) => {
                    lines.push(format!(
                        "PASS tdx-evidence-binding report_data = SHA-256(statement)||nonce for the caller's nonce; \
                         statement purpose; keyset_digest; event log digests replay to RTMR0-3; \
                         the digest, report_data and epoch members equal the quote and its statement; \
                         statement issued_at={}",
                        issued_at.as_deref().unwrap_or("absent")
                    ));
                    true
                }
                Err(e) => {
                    lines.push(format!("FAIL tdx-evidence-binding: {e}"));
                    false
                }
            }
        }
    };

    // (4) The registry match, on the registers of the verified quote.
    let record = match (&quote, registry_authenticated) {
        (None, _) => {
            lines.push("SKIP registry-match tdx-quote-unverified".to_string());
            None
        }
        (Some(_), false) => {
            lines.push("SKIP registry-match registry-unauthenticated".to_string());
            None
        }
        (Some(verified), true) => {
            let selection = registry::registry_records(input.registry).and_then(|records| {
                registry::match_any_active_record_with_identity(&verified.registers, &records, &now)
                    .cloned()
            });
            match selection {
                Ok(record) => {
                    lines.push(format!(
                        "PASS registry-match record {} (mrtd, rtmr0-3 and mrconfigid read from the verified quote)",
                        record.id
                    ));
                    Some(record)
                }
                Err(e) => {
                    lines.push(format!("FAIL registry-match: {e}"));
                    None
                }
            }
        }
    };

    // (16) Machine identity: the PIID of the verified quote's PCK certificate
    // against the matched record.
    match (&quote, &record) {
        (None, _) => lines.push("SKIP tdx-machine-identity tdx-quote-unverified".to_string()),
        (Some(_), None) if !registry_authenticated => {
            lines.push("SKIP tdx-machine-identity registry-unauthenticated".to_string())
        }
        (Some(_), None) => {
            lines.push("SKIP tdx-machine-identity registry-match-failed".to_string())
        }
        (Some(_), Some(_)) if !bound => {
            lines.push("SKIP tdx-machine-identity tdx-evidence-unbound".to_string())
        }
        (Some(verified), Some(record)) => {
            let piid = verified
                .platform_instance_id
                .as_deref()
                .unwrap_or("absent (Processor CA)");
            match match_tdx_machine_identity(record, node, Some(verified.collateral())) {
                Ok(TdxIdentityMatch::Pinned {
                    platform_instance_id,
                }) => lines.push(format!(
                    "PASS tdx-machine-identity platform_instance_id allowlisted platform_instance_id={platform_instance_id}"
                )),
                Ok(TdxIdentityMatch::Unavailable) if input.require_machine_identity => lines.push(
                    "FAIL tdx-machine-identity: verified Processor CA PCK collateral has no platform_instance_id, \
                     and the caller requires a pinned machine"
                        .to_string(),
                ),
                Ok(TdxIdentityMatch::Unavailable) => {
                    open.push("machine identity");
                    lines.push(
                        "UNAVAILABLE tdx-machine-identity verified Processor CA PCK collateral has no platform_instance_id (no identity PASS)"
                            .to_string(),
                    )
                }
                Ok(TdxIdentityMatch::Unpinned) if input.require_machine_identity => {
                    lines.push(format!(
                        "FAIL tdx-machine-identity: the matched record pins no machine, and the caller requires one \
                         (platform_instance_id of this quote: {piid})"
                    ))
                }
                Ok(TdxIdentityMatch::Unpinned) => {
                    open.push("machine identity");
                    lines.push(format!(
                        "UNPINNED tdx-machine-identity the machine is not pinned: the matched record lists no \
                         machine_identity, so any genuine Intel TDX platform that launches these measurements \
                         passes (platform_instance_id of this quote, not checked: {piid})"
                    ))
                }
                Err(RegistryError::Rejected(message)) => lines.push(format!("FAIL {message}")),
                Err(e) => lines.push(format!("FAIL tdx-machine-identity: {e}")),
            }
        }
    }

    // The InitData document behind MRCONFIGID.
    match &quote {
        None => lines.push("SKIP backend-deployment-config tdx-quote-unverified".to_string()),
        Some(verified) => match check_deployment_config(node, verified) {
            Ok(DeploymentConfig::Bound) => lines.push(
                "PASS backend-deployment-config sha384(vm_config.initdata_toml) is MRCONFIGID of the verified quote; \
                 the content of the document is not evaluated against a policy"
                    .to_string(),
            ),
            Ok(DeploymentConfig::Absent) => {
                open.push("deployment config");
                let mrconfigid = verified
                    .registers
                    .get("mrconfigid")
                    .map(String::as_str)
                    .unwrap_or("absent");
                let pinned = match &record {
                    Some(record) if record.measurements.contains_key("mrconfigid") => {
                        "it equals the mrconfigid of the matched signed record"
                    }
                    Some(_) => "the matched record declares no mrconfigid",
                    None => "no record was matched",
                };
                lines.push(format!(
                    "UNPROVEN backend-deployment-config the evidence carries no vm_config.initdata_toml: \
                     MRCONFIGID of the verified quote is {mrconfigid} ({pinned}), but the InitData document \
                     it is the SHA-384 of was not presented, so its content was not checked"
                ));
            }
            Err(e) => lines.push(format!("FAIL backend-deployment-config: {e}")),
        },
    }

    // GPU evidence is open whatever the block says, and when it is absent:
    // this verifier has no GPU verification path, and the block is unsigned.
    lines.push(gpu_line(node, input.nonce_hex));
    open.push("GPU evidence");

    let pass = !lines.iter().any(|line| line.starts_with("FAIL"));
    let quote_status = quote.as_ref().map(|verified| verified.tcb_status);
    let not_proven: Vec<String> = open.iter().map(ToString::to_string).collect();
    lines.push(verdict_line(
        pass,
        quote_status,
        &also_accepted,
        &not_proven,
    ));
    BackendVerdict {
        pass,
        not_proven,
        accepted_tcb_status: quote_status
            .filter(|status| *status != TdxTcbStatus::UpToDate)
            .map(|status| status.to_string()),
        lines,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_verdict_line_names_an_accepted_tcb_status_and_what_is_open() {
        use super::{BackendVerdict, EXIT_COMPLETE, EXIT_FAIL, EXIT_NOT_PROVEN, verdict_line};
        use crate::tdx_dcap::TdxTcbStatus::{OutOfDate, SWHardeningNeeded, UpToDate};
        let open = vec!["machine identity".to_string(), "GPU evidence".to_string()];

        assert_eq!(
            verdict_line(false, Some(OutOfDate), &[OutOfDate], &open),
            "VERDICT FAIL backend-evidence"
        );
        assert_eq!(
            verdict_line(true, Some(UpToDate), &[], &[]),
            "VERDICT PASS backend-evidence"
        );
        assert_eq!(
            verdict_line(true, Some(UpToDate), &[], &open),
            "VERDICT PASS backend-evidence (not proven: machine identity, GPU evidence)"
        );
        // The platform passed on a weaker status: the verdict says which.
        assert_eq!(
            verdict_line(
                true,
                Some(OutOfDate),
                &[SWHardeningNeeded, OutOfDate],
                &open
            ),
            "VERDICT PASS backend-evidence (Intel TCB status OutOfDate accepted by the caller; \
             not proven: machine identity, GPU evidence)"
        );
        assert_eq!(
            verdict_line(true, Some(OutOfDate), &[OutOfDate], &[]),
            "VERDICT PASS backend-evidence (Intel TCB status OutOfDate accepted by the caller)"
        );
        // The caller widened the policy; this platform did not need it.
        assert_eq!(
            verdict_line(true, Some(UpToDate), &[SWHardeningNeeded, OutOfDate], &open),
            "VERDICT PASS backend-evidence (the caller also accepts Intel TCB status \
             SWHardeningNeeded, OutOfDate, this quote is UpToDate; not proven: machine identity, \
             GPU evidence)"
        );

        let verdict = |pass, not_proven: &[String], accepted: Option<&str>| BackendVerdict {
            pass,
            not_proven: not_proven.to_vec(),
            accepted_tcb_status: accepted.map(str::to_string),
            lines: Vec::new(),
        };
        assert_eq!(verdict(true, &[], None).exit_code(), EXIT_COMPLETE);
        assert!(verdict(true, &[], None).complete());
        assert_eq!(verdict(true, &open, None).exit_code(), EXIT_NOT_PROVEN);
        assert_eq!(
            verdict(true, &[], Some("OutOfDate")).exit_code(),
            EXIT_NOT_PROVEN
        );
        assert!(!verdict(true, &[], Some("OutOfDate")).complete());
        assert_eq!(verdict(false, &[], None).exit_code(), EXIT_FAIL);
        assert_eq!(verdict(false, &open, None).exit_code(), EXIT_FAIL);
        assert_eq!((EXIT_COMPLETE, EXIT_FAIL, EXIT_NOT_PROVEN), (0, 1, 3));
    }

    use super::*;

    #[test]
    fn a_header_value_decodes_with_or_without_padding_or_the_header_name() {
        let object = serde_json::json!({"schema": TDX_EVIDENCE_SCHEMA, "n": 1});
        let padded = base64::engine::general_purpose::URL_SAFE.encode(object.to_string());
        assert!(padded.ends_with('='), "the vector exercises padding");
        let bare = padded.trim_end_matches('=');
        for value in [
            padded.clone(),
            bare.to_string(),
            format!("  {bare}\n"),
            format!("{BACKEND_EVIDENCE_HEADER}: {bare}"),
            format!("x-kubetee-backend-evidence:{padded}\r\n"),
            object.to_string(),
        ] {
            assert_eq!(decode_backend_evidence(&value).unwrap(), object, "{value}");
        }
    }

    #[test]
    fn a_value_that_is_not_a_base64url_json_object_is_refused() {
        use BackendEvidenceError as E;
        assert!(matches!(decode_backend_evidence("  "), Err(E::Empty)));
        // Standard base64 of bytes that need `+` or `/`.
        assert!(matches!(decode_backend_evidence("+/+/"), Err(E::Base64(_))));
        let encode = |text: &str| URL_SAFE_NO_PAD.encode(text);
        assert!(matches!(
            decode_backend_evidence(&encode("not json")),
            Err(E::Json(_))
        ));
        assert!(matches!(
            decode_backend_evidence(&encode("[1]")),
            Err(E::NotObject)
        ));
        assert!(matches!(
            decode_backend_evidence("{\"a\":"),
            Err(E::Json(_))
        ));
        assert!(matches!(
            decode_backend_evidence(&"A".repeat(MAX_BACKEND_EVIDENCE_LEN + 1)),
            Err(E::TooLong(_))
        ));
    }
}
