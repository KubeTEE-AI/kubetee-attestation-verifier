//! Independent, fail-closed verifier for KubeTEE TEE attestation: the
//! gateway's AMD SEV-SNP envelope (`kubetee.attestation.v2`) and the Intel TDX
//! evidence of the backend that served a request.
//!
//! This crate is the reference verifier partners (Chutes, SayGM, gm-miner)
//! can run to independently confirm a KubeTEE gateway's TEE evidence without
//! trusting any KubeTEE-owned endpoint. [`verify`] checks the gateway
//! envelope; [`verify_backend_evidence`] checks the backend evidence a
//! request returns in `X-KubeTEE-Backend-Evidence` ([`backend_evidence`]);
//! [`verify_gateway_evidence`] checks the gateway evidence a request returns
//! in its response headers, in either form ([`evidence_headers`]).
//!
//!   1. **AMD chain** — ARK→ASK→VCEK from AMD KDS (or the envelope's
//!      `cert_chain`), or ARK→ASVK→VLEK from the envelope when the caller
//!      accepts VLEK (default: VCEK only), checked against AMD's root of
//!      trust; then **AMD revocation**: the product CRL, signed by the pinned
//!      ARK and current, must not list the ARK or the intermediate.
//!   2. **Report signature** — the SNP report's ECDSA P-384/SHA-384 signature
//!      over `to_bytes()[..0x2a0]`, verified against the VCEK.
//!   3. **Request binding** — `report_data` == `SHA-384(tag ‖ framed(pkix) ‖
//!      framed(nonce) ‖ framed(context)) ‖ 16 zeros` where the statement binds
//!      the caller nonce, a per-boot in-guest generated key, and the served
//!      keyset digest (anti-replay, anti-downgrade). Only
//!      `kubetee.attestation.v2` is accepted — the legacy v1 binding is hard
//!      retired and rejected fail-closed.
//!   4. **Reference measurement match** — the report's `measurement` /
//!      `host_data` / `report_version` match the signed `.well-known`
//!      reference (`tee-measurements.json`), or (for TDX backends) the live
//!      registers match ANY active record in `tee-measurements-registry.json`.
//!   5. **Key possession** (`kubetee.attestation.v2`) — the keyset's SPKI
//!      pin matches the served TLS leaf, and a `key_possession` ECDSA
//!      P-256/SHA-256 signature over the quote-bound `report_data` verifies
//!      under the **per-boot in-guest generated** key the v2 statement
//!      commits (zero-operator trust).
//!   6. **Machine identity (AMD `CHIP_ID`)** — an optional, versioned
//!      (`kubetee.snp-instance-identities/1`) allowlist in the signed
//!      reference document. Evaluated only after BOTH the AMD report and the
//!      reference signature are authenticated; fail-closed for every
//!      malformed/missing/inactive/mismatched/tampered pin. A reference
//!      without the block is explicitly UNPINNED (legacy behavior preserved
//!      only when the policy is absent).
//!   7. **Machine identity (Intel TDX `PIID`)** — a versioned
//!      (`kubetee.tdx-instance-identities/1`) per-record allowlist, evaluated
//!      only after registry history/signature authentication and active
//!      measurement selection. It consumes the result of an Intel TDX/PCK
//!      verification, never raw relay claims or a boolean verification label:
//!      the built-in DCAP path ([`tdx_dcap`], collateral from a file or from
//!      Intel PCS via [`intel_pcs`]) or the caller's own verifier.
//!   8. **TDX quote (Intel DCAP)** and its **evidence binding** — when Intel
//!      collateral is supplied, the relayed quote is verified to the pinned
//!      Intel SGX Root CA and the evidence node is bound to it.
//!
//! Every check fails closed: a mismatch, a malformed field, or an absent
//! expected value is an error, never a pass.

pub mod backend_evidence;
pub mod binding;
pub mod ear;
pub mod envelope;
pub mod evidence_headers;
pub mod exported_authenticator;
pub mod intel_pcs;
pub mod kds;
pub mod registry;
pub mod revocation;
pub mod snp;
pub mod tdx_dcap;
pub mod tdx_identity;

pub use backend_evidence::{
    BACKEND_EVIDENCE_HEADER, BackendEvidenceError, BackendEvidenceInput, BackendVerdict,
    EXIT_COMPLETE, EXIT_FAIL, EXIT_NOT_PROVEN, IntelCollateralInput, NONCE_HEADER,
    TDX_EVIDENCE_SCHEMA, decode_backend_evidence, verify_backend_evidence,
};
pub use binding::{
    BindingError, KEY_ATTESTATION_TAG, POSSESSION_ALG, POSSESSION_INPUT, PURPOSE_V2,
    decode_pkix_pubkey, keyset_digest, normalize_nonce, report_data_preimage_v2,
    report_data_statement_v2, report_data_v2, spki_sha256, verify_binding, verify_key_possession,
    verify_spki_pin, verify_tls_key_is_bound_key,
};
pub use ear::EarVerificationPolicy;
pub use envelope::{CertEntry, Envelope, KeyPossession, ParseError, SnpReport, parse_envelope};
pub use evidence_headers::{
    GatewayEvidence, GatewayEvidenceInput, GatewayVerdict, HeaderError, header_value,
    read_gateway_evidence, verify_gateway_evidence,
};
pub use registry::{
    GENESIS_PREVIOUS, Record, RegistryError, SNP_MACHINE_IDENTITY_SCHEMA, SnpActiveIdentity,
    SnpIdentityCapture, SnpIdentityMatch, SnpMachineCustody, SnpMachineIdentity, SnpReleaseMatch,
    SnpRevokedIdentity, TRANSITION_TAG, content_hash, match_any_active_record,
    match_any_active_record_with_identity, match_snp_machine_identity, match_snp_reference,
    match_snp_reference_with_identity, match_snp_release, registry_records, tdx_evidence_node,
    tdx_regs, transition_hash, verify_backend_deployment_config, verify_chain_links,
    verify_deployment_config, verify_history, verify_registry_signature,
};
pub use revocation::{CrlError, VerifiedCrl, check_endorsement, verify_amd_crl};
pub use snp::{
    AcceptedSigningKeys, AmdSigningKey, EnvelopeEndorsement, SnpError, SnpVerified, build_chain,
    chain_from_envelope, endorsement_from_envelope, kds_product, report_signing_key, verify_chain,
    verify_report_signature, verify_snp, verify_snp_endorsed, verify_snp_from_chain,
    verify_snp_from_envelope,
};

/// The AMD product CRL a verification is checked against.
#[derive(Debug, Clone, Copy)]
pub enum AmdCrlInput<'a> {
    /// The DER CRL, as fetched from AMD KDS or supplied by the operator.
    Der(&'a [u8]),
    /// No CRL could be obtained; the reason is reported and the AMD
    /// revocation check FAILS (there is no unchecked pass).
    Unavailable(&'a str),
}
pub use tdx_identity::{
    TDX_IDENTITY_CAPTURE_SOURCE, TDX_MACHINE_IDENTITY_SCHEMA, TDX_PLATFORM_INSTANCE_ID_TYPE,
    TdxActiveIdentity, TdxCollateralVerifier, TdxIdentityCapture, TdxIdentityMatch,
    TdxIdentityPolicy, TdxMachineCustody, TdxMachineIdentity, TdxPckCa, TdxRevokedIdentity,
    VerifiedTdxCollateral, extract_tdx_platform_instance_id, match_tdx_machine_identity,
};

/// The single entry point: run every check over a parsed envelope + the trust
/// roots. Returns a human-readable PASS report or the first failure.
pub struct Verdict {
    pub pass: bool,
    pub lines: Vec<String>,
}

impl Verdict {
    pub fn report(&self) -> String {
        self.lines.join("\n")
    }
}

/// Input of the built-in Intel DCAP path for a relayed TDX backend quote.
pub struct TdxDcapInput<'a> {
    /// Intel collateral, from Intel PCS or from a file. Its origin does not
    /// matter: every document is checked against the pinned Intel root.
    pub collateral: &'a tdx_dcap::IntelQuoteCollateral,
    /// Accepted TCB statuses (`UpToDate` only by default).
    pub policy: &'a tdx_dcap::TdxQuotePolicy,
    /// The nonce the backend evidence was minted for, 64 hex characters.
    /// `None` means the envelope's own nonce. Set it when the backend
    /// evidence was taken from another request than the SNP envelope.
    pub nonce_hex: Option<&'a str>,
}

pub struct VerifyInput<'a> {
    /// Optional externally pinned Attestation Service EAR verification policy.
    /// With it, a present raw.appraisal.ear_token must satisfy it; without it
    /// the token is not checked and `trustee-ear` is a SKIP line.
    pub ear_policy: Option<&'a ear::EarVerificationPolicy<'a>>,
    /// Exact, full evidence bundle, not a compact inline header envelope.
    pub raw: &'a serde_json::Value,
    pub envelope: &'a Envelope,
    /// PEM from AMD KDS (or user-supplied). **Optional** — when `None`, the
    /// report chain is derived from the envelope's own `cert_chain` (the
    /// self-contained path the gateway `1.110.2-kubetee.6` evidence supports).
    pub ark_pem: Option<&'a str>,
    /// The intermediate: the ASK (VCEK chain) or the ASVK (VLEK chain).
    pub ask_pem: Option<&'a str>,
    /// The leaf: the VCEK or the VLEK.
    pub vcek_pem: Option<&'a str>,
    /// The AMD signing keys this caller accepts. `Default` is VCEK only: a
    /// VLEK-signed report fails unless the caller opts in.
    pub accepted_signing_keys: AcceptedSigningKeys,
    /// AMD's product CRL (signed by the ARK). Required: without it, or when
    /// it does not verify or is stale, the AMD revocation check FAILS and the
    /// report counts as unverified for every later check.
    pub amd_crl: AmdCrlInput<'a>,
    /// The signed SNP reference doc (`tee-measurements.json`).
    pub snp_reference: Option<&'a serde_json::Value>,
    /// The signed TDX registry doc (`tee-measurements-registry.json`).
    pub registry: Option<&'a serde_json::Value>,
    /// Metadata returned by the caller's actual, successful Intel TDX/PCK
    /// verification path. This is not parsed from relay JSON and has no
    /// `verified` boolean: its type is the explicit post-verification boundary.
    /// A TDX identity policy always fails closed when this is absent; optional
    /// policy relaxes only a verified Processor CA's legitimate PIID absence.
    pub tdx_collateral: Option<&'a VerifiedTdxCollateral>,
    /// Intel collateral for the relayed TDX quote. When `Some`, `verify()`
    /// runs the Intel DCAP checks on the relayed quote itself
    /// ([`tdx_dcap::verify_tdx_quote`]) and binds the evidence node to it, and
    /// the result feeds the machine-identity match unless `tdx_collateral`
    /// is also given. `None` leaves the TDX path as it was: a record without
    /// `machine_identity` is UNPINNED, one with it fails closed.
    pub tdx_dcap: Option<&'a TdxDcapInput<'a>>,
    /// Optional additional served registry revisions (ascending or unordered).
    /// When `Some`, the whole run is verified as one chain-linked history;
    /// when `None`, `registry` is verified as a single revision against its own
    /// chain + the `min_revision` floor. Together these enforce Phase 6 §3.2
    /// anti-rollback: a chain-less registry is REJECTED (no downgrade to the
    /// un-chained form), and nothing below `min_revision` is accepted.
    pub registry_history: Option<&'a [&'a serde_json::Value]>,
    /// Monotonic floor: the highest `version` this verifier has ever accepted
    /// (persisted across checks). Any served revision below it is rejected —
    /// this is what closes the "serve a stale pre-revocation registry" hole
    /// (the stale doc has a valid signature and a self-consistent chain, so
    /// only the floor catches it). `None` skips the floor (fresh verifier).
    pub min_revision: Option<u64>,
    /// Monotonic floor for the SNP reference (`tee-measurements.json`): the
    /// highest reference `version` this verifier has accepted before. A
    /// reference below it is rejected, which an older validly signed document
    /// would otherwise pass. `None` skips the floor (fresh verifier); a floor
    /// with no signing key fails closed.
    pub min_reference_version: Option<u64>,
    /// Raw TLS leaf (DER) served on the connection.
    pub tls_leaf_der: Option<&'a [u8]>,
    pub tls_domain: &'a str,
    /// Require the connection's TLS key to be the quote-bound per-boot key
    /// (generated in the guest, never released by a KBS). When false the
    /// custody result is reported but does not change the verdict.
    pub require_guest_tls_key: bool,
    /// `kubetee.tee-measurements-signing-key-2026.json` `public_key.x`.
    /// Reference signature verification is what makes the identity block
    /// tamper-evident. REQUIRED whenever the reference carries a
    /// machine-identity expectation:
    /// a policy=required pin is fail-closed against an unauthenticated
    /// reference, so an absent key is a FAIL (never an unchecked PASS) there.
    /// Legacy references (neither `attestation.machine_identity` nor
    /// `attestation.machine_custody`) keep their historical behavior (no
    /// signature check, explicitly UNPINNED); a reference carrying
    /// `machine_custody` without a non-null `machine_identity` also fails
    /// closed (both-or-neither/malformed, never an unchecked PASS).
    pub signing_key_b64url: Option<&'a str>,
    /// The `now` used for record expiry (defaults to wall-clock UTC).
    pub now_iso: Option<&'a str>,
}

/// A rejection's own text, without the "registry rejected:" prefix: the
/// platform and freshness checks already name themselves.
fn rejection(e: &registry::RegistryError) -> String {
    match e {
        registry::RegistryError::Rejected(message) => message.clone(),
        other => other.to_string(),
    }
}

/// How a PASS line names the reference: "signed" only when a pinned key
/// authenticated it (its signature failed, or --no-reference-signature, is
/// an "unauthenticated reference").
fn reference_source(authenticated: bool) -> &'static str {
    if authenticated {
        "signed"
    } else {
        "unauthenticated reference"
    }
}

/// The PASS line for an admitted report; a release member names its image
/// and whether a pinned key authenticated the document that lists it.
fn reference_measurement_pass(admitted: &registry::SnpReleaseMatch, authenticated: bool) -> String {
    match admitted {
        registry::SnpReleaseMatch::Current => {
            "PASS reference-measurement launch_measurement+host_data+report_version".to_string()
        }
        registry::SnpReleaseMatch::Release { image_ref } => format!(
            "PASS reference-measurement {} release entry {image_ref} \
             launch_measurement+host_data+report_version",
            reference_source(authenticated)
        ),
    }
}

/// Run the Intel DCAP checks on the raw quote of a TDX evidence node,
/// reporting `PASS tdx-quote` or `FAIL tdx-quote`.
pub(crate) fn tdx_quote_step(
    node: &serde_json::Value,
    collateral: &tdx_dcap::IntelQuoteCollateral,
    policy: &tdx_dcap::TdxQuotePolicy,
    now: &str,
    lines: &mut Vec<String>,
) -> Result<tdx_dcap::VerifiedTdxQuote, ()> {
    let fail = |lines: &mut Vec<String>, message: String| {
        lines.push(format!("FAIL {message}"));
        Err(())
    };
    let now_unix =
        match time::OffsetDateTime::parse(now, &time::format_description::well_known::Rfc3339) {
            Ok(now) if now.unix_timestamp() >= 0 => now.unix_timestamp() as u64,
            _ => {
                return fail(
                    lines,
                    format!("tdx-quote: verification time {now:?} is not RFC 3339"),
                );
            }
        };
    let verified = match tdx_dcap::relayed_quote(node)
        .and_then(|raw_quote| tdx_dcap::verify_tdx_quote(&raw_quote, collateral, now_unix, policy))
    {
        Ok(verified) => verified,
        Err(e) => return fail(lines, format!("tdx-quote: {e}")),
    };
    let advisories = if verified.advisory_ids.is_empty() {
        "-".to_string()
    } else {
        verified.advisory_ids.join(",")
    };
    lines.push(format!(
        "PASS tdx-quote intel-dcap pinned-root+crls+pck-chain+qe-report+quote-signature+tcb-info+qe-identity \
         tcb_status={} advisories={advisories} fmspc={} td_attributes={} (no DEBUG) trailing_zero_bytes={}",
        verified.tcb_status,
        verified.fmspc,
        hex::encode(verified.td_attributes),
        verified.zero_padding
    ));
    Ok(verified)
}

/// Run the Intel DCAP checks on a relayed TDX quote and bind the evidence
/// node to it, reporting one line per step.
fn verify_tdx_relay(
    node: &serde_json::Value,
    dcap: &TdxDcapInput<'_>,
    envelope: &Envelope,
    now: &str,
    lines: &mut Vec<String>,
) -> Result<tdx_dcap::VerifiedTdxQuote, ()> {
    let verified = tdx_quote_step(node, dcap.collateral, dcap.policy, now, lines)?;
    let nonce = dcap.nonce_hex.unwrap_or(&envelope.nonce);
    match tdx_dcap::verify_tdx_evidence_binding(node, &verified, nonce) {
        Ok(()) => {
            lines.push(
                "PASS tdx-evidence-binding report_data = SHA-256(statement)||nonce; statement purpose; \
                 keyset_digest; event log digests replay to RTMR0-3; relayed registers equal the quote"
                    .to_string(),
            );
            Ok(verified)
        }
        Err(e) => {
            lines.push(format!("FAIL tdx-evidence-binding: {e}"));
            Err(())
        }
    }
}

/// The AMD revocation check over an endorsed report: verify the CRL against
/// the pinned ARK, then look up the ARK's and the intermediate's serials.
fn amd_revocation(
    crl: AmdCrlInput<'_>,
    verified: &SnpVerified,
    now_unix: u64,
) -> Result<String, CrlError> {
    let der = match crl {
        AmdCrlInput::Der(der) => der,
        AmdCrlInput::Unavailable(reason) => return Err(CrlError::Unavailable(reason.to_string())),
    };
    let crl = revocation::check_endorsement(der, verified, now_unix)?;
    let intermediate = verified.signing_key.intermediate();
    Ok(format!(
        "PASS amd-revocation ARK-{} CRL number {} thisUpdate {} nextUpdate {}: ARK {} and {intermediate} {} not revoked",
        crl.product,
        crl.crl_number.as_deref().unwrap_or("absent"),
        crl.this_update_text,
        crl.next_update_text,
        hex::encode(&verified.ark_serial),
        hex::encode(&verified.intermediate_serial),
    ))
}

/// Authenticate a supplied registry: its Ed25519 signature and that of every
/// served revision under the pinned key, then the chain and the monotonic
/// floor (Phase 6 §3.2). Reports one line per step and returns true only when
/// both hold.
///
/// The registry is the trust root: a client that persists `min_revision` must
/// never accept a rolled-back, chain-less, or splice-history registry. A
/// present-but-unchained registry is REJECTED (no silent downgrade to the
/// un-chained form, CVE-2026-100833 class).
pub(crate) fn authenticate_registry(
    registry: &serde_json::Value,
    history: Option<&[&serde_json::Value]>,
    min_revision: Option<u64>,
    signing_key_b64url: Option<&str>,
    lines: &mut Vec<String>,
) -> bool {
    let fail = |lines: &mut Vec<String>, msg: String| {
        lines.push(format!("FAIL {msg}"));
    };
    let single = [registry];
    let docs: &[&serde_json::Value] = match history {
        Some(h) => h,
        None => single.as_slice(),
    };
    // Authenticate the registry and every served revision BEFORE its
    // version can be reported as verified: the chain hashes are unkeyed,
    // so anyone can recompute them over an edited document, and a caller
    // that persists the reported revision as its floor must never persist
    // one no pinned key signed (fail-closed, on the SNP path too).
    let registry_authenticated = match signing_key_b64url {
        Some(key) => {
            let unsigned = std::iter::once(registry)
                .chain(docs.iter().copied())
                .map(|doc| verify_registry_signature(doc, key))
                .find_map(Result::err);
            match unsigned {
                None => {
                    lines.push("PASS registry-signature ed25519".to_string());
                    true
                }
                Some(e) => {
                    fail(lines, format!("registry-signature: {e}"));
                    false
                }
            }
        }
        None => {
            fail(
                lines,
                "registry-signature: a supplied registry needs a pinned signing key (fail-closed)"
                    .to_string(),
            );
            false
        }
    };
    match verify_history(docs, min_revision) {
        Ok((version, latest_content, latest_transition)) => {
            let selected_version = registry.get("version").and_then(|value| value.as_u64());
            let selected_links = verify_chain_links(registry);
            match (selected_version, selected_links) {
                (Some(selected_version), Ok((content, transition, _)))
                    if selected_version == version
                        && content == latest_content
                        && transition == latest_transition =>
                {
                    if registry_authenticated {
                        lines.push(format!(
                            "PASS registry-anti-rollback chain-links revision {version} \
                             transition {transition} floor {min_revision:?}"
                        ));
                    } else {
                        lines.push(
                            "SKIP registry-anti-rollback registry-unauthenticated".to_string(),
                        );
                    }
                    registry_authenticated
                }
                (_, Ok(_)) => {
                    fail(
                        lines,
                        "registry-latest-binding: selected registry version, chain.content_hash, or chain.transition_hash does not match the verified latest history member".to_string(),
                    );
                    false
                }
                (_, Err(e)) => {
                    fail(lines, format!("registry-latest-binding: {e}"));
                    false
                }
            }
        }
        Err(e) => {
            fail(lines, format!("registry-anti-rollback: {e}"));
            false
        }
    }
}

/// The AMD report and what endorses it, for [`amd_report_steps`].
pub(crate) struct AmdReportInput<'a> {
    pub report: &'a SnpReport,
    /// The chain served with the report; read when `pems` is `None`.
    pub cert_chain: &'a [CertEntry],
    /// ARK, ASK/ASVK and VCEK/VLEK as PEM (AMD KDS or operator files).
    pub pems: Option<(&'a str, &'a str, &'a str)>,
    pub accepted_signing_keys: AcceptedSigningKeys,
    pub amd_crl: AmdCrlInput<'a>,
}

/// Checks 1, 2 and 13: the AMD chain, the report signature and the product
/// CRL, one line per step. Returns true only when all of them hold.
pub(crate) fn amd_report_steps(
    input: &AmdReportInput<'_>,
    now: &str,
    lines: &mut Vec<String>,
) -> bool {
    let fail = |lines: &mut Vec<String>, msg: String| {
        lines.push(format!("FAIL {msg}"));
    };
    // (1)+(2) AMD chain + report signature. Prefer explicit PEMs (AMD KDS /
    // offline), else self-contained: derive the chain from the envelope's own
    // `cert_chain` (gateway 1.110.2-kubetee.6 delivers the full chain). The
    // verification time is the one every other check uses.
    let now_unix = time::OffsetDateTime::parse(now, &time::format_description::well_known::Rfc3339)
        .ok()
        .and_then(|t| u64::try_from(t.unix_timestamp()).ok());
    let snp_result = match now_unix {
        None => Err(snp::SnpError::Validity(format!(
            "verification time {now:?} is not RFC 3339 (fail-closed)"
        ))),
        Some(now_unix) => match input.pems {
            Some((a, s, v)) => snp::verify_snp_endorsed(
                input.report,
                a,
                s,
                v,
                input.accepted_signing_keys,
                now_unix,
            ),
            None => snp::verify_snp_from_envelope(
                input.report,
                input.cert_chain,
                input.accepted_signing_keys,
                now_unix,
            ),
        },
    };
    let endorsed = match snp_result {
        Ok(verified) => {
            let path = match verified.signing_key {
                AmdSigningKey::Vcek => "ark->ask->vcek",
                AmdSigningKey::Vlek => "ark->asvk->vlek",
            };
            lines.push(format!(
                "PASS amd-chain {path} + report-signature ({}, signing key {})",
                verified.product, verified.signing_key
            ));
            let csp = verified
                .csp_id
                .as_deref()
                .map(|c| format!(" csp_id {c:?}"))
                .unwrap_or_default();
            lines.push(format!(
                "PASS amd-signing-key {}{csp} (accepted: {})",
                verified.signing_key, input.accepted_signing_keys
            ));
            Some(verified)
        }
        Err(e) => {
            fail(lines, format!("amd-chain: {e}"));
            None
        }
    };

    // (1b) AMD revocation: the product CRL, signed by the pinned ARK, must be
    // current and must not list the ARK or the intermediate (ASK/ASVK). A
    // revoked, stale, unauthenticated or missing CRL leaves the report
    // unverified for every check below.
    match (&endorsed, now_unix) {
        (Some(verified), Some(now_unix)) => match amd_revocation(input.amd_crl, verified, now_unix)
        {
            Ok(line) => {
                lines.push(line);
                true
            }
            Err(e) => {
                fail(lines, format!("amd-revocation: {e}"));
                false
            }
        },
        _ => {
            lines.push("SKIP amd-revocation amd-chain-unverified".to_string());
            false
        }
    }
}

/// The signed reference and the report it is compared with, for
/// [`reference_steps`].
pub(crate) struct ReferenceInput<'a> {
    pub report: &'a SnpReport,
    /// What [`amd_report_steps`] returned for this report.
    pub report_verified: bool,
    pub reference: Option<&'a serde_json::Value>,
    pub signing_key_b64url: Option<&'a str>,
    pub min_reference_version: Option<u64>,
}

/// Checks 4, 6 and 8 to 11: the reference signature and freshness, the launch
/// measurement, the machine identity, the guest policy, the VMPL and the TCB
/// minimum, one line per step. Returns true when the reference pins the
/// machine and the report's chip is on its list.
pub(crate) fn reference_steps(
    input: &ReferenceInput<'_>,
    now: &str,
    lines: &mut Vec<String>,
) -> bool {
    let mut machine_pinned = false;
    let fail = |lines: &mut Vec<String>, msg: String| {
        lines.push(format!("FAIL {msg}"));
    };
    // Whether a pinned key authenticated the reference; the platform lines
    // below say "signed" only then.
    let mut reference_authenticated = false;
    if let Some(reference) = input.reference {
        // Authenticate the expectation document BEFORE extracting any machine
        // identity from it: a policy=required identity pin must come from a
        // reference whose Ed25519 signature verifies against an externally
        // pinned key. A tampered or unauthenticated identity block must never
        // mint an identity PASS (fail-closed).
        let signature_check = input
            .signing_key_b64url
            .map(|key| verify_registry_signature(reference, key));
        match &signature_check {
            Some(Ok(())) => lines.push("PASS reference-signature ed25519".to_string()),
            Some(Err(e)) => fail(lines, format!("reference-signature: {e}")),
            None => {}
        }
        let identity_present = reference.pointer("/attestation/machine_identity").is_some()
            || reference.pointer("/attestation/machine_custody").is_some();
        reference_authenticated = matches!(&signature_check, Some(Ok(())));
        // The document's own version, status and not_before, read only from
        // an authenticated document. A caller-supplied floor cannot be
        // honoured against a document no pinned key authenticated.
        match (&signature_check, input.min_reference_version) {
            (Some(Ok(())), floor) => {
                match registry::verify_reference_freshness(reference, floor, now) {
                    Ok(fresh) => lines.push(format!(
                        "PASS reference-anti-rollback version {} status active not_before {} floor {floor:?}",
                        fresh.version, fresh.not_before
                    )),
                    Err(e) => fail(lines, rejection(&e)),
                }
            }
            (Some(Err(_)), _) => {
                lines.push("SKIP reference-anti-rollback reference-unauthenticated".to_string())
            }
            (None, Some(_)) => fail(
                lines,
                "reference-anti-rollback: a reference version floor needs a pinned signing key (fail-closed)"
                    .to_string(),
            ),
            (None, None) => {
                lines.push("SKIP reference-anti-rollback reference-unauthenticated".to_string())
            }
        }
        if input.report_verified {
            match registry::match_snp_release(input.report, reference) {
                Ok(admitted) => {
                    lines.push(reference_measurement_pass(
                        &admitted,
                        reference_authenticated,
                    ));
                    if identity_present && !reference_authenticated {
                        match &signature_check {
                            // The FAIL reference-signature line above already
                            // makes the verdict fail; withhold the identity
                            // decision rather than deriving it from input an
                            // attacker can edit.
                            Some(_) => lines.push(
                                "SKIP snp-machine-identity reference-unauthenticated".to_string(),
                            ),
                            None => {
                                // The FAIL reason must describe the ACTUAL
                                // document shape. Identity-expectation wording
                                // applies only to a non-null `machine_identity`
                                // object; a custody-only shape is the
                                // both-or-neither contract violation and a
                                // present-but-null (or otherwise non-object)
                                // identity block is malformed. Every arm fails
                                // closed — never an identity PASS from a
                                // reference no pinned key authenticated.
                                let identity_node =
                                    reference.pointer("/attestation/machine_identity");
                                match identity_node {
                                    Some(node) if node.is_object() => fail(
                                        lines,
                                        "snp-machine-identity: policy=required identity \
                                         expectation is unauthenticated without a pinned \
                                         signing key (fail-closed)"
                                            .to_string(),
                                    ),
                                    Some(_) => fail(
                                        lines,
                                        "snp-machine-identity: malformed: machine_identity \
                                         must be a non-null object (fail-closed)"
                                            .to_string(),
                                    ),
                                    None => fail(
                                        lines,
                                        "snp-machine-custody: machine_custody and \
                                         machine_identity must either both be present or \
                                         both be absent (fail-closed)"
                                            .to_string(),
                                    ),
                                }
                            }
                        }
                    } else {
                        match registry::match_snp_machine_identity(input.report, reference) {
                            Ok(registry::SnpIdentityMatch::Pinned { chip_id }) => {
                                machine_pinned = true;
                                lines.push(format!(
                                    "PASS snp-machine-identity chip_id allowlisted chip_id={chip_id}"
                                ))
                            }
                            Ok(registry::SnpIdentityMatch::Unpinned) => lines.push(
                                "PASS snp-machine-identity UNPINNED legacy reference (chip_id not checked)"
                                    .to_string(),
                            ),
                            Err(e) => fail(lines, rejection(&e)),
                        }
                    }
                }
                Err(e) => {
                    fail(lines, format!("reference-measurement: {e}"));
                    // Same SKIP diagnostic as the amd-report-unverified path:
                    // the identity decision is withheld (never an identity
                    // PASS, never a silent omission) when the reference does
                    // not measure this report.
                    lines
                        .push("SKIP snp-machine-identity reference-measurement-failed".to_string());
                }
            }
        } else {
            match registry::match_snp_release(input.report, reference) {
                Ok(admitted) => lines.push(reference_measurement_pass(
                    &admitted,
                    reference_authenticated,
                )),
                Err(e) => fail(lines, format!("reference-measurement: {e}")),
            }
            lines.push("SKIP snp-machine-identity amd-report-unverified".to_string());
        }
    }
    // (4b) Guest policy, VMPL and TCB minimum. The AMD report signature covers
    // these report fields; the debug and migration-agent bits and VMPL 0 hold
    // with or without a reference, and a reference adds the exact signed
    // policy and the signed TCB minimum.
    let report = input.report;
    // A reference no pinned key authenticated (its signature failed, or
    // --no-reference-signature) is named as such, never as "signed".
    let source = reference_source(reference_authenticated);
    match registry::check_snp_guest_invariants(report) {
        Err(e) => fail(lines, rejection(&e)),
        Ok(()) => match input.reference {
            Some(reference) => {
                match registry::match_snp_guest_policy(report, reference) {
                    Ok(policy) => lines.push(format!(
                        "PASS snp-guest-policy 0x{policy:016x} equals the {source} guest_policy; debug and migrate_ma disabled"
                    )),
                    Err(e) => fail(lines, rejection(&e)),
                }
                match registry::match_snp_vmpl(report, reference) {
                    Ok(vmpl) => {
                        lines.push(format!("PASS snp-vmpl {vmpl} equals the {source} vmpl"))
                    }
                    Err(e) => fail(lines, rejection(&e)),
                }
                match registry::match_snp_tcb_minimum(report, reference) {
                    Ok(minimum) => {
                        let reported = report.reported_tcb;
                        lines.push(format!(
                            "PASS snp-tcb-minimum reported_tcb bootloader={} tee={} snp={} microcode={} \
                             >= {source} minimum bootloader={} tee={} snp={} microcode={}; \
                             committed_tcb, launch_tcb and current_tcb also meet it",
                            reported.bootloader.unwrap_or(0),
                            reported.tee,
                            reported.snp,
                            reported.microcode.unwrap_or(0),
                            minimum.bootloader,
                            minimum.tee,
                            minimum.snp,
                            minimum.microcode
                        ))
                    }
                    Err(e) => fail(lines, rejection(&e)),
                }
            }
            None => {
                lines.push(format!(
                    "PASS snp-guest-policy 0x{:016x} debug and migrate_ma disabled (no reference supplied)",
                    report.policy
                ));
                lines.push("PASS snp-vmpl 0 (no reference supplied)".to_string());
            }
        },
    }
    machine_pinned
}

pub fn verify(input: &VerifyInput<'_>) -> Verdict {
    let mut lines = Vec::new();
    let fail = |lines: &mut Vec<String>, msg: String| {
        lines.push(format!("FAIL {msg}"));
    };
    let now = input
        .now_iso
        .map(str::to_string)
        .unwrap_or_else(registry::now_iso_utc);

    // The explicit protocol label must match the cryptosystem the verifier
    // reconstructed; an otherwise-valid quote cannot silently relabel v2.
    if input.envelope.report_data_input != PURPOSE_V2 {
        fail(
            &mut lines,
            format!(
                "protocol-label report_data_input {:?} is not {:?}",
                input.envelope.report_data_input, PURPOSE_V2
            ),
        );
    } else {
        lines.push(format!(
            "PASS protocol-label report_data_input = {PURPOSE_V2}"
        ));
    }

    // (1)+(2)+(1b) AMD chain, report signature and revocation.
    let snp_verified = amd_report_steps(
        &AmdReportInput {
            report: &input.envelope.snp,
            cert_chain: &input.envelope.cert_chain,
            pems: match (input.ark_pem, input.ask_pem, input.vcek_pem) {
                (Some(ark), Some(ask), Some(vcek)) => Some((ark, ask, vcek)),
                _ => None,
            },
            accepted_signing_keys: input.accepted_signing_keys,
            amd_crl: input.amd_crl,
        },
        &now,
        &mut lines,
    );

    // Optional boot EAR: absence changes nothing. A present token is checked
    // against the caller's externally pinned AS policy; without a policy the
    // line says that it was not checked. Never use the token to waive a failed
    // AMD report, request binding, registry, or request-possession check.
    if snp_verified {
        match ear::verify_optional(input.raw, &input.envelope.snp, input.ear_policy, input.now_iso) {
            Ok(ear::EarOutcome::Absent) => {
                lines.push("SKIP trustee-ear optional appraisal absent".to_string())
            }
            Ok(ear::EarOutcome::NoPolicy) => lines.push(
                "SKIP trustee-ear token present, not checked: no policy given".to_string(),
            ),
            Ok(ear::EarOutcome::Verified { submodules }) => lines.push(format!(
                "PASS trustee-ear ES256 pinned-jwks issuer+profile+time+AR4SI submodules={submodules}+SNP-chip-id+launch-measurement"
            )),
            Err(e) => fail(&mut lines, format!("trustee-ear: {e}")),
        }
    } else if input.raw.pointer("/appraisal/ear_token").is_some() {
        lines.push("SKIP trustee-ear amd-report-unverified".to_string());
    } else {
        lines.push("SKIP trustee-ear optional appraisal absent".to_string());
    }

    // (3) Request binding (v2 only — legacy v1 is hard retired, fail-closed).
    let keyset_digest = match verify_binding(input.envelope) {
        Ok(d) => {
            lines.push(
                "PASS request-binding report_data = SHA-384(tag||framed(pkix,nonce,context))||16-zeros"
                    .to_string(),
            );
            Some(d)
        }
        Err(e) => {
            fail(&mut lines, format!("request-binding: {e}"));
            None
        }
    };

    // (3b) The served InitData document against HOST_DATA of the report.
    match verify_deployment_config(input.raw, &input.envelope.snp) {
        Ok(()) => lines.push(
            "PASS deployment-config sha384(vm_config.initdata_toml)[..32] is HOST_DATA of the SNP report"
                .to_string(),
        ),
        Err(e) => fail(&mut lines, format!("deployment-config: {e}")),
    }

    // (4) Reference measurement match.
    reference_steps(
        &ReferenceInput {
            report: &input.envelope.snp,
            report_verified: snp_verified,
            reference: input.snp_reference,
            signing_key_b64url: input.signing_key_b64url,
            min_reference_version: input.min_reference_version,
        },
        &now,
        &mut lines,
    );

    // (4c) Intel DCAP on a relayed TDX backend quote, when the caller supplied
    // Intel collateral. `Ok` only when the quote verified AND the evidence
    // node is bound to it (nonce, keyset, event log, relayed registers).
    let tdx_node = tdx_evidence_node(input.raw);
    let tdx_dcap_result: Option<Result<tdx_dcap::VerifiedTdxQuote, ()>> =
        input.tdx_dcap.map(|dcap| match &tdx_node {
            None => {
                lines.push("SKIP tdx-quote (no TDX backend relay in this envelope)".to_string());
                Err(())
            }
            Some(node) => verify_tdx_relay(node, dcap, input.envelope, &now, &mut lines),
        });

    // (4d) The relayed node's InitData document against MRCONFIGID of the quote
    // from (4c). The node's JSON registers are the relay's own words: a match
    // with them alone is reported as UNVERIFIED, never as a PASS.
    if let Some(node) = &tdx_node {
        match &tdx_dcap_result {
            Some(Ok(quote)) => match verify_backend_deployment_config(node, quote) {
                Ok(()) => lines.push(
                    "PASS backend-deployment-config sha384(vm_config.initdata_toml) is MRCONFIGID of the verified quote"
                        .to_string(),
                ),
                Err(e) => fail(&mut lines, format!("backend-deployment-config: {e}")),
            },
            Some(Err(())) => {
                lines.push("SKIP backend-deployment-config tdx-quote-unverified".to_string())
            }
            None => match registry::backend_initdata_digest(node) {
                Ok(_) => lines.push(
                    "UNVERIFIED backend-deployment-config sha384(vm_config.initdata_toml) equals the node's own \
                     mr_config_id, and this run verified no quote that signs it"
                        .to_string(),
                ),
                Err(e) => fail(&mut lines, format!("backend-deployment-config: {e}")),
            },
        }
    }

    if let Some(registry) = input.registry {
        // (3.5) Signature, then anti-rollback: chain + monotonic floor. Runs for
        // ANY supplied registry, before its records are used for matching, and
        // even for a pure-SNP envelope.
        let registry_authenticated = authenticate_registry(
            registry,
            input.registry_history,
            input.min_revision,
            input.signing_key_b64url,
            &mut lines,
        );

        // The registry's `records[]` are TDX BACKEND registers. A pure SNP
        // gateway envelope has none -- the SNP measurement match above is the
        // right check. Skip (do not false-FAIL) when no TDX relay is present.
        match &tdx_node {
            None => {
                lines.push(
                    "SKIP registry-match (no TDX backend relay in this SNP envelope)".to_string(),
                );
            }
            Some(tdx_ev) => {
                let selection = registry_records(registry).and_then(|records| {
                    let obs = tdx_regs(tdx_ev);
                    match_any_active_record_with_identity(&obs, &records, &now).cloned()
                });
                match selection {
                    Ok(record) => {
                        lines.push(format!("PASS registry-match record {}", record.id));
                        let identity_present = record.machine_identity.is_some()
                            || record.machine_custody.is_some()
                            || record.attestation.is_some();
                        if !registry_authenticated {
                            if identity_present && input.signing_key_b64url.is_none() {
                                fail(
                                    &mut lines,
                                    "tdx-machine-identity: registry identity expectation is unauthenticated without a pinned signing key (fail-closed)"
                                        .to_string(),
                                );
                            }
                            lines.push(
                                "SKIP tdx-machine-identity registry-unauthenticated".to_string(),
                            );
                        } else if identity_present
                            && input.tdx_collateral.is_none()
                            && matches!(tdx_dcap_result, Some(Err(())))
                        {
                            // The FAIL tdx-quote / tdx-evidence-binding line
                            // above already fails the verdict; no identity
                            // decision is derived from an unverified quote.
                            lines
                                .push("SKIP tdx-machine-identity tdx-quote-unverified".to_string());
                        } else {
                            let collateral = input.tdx_collateral.or(tdx_dcap_result
                                .as_ref()
                                .and_then(|result| result.as_ref().ok())
                                .map(tdx_dcap::VerifiedTdxQuote::collateral));
                            match match_tdx_machine_identity(&record, tdx_ev, collateral) {
                                Ok(TdxIdentityMatch::Pinned {
                                    platform_instance_id,
                                }) => lines.push(format!(
                                    "PASS tdx-machine-identity platform_instance_id allowlisted platform_instance_id={platform_instance_id}"
                                )),
                                Ok(TdxIdentityMatch::Unavailable) => lines.push(
                                    "UNAVAILABLE tdx-machine-identity verified Processor CA PCK collateral has no platform_instance_id (no identity PASS)"
                                        .to_string(),
                                ),
                                Ok(TdxIdentityMatch::Unpinned) => lines.push(
                                    "UNPINNED tdx-machine-identity legacy registry record (platform_instance_id not checked)"
                                        .to_string(),
                                ),
                                Err(e) => fail(&mut lines, format!("{e}")),
                            }
                        }
                    }
                    Err(e) => {
                        fail(&mut lines, format!("registry-match: {e}"));
                        lines.push("SKIP tdx-machine-identity registry-match-failed".to_string());
                    }
                }
            }
        }
    }

    // (5) Key possession + SPKI pin (v2 only). The quote-bound per-boot key
    // must produce a `key_possession` ECDSA P-256 signature over the
    // report_data; the served keyset must name this connection's leaf key.
    // Legacy v1 envelopes are rejected at step 3 (fail-closed) and never
    // reach this point.
    if let Some(leaf_der) = input.tls_leaf_der {
        use x509_cert::der::Decode;
        match x509_cert::Certificate::from_der(leaf_der) {
            Ok(leaf) => {
                match (
                    binding::verify_spki_pin(input.envelope, input.tls_domain, &leaf),
                    binding::verify_key_possession(input.envelope),
                ) {
                    (Ok(()), Ok(())) => lines.push(
                        "PASS key-possession spki-pin+ecdsa-p256-over-quote-report-data"
                            .to_string(),
                    ),
                    (pin, possession) => {
                        if let Err(e) = pin {
                            fail(&mut lines, format!("spki-pin: {e}"));
                        }
                        if let Err(e) = possession {
                            fail(&mut lines, format!("key-possession: {e}"));
                        }
                    }
                }
                // (5b) TLS-key custody: the connection's key must be the
                // quote-bound per-boot key, not a KBS-released serving key.
                match binding::verify_tls_key_is_bound_key(input.envelope, &leaf) {
                    Ok(()) => lines.push(
                        "PASS tls-key-custody the connection key is the quote-bound per-boot key"
                            .to_string(),
                    ),
                    Err(e) if input.require_guest_tls_key => {
                        fail(&mut lines, format!("tls-key-custody: {e}"))
                    }
                    Err(e) => lines.push(format!("UNPROVEN tls-key-custody: {e}")),
                }
            }
            Err(e) => fail(&mut lines, format!("tls-leaf: {e}")),
        }
    } else if input.require_guest_tls_key {
        fail(
            &mut lines,
            "tls-key-custody: no TLS leaf was supplied, so the connection key cannot be checked"
                .to_string(),
        );
    }

    let pass = !lines.iter().any(|l| l.starts_with("FAIL"));
    if pass {
        lines.push("VERDICT PASS".to_string());
    } else {
        lines.push("VERDICT FAIL".to_string());
    }
    if let Some(d) = keyset_digest {
        lines.push(format!("keyset_digest {d}"));
    }
    Verdict { pass, lines }
}
