//! Intel TDX quote verification against Intel collateral (DCAP), and the
//! binding of a relayed backend evidence node to that quote.
//!
//! This is the verification path that produces a [`VerifiedTdxCollateral`]:
//! the PIID the machine-identity matcher compares is read from the PCK
//! certificate of a quote that passed every check below, never from relay
//! JSON.
//!
//! The cryptographic core is the `dcap-qvl` crate (pure-Rust backend). This
//! module adds what the crate leaves to its caller:
//!
//!   * the Intel SGX Root CA is this repository's own copy, checked against
//!     [`INTEL_SGX_ROOT_CA_SHA256`] on every call;
//!   * only a version 4 TDX quote with an embedded PCK chain is accepted, and
//!     bytes after the signature data must all be zero;
//!   * the PCK chain always comes from the quote, so collateral cannot bring a
//!     different one;
//!   * the TCB status must be in the caller's accepted list (`UpToDate` only
//!     by default; `Revoked` is never accepted);
//!   * the PCK issuer (Platform CA or Processor CA) and the PIID.
//!
//! There is no switch that skips a check. Collateral read from a file goes
//! through the same function as collateral fetched from Intel PCS.

use crate::tdx_identity::{TdxCollateralVerifier, TdxPckCa, VerifiedTdxCollateral};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest as _, Sha256, Sha384};
use std::collections::BTreeMap;

/// Intel collateral for one quote: the PCK CRL and the Intel root CRL (DER),
/// the TDX TCB info and the TD QE identity exactly as Intel signed them, their
/// signatures and their issuer chains. As JSON, binary members are lowercase
/// hex. The layout is `dcap-qvl`'s `QuoteCollateralV3`.
pub use dcap_qvl::QuoteCollateralV3 as IntelQuoteCollateral;
/// Intel's TCB status for the platform and QE, converged as Intel's QVL does.
pub use dcap_qvl::TcbStatus as TdxTcbStatus;

/// SHA-256 of the DER Intel SGX Root CA certificate (`CN=Intel SGX Root CA,
/// O=Intel Corporation`), the only trust anchor for PCK chains, CRLs, TCB info
/// and QE identity. Source:
/// `https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer`.
pub const INTEL_SGX_ROOT_CA_SHA256: &str =
    "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3";
const INTEL_SGX_ROOT_CA_DER: &[u8] = include_bytes!("intel_sgx_root_ca.der");

const QUOTE_HEADER_LEN: usize = 48;
const TD10_BODY_LEN: usize = 584;
const SIGNED_LEN: usize = QUOTE_HEADER_LEN + TD10_BODY_LEN;
const TD_ATTRIBUTES_OFFSET: usize = QUOTE_HEADER_LEN + 120;
const TDX_TEE_TYPE: u32 = 0x81;
const PCK_PLATFORM_CA_CN: &str = "Intel SGX PCK Platform CA";
const PCK_PROCESSOR_CA_CN: &str = "Intel SGX PCK Processor CA";
const INTEL_ORGANIZATION: &str = "Intel Corporation";
/// The `purpose` a TDX backend puts in the statement its quote commits.
pub const TDX_STATEMENT_PURPOSE: &str = "kubetee.attestation.v1";

#[derive(Debug, thiserror::Error)]
pub enum TdxDcapError {
    #[error("trust anchor: {0}")]
    TrustAnchor(String),
    #[error("quote layout: {0}")]
    Layout(String),
    #[error("TD attributes have DEBUG set (td_attributes={0})")]
    Debug(String),
    #[error("collateral: {0}")]
    Collateral(String),
    #[error("Intel DCAP verification failed: {0}")]
    Verification(String),
    #[error("TCB status {status} is not accepted (accepted: {accepted})")]
    TcbStatus { status: String, accepted: String },
    #[error("PCK certificate: {0}")]
    Pck(String),
    #[error("report_data: {0}")]
    ReportData(String),
    #[error("keyset: {0}")]
    Keyset(String),
    #[error("event log: {0}")]
    EventLog(String),
    #[error("relayed registers: {0}")]
    Registers(String),
    #[error("evidence: {0}")]
    Evidence(String),
}

/// Which TCB statuses pass. `Revoked` never passes, whatever is listed.
#[derive(Debug, Clone)]
pub struct TdxQuotePolicy {
    pub accepted_tcb_statuses: Vec<TdxTcbStatus>,
}

impl Default for TdxQuotePolicy {
    fn default() -> Self {
        Self {
            accepted_tcb_statuses: vec![TdxTcbStatus::UpToDate],
        }
    }
}

/// Parse a TCB status as Intel spells it (`UpToDate`, `SWHardeningNeeded`,
/// ...). `Revoked` is refused: it cannot be accepted.
pub fn parse_tcb_status(value: &str) -> Result<TdxTcbStatus, TdxDcapError> {
    let status = [
        TdxTcbStatus::UpToDate,
        TdxTcbStatus::SWHardeningNeeded,
        TdxTcbStatus::ConfigurationNeeded,
        TdxTcbStatus::ConfigurationAndSWHardeningNeeded,
        TdxTcbStatus::OutOfDate,
        TdxTcbStatus::OutOfDateConfigurationNeeded,
        TdxTcbStatus::TDRelaunchAdvised,
        TdxTcbStatus::TDRelaunchAdvisedConfigurationNeeded,
    ]
    .into_iter()
    .find(|status| status.to_string() == value);
    status.ok_or_else(|| TdxDcapError::TcbStatus {
        status: value.to_string(),
        accepted: "a TCB status Intel defines other than Revoked".to_string(),
    })
}

/// The outcome of a successful quote verification.
#[derive(Debug, Clone)]
pub struct VerifiedTdxQuote {
    collateral: VerifiedTdxCollateral,
    /// SHA-256 of the quote bytes exactly as presented, padding included.
    pub quote_sha256: String,
    pub pck_ca: TdxPckCa,
    /// 32 lowercase hex characters; present exactly for a Platform CA PCK.
    pub platform_instance_id: Option<String>,
    pub fmspc: String,
    pub tcb_status: TdxTcbStatus,
    pub advisory_ids: Vec<String>,
    /// `mrtd`, `rtmr0`..`rtmr3`, `mrconfigid`, `mrowner`, `mrownerconfig`:
    /// lowercase hex from the signed TD report body.
    pub registers: BTreeMap<String, String>,
    pub report_data: [u8; 64],
    pub td_attributes: [u8; 8],
    /// All-zero bytes after the signature data (the attestation agent's
    /// buffer). They are not signed.
    pub zero_padding: usize,
    /// Unix time at which the first piece of collateral expires.
    pub collateral_expires: u64,
}

impl VerifiedTdxQuote {
    /// The typed input of [`crate::match_tdx_machine_identity`].
    pub fn collateral(&self) -> &VerifiedTdxCollateral {
        &self.collateral
    }
}

/// What a collateral fetch needs to know about a quote. Read from the quote's
/// PCK certificate WITHOUT verifying anything: it only selects which public
/// Intel documents to ask for, and [`verify_tdx_quote`] then authenticates
/// both the quote and whatever was fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollateralRequest {
    pub pck_ca: TdxPckCa,
    /// 12 lowercase hex characters.
    pub fmspc: String,
}

fn pinned_root() -> Result<&'static [u8], TdxDcapError> {
    let digest = hex::encode(Sha256::digest(INTEL_SGX_ROOT_CA_DER));
    if digest != INTEL_SGX_ROOT_CA_SHA256 {
        return Err(TdxDcapError::TrustAnchor(format!(
            "built-in Intel SGX Root CA has sha256 {digest}, pinned {INTEL_SGX_ROOT_CA_SHA256}"
        )));
    }
    Ok(INTEL_SGX_ROOT_CA_DER)
}

fn u16_le(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Header and length checks that `dcap-qvl` leaves open: it accepts quote
/// versions and TEE types this verifier has no test vectors for, and ignores
/// bytes after the signature data. Returns the count of trailing zero bytes.
fn check_layout(raw_quote: &[u8]) -> Result<usize, TdxDcapError> {
    if raw_quote.len() < SIGNED_LEN + 4 {
        return Err(TdxDcapError::Layout(format!(
            "{} bytes is shorter than a version 4 TDX quote",
            raw_quote.len()
        )));
    }
    let version = u16_le(raw_quote, 0);
    let key_type = u16_le(raw_quote, 2);
    let tee_type = u32_le(raw_quote, 4);
    if version != 4 {
        return Err(TdxDcapError::Layout(format!(
            "quote version {version} is not supported (only version 4)"
        )));
    }
    if key_type != 2 {
        return Err(TdxDcapError::Layout(format!(
            "attestation key type {key_type} is not ECDSA-P256"
        )));
    }
    if tee_type != TDX_TEE_TYPE {
        return Err(TdxDcapError::Layout(format!(
            "TEE type {tee_type:#x} is not TDX (0x81)"
        )));
    }
    let signature_len = u32_le(raw_quote, SIGNED_LEN) as usize;
    let end = (SIGNED_LEN + 4)
        .checked_add(signature_len)
        .filter(|end| *end <= raw_quote.len())
        .ok_or_else(|| {
            TdxDcapError::Layout("signature data runs past the end of the quote".to_string())
        })?;
    let padding = &raw_quote[end..];
    if padding.iter().any(|byte| *byte != 0) {
        return Err(TdxDcapError::Layout(format!(
            "{} bytes after the signature data are not all zero",
            padding.len()
        )));
    }
    Ok(padding.len())
}

/// The PCK leaf certificate (DER) embedded in the quote. Only certification
/// data type 5 (a PEM chain inside the QE report certification data) is
/// accepted.
fn pck_leaf_der(raw_quote: &[u8]) -> Result<Vec<u8>, TdxDcapError> {
    let quote = dcap_qvl::quote::Quote::parse(raw_quote)
        .map_err(|error| TdxDcapError::Layout(format!("{error:#}")))?;
    if quote.raw_cert_chain().is_err() {
        return Err(TdxDcapError::Pck(format!(
            "certification data type {} carries no PCK certificate chain (type 5 required)",
            quote.inner_cert_type()
        )));
    }
    dcap_qvl::intel::extract_cert_chain(&quote)
        .map_err(|error| TdxDcapError::Pck(format!("{error:#}")))?
        .into_iter()
        .next()
        .ok_or_else(|| TdxDcapError::Pck("empty PCK certificate chain".to_string()))
}

/// Which Intel CA issued the PCK leaf, by the issuer name Intel uses.
fn pck_issuer(leaf_der: &[u8]) -> Result<TdxPckCa, TdxDcapError> {
    use x509_cert::der::Decode as _;
    let leaf = x509_cert::Certificate::from_der(leaf_der)
        .map_err(|error| TdxDcapError::Pck(format!("leaf does not parse: {error}")))?;
    let issuer = leaf.tbs_certificate().issuer().to_string();
    let has = |component: &str| issuer.split(',').any(|part| part.trim() == component);
    if !has(&format!("O={INTEL_ORGANIZATION}")) {
        return Err(TdxDcapError::Pck(format!("unknown PCK issuer: {issuer}")));
    }
    if has(&format!("CN={PCK_PLATFORM_CA_CN}")) {
        Ok(TdxPckCa::PlatformCa)
    } else if has(&format!("CN={PCK_PROCESSOR_CA_CN}")) {
        Ok(TdxPckCa::ProcessorCa)
    } else {
        Err(TdxDcapError::Pck(format!("unknown PCK issuer: {issuer}")))
    }
}

/// Read the PCK CA and FMSPC a collateral fetch needs. Unauthenticated: see
/// [`CollateralRequest`].
pub fn collateral_request(raw_quote: &[u8]) -> Result<CollateralRequest, TdxDcapError> {
    check_layout(raw_quote)?;
    let leaf = pck_leaf_der(raw_quote)?;
    let extension = dcap_qvl::intel::parse_pck_extension(&leaf)
        .map_err(|error| TdxDcapError::Pck(format!("{error:#}")))?;
    Ok(CollateralRequest {
        pck_ca: pck_issuer(&leaf)?,
        fmspc: hex::encode(extension.fmspc),
    })
}

/// Whether `now` is inside the window in which every piece of collateral is
/// valid: from the latest issue date to the earliest expiry, both inclusive.
fn within_window(now: u64, latest_issue: u64, earliest_expiry: u64) -> bool {
    latest_issue <= now && now <= earliest_expiry
}

/// Verify a raw TDX quote against Intel collateral at `now_unix`.
///
/// Checked, each fail-closed: the pinned Intel SGX Root CA; the root CRL and
/// PCK CRL (signature, validity window, no revoked certificate on any path);
/// the PCK chain from the quote to the root; the QE report signature by the
/// PCK key and its binding of the attestation key; the quote signature by the
/// attestation key; the TCB info and QE identity signatures, issuer chains and
/// validity windows; the QE identity match; the TCB level for the PCK's FMSPC
/// and the quote's TEE TCB SVN; the TCB status against `policy`; TD
/// attributes (DEBUG fails); the PCK issuer and PIID.
pub fn verify_tdx_quote(
    raw_quote: &[u8],
    collateral: &IntelQuoteCollateral,
    now_unix: u64,
    policy: &TdxQuotePolicy,
) -> Result<VerifiedTdxQuote, TdxDcapError> {
    let root = pinned_root()?;
    let zero_padding = check_layout(raw_quote)?;
    let mut td_attributes = [0u8; 8];
    td_attributes.copy_from_slice(&raw_quote[TD_ATTRIBUTES_OFFSET..TD_ATTRIBUTES_OFFSET + 8]);
    if td_attributes[0] & 0x01 != 0 {
        return Err(TdxDcapError::Debug(hex::encode(td_attributes)));
    }
    if collateral.pck_certificate_chain.is_some() {
        return Err(TdxDcapError::Collateral(
            "must not carry a PCK certificate chain: the chain is read from the quote".to_string(),
        ));
    }
    let leaf = pck_leaf_der(raw_quote)?;

    // Every cryptographic step. `claims_only` supplies the verification time
    // and applies no acceptance policy; the acceptance rules are below.
    let claims = dcap_qvl::verify::QuoteVerifier::new(root.to_vec())
        .verify_with_policy(
            raw_quote,
            collateral,
            now_unix,
            &dcap_qvl::QuotePolicy::claims_only(now_unix),
        )
        .map_err(|error| TdxDcapError::Verification(format!("{error:#}")))?;

    if claims.tee_type != TDX_TEE_TYPE {
        return Err(TdxDcapError::Layout(format!(
            "verified TEE type {:#x} is not TDX",
            claims.tee_type
        )));
    }
    let report = claims
        .report
        .as_td10()
        .ok_or_else(|| TdxDcapError::Layout("verified report is not a TD report".to_string()))?;
    if report.td_attributes != td_attributes {
        return Err(TdxDcapError::Layout(
            "TD attributes differ between the raw quote and the verified report".to_string(),
        ));
    }
    if !within_window(
        now_unix,
        claims.latest_issue_date,
        claims.earliest_expiration_date,
    ) {
        return Err(TdxDcapError::Collateral(format!(
            "verification time {now_unix} is outside the collateral validity window {}..{}",
            claims.latest_issue_date, claims.earliest_expiration_date
        )));
    }
    let status = claims.tcb.status;
    if status == TdxTcbStatus::Revoked || !policy.accepted_tcb_statuses.contains(&status) {
        return Err(TdxDcapError::TcbStatus {
            status: status.to_string(),
            accepted: policy
                .accepted_tcb_statuses
                .iter()
                .filter(|accepted| **accepted != TdxTcbStatus::Revoked)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        });
    }

    // The leaf parsed here is the one dcap-qvl just chained to the pinned
    // root: the collateral carried no chain, so it used the quote's.
    let pck_ca = pck_issuer(&leaf)?;
    let extension = dcap_qvl::intel::parse_pck_extension(&leaf)
        .map_err(|error| TdxDcapError::Pck(format!("{error:#}")))?;
    let piid = match &extension.platform_instance_id {
        None => None,
        Some(raw) if raw.len() == 16 => Some(hex::encode(raw)),
        Some(raw) => {
            return Err(TdxDcapError::Pck(format!(
                "platform instance id is {} bytes, expected 16",
                raw.len()
            )));
        }
    };
    if claims.platform.pck.platform_instance_id.map(hex::encode) != piid
        || claims.platform.pck.fmspc != extension.fmspc
    {
        return Err(TdxDcapError::Pck(
            "PCK extension differs from the verified certificate's".to_string(),
        ));
    }

    let quote_sha256 = format!("sha256:{}", hex::encode(Sha256::digest(raw_quote)));
    let collateral = VerifiedTdxCollateral::from_verified_intel_pck(
        pck_ca,
        piid.as_deref(),
        &quote_sha256,
        TdxCollateralVerifier::IntelDcap,
    )
    .map_err(|error| TdxDcapError::Pck(error.to_string()))?;

    let registers = [
        ("mrtd", &report.mr_td),
        ("mrconfigid", &report.mr_config_id),
        ("mrowner", &report.mr_owner),
        ("mrownerconfig", &report.mr_owner_config),
        ("rtmr0", &report.rt_mr0),
        ("rtmr1", &report.rt_mr1),
        ("rtmr2", &report.rt_mr2),
        ("rtmr3", &report.rt_mr3),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), hex::encode(value)))
    .collect();

    Ok(VerifiedTdxQuote {
        collateral,
        quote_sha256,
        pck_ca,
        platform_instance_id: piid,
        fmspc: hex::encode(extension.fmspc),
        tcb_status: status,
        advisory_ids: claims.tcb.advisory_ids.clone(),
        registers,
        report_data: report.report_data,
        td_attributes,
        zero_padding,
        collateral_expires: claims.earliest_expiration_date,
    })
}

/// Decode the raw quote of a relayed TDX evidence node (`quote`, standard
/// base64, the same field the identity matcher hashes).
pub fn relayed_quote(node: &serde_json::Value) -> Result<Vec<u8>, TdxDcapError> {
    let encoded = node
        .get("quote")
        .and_then(serde_json::Value::as_str)
        .filter(|encoded| !encoded.is_empty())
        .ok_or_else(|| TdxDcapError::Evidence("no raw quote at evidence.quote".to_string()))?;
    STANDARD
        .decode(encoded)
        .map_err(|error| TdxDcapError::Evidence(format!("quote base64 is malformed: {error}")))
}

/// Replay a TCG2 CC event log (CCEL) into RTMR0..3: SHA-384 extend of each
/// event's SHA-384 digest, `EV_NO_ACTION` events excluded.
///
/// This replays digests only. An event's payload is not hashed against its
/// digest. Replay stops at the first record whose register is `0xFFFFFFFF`
/// or whose register and type are both 0, and bytes after that record are
/// not read. The caller compares the result with the quote's RTMRs, so a log
/// that was cut short or padded cannot pass unless its digests still replay
/// to the signed values.
pub fn replay_event_log(log: &[u8]) -> Result<[[u8; 48]; 4], TdxDcapError> {
    let short = || TdxDcapError::EventLog("record runs past the end of the log".to_string());
    let take = |at: usize, len: usize| -> Result<&[u8], TdxDcapError> {
        at.checked_add(len)
            .and_then(|end| log.get(at..end))
            .ok_or_else(short)
    };
    let u32_at = |at: usize| -> Result<u32, TdxDcapError> {
        take(at, 4).map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    let u16_at = |at: usize| -> Result<u16, TdxDcapError> {
        take(at, 2).map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
    };
    let mut rtmr = [[0u8; 48]; 4];
    // The first record is a TCG_PCR_EVENT (SHA-1 layout) spec-id header.
    let mut at = 32usize
        .checked_add(u32_at(28)? as usize)
        .filter(|at| *at <= log.len())
        .ok_or_else(short)?;
    while at + 12 <= log.len() {
        let register = u32_at(at)?;
        let event_type = u32_at(at + 4)?;
        if register == 0xFFFF_FFFF || (register == 0 && event_type == 0) {
            break;
        }
        let digest_count = u32_at(at + 8)?;
        at += 12;
        let mut sha384 = None;
        for _ in 0..digest_count {
            let algorithm = u16_at(at)?;
            at += 2;
            let len = match algorithm {
                0x0004 => 20,
                0x000B | 0x0012 => 32,
                0x000C => 48,
                0x000D => 64,
                other => {
                    return Err(TdxDcapError::EventLog(format!(
                        "unknown digest algorithm {other:#06x}"
                    )));
                }
            };
            let digest = take(at, len)?;
            if algorithm == 0x000C {
                sha384 = Some(digest);
            }
            at += len;
        }
        let event_size = u32_at(at)? as usize;
        take(at + 4, event_size)?;
        at += 4 + event_size;
        if event_type == 0x0000_0003 {
            continue; // EV_NO_ACTION is not extended
        }
        let (Some(digest), 1..=4) = (sha384, register) else {
            continue;
        };
        let slot = &mut rtmr[register as usize - 1];
        let mut hasher = Sha384::new();
        hasher.update(&slot[..]);
        hasher.update(digest);
        slot.copy_from_slice(&hasher.finalize());
    }
    Ok(rtmr)
}

fn lenient_base64(encoded: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    STANDARD_NO_PAD.decode(encoded.trim_end_matches('='))
}

/// Bind a relayed backend evidence node (`kubetee.tdx-evidence/1`) to a quote
/// that [`verify_tdx_quote`] accepted.
///
///   * the statement is a JSON object whose `purpose` is
///     [`TDX_STATEMENT_PURPOSE`] and whose `nonce` is the expected nonce.
///   * `report_data[..32] == SHA-256(report_data_statement)` and
///     `report_data[32..] == nonce`. A quote minted for another request, or
///     an epoch quote with a zero tail, fails: without this a published quote
///     of a listed machine could be replayed.
///   * the statement's `keyset_digest` equals `sha256(JCS(keyset))`; a node
///     without a keyset fails.
///   * the digests in the event log replay to the quote's RTMR0..3; a node
///     without an event log fails. Only the digests are replayed: an event's
///     payload is not hashed against its digest, and nothing here reads a
///     payload.
///   * every register the node relays as JSON (`claims.quote.body` or
///     `tdx.regs`) equals the quote's, so the registry match ran on
///     authenticated values.
///   * a `digest` member, when present, is the SHA-256 of the quote.
pub fn verify_tdx_evidence_binding(
    node: &serde_json::Value,
    verified: &VerifiedTdxQuote,
    nonce_hex: &str,
) -> Result<(), TdxDcapError> {
    let raw_quote = relayed_quote(node)?;
    let presented = format!("sha256:{}", hex::encode(Sha256::digest(&raw_quote)));
    if presented != verified.quote_sha256 {
        return Err(TdxDcapError::Evidence(
            "the node's quote is not the verified quote".to_string(),
        ));
    }
    if let Some(digest) = node.get("digest").filter(|digest| !digest.is_null()) {
        let digest = digest.as_str().unwrap_or("");
        if digest.strip_prefix("sha256:").unwrap_or(digest)
            != verified.quote_sha256.trim_start_matches("sha256:")
        {
            return Err(TdxDcapError::Evidence(
                "digest is not the SHA-256 of the quote".to_string(),
            ));
        }
    }

    let statement = node
        .get("report_data_statement")
        .and_then(serde_json::Value::as_str)
        .filter(|statement| !statement.is_empty())
        .ok_or_else(|| TdxDcapError::ReportData("no report_data_statement".to_string()))?;
    if Sha256::digest(statement.as_bytes())[..] != verified.report_data[..32] {
        return Err(TdxDcapError::ReportData(
            "report_data[..32] is not SHA-256(report_data_statement)".to_string(),
        ));
    }
    let claims = serde_json::from_str::<serde_json::Value>(statement)
        .ok()
        .filter(serde_json::Value::is_object)
        .ok_or_else(|| {
            TdxDcapError::ReportData("report_data_statement is not a JSON object".to_string())
        })?;
    let purpose = claims.get("purpose").and_then(serde_json::Value::as_str);
    if purpose != Some(TDX_STATEMENT_PURPOSE) {
        return Err(TdxDcapError::ReportData(format!(
            "statement purpose is {purpose:?}, expected {TDX_STATEMENT_PURPOSE:?}"
        )));
    }
    let nonce = hex::decode(nonce_hex)
        .ok()
        .filter(|nonce| nonce.len() == 32)
        .ok_or_else(|| {
            TdxDcapError::ReportData("the expected nonce must be 64 hex characters".to_string())
        })?;
    if nonce[..] != verified.report_data[32..] {
        return Err(TdxDcapError::ReportData(
            "report_data[32..] is not the expected nonce: the quote was not minted for this request"
                .to_string(),
        ));
    }
    // The statement spells the nonce in lowercase hex; accept the caller's
    // nonce in either case.
    if claims.get("nonce").and_then(serde_json::Value::as_str)
        != Some(nonce_hex.to_ascii_lowercase().as_str())
    {
        return Err(TdxDcapError::ReportData(
            "the statement's nonce is not the expected nonce".to_string(),
        ));
    }

    let keyset = node
        .get("keyset")
        .filter(|keyset| keyset.is_object())
        .ok_or_else(|| {
            TdxDcapError::Keyset("the evidence carries no keyset (required)".to_string())
        })?;
    let keyset_digest = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(crate::envelope::jcs(keyset).as_bytes()))
    );
    let bound = claims
        .get("keyset_digest")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| TdxDcapError::Keyset("the statement names no keyset_digest".to_string()))?;
    if bound != keyset_digest {
        return Err(TdxDcapError::Keyset(
            "sha256(JCS(keyset)) is not the keyset_digest in the quote-bound statement".to_string(),
        ));
    }
    if let Some(served) = node.get("keyset_digest").filter(|served| !served.is_null())
        && served.as_str() != Some(keyset_digest.as_str())
    {
        return Err(TdxDcapError::Keyset(
            "keyset_digest member is not sha256(JCS(keyset))".to_string(),
        ));
    }

    let log = node
        .get("event_log")
        .and_then(serde_json::Value::as_str)
        .filter(|log| !log.is_empty())
        .ok_or_else(|| TdxDcapError::EventLog("the evidence carries no event log".to_string()))?;
    let log = lenient_base64(log)
        .map_err(|error| TdxDcapError::EventLog(format!("base64 is malformed: {error}")))?;
    let replayed = replay_event_log(&log)?;
    for (index, value) in replayed.iter().enumerate() {
        let name = format!("rtmr{index}");
        if verified.registers.get(&name) != Some(&hex::encode(value)) {
            return Err(TdxDcapError::EventLog(format!(
                "replay does not reproduce {name} of the quote"
            )));
        }
    }

    for (name, relayed) in crate::registry::tdx_regs(node) {
        if verified.registers.get(&name) != Some(&relayed) {
            return Err(TdxDcapError::Registers(format!(
                "{name} differs from the verified quote"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::within_window;

    #[test]
    fn the_window_is_inclusive_at_both_ends_and_closed_outside() {
        assert!(within_window(100, 100, 200));
        assert!(within_window(150, 100, 200));
        assert!(within_window(200, 100, 200));
        assert!(!within_window(99, 100, 200));
        assert!(!within_window(201, 100, 200));
        // An issue date after the expiry leaves no valid time.
        assert!(!within_window(150, 200, 100));
    }
}
