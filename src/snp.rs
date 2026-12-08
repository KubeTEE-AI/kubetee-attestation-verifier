//! AMD SEV-SNP report + certificate-chain verification.
//!
//! Fail-closed. The report signature is checked over the exact 672-byte signed
//! body (`to_bytes()[..0x2a0]`) using the VCEK's P-384 key; the ARK→ASK→VCEK
//! chain is verified **and the ARK pinned to `sev`'s built-in AMD root of
//! trust** (so a self-consistent but forged chain is rejected). We reuse `sev`'s
//! `crypto_nossl` verifier for the byte-exact reconstruction + ECDSA — the
//! crate is the reference implementation and doing this by hand is the known
//! footgun (`virtee/sev` maintainers flag `to_bytes` as tricky).

use crate::envelope::{self, SnpReport, Tcb};
use sev::certs::snp::builtin;
use sev::certs::snp::{Certificate, Chain, Verifiable};
use sev::firmware::guest::{AttestationReport, Version};
use sev::firmware::host::TcbVersion;

#[derive(Debug, thiserror::Error)]
pub enum SnpError {
    #[error("unsupported report: {0}")]
    Unsupported(String),
    #[error("bad certificate: {0}")]
    Cert(String),
    #[error("report signature does NOT verify against the VCEK")]
    SignatureMismatch,
    #[error("certificate chain does NOT verify (ARK->ASK->VCEK)")]
    ChainInvalid,
    #[error("certificate chain is NOT anchored to a known AMD root: {0}")]
    UntrustedRoot(String),
    #[error("sev: {0}")]
    Sev(String),
    #[error("VCEK certificate does not certify this report: {0}")]
    VcekMismatch(String),
    #[error("VLEK certificate does not certify this report: {0}")]
    VlekMismatch(String),
    #[error("report signing key: {0}")]
    SigningKey(String),
    #[error("report is signed by the {key}; accepted signing keys: {accepted} (fail-closed)")]
    SigningKeyNotAccepted {
        key: AmdSigningKey,
        accepted: AcceptedSigningKeys,
    },
    #[error("AMD endorsement chain: {0}")]
    Endorsement(String),
    #[error("certificate validity: {0}")]
    Validity(String),
}

/// The AMD key that signed an SNP report: SNP ABI (56860 rev 1.60) Table 27,
/// `ATTESTATION_REPORT` offset 48h bits 4:2 `SIGNING_KEY`
/// (0 = VCEK, 1 = VLEK, 2 = chip-secret VCEK, 3-6 reserved, 7 = none).
/// Only the two keys AMD's KDS certifies are representable here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdSigningKey {
    /// Versioned Chip Endorsement Key: ARK -> ASK -> VCEK (AMD 57230).
    Vcek,
    /// Versioned Loaded Endorsement Key: ARK -> ASVK -> VLEK (AMD 58369).
    Vlek,
}

impl AmdSigningKey {
    pub fn name(self) -> &'static str {
        match self {
            AmdSigningKey::Vcek => "VCEK",
            AmdSigningKey::Vlek => "VLEK",
        }
    }
    /// The intermediate CA that issues this key's certificates.
    pub fn intermediate(self) -> &'static str {
        match self {
            AmdSigningKey::Vcek => "ASK",
            AmdSigningKey::Vlek => "ASVK",
        }
    }
    /// The KDS path segment (`/vcek/v1/...` or `/vlek/v1/...`).
    pub fn kds_path(self) -> &'static str {
        match self {
            AmdSigningKey::Vcek => "vcek",
            AmdSigningKey::Vlek => "vlek",
        }
    }
}

impl std::fmt::Display for AmdSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Which AMD signing keys a caller accepts. The default is VCEK only, so a
/// caller accepts VLEK-signed evidence only by asking for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedSigningKeys {
    pub vcek: bool,
    pub vlek: bool,
}

impl Default for AcceptedSigningKeys {
    fn default() -> Self {
        Self::VCEK_ONLY
    }
}

impl AcceptedSigningKeys {
    pub const VCEK_ONLY: Self = Self {
        vcek: true,
        vlek: false,
    };
    pub const VCEK_AND_VLEK: Self = Self {
        vcek: true,
        vlek: true,
    };
    pub const VLEK_ONLY: Self = Self {
        vcek: false,
        vlek: true,
    };
    pub fn accepts(self, key: AmdSigningKey) -> bool {
        match key {
            AmdSigningKey::Vcek => self.vcek,
            AmdSigningKey::Vlek => self.vlek,
        }
    }
}

impl std::fmt::Display for AcceptedSigningKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.vcek, self.vlek) {
            (true, true) => f.write_str("VCEK, VLEK"),
            (true, false) => f.write_str("VCEK"),
            (false, true) => f.write_str("VLEK"),
            (false, false) => f.write_str("none"),
        }
    }
}

/// Decode the report's `KEY_INFO` (56860 rev 1.60 Table 27, offset 48h).
///
/// Fail-closed: reserved bits 31:7 and 5 must be zero, `MASK_CHIP_KEY`
/// (bit 1) must be clear (when set, the firmware writes zeroes instead of a
/// signature), and `SIGNING_KEY` must be VCEK (0) or VLEK (1). A chip-secret
/// VCEK (2) is refused: its certificate chain comes from the SNP ABI
/// (`SNP_CSVCEK_CERT`, a DICE chain), not from AMD's KDS, and this verifier
/// does not implement it. 7 (none) and the reserved values 3-6 are refused.
/// Bit 6 (`EXTENDED_NEEDED`, new in ABI 1.60) only tells the guest an
/// extended report exists; it does not change the signature and is not read.
pub fn report_signing_key(r: &SnpReport) -> Result<AmdSigningKey, SnpError> {
    let info = r.key_info;
    if info & !0x7f != 0 || info & 0x20 != 0 {
        return Err(SnpError::SigningKey(format!(
            "key_info 0x{info:08x} sets reserved bits"
        )));
    }
    if info & 0x2 != 0 {
        return Err(SnpError::SigningKey(
            "MASK_CHIP_KEY is set: the report is not signed".to_string(),
        ));
    }
    match (info >> 2) & 0x7 {
        0 => Ok(AmdSigningKey::Vcek),
        1 => Ok(AmdSigningKey::Vlek),
        2 => Err(SnpError::SigningKey(
            "chip-secret VCEK (SIGNING_KEY 2) is not supported: its chain is not served by AMD KDS"
                .to_string(),
        )),
        7 => Err(SnpError::SigningKey(
            "SIGNING_KEY 7: the report names no signing key".to_string(),
        )),
        other => Err(SnpError::SigningKey(format!(
            "SIGNING_KEY {other} is reserved"
        ))),
    }
}

fn to_tcb(t: Tcb) -> TcbVersion {
    TcbVersion::new(t.fmc, t.bootloader, t.tee, t.snp, t.microcode)
}

/// Pin the served ARK to a built-in AMD root of trust (Milan/Genoa/Turin).
///
/// `sev`'s `Chain::verify` only proves the chain is internally self-consistent
/// (ARK self-signed + ARK signs ASK + ASK signs VCEK). Without this pin, an
/// adversary who controls the gateway could serve a **forged self-signed
/// ARK->ASK->VCEK** and a fabricated report, and it would verify. Anchoring the
/// ARK to `sev`'s built-in AMD root certificates (the single source of truth,
/// so the anchors cannot drift between crates) makes the chain genuinely
/// traceable to AMD. Returns the matched generation name.
fn pin_ark(ark: &Certificate) -> Result<(&'static str, Vec<u8>), SnpError> {
    let served = ark
        .to_der()
        .map_err(|e| SnpError::Cert(format!("served ARK DER: {e}")))?;
    let roots: [(&str, &[u8]); 3] = [
        ("Milan", builtin::milan::ARK),
        ("Genoa", builtin::genoa::ARK),
        ("Turin", builtin::turin::ARK),
    ];
    for (name, pem) in roots {
        let root = Certificate::from_pem(pem)
            .map_err(|e| SnpError::Cert(format!("builtin {name} ARK: {e}")))?;
        let root_der = root
            .to_der()
            .map_err(|e| SnpError::Cert(format!("builtin {name} ARK DER: {e}")))?;
        if served == root_der {
            return Ok((name, root_der));
        }
    }
    Err(SnpError::UntrustedRoot(
        "ARK is not a known AMD root (Milan/Genoa/Turin) — refusing to trust a foreign root"
            .to_string(),
    ))
}

fn to_version(v: envelope::Version3) -> Version {
    Version::new(v.major, v.minor, v.build)
}

/// Rebuild the `sev` report struct from the parsed envelope fields.
///
/// The 3 ETCB fields are Venice/V6-only; `sev`'s encoder zero-fills them
/// unless `(V6, Venice)`. They are None on our Milan/Genoa/Turin V5 reports,
/// which is correct.
#[allow(clippy::field_reassign_with_default)]
fn to_report(r: &SnpReport) -> Result<AttestationReport, SnpError> {
    if r.sig_algo != 1 {
        return Err(SnpError::Unsupported(format!(
            "sig_algo {} != 1 (only ECDSA P-384 / SHA-384 is supported)",
            r.sig_algo
        )));
    }
    let mut rep = AttestationReport::default();
    rep.version = r.version;
    rep.guest_svn = r.guest_svn;
    rep.policy = r.policy.into();
    rep.family_id = r.family_id;
    rep.image_id = r.image_id;
    rep.vmpl = r.vmpl;
    rep.sig_algo = r.sig_algo;
    rep.current_tcb = to_tcb(r.current_tcb);
    rep.plat_info = r.plat_info.into();
    rep.key_info = r.key_info.into();
    rep.report_data = r.report_data;
    rep.measurement = r.measurement;
    rep.host_data = r.host_data;
    rep.id_key_digest = r.id_key_digest;
    rep.author_key_digest = r.author_key_digest;
    rep.report_id = r.report_id;
    rep.report_id_ma = r.report_id_ma;
    rep.reported_tcb = to_tcb(r.reported_tcb);
    rep.cpuid_fam_id = r.cpuid_fam_id;
    rep.cpuid_mod_id = r.cpuid_mod_id;
    rep.cpuid_step = r.cpuid_step;
    rep.chip_id = r.chip_id;
    rep.committed_tcb = to_tcb(r.committed_tcb);
    rep.current = to_version(r.current);
    rep.committed = to_version(r.committed);
    rep.launch_tcb = to_tcb(r.launch_tcb);
    rep.launch_mit_vector = r.launch_mit_vector;
    rep.current_mit_vector = r.current_mit_vector;
    // ETCB (Venice/V6) — left None on V5 Milan/Genoa/Turin.
    let _ = &mut rep; // report fields assigned below
    rep.signature = sev::certs::snp::ecdsa::Signature::new(r.signature_r, r.signature_s);
    Ok(rep)
}

/// Build the ARK→ASK→VCEK chain from PEM. AMD's KDS serves `cert_chain` as
/// [ASK, ARK]; the `sev` `From<(Certificate, Certificate, Certificate)>`
/// takes **(ASK, ARK, VCEK)** in that order.
pub fn build_chain(ark_pem: &str, ask_pem: &str, vcek_pem: &str) -> Result<Chain, SnpError> {
    let ark = Certificate::from_pem(ark_pem.as_bytes())
        .map_err(|e| SnpError::Cert(format!("ARK: {e}")))?;
    let ask = Certificate::from_pem(ask_pem.as_bytes())
        .map_err(|e| SnpError::Cert(format!("ASK: {e}")))?;
    let vcek = Certificate::from_pem(vcek_pem.as_bytes())
        .map_err(|e| SnpError::Cert(format!("VCEK: {e}")))?;
    Ok((ask, ark, vcek).into())
}

/// Verify the AMD chain (ARK self-signed + ARK signs ASK + ASK signs VCEK),
/// and **pin the ARK to a known AMD root of trust** (see [`pin_ark`]) — the
/// self-consistency `sev` checks is not enough on its own.
///
/// **No revocation check.** This does not consult AMD's CRL, and it returns
/// nothing the CRL check needs: use [`verify_snp_endorsed`] (or
/// [`verify_snp_from_envelope`]) with [`crate::revocation::check_endorsement`],
/// or [`crate::verify`], which runs both.
pub fn verify_chain(chain: &Chain) -> Result<(), SnpError> {
    pin_ark(&chain.ca.ark)?;
    chain.verify().map_err(|_| SnpError::ChainInvalid)?;
    Ok(())
}

/// Verify the report signature against the VCEK in the chain.
///
/// `sev`'s `(&Chain, &AttestationReport).verify()` re-serializes the report
/// with `to_bytes()[..0x2a0]`, SHA-384s it, and checks the ECDSA P-384
/// signature. A mismatch means the report bytes are not the ones AMD signed —
/// tampered, or our reconstruction is wrong. Either way: fail closed.
pub fn verify_report_signature(chain: &Chain, report: &AttestationReport) -> Result<(), SnpError> {
    use sev::certs::snp::Verifiable as _;
    (chain, report)
        .verify()
        .map_err(|_| SnpError::SignatureMismatch)?;
    Ok(())
}

/// Full SNP check over a VCEK chain: chain + report signature, accepting a
/// VCEK-signed report only, at the current wall-clock time. Kept for callers
/// of the original API; [`verify_snp_endorsed`] is the general form.
///
/// **No revocation check.** This does not consult AMD's CRL, and it returns
/// nothing the CRL check needs: use [`verify_snp_endorsed`] (or
/// [`verify_snp_from_envelope`]) with [`crate::revocation::check_endorsement`],
/// or [`crate::verify`], which runs both.
pub fn verify_snp(
    r: &SnpReport,
    ark_pem: &str,
    ask_pem: &str,
    vcek_pem: &str,
) -> Result<(), SnpError> {
    verify_snp_endorsed(
        r,
        ark_pem,
        ask_pem,
        vcek_pem,
        AcceptedSigningKeys::VCEK_ONLY,
        crate::revocation::unix_seconds(std::time::SystemTime::now()),
    )
    .map(|_| ())
}

/// What a verified SNP report was endorsed by. Carries what the revocation
/// check needs (the pinned ARK and the serial numbers of the certificates the
/// ARK issued) and what the verdict reports.
#[derive(Debug, Clone)]
pub struct SnpVerified {
    /// The key that signed the report (from `KEY_INFO`, matched by the chain).
    pub signing_key: AmdSigningKey,
    /// The AMD product of the pinned ARK (`Milan`, `Genoa`, `Turin`).
    pub product: &'static str,
    /// DER of the pinned (built-in) ARK.
    pub ark_der: Vec<u8>,
    /// Serial number (DER INTEGER content bytes) of the ARK.
    pub ark_serial: Vec<u8>,
    /// Serial number of the intermediate (ASK or ASVK).
    pub intermediate_serial: Vec<u8>,
    /// The VLEK certificate's `csp_id` (OID 1.3.6.1.4.1.3704.1.5); None for VCEK.
    pub csp_id: Option<String>,
}

fn parse_x509(pem: &str, name: &str) -> Result<x509_cert::Certificate, SnpError> {
    use x509_cert::der::DecodePem as _;
    x509_cert::Certificate::from_pem(pem.as_bytes())
        .map_err(|e| SnpError::Cert(format!("{name}: {e}")))
}

fn common_name(name: &x509_cert::name::Name, role: &str) -> Result<String, SnpError> {
    let mut cns = name.iter().filter(|atv| atv.oid.to_string() == "2.5.4.3");
    match (cns.next(), cns.next()) {
        (Some(atv), None) => x509_cert::ext::pkix::name::DirectoryString::try_from(&atv.value)
            .map(|d| d.value().into_owned())
            .map_err(|e| SnpError::Endorsement(format!("{role} CN: {e}"))),
        _ => Err(SnpError::Endorsement(format!(
            "{role} subject does not carry exactly one CN"
        ))),
    }
}

/// RFC 5280 §4.1.2.5: the verification time must lie within
/// `notBefore..=notAfter`. AMD backdates VCEK/VLEK `notBefore` one day for
/// clock skew (57230 Table 9, 58369 Table 8), so no extra tolerance is added.
fn check_validity(cert: &x509_cert::Certificate, role: &str, now: u64) -> Result<(), SnpError> {
    let validity = cert.tbs_certificate().validity();
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    if now < not_before {
        return Err(SnpError::Validity(format!(
            "{role} is not valid before {} (verification time {now})",
            validity.not_before
        )));
    }
    if now > not_after {
        return Err(SnpError::Validity(format!(
            "{role} expired at {} (verification time {now})",
            validity.not_after
        )));
    }
    Ok(())
}

/// Verify an SNP report against an explicit ARK -> intermediate -> leaf chain
/// (PEM), at verification time `now` (Unix seconds).
///
/// Fail-closed order:
/// 1. `KEY_INFO` names a VCEK or VLEK ([`report_signing_key`]), and the
///    caller accepts that key type.
/// 2. The ARK is a built-in AMD root ([`pin_ark`]).
/// 3. The intermediate and leaf CNs are those AMD issues for that key type
///    and product (`SEV-{product}` / `SEV-VCEK`, or `SEV-VLEK-{product}` /
///    `SEV-VLEK`), so an ASVK cannot stand in for an ASK or a VLEK for a
///    VCEK (both intermediates are signed by the same ARK).
/// 4. All three certificates are within their validity period at `now`.
/// 5. ARK self-signed, ARK signs the intermediate, the intermediate signs the
///    leaf (`sev`).
/// 6. The leaf certifies this report: [`verify_vcek_binds_report`] or
///    [`verify_vlek_binds_report`].
/// 7. The report signature verifies under the leaf.
///
/// **No revocation check.** This does not consult AMD's CRL. Pass the result
/// to [`crate::revocation::check_endorsement`], or use [`crate::verify`],
/// which runs both.
pub fn verify_snp_endorsed(
    r: &SnpReport,
    ark_pem: &str,
    intermediate_pem: &str,
    leaf_pem: &str,
    accepted: AcceptedSigningKeys,
    now: u64,
) -> Result<SnpVerified, SnpError> {
    let key = report_signing_key(r)?;
    if !accepted.accepts(key) {
        return Err(SnpError::SigningKeyNotAccepted { key, accepted });
    }
    let chain = build_chain(ark_pem, intermediate_pem, leaf_pem)?;
    let (product, ark_der) = pin_ark(&chain.ca.ark)?;
    let ark = parse_x509(ark_pem, "ARK")?;
    let intermediate = parse_x509(intermediate_pem, key.intermediate())?;
    let leaf = parse_x509(leaf_pem, key.name())?;
    let (want_intermediate, want_leaf) = match key {
        AmdSigningKey::Vcek => (format!("SEV-{product}"), "SEV-VCEK"),
        AmdSigningKey::Vlek => (format!("SEV-VLEK-{product}"), "SEV-VLEK"),
    };
    let intermediate_cn =
        common_name(intermediate.tbs_certificate().subject(), key.intermediate())?;
    if intermediate_cn != want_intermediate {
        return Err(SnpError::Endorsement(format!(
            "{} CN {intermediate_cn:?} is not {want_intermediate:?}: a {key}-signed report needs the {product} {}",
            key.intermediate(),
            key.intermediate()
        )));
    }
    let leaf_cn = common_name(leaf.tbs_certificate().subject(), key.name())?;
    if leaf_cn != want_leaf {
        return Err(SnpError::Endorsement(format!(
            "leaf CN {leaf_cn:?} is not {want_leaf:?}: the report's KEY_INFO names the {key}"
        )));
    }
    check_validity(&ark, "ARK", now)?;
    check_validity(&intermediate, key.intermediate(), now)?;
    check_validity(&leaf, key.name(), now)?;
    chain.verify().map_err(|_| SnpError::ChainInvalid)?;
    let csp_id = match key {
        AmdSigningKey::Vcek => {
            verify_vcek_binds_report(leaf_pem, r)?;
            None
        }
        AmdSigningKey::Vlek => Some(verify_vlek_binds_report(leaf_pem, r, product)?),
    };
    let report = to_report(r)?;
    verify_report_signature(&chain, &report)?;
    Ok(SnpVerified {
        signing_key: key,
        product,
        ark_der,
        ark_serial: ark.tbs_certificate().serial_number().as_bytes().to_vec(),
        intermediate_serial: intermediate
            .tbs_certificate()
            .serial_number()
            .as_bytes()
            .to_vec(),
        csp_id,
    })
}

// AMD VCEK certificate extensions (VCEK specification, "Certificate Extensions").
const OID_BL_SPL: &str = "1.3.6.1.4.1.3704.1.3.1";
const OID_TEE_SPL: &str = "1.3.6.1.4.1.3704.1.3.2";
const OID_SNP_SPL: &str = "1.3.6.1.4.1.3704.1.3.3";
const OID_UCODE_SPL: &str = "1.3.6.1.4.1.3704.1.3.8";
const OID_FMC_SPL: &str = "1.3.6.1.4.1.3704.1.3.9";
const OID_HW_ID: &str = "1.3.6.1.4.1.3704.1.4";

/// Decode a VCEK SPL extension value: a DER INTEGER holding one byte (0..=255).
fn vcek_spl(value: &[u8], name: &str) -> Result<u8, SnpError> {
    let bad = || {
        SnpError::VcekMismatch(format!(
            "VCEK {name} extension is not a DER INTEGER 0..=255"
        ))
    };
    match value {
        [0x02, 0x01, v] if *v < 0x80 => Ok(*v),
        [0x02, 0x02, 0x00, v] if *v >= 0x80 => Ok(*v),
        _ => Err(bad()),
    }
}

/// Bind the VCEK certificate to the report it signs.
///
/// A VCEK is derived for one chip and one TCB, and AMD records both in the
/// certificate: the SPL extensions name the TCB and `hwID` the chip.
/// `sev` checks the chain and the signature but not these extensions, so
/// without this check a report signed under a VCEK issued for an older,
/// vulnerable TCB could claim any `reported_tcb` and pass a TCB minimum.
/// Every SPL of the report's `reported_tcb` must equal the certificate's,
/// and `hwID` must equal the report's `chip_id`. A missing, duplicated or
/// malformed extension fails closed.
pub fn verify_vcek_binds_report(vcek_pem: &str, r: &SnpReport) -> Result<(), SnpError> {
    use x509_cert::der::DecodePem as _;
    let cert = x509_cert::Certificate::from_pem(vcek_pem.as_bytes())
        .map_err(|e| SnpError::Cert(format!("VCEK: {e}")))?;
    let extensions = cert
        .tbs_certificate()
        .extensions()
        .ok_or_else(|| SnpError::VcekMismatch("VCEK has no extensions".to_string()))?;
    let find = |oid: &str| -> Result<Option<&[u8]>, SnpError> {
        let mut found = extensions
            .iter()
            .filter(|ext| ext.extn_id.to_string() == oid);
        match (found.next(), found.next()) {
            (None, _) => Ok(None),
            (Some(ext), None) => Ok(Some(ext.extn_value.as_bytes())),
            (Some(_), Some(_)) => Err(SnpError::VcekMismatch(format!(
                "VCEK carries extension {oid} more than once"
            ))),
        }
    };
    let required = |oid: &str, name: &str| -> Result<u8, SnpError> {
        let value = find(oid)?
            .ok_or_else(|| SnpError::VcekMismatch(format!("VCEK has no {name} extension")))?;
        vcek_spl(value, name)
    };
    let tcb = r.reported_tcb;
    let report_spl = |value: Option<u8>, name: &str| -> Result<u8, SnpError> {
        value.ok_or_else(|| SnpError::VcekMismatch(format!("report reported_tcb has no {name}")))
    };
    let pairs = [
        (
            "blSPL",
            required(OID_BL_SPL, "blSPL")?,
            report_spl(tcb.bootloader, "bootloader")?,
        ),
        ("teeSPL", required(OID_TEE_SPL, "teeSPL")?, tcb.tee),
        ("snpSPL", required(OID_SNP_SPL, "snpSPL")?, tcb.snp),
        (
            "ucodeSPL",
            required(OID_UCODE_SPL, "ucodeSPL")?,
            report_spl(tcb.microcode, "microcode")?,
        ),
    ];
    for (name, certified, reported) in pairs {
        if certified != reported {
            return Err(SnpError::VcekMismatch(format!(
                "VCEK {name} {certified} != report reported_tcb {reported}"
            )));
        }
    }
    match (find(OID_FMC_SPL)?, tcb.fmc) {
        (None, None) => {}
        (Some(value), Some(reported)) => {
            let certified = vcek_spl(value, "fmcSPL")?;
            if certified != reported {
                return Err(SnpError::VcekMismatch(format!(
                    "VCEK fmcSPL {certified} != report reported_tcb {reported}"
                )));
            }
        }
        (Some(_), None) => {
            return Err(SnpError::VcekMismatch(
                "VCEK certifies an fmcSPL but the report's reported_tcb has none".to_string(),
            ));
        }
        (None, Some(_)) => {
            return Err(SnpError::VcekMismatch(
                "report reported_tcb has an fmc but the VCEK certifies no fmcSPL".to_string(),
            ));
        }
    }
    let hw_id = find(OID_HW_ID)?
        .ok_or_else(|| SnpError::VcekMismatch("VCEK has no hwID extension".to_string()))?;
    // Turin VCEKs certify an 8-byte hwID: the leading bytes of CHIP_ID.
    let turin = r.cpuid_fam_id == Some(0x1A);
    let bound =
        hw_id == r.chip_id.as_slice() || (turin && hw_id.len() == 8 && hw_id == &r.chip_id[..8]);
    if !bound {
        return Err(SnpError::VcekMismatch(
            "VCEK hwID is not the report's chip_id".to_string(),
        ));
    }
    Ok(())
}

// AMD VLEK certificate extensions (AMD 58369 rev 0.10, Table 9).
const OID_STRUCT_VERSION: &str = "1.3.6.1.4.1.3704.1.1";
const OID_PRODUCT_NAME: &str = "1.3.6.1.4.1.3704.1.2";
const OID_SPL_PLACEHOLDERS: [&str; 4] = [
    "1.3.6.1.4.1.3704.1.3.4",
    "1.3.6.1.4.1.3704.1.3.5",
    "1.3.6.1.4.1.3704.1.3.6",
    "1.3.6.1.4.1.3704.1.3.7",
];
const OID_CSP_ID: &str = "1.3.6.1.4.1.3704.1.5";

/// Decode a DER IA5String extension value as printable ASCII.
fn ia5(value: &[u8], name: &str) -> Result<String, SnpError> {
    let bad = || SnpError::VlekMismatch(format!("VLEK {name} extension is not a DER IA5String"));
    let (len, body) = match value {
        [0x16, len, body @ ..] if *len < 0x80 => (*len as usize, body),
        [0x16, 0x81, len, body @ ..] if *len >= 0x80 => (*len as usize, body),
        _ => return Err(bad()),
    };
    if body.len() != len || body.is_empty() || !body.iter().all(|b| (0x20..0x7f).contains(b)) {
        return Err(bad());
    }
    String::from_utf8(body.to_vec()).map_err(|_| bad())
}

/// Bind the VLEK certificate to the report it signs; returns its `csp_id`.
///
/// A VLEK is derived from a cloud provider's seed for one TCB, not from the
/// chip (SNP ABI 56860 rev 1.60 §3.7; AMD 58369 Table 2), so its certificate names the
/// TCB and the provider (`csp_id`) and carries no `hwID`. AMD defines the
/// VLEK extensions for Milan and Genoa only, `structVersion = 0`
/// (58369 rev 0.10, Tables 4 and 9). Fail-closed:
/// * the product must be Milan or Genoa (no published VLEK layout for Turin
///   or later), `structVersion` must be 0 and `productName` that product;
/// * `blSPL`, `teeSPL`, `snpSPL` and `ucodeSPL` must equal the report's
///   `reported_tcb`, the `spl_4..spl_7` placeholders must be 0 where present,
///   and neither the certificate (`fmcSPL`) nor the report may carry an FMC SPL;
/// * `hwID` must be absent and `csp_id` present.
///
/// A missing, duplicated or malformed extension fails closed.
pub fn verify_vlek_binds_report(
    vlek_pem: &str,
    r: &SnpReport,
    product: &str,
) -> Result<String, SnpError> {
    if !matches!(product, "Milan" | "Genoa") {
        return Err(SnpError::VlekMismatch(format!(
            "AMD defines VLEK certificates for Milan and Genoa only (58369 rev 0.10); {product} is not supported"
        )));
    }
    let cert = parse_x509(vlek_pem, "VLEK")?;
    let extensions = cert
        .tbs_certificate()
        .extensions()
        .ok_or_else(|| SnpError::VlekMismatch("VLEK has no extensions".to_string()))?;
    let find = |oid: &str| -> Result<Option<&[u8]>, SnpError> {
        let mut found = extensions
            .iter()
            .filter(|ext| ext.extn_id.to_string() == oid);
        match (found.next(), found.next()) {
            (None, _) => Ok(None),
            (Some(ext), None) => Ok(Some(ext.extn_value.as_bytes())),
            (Some(_), Some(_)) => Err(SnpError::VlekMismatch(format!(
                "VLEK carries extension {oid} more than once"
            ))),
        }
    };
    let required = |oid: &str, name: &str| -> Result<&[u8], SnpError> {
        find(oid)?.ok_or_else(|| SnpError::VlekMismatch(format!("VLEK has no {name} extension")))
    };
    let spl = |oid: &str, name: &str| -> Result<u8, SnpError> {
        vcek_spl(required(oid, name)?, name).map_err(|_| {
            SnpError::VlekMismatch(format!(
                "VLEK {name} extension is not a DER INTEGER 0..=255"
            ))
        })
    };
    if spl(OID_STRUCT_VERSION, "structVersion")? != 0 {
        return Err(SnpError::VlekMismatch(
            "VLEK structVersion is not 0 (the only layout AMD defines)".to_string(),
        ));
    }
    let product_name = ia5(required(OID_PRODUCT_NAME, "productName")?, "productName")?;
    if product_name != product && !product_name.starts_with(&format!("{product}-")) {
        return Err(SnpError::VlekMismatch(format!(
            "VLEK productName {product_name:?} is not {product}"
        )));
    }
    let tcb = r.reported_tcb;
    if tcb.fmc.is_some() || find(OID_FMC_SPL)?.is_some() {
        return Err(SnpError::VlekMismatch(
            "an FMC SPL has no place in a structVersion 0 VLEK binding".to_string(),
        ));
    }
    let report_spl = |value: Option<u8>, name: &str| -> Result<u8, SnpError> {
        value.ok_or_else(|| SnpError::VlekMismatch(format!("report reported_tcb has no {name}")))
    };
    let pairs = [
        (
            "blSPL",
            spl(OID_BL_SPL, "blSPL")?,
            report_spl(tcb.bootloader, "bootloader")?,
        ),
        ("teeSPL", spl(OID_TEE_SPL, "teeSPL")?, tcb.tee),
        ("snpSPL", spl(OID_SNP_SPL, "snpSPL")?, tcb.snp),
        (
            "ucodeSPL",
            spl(OID_UCODE_SPL, "ucodeSPL")?,
            report_spl(tcb.microcode, "microcode")?,
        ),
    ];
    for (name, certified, reported) in pairs {
        if certified != reported {
            return Err(SnpError::VlekMismatch(format!(
                "VLEK {name} {certified} != report reported_tcb {reported}"
            )));
        }
    }
    for oid in OID_SPL_PLACEHOLDERS {
        if let Some(value) = find(oid)?
            && vcek_spl(value, oid).ok() != Some(0)
        {
            return Err(SnpError::VlekMismatch(format!(
                "VLEK placeholder SPL {oid} is not 0"
            )));
        }
    }
    if find(OID_HW_ID)?.is_some() {
        return Err(SnpError::VlekMismatch(
            "VLEK carries a hwID: AMD's VLEK is not chip-bound (fail-closed)".to_string(),
        ));
    }
    ia5(required(OID_CSP_ID, "csp_id")?, "csp_id")
}

/// The AMD certificates an envelope's own `cert_chain` carries, by role.
#[derive(Debug, Clone)]
pub struct EnvelopeEndorsement {
    pub ark_pem: String,
    /// The ASK (VCEK chain) or ASVK (VLEK chain).
    pub intermediate_pem: String,
    /// The VCEK or VLEK.
    pub leaf_pem: String,
    /// The leaf's `cert_type` label, when the entry carries one.
    pub leaf_label: Option<AmdSigningKey>,
}

/// Sort the envelope's `cert_chain` into ARK, intermediate and leaf.
///
/// Labels (`cert_type`, case-insensitive): `VCEK` or `VLEK` for the leaf,
/// `ASK` or `ASVK` for the intermediate (the GHCB certificate table carries
/// a VLEK chain's ASVK under the ASK entry), `ARK`. Exactly one entry per
/// role; a duplicate or unknown label fails closed, and the certificates'
/// own CNs decide what they are in [`verify_snp_endorsed`]. A legacy
/// three-entry chain without labels is read leaf-to-root.
pub fn endorsement_from_envelope(
    cert_chain: &[crate::envelope::CertEntry],
) -> Result<EnvelopeEndorsement, SnpError> {
    let labelled = cert_chain.iter().any(|e| !e.cert_type.trim().is_empty());
    if !labelled {
        if cert_chain.len() == 3 {
            return Ok(EnvelopeEndorsement {
                leaf_pem: cert_chain[0].pem(),
                intermediate_pem: cert_chain[1].pem(),
                ark_pem: cert_chain[2].pem(),
                leaf_label: None,
            });
        }
        return Err(SnpError::Cert(format!(
            "envelope cert_chain is not a complete ARK/intermediate/leaf chain ({} unlabelled entries)",
            cert_chain.len()
        )));
    }
    let mut ark: Option<String> = None;
    let mut intermediate: Option<String> = None;
    let mut leaf: Option<(String, AmdSigningKey)> = None;
    for e in cert_chain {
        let label = e.cert_type.trim().to_ascii_uppercase();
        let duplicate = || {
            SnpError::Cert(format!(
                "envelope cert_chain carries more than one {label} entry"
            ))
        };
        match label.as_str() {
            "ARK" => {
                if ark.replace(e.pem()).is_some() {
                    return Err(duplicate());
                }
            }
            "ASK" | "ASVK" => {
                if intermediate.replace(e.pem()).is_some() {
                    return Err(SnpError::Cert(
                        "envelope cert_chain carries more than one intermediate (ASK/ASVK)"
                            .to_string(),
                    ));
                }
            }
            "VCEK" | "VLEK" => {
                let key = if label == "VCEK" {
                    AmdSigningKey::Vcek
                } else {
                    AmdSigningKey::Vlek
                };
                if leaf.replace((e.pem(), key)).is_some() {
                    return Err(SnpError::Cert(
                        "envelope cert_chain carries more than one leaf (VCEK/VLEK)".to_string(),
                    ));
                }
            }
            other => {
                return Err(SnpError::Cert(format!(
                    "envelope cert_chain entry type {other:?} is not ARK, ASK, ASVK, VCEK or VLEK"
                )));
            }
        }
    }
    match (ark, intermediate, leaf) {
        (Some(ark_pem), Some(intermediate_pem), Some((leaf_pem, key))) => Ok(EnvelopeEndorsement {
            ark_pem,
            intermediate_pem,
            leaf_pem,
            leaf_label: Some(key),
        }),
        (ark, intermediate, leaf) => Err(SnpError::Cert(format!(
            "envelope cert_chain is not a complete chain (ARK:{} intermediate:{} leaf:{}, {} entries)",
            ark.is_some(),
            intermediate.is_some(),
            leaf.is_some(),
            cert_chain.len()
        ))),
    }
}

/// Derive (ARK, intermediate, leaf) PEMs **from the envelope's own
/// `cert_chain`** (self-contained, no AMD KDS). The gateway
/// `1.110.2-kubetee.6` cert_chain is `[VCEK, ASK, ARK]`. Fail closed if any
/// role is absent, duplicated or unknown (see [`endorsement_from_envelope`]):
/// an empty or partial chain is NOT a pass.
pub fn chain_from_envelope(
    cert_chain: &[crate::envelope::CertEntry],
) -> Result<(String, String, String), SnpError> {
    let e = endorsement_from_envelope(cert_chain)?;
    Ok((e.ark_pem, e.intermediate_pem, e.leaf_pem))
}

/// Verify the SNP report **self-contained** from the envelope's `cert_chain`,
/// at verification time `now` (Unix seconds), accepting the caller's key
/// types. The leaf's label, when present, must name the key `KEY_INFO` names.
///
/// **No revocation check.** This does not consult AMD's CRL. Pass the result
/// to [`crate::revocation::check_endorsement`], or use [`crate::verify`],
/// which runs both.
pub fn verify_snp_from_envelope(
    r: &SnpReport,
    cert_chain: &[crate::envelope::CertEntry],
    accepted: AcceptedSigningKeys,
    now: u64,
) -> Result<SnpVerified, SnpError> {
    let e = endorsement_from_envelope(cert_chain)?;
    if let Some(label) = e.leaf_label {
        let key = report_signing_key(r)?;
        if label != key {
            return Err(SnpError::Endorsement(format!(
                "cert_chain leaf is labelled {label} but the report's KEY_INFO names the {key}"
            )));
        }
    }
    verify_snp_endorsed(
        r,
        &e.ark_pem,
        &e.intermediate_pem,
        &e.leaf_pem,
        accepted,
        now,
    )
}

/// Self-contained VCEK-only check at the current wall-clock time. Kept for
/// callers of the original API; [`verify_snp_from_envelope`] is the general form.
///
/// **No revocation check.** This does not consult AMD's CRL, and it returns
/// nothing the CRL check needs: use [`verify_snp_endorsed`] (or
/// [`verify_snp_from_envelope`]) with [`crate::revocation::check_endorsement`],
/// or [`crate::verify`], which runs both.
pub fn verify_snp_from_chain(
    r: &SnpReport,
    cert_chain: &[crate::envelope::CertEntry],
) -> Result<(), SnpError> {
    verify_snp_from_envelope(
        r,
        cert_chain,
        AcceptedSigningKeys::VCEK_ONLY,
        crate::revocation::unix_seconds(std::time::SystemTime::now()),
    )
    .map(|_| ())
}

/// The FULL raw report bytes exactly as AMD encodes them (`sev::to_bytes`,
/// `ATT_REP_FW_LEN` = 1184 bytes). This is the byte-level ground truth a
/// verifier checks the signature over (`[..0x2a0]`) and the exact blob the
/// gateway should serve as `raw_report`. Reuses `sev`'s encoder — never
/// hand-assembled (the `to_bytes` layout is the known footgun).
pub fn report_bytes(r: &SnpReport) -> Result<Vec<u8>, SnpError> {
    let report = to_report(r)?;
    sev::parser::ByteParser::to_bytes(&report)
        .map(|b| b.to_vec())
        .map_err(|e| SnpError::Sev(format!("to_bytes: {e}")))
}

/// Parse a raw AMD attestation report (`ATTESTATION_REPORT`, 1184 bytes)
/// into the envelope's report form, with `sev`'s decoder. Fail-closed: the
/// result must re-encode to exactly the input bytes, so a field this crate's
/// report form cannot carry (for example the Venice ETCB fields) rejects
/// instead of being dropped.
pub fn report_from_bytes(bytes: &[u8]) -> Result<SnpReport, SnpError> {
    use sev::parser::ByteParser as _;
    let a = AttestationReport::from_bytes(bytes)
        .map_err(|e| SnpError::Sev(format!("from_bytes: {e}")))?;
    if a.current_etcb.is_some() || a.launch_etcb.is_some() || a.committed_etcb.is_some() {
        return Err(SnpError::Unsupported(
            "reports with ETCB fields (Venice) are not supported".to_string(),
        ));
    }
    let tcb = |t: TcbVersion| Tcb {
        fmc: t.fmc,
        bootloader: t.bootloader,
        tee: t.tee,
        snp: t.snp,
        microcode: t.microcode,
    };
    let version = |v: Version| envelope::Version3 {
        major: v.major,
        minor: v.minor,
        build: v.build,
    };
    let report = SnpReport {
        version: a.version,
        guest_svn: a.guest_svn,
        policy: a.policy.into(),
        family_id: a.family_id,
        image_id: a.image_id,
        vmpl: a.vmpl,
        sig_algo: a.sig_algo,
        current_tcb: tcb(a.current_tcb),
        plat_info: a.plat_info.into(),
        key_info: a.key_info.into(),
        report_data: a.report_data,
        measurement: a.measurement,
        host_data: a.host_data,
        id_key_digest: a.id_key_digest,
        author_key_digest: a.author_key_digest,
        report_id: a.report_id,
        report_id_ma: a.report_id_ma,
        reported_tcb: tcb(a.reported_tcb),
        cpuid_fam_id: a.cpuid_fam_id,
        cpuid_mod_id: a.cpuid_mod_id,
        cpuid_step: a.cpuid_step,
        chip_id: a.chip_id,
        committed_tcb: tcb(a.committed_tcb),
        current: version(a.current),
        committed: version(a.committed),
        launch_tcb: tcb(a.launch_tcb),
        launch_mit_vector: a.launch_mit_vector,
        current_mit_vector: a.current_mit_vector,
        current_etcb: None,
        launch_etcb: None,
        committed_etcb: None,
        signature_r: *a.signature.r(),
        signature_s: *a.signature.s(),
    };
    if report_bytes(&report)? != bytes {
        return Err(SnpError::Unsupported(
            "report does not re-encode to its own bytes".to_string(),
        ));
    }
    Ok(report)
}

/// Diagnostics helper: recompute the 672-byte signed body (for error output).
#[allow(dead_code)]
pub fn signed_body_hex(r: &SnpReport) -> Result<String, SnpError> {
    let bytes = report_bytes(r)?;
    Ok(hex::encode(&bytes[..0x2a0]))
}

/// AMD KDS product family name (capitalized) for a CPU family/model pair.
/// `sev::Generation` has no `Display`/KDS-string; we map from the same
/// family/model ranges `sev::Generation::identify_cpu` uses.
pub fn kds_product(family: u8, model: u8) -> Result<&'static str, SnpError> {
    match (family, model) {
        (0x19, 0x00..=0x0F) => Ok("Milan"),
        (0x19, 0x10..=0x1F) | (0x19, 0xA0..=0xAF) => Ok("Genoa"),
        (0x1A, 0x00..=0x1F) => Ok("Turin"),
        (0x1A, 0x50..=0x5F) | (0x1A, 0xC0..=0xCF) => Ok("Venice"),
        _ => Err(SnpError::Unsupported(format!(
            "unknown CPU family/model 0x{family:x}/0x{model:x}"
        ))),
    }
}

/// The KDS VCEK query for a chip_id + reported TCB.
pub fn kds_vcek_url(product: &str, chip_id: &[u8; 64], reported: Tcb) -> String {
    format!(
        "https://kdsintf.amd.com/vcek/v1/{product}/{chip}?blSPL={bl}&teeSPL={tee}&snpSPL={snp}&ucodeSPL={ucode}",
        product = product,
        chip = hex::encode(chip_id),
        bl = reported.bootloader.unwrap_or(0),
        tee = reported.tee,
        snp = reported.snp,
        ucode = reported.microcode.unwrap_or(0),
    )
}

/// The KDS ARK/ASK bundle URL for a product.
pub fn kds_cert_chain_url(product: &str) -> String {
    format!("https://kdsintf.amd.com/vcek/v1/{product}/cert_chain")
}
