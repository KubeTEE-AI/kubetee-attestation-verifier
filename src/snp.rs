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
fn pin_ark(ark: &Certificate) -> Result<&'static str, SnpError> {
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
            return Ok(name);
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

/// Full SNP check: chain + report signature. Returns the *live* report fields
/// for downstream binding/measurement checks.
pub fn verify_snp(
    r: &SnpReport,
    ark_pem: &str,
    ask_pem: &str,
    vcek_pem: &str,
) -> Result<(), SnpError> {
    let chain = build_chain(ark_pem, ask_pem, vcek_pem)?;
    verify_chain(&chain)?;
    verify_vcek_binds_report(vcek_pem, r)?;
    let report = to_report(r)?;
    verify_report_signature(&chain, &report)?;
    Ok(())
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

/// Derive (ARK, ASK, VCEK) PEMs **from the envelope's own `cert_chain`**
/// (self-contained — no AMD KDS needed). The gateway `1.110.2-kubetee.6`
/// cert_chain is `[VCEK, ASK, ARK]`. Fail closed if any leg is absent or
/// unparseable: an empty / partial chain is NOT a pass (it is exactly the
/// pre-`.6` gap this verifier must not paper over).
pub fn chain_from_envelope(
    cert_chain: &[crate::envelope::CertEntry],
) -> Result<(String, String, String), SnpError> {
    let mut vcek = String::new();
    let mut ask = String::new();
    let mut ark = String::new();
    let mut vcek_n = 0;
    let mut ask_n = 0;
    let mut ark_n = 0;
    for e in cert_chain {
        let t = e.cert_type.trim().to_ascii_uppercase();
        match t.as_str() {
            "VCEK" => {
                vcek = e.pem();
                vcek_n += 1;
            }
            "ASK" => {
                ask = e.pem();
                ask_n += 1;
            }
            "ARK" => {
                ark = e.pem();
                ark_n += 1;
            }
            _ => {}
        }
    }
    // Legacy entries carry no cert_type — fall back to leaf-to-root order
    // (the gateway serves VCEK, ASK, ARK).
    if vcek_n == 0 && ask_n == 0 && ark_n == 0 && cert_chain.len() == 3 {
        vcek = cert_chain[0].pem();
        ask = cert_chain[1].pem();
        ark = cert_chain[2].pem();
    }
    if vcek.is_empty() || ask.is_empty() || ark.is_empty() {
        return Err(SnpError::Cert(format!(
            "envelope cert_chain is not a complete VCEK/ASK/ARK (VCEK:{vcek_n} ASK:{ask_n} ARK:{ark_n}, {} entries)",
            cert_chain.len()
        )));
    }
    Ok((ark, ask, vcek))
}

/// Verify the SNP report **self-contained**: chain + signature derived from the
/// envelope's own `cert_chain`. This is the offline / no-KDS path — the
/// evidence self-authenticates against AMD's root of trust.
pub fn verify_snp_from_chain(
    r: &SnpReport,
    cert_chain: &[crate::envelope::CertEntry],
) -> Result<(), SnpError> {
    let (ark, ask, vcek) = chain_from_envelope(cert_chain)?;
    verify_snp(r, &ark, &ask, &vcek)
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
