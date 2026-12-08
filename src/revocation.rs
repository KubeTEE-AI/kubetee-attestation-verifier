//! AMD certificate revocation: the product CRL that AMD's Key Distribution
//! Service publishes for each ARK, checked fail-closed.
//!
//! What AMD's documents say (cited in `README.md`, "AMD revocation"):
//!
//! * The CRL is served at `https://kdsintf.amd.com/{vcek|vlek}/v1/{product}/crl`
//!   in DER, "as per RFC 5280" (AMD 57230 rev 1.05 Table 6 and §4.3; AMD 58369
//!   rev 0.10 §2.2). Both paths serve the same document per product.
//! * Only the ARK has the CRL-signing key usage; the ASK and the ASVK carry
//!   "Certificate Signing" only (57230 Tables 7 and 8; 58369 Tables 6 and 7).
//!   The CRL is therefore signed by the product's ARK, and under RFC 5280 it
//!   covers the certificates the ARK issues: the ASK and ASVK intermediates
//!   (and the self-issued ARK). No AMD CRL covers an individual VCEK or VLEK:
//!   their issuer (the ASK or ASVK) cannot sign CRLs.
//!
//! The check, every step fail-closed:
//!
//! 1. DER decodes as a v2 `CertificateList`, with nothing after it.
//! 2. Both signature AlgorithmIdentifiers are exactly AMD's RSASSA-PSS
//!    (SHA-384, MGF1-SHA-384, salt 48), the only algorithm AMD uses.
//! 3. The issuer is the pinned ARK's subject, and the RSA-PSS signature over
//!    `tbsCertList` verifies under the pinned ARK's key.
//! 4. `thisUpdate <= now < nextUpdate`; a CRL without `nextUpdate` is refused.
//! 5. A critical extension (CRL or entry) is refused: none is understood here.
//! 6. The ARK's and the intermediate's serial numbers are not listed.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use x509_cert::der::{Decode, Encode};

/// `AlgorithmIdentifier` DER of RSASSA-PSS with SHA-384, MGF1-SHA-384 and a
/// 48-byte salt (trailer field default), exactly as AMD encodes it in every
/// product CRL and certificate.
const AMD_RSASSA_PSS_SHA384: [u8; 67] = [
    0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0,
    0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
    0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30,
    0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0xa2, 0x03,
    0x02, 0x01, 0x30,
];

/// RSASSA-PSS salt length AMD uses (the SHA-384 output size).
const AMD_PSS_SALT_LEN: usize = 48;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CrlError {
    #[error("no AMD CRL: {0} (fail-closed)")]
    Unavailable(String),
    #[error("AMD CRL is malformed: {0}")]
    Malformed(String),
    #[error("AMD CRL signature algorithm is not RSASSA-PSS SHA-384/MGF1-SHA-384/salt 48")]
    Algorithm,
    #[error("AMD CRL issuer is not the pinned ARK-{0}")]
    Issuer(&'static str),
    #[error("AMD CRL signature does NOT verify under the pinned ARK-{0}")]
    Signature(&'static str),
    #[error(
        "AMD CRL is not yet valid: thisUpdate {this_update} is after the verification time {now}"
    )]
    NotYetValid { this_update: u64, now: u64 },
    #[error("AMD CRL has no nextUpdate (fail-closed)")]
    NoNextUpdate,
    #[error("AMD CRL is stale: nextUpdate {next_update} is not after the verification time {now}")]
    Stale { next_update: u64, now: u64 },
    #[error("AMD CRL carries an unsupported critical extension {0}")]
    CriticalExtension(String),
    #[error(
        "AMD {name} serial {serial} is REVOKED by the ARK-{product} CRL (revoked at {revoked_at})"
    )]
    Revoked {
        name: String,
        serial: String,
        product: &'static str,
        revoked_at: u64,
    },
}

/// A CRL whose signature, issuer and freshness verified. Holds the revoked
/// serial numbers (DER INTEGER content bytes) with their revocation times.
#[derive(Debug, Clone)]
pub struct VerifiedCrl {
    pub product: &'static str,
    /// The CRL Number extension (decimal), when present.
    pub crl_number: Option<String>,
    pub this_update: u64,
    pub next_update: u64,
    /// `thisUpdate` / `nextUpdate` as RFC 3339 text, for reports.
    pub this_update_text: String,
    pub next_update_text: String,
    pub revoked: Vec<(Vec<u8>, u64)>,
}

/// A certificate the CRL is consulted for: its role name and serial number.
pub struct CheckedCert<'a> {
    pub name: &'a str,
    pub serial: &'a [u8],
}

fn unix(t: &x509_cert::time::Time) -> u64 {
    t.to_unix_duration().as_secs()
}

/// Seconds since the Unix epoch of a verification time.
pub fn unix_seconds(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// The CRL Number (RFC 5280 §5.2.3): a non-negative DER INTEGER of at most
/// 20 octets, shown in decimal when it fits in a u64, else in hex.
fn crl_number_text(value: &[u8]) -> Result<String, CrlError> {
    let malformed = || CrlError::Malformed("CRL Number is not a DER INTEGER".to_string());
    let number = x509_cert::der::asn1::UintRef::from_der(value).map_err(|_| malformed())?;
    let bytes = number.as_bytes();
    if bytes.len() > 20 {
        return Err(malformed());
    }
    if bytes.len() <= 8 {
        let mut buf = [0u8; 8];
        buf[8 - bytes.len()..].copy_from_slice(bytes);
        Ok(u64::from_be_bytes(buf).to_string())
    } else {
        Ok(format!("0x{}", hex::encode(bytes)))
    }
}

/// Refuse any critical extension: this verifier processes none (RFC 5280
/// §5.2/§5.3 requires rejecting a CRL with an unrecognized critical one).
fn reject_critical(extensions: Option<&Vec<x509_cert::ext::Extension>>) -> Result<(), CrlError> {
    for ext in extensions.into_iter().flatten() {
        if ext.critical {
            return Err(CrlError::CriticalExtension(ext.extn_id.to_string()));
        }
    }
    Ok(())
}

/// Verify an AMD product CRL against the pinned ARK (DER) at `now` (Unix
/// seconds). `product` is the ARK generation the chain pinned (`Milan`,
/// `Genoa`, `Turin`), used in messages only: the ARK DER is the trust anchor.
pub fn verify_amd_crl(
    crl_der: &[u8],
    ark_der: &[u8],
    product: &'static str,
    now: u64,
) -> Result<VerifiedCrl, CrlError> {
    use rsa::pkcs1::DecodeRsaPublicKey as _;
    use rsa::signature::Verifier as _;

    let crl = x509_cert::crl::CertificateList::<x509_cert::certificate::Rfc5280>::from_der(crl_der)
        .map_err(|e| CrlError::Malformed(format!("DER: {e}")))?;
    let tbs = &crl.tbs_cert_list;
    if tbs.version != x509_cert::Version::V2 {
        return Err(CrlError::Malformed(format!(
            "version {:?}, AMD publishes v2",
            tbs.version
        )));
    }
    let outer = crl
        .signature_algorithm
        .to_der()
        .map_err(|e| CrlError::Malformed(format!("signatureAlgorithm: {e}")))?;
    let inner = tbs
        .signature
        .to_der()
        .map_err(|e| CrlError::Malformed(format!("tbsCertList.signature: {e}")))?;
    if outer != AMD_RSASSA_PSS_SHA384 || inner != AMD_RSASSA_PSS_SHA384 {
        return Err(CrlError::Algorithm);
    }

    let ark = x509_cert::Certificate::from_der(ark_der)
        .map_err(|e| CrlError::Malformed(format!("pinned ARK: {e}")))?;
    if tbs.issuer != *ark.tbs_certificate().subject() {
        return Err(CrlError::Issuer(product));
    }
    let spki = ark.tbs_certificate().subject_public_key_info();
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| CrlError::Malformed("pinned ARK key is not octet-aligned".to_string()))?;
    let key = rsa::PublicKey::from_pkcs1_der(key_bytes)
        .map_err(|e| CrlError::Malformed(format!("pinned ARK RSA key: {e}")))?;
    let verifier =
        rsa::pss::VerifyingKey::<rsa::sha2::Sha384>::new_with_salt_len(key, AMD_PSS_SALT_LEN);
    let signature_bytes = crl
        .signature
        .as_bytes()
        .ok_or_else(|| CrlError::Malformed("signature is not octet-aligned".to_string()))?;
    let signature =
        rsa::pss::Signature::try_from(signature_bytes).map_err(|_| CrlError::Signature(product))?;
    let tbs_der = tbs
        .to_der()
        .map_err(|e| CrlError::Malformed(format!("tbsCertList: {e}")))?;
    verifier
        .verify(&tbs_der, &signature)
        .map_err(|_| CrlError::Signature(product))?;

    // Only an authenticated CRL is read further.
    authenticated_contents(tbs, product, now)
}

/// Freshness, critical extensions and the revoked list of a CRL whose
/// signature already verified under the pinned ARK.
fn authenticated_contents(
    tbs: &x509_cert::crl::TbsCertList,
    product: &'static str,
    now: u64,
) -> Result<VerifiedCrl, CrlError> {
    let this_update = unix(&tbs.this_update);
    let this_update_text = tbs.this_update.to_date_time().to_string();
    if this_update > now {
        return Err(CrlError::NotYetValid { this_update, now });
    }
    let next = tbs.next_update.as_ref().ok_or(CrlError::NoNextUpdate)?;
    let next_update = unix(next);
    let next_update_text = next.to_date_time().to_string();
    if now >= next_update {
        return Err(CrlError::Stale { next_update, now });
    }

    reject_critical(tbs.crl_extensions.as_ref())?;
    let crl_number = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|ext| ext.extn_id.to_string() == "2.5.29.20")
        .map(|ext| crl_number_text(ext.extn_value.as_bytes()))
        .transpose()?;
    let mut revoked = Vec::new();
    for entry in tbs.revoked_certificates.iter().flatten() {
        reject_critical(entry.crl_entry_extensions.as_ref())?;
        revoked.push((
            entry.serial_number.as_bytes().to_vec(),
            unix(&entry.revocation_date),
        ));
    }
    Ok(VerifiedCrl {
        product,
        crl_number,
        this_update,
        next_update,
        this_update_text,
        next_update_text,
        revoked,
    })
}

/// Fail if any of `certs` is listed. A listed serial is revoked whatever its
/// reason code: there is no reason this verifier would accept.
pub fn check_not_revoked(crl: &VerifiedCrl, certs: &[CheckedCert<'_>]) -> Result<(), CrlError> {
    for cert in certs {
        if let Some((_, revoked_at)) = crl.revoked.iter().find(|(s, _)| s == cert.serial) {
            return Err(CrlError::Revoked {
                name: cert.name.to_string(),
                serial: hex::encode(cert.serial),
                product: crl.product,
                revoked_at: *revoked_at,
            });
        }
    }
    Ok(())
}

/// The whole revocation check for an endorsed report: verify `crl_der`
/// against the ARK that [`crate::snp::verify_snp_endorsed`] pinned, at `now`
/// (Unix seconds), then fail if the CRL lists that ARK or the intermediate
/// (the ASK for a VCEK, the ASVK for a VLEK) of the chain that endorsed the
/// report. This is what [`crate::verify`] runs; library callers of the
/// `verify_snp*` functions must run it themselves.
pub fn check_endorsement(
    crl_der: &[u8],
    endorsed: &crate::snp::SnpVerified,
    now: u64,
) -> Result<VerifiedCrl, CrlError> {
    let crl = verify_amd_crl(crl_der, &endorsed.ark_der, endorsed.product, now)?;
    check_not_revoked(
        &crl,
        &[
            CheckedCert {
                name: "ARK",
                serial: &endorsed.ark_serial,
            },
            CheckedCert {
                name: endorsed.signing_key.intermediate(),
                serial: &endorsed.intermediate_serial,
            },
        ],
    )?;
    Ok(crl)
}

/// Read an operator-supplied CRL file: DER, or PEM (`X509 CRL`).
pub fn crl_der_from_file_bytes(bytes: &[u8]) -> Result<Vec<u8>, CrlError> {
    if bytes.starts_with(b"-----BEGIN") {
        use base64::Engine as _;
        let text = std::str::from_utf8(bytes)
            .map_err(|_| CrlError::Malformed("PEM is not UTF-8".to_string()))?;
        let body = text
            .split("-----BEGIN X509 CRL-----")
            .nth(1)
            .and_then(|rest| rest.split("-----END X509 CRL-----").next())
            .ok_or_else(|| CrlError::Malformed("PEM has no X509 CRL block".to_string()))?;
        let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| CrlError::Malformed(format!("PEM base64: {e}")))
    } else {
        Ok(bytes.to_vec())
    }
}

#[cfg(test)]
mod tests {
    //! The post-signature checks over AMD's real Genoa CRL with one decoded
    //! field changed. A validly signed CRL with these defects cannot be made
    //! without AMD's ARK key, so the integration tests cannot reach them.
    use super::*;

    const GENOA_CRL: &[u8] = include_bytes!("../tests/fixtures/amd/crl_genoa.der");
    // 2026-12-08T00:00:00Z, inside the frozen CRL's thisUpdate..nextUpdate.
    const NOW: u64 = 1_796_688_000;

    fn tbs() -> x509_cert::crl::TbsCertList {
        x509_cert::crl::CertificateList::<x509_cert::certificate::Rfc5280>::from_der(GENOA_CRL)
            .unwrap()
            .tbs_cert_list
    }

    #[test]
    fn genuine_contents_pass() {
        let crl = authenticated_contents(&tbs(), "Genoa", NOW).unwrap();
        assert_eq!(crl.revoked.len(), 1);
        assert_eq!(crl.revoked[0].0, vec![0x02, 0x00, 0x01]);
    }

    #[test]
    fn missing_next_update_rejects() {
        let mut t = tbs();
        t.next_update = None;
        assert_eq!(
            authenticated_contents(&t, "Genoa", NOW).unwrap_err(),
            CrlError::NoNextUpdate
        );
    }

    #[test]
    fn critical_crl_extension_rejects() {
        let mut t = tbs();
        t.crl_extensions.as_mut().unwrap()[0].critical = true;
        assert!(matches!(
            authenticated_contents(&t, "Genoa", NOW).unwrap_err(),
            CrlError::CriticalExtension(_)
        ));
    }

    #[test]
    fn critical_entry_extension_rejects() {
        let mut t = tbs();
        let reason = x509_cert::ext::Extension {
            extn_id: x509_cert::der::oid::ObjectIdentifier::new_unwrap("2.5.29.21"),
            critical: true,
            extn_value: x509_cert::der::asn1::OctetString::new(vec![0x0a, 0x01, 0x01]).unwrap(),
        };
        t.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions = Some(vec![reason]);
        assert!(matches!(
            authenticated_contents(&t, "Genoa", NOW).unwrap_err(),
            CrlError::CriticalExtension(_)
        ));
    }
}
