//! AMD revocation (the product CRL), fail-closed, over AMD's real CRLs.
//!
//! Vectors (`tests/fixtures/amd/SOURCES.md`): the Milan, Genoa and Turin
//! CRLs fetched from AMD KDS on 2026-12-08 (thisUpdate 2026-11-24, nextUpdate
//! 2027-01-09), the built-in AMD ARKs of `sev`, and the Genoa ASK of the live
//! capture. AMD's Genoa CRL really revokes one certificate, serial 0x020001
//! (since 2022-10-31): the Genoa ASK that the current 0x020002 replaced.
//! No network: every input is a frozen file.

use kubetee_attestation_verifier as kv;
use kv::revocation::{CheckedCert, CrlError, check_not_revoked, verify_amd_crl};
use x509_cert::der::{DecodePem as _, Encode as _};

const MILAN_CRL: &[u8] = include_bytes!("fixtures/amd/crl_milan.der");
const GENOA_CRL: &[u8] = include_bytes!("fixtures/amd/crl_genoa.der");
const TURIN_CRL: &[u8] = include_bytes!("fixtures/amd/crl_turin.der");
const GENOA_ASK: &str = include_str!("fixtures/ask.pem");

// 2026-12-08T00:00:00Z.
const NOW: u64 = 1_796_688_000;
// The frozen CRLs' thisUpdate and nextUpdate (Genoa).
const GENOA_THIS_UPDATE: u64 = 1_795_492_564; // 2026-11-24T03:56:04Z
const NEXT_UPDATE: u64 = 1_799_456_400; // 2027-01-09T01:00:00Z

fn der(pem: &[u8]) -> Vec<u8> {
    x509_cert::Certificate::from_pem(pem)
        .unwrap()
        .to_der()
        .unwrap()
}

fn ark(product: &str) -> Vec<u8> {
    use sev::certs::snp::builtin;
    der(match product {
        "Milan" => builtin::milan::ARK,
        "Genoa" => builtin::genoa::ARK,
        "Turin" => builtin::turin::ARK,
        _ => unreachable!(),
    })
}

fn serial(pem: &str) -> Vec<u8> {
    x509_cert::Certificate::from_pem(pem.as_bytes())
        .unwrap()
        .tbs_certificate()
        .serial_number()
        .as_bytes()
        .to_vec()
}

fn find(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    (0..=haystack.len() - needle.len())
        .filter(|&i| &haystack[i..i + needle.len()] == needle)
        .collect()
}

#[test]
fn every_real_amd_crl_verifies_under_its_built_in_ark() {
    for (product, crl, number, revoked) in [
        ("Milan", MILAN_CRL, "14", 0),
        ("Genoa", GENOA_CRL, "13", 1),
        ("Turin", TURIN_CRL, "10", 0),
    ] {
        let verified = verify_amd_crl(crl, &ark(product), product, NOW)
            .unwrap_or_else(|e| panic!("{product} CRL: {e}"));
        assert_eq!(verified.crl_number.as_deref(), Some(number), "{product}");
        assert_eq!(verified.revoked.len(), revoked, "{product}");
        assert_eq!(verified.next_update, NEXT_UPDATE, "{product}");
    }
}

#[test]
fn genoa_crl_revokes_the_replaced_ask_and_not_the_current_one() {
    let crl = verify_amd_crl(GENOA_CRL, &ark("Genoa"), "Genoa", NOW).unwrap();
    let current = serial(GENOA_ASK);
    assert_eq!(
        current,
        vec![0x02, 0x00, 0x02],
        "fixture ASK is the current Genoa ASK"
    );
    check_not_revoked(
        &crl,
        &[CheckedCert {
            name: "ASK",
            serial: &current,
        }],
    )
    .expect("the current Genoa ASK is not revoked");

    // AMD's own revocation entry: serial 0x020001, revoked 2022-10-31T17:00:00Z.
    let error = check_not_revoked(
        &crl,
        &[
            CheckedCert {
                name: "ASK",
                serial: &current,
            },
            CheckedCert {
                name: "ASK",
                serial: &[0x02, 0x00, 0x01],
            },
        ],
    )
    .unwrap_err();
    assert_eq!(
        error,
        CrlError::Revoked {
            name: "ASK".to_string(),
            serial: "020001".to_string(),
            product: "Genoa",
            revoked_at: 1_667_235_600,
        }
    );
}

#[test]
fn a_crl_from_another_products_ark_rejects() {
    for (crl, product) in [
        (MILAN_CRL, "Genoa"),
        (TURIN_CRL, "Genoa"),
        (GENOA_CRL, "Milan"),
    ] {
        assert_eq!(
            verify_amd_crl(crl, &ark(product), product, NOW).unwrap_err(),
            CrlError::Issuer(match product {
                "Genoa" => "Genoa",
                _ => "Milan",
            })
        );
    }
}

#[test]
fn a_tampered_signature_rejects() {
    let mut crl = GENOA_CRL.to_vec();
    let last = crl.len() - 1;
    crl[last] ^= 0x01;
    assert_eq!(
        verify_amd_crl(&crl, &ark("Genoa"), "Genoa", NOW).unwrap_err(),
        CrlError::Signature("Genoa")
    );
}

#[test]
fn an_edited_revoked_list_breaks_the_signature() {
    // Un-revoke the Genoa ASK 0x020001 by editing its serial to 0x020003.
    let mut crl = GENOA_CRL.to_vec();
    let at = find(&crl, &[0x02, 0x03, 0x02, 0x00, 0x01]);
    assert_eq!(at.len(), 1, "one revoked serial in the Genoa CRL");
    crl[at[0] + 4] = 0x03;
    assert_eq!(
        verify_amd_crl(&crl, &ark("Genoa"), "Genoa", NOW).unwrap_err(),
        CrlError::Signature("Genoa")
    );
}

#[test]
fn another_signature_algorithm_rejects() {
    // AMD's RSASSA-PSS AlgorithmIdentifier appears twice: in tbsCertList and
    // outside it. The outer copy is not covered by the signature, so only the
    // algorithm check catches an edit there (salt 48 -> 32).
    let alg_salt = [0xa2, 0x03, 0x02, 0x01, 0x30];
    for which in [0, 1] {
        let mut crl = GENOA_CRL.to_vec();
        let at = find(&crl, &alg_salt);
        assert_eq!(at.len(), 2);
        crl[at[which] + 4] = 0x20;
        assert_eq!(
            verify_amd_crl(&crl, &ark("Genoa"), "Genoa", NOW).unwrap_err(),
            CrlError::Algorithm,
            "AlgorithmIdentifier copy {which}"
        );
    }
}

#[test]
fn a_stale_crl_rejects_at_and_after_next_update() {
    verify_amd_crl(GENOA_CRL, &ark("Genoa"), "Genoa", NEXT_UPDATE - 1).expect("one second before");
    for now in [NEXT_UPDATE, NEXT_UPDATE + 86_400] {
        assert_eq!(
            verify_amd_crl(GENOA_CRL, &ark("Genoa"), "Genoa", now).unwrap_err(),
            CrlError::Stale {
                next_update: NEXT_UPDATE,
                now
            }
        );
    }
}

#[test]
fn a_crl_from_the_future_rejects() {
    verify_amd_crl(GENOA_CRL, &ark("Genoa"), "Genoa", GENOA_THIS_UPDATE).expect("at thisUpdate");
    assert_eq!(
        verify_amd_crl(GENOA_CRL, &ark("Genoa"), "Genoa", GENOA_THIS_UPDATE - 1).unwrap_err(),
        CrlError::NotYetValid {
            this_update: GENOA_THIS_UPDATE,
            now: GENOA_THIS_UPDATE - 1
        }
    );
}

#[test]
fn malformed_crls_reject() {
    let mut trailing = GENOA_CRL.to_vec();
    trailing.push(0);
    for bad in [
        &[][..],
        &GENOA_CRL[..GENOA_CRL.len() - 1],
        &trailing[..],
        b"not a crl",
    ] {
        assert!(
            matches!(
                verify_amd_crl(bad, &ark("Genoa"), "Genoa", NOW),
                Err(CrlError::Malformed(_))
            ),
            "{} bytes",
            bad.len()
        );
    }
}

#[test]
fn pem_crl_files_decode_to_the_same_der() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(GENOA_CRL);
    let pem = format!("-----BEGIN X509 CRL-----\n{b64}\n-----END X509 CRL-----\n");
    assert_eq!(
        kv::revocation::crl_der_from_file_bytes(pem.as_bytes()).unwrap(),
        GENOA_CRL
    );
    assert_eq!(
        kv::revocation::crl_der_from_file_bytes(GENOA_CRL).unwrap(),
        GENOA_CRL
    );
    assert!(
        kv::revocation::crl_der_from_file_bytes(b"-----BEGIN CERTIFICATE-----\nAA==\n").is_err()
    );
}

// ---- the check inside `verify()`, over the 2026-11-28 live v2 capture ----

const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");
const VCEK: &str = include_str!("fixtures/vcek_v11.pem");
const ARK: &str = include_str!("fixtures/ark.pem");

fn verify_with(crl: kv::AmdCrlInput<'_>, now: &str) -> String {
    let raw: serde_json::Value = serde_json::from_str(EVIDENCE).unwrap();
    let env = kv::parse_envelope(EVIDENCE).unwrap();
    let reference: serde_json::Value = serde_json::from_str(REFERENCE).unwrap();
    kv::verify(&kv::VerifyInput {
        ear_policy: None,
        raw: &raw,
        envelope: &env,
        ark_pem: Some(ARK),
        ask_pem: Some(GENOA_ASK),
        vcek_pem: Some(VCEK),
        accepted_signing_keys: Default::default(),
        amd_crl: crl,
        snp_reference: Some(&reference),
        registry: None,
        tdx_collateral: None,
        tdx_dcap: None,
        registry_history: None,
        min_revision: None,
        min_reference_version: None,
        tls_leaf_der: None,
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url: Some(kv::registry::DEFAULT_SIGNING_KEY_B64URL),
        now_iso: Some(now),
    })
    .report()
}

#[test]
fn verify_reports_a_passing_revocation_check_and_the_signing_key() {
    let report = verify_with(kv::AmdCrlInput::Der(GENOA_CRL), "2026-12-08T00:00:00Z");
    assert!(
        report
            .contains("PASS amd-chain ark->ask->vcek + report-signature (Genoa, signing key VCEK)")
            && report.contains("PASS amd-signing-key VCEK (accepted: VCEK)")
            && report.contains(
                "PASS amd-revocation ARK-Genoa CRL number 13 thisUpdate 2026-11-24T03:56:04Z \
                 nextUpdate 2027-01-09T01:00:00Z: ARK 020000 and ASK 020002 not revoked"
            ),
        "{report}"
    );
}

/// Every revocation failure must fail the verdict AND leave the report
/// unverified for the checks that read it (here: machine identity).
fn assert_revocation_fails(report: &str, reason: &str) {
    assert!(
        report.contains(&format!("FAIL amd-revocation: {reason}"))
            && report.contains("SKIP snp-machine-identity amd-report-unverified")
            && report.contains("VERDICT FAIL"),
        "expected amd-revocation failure {reason:?}:\n{report}"
    );
}

#[test]
fn verify_fails_closed_without_a_crl() {
    let report = verify_with(
        kv::AmdCrlInput::Unavailable("AMD KDS CRL fetch failed (timeout)"),
        "2026-12-08T00:00:00Z",
    );
    assert_revocation_fails(
        &report,
        "no AMD CRL: AMD KDS CRL fetch failed (timeout) (fail-closed)",
    );
}

#[test]
fn verify_fails_closed_on_a_bad_crl() {
    let mut tampered = GENOA_CRL.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    for (crl, now, reason) in [
        (
            &tampered[..],
            "2026-12-08T00:00:00Z",
            "AMD CRL signature does NOT verify under the pinned ARK-Genoa",
        ),
        (
            MILAN_CRL,
            "2026-12-08T00:00:00Z",
            "AMD CRL issuer is not the pinned ARK-Genoa",
        ),
        (
            GENOA_CRL,
            "2027-01-09T01:00:00Z",
            "AMD CRL is stale: nextUpdate 1799456400 is not after the verification time 1799456400",
        ),
        (
            &b"garbage"[..],
            "2026-12-08T00:00:00Z",
            "AMD CRL is malformed",
        ),
    ] {
        assert_revocation_fails(&verify_with(kv::AmdCrlInput::Der(crl), now), reason);
    }
}

// ---- the lookup over the chain that actually endorsed the report ----

/// The live Genoa capture, endorsed by the real ARK -> ASK -> VCEK chain.
fn live_endorsement() -> kv::SnpVerified {
    let env = kv::parse_envelope(EVIDENCE).unwrap();
    kv::verify_snp_endorsed(
        &env.snp,
        ARK,
        GENOA_ASK,
        VCEK,
        kv::AcceptedSigningKeys::VCEK_ONLY,
        NOW,
    )
    .expect("the live capture is endorsed")
}

/// The Trustee VLEK sample, endorsed by ARK-Milan -> ASVK-Milan -> VLEK at a
/// time inside the sample VLEK's validity (2025-06-01).
fn vlek_endorsement() -> kv::SnpVerified {
    let report =
        kv::snp::report_from_bytes(include_bytes!("fixtures/amd/vlek_report_milan.bin")).unwrap();
    let vlek =
        x509_cert::Certificate::from_der(include_bytes!("fixtures/amd/vlek_milan.der")).unwrap();
    use x509_cert::der::{Decode as _, EncodePem as _};
    let vlek_pem = vlek.to_pem(x509_cert::der::pem::LineEnding::LF).unwrap();
    kv::verify_snp_endorsed(
        &report,
        std::str::from_utf8(sev::certs::snp::builtin::milan::ARK).unwrap(),
        include_str!("fixtures/amd/asvk_milan.pem"),
        &vlek_pem,
        kv::AcceptedSigningKeys::VCEK_AND_VLEK,
        1_748_736_000,
    )
    .expect("the VLEK sample is endorsed")
}

#[test]
fn check_endorsement_looks_up_the_endorsing_ark_and_ask() {
    let endorsed = live_endorsement();
    assert_eq!(endorsed.ark_serial, vec![0x02, 0x00, 0x00]);
    assert_eq!(endorsed.intermediate_serial, vec![0x02, 0x00, 0x02]);
    let crl = kv::check_endorsement(GENOA_CRL, &endorsed, NOW).expect("not revoked");
    assert_eq!(crl.crl_number.as_deref(), Some("13"));

    // AMD's real revoked Genoa serial, as the chain's intermediate: no AMD-
    // signed certificate with that serial is available, so the endorsement's
    // serial is set to it. A lookup that skipped the intermediate (or checked
    // the ARK twice) would pass this.
    let mut revoked_ask = endorsed.clone();
    revoked_ask.intermediate_serial = vec![0x02, 0x00, 0x01];
    assert_eq!(
        kv::check_endorsement(GENOA_CRL, &revoked_ask, NOW).unwrap_err(),
        CrlError::Revoked {
            name: "ASK".to_string(),
            serial: "020001".to_string(),
            product: "Genoa",
            revoked_at: 1_667_235_600,
        }
    );
    // ... and as the ARK (a lookup that checked the intermediate twice).
    let mut revoked_ark = endorsed;
    revoked_ark.ark_serial = vec![0x02, 0x00, 0x01];
    assert!(
        matches!(
            kv::check_endorsement(GENOA_CRL, &revoked_ark, NOW).unwrap_err(),
            CrlError::Revoked { name, .. } if name == "ARK"
        ),
        "a revoked ARK serial must reject"
    );
}

#[test]
fn check_endorsement_looks_up_the_asvk_of_a_vlek_chain() {
    let endorsed = vlek_endorsement();
    assert_eq!(endorsed.signing_key, kv::AmdSigningKey::Vlek);
    assert_eq!(endorsed.product, "Milan");
    assert_eq!(endorsed.intermediate_serial, vec![0x01, 0x01, 0x01]);
    // The real Milan CRL (verified at its own validity time) lists neither the
    // Milan ARK nor the Milan ASVK.
    kv::check_endorsement(MILAN_CRL, &endorsed, NOW).expect("ASVK-Milan is not revoked");
    // The Milan CRL is not the Genoa one: the pinned ARK decides.
    assert!(matches!(
        kv::check_endorsement(GENOA_CRL, &endorsed, NOW).unwrap_err(),
        CrlError::Issuer("Milan")
    ));

    // The ASVK slot reads the intermediate serial under its own name. Only
    // Genoa's CRL revokes anything, so the endorsement is moved to Genoa's
    // ARK with AMD's revoked serial 0x020001 as the ASVK.
    let mut revoked = endorsed;
    revoked.product = "Genoa";
    revoked.ark_der = ark("Genoa");
    revoked.ark_serial = vec![0x02, 0x00, 0x00];
    revoked.intermediate_serial = vec![0x02, 0x00, 0x01];
    assert!(
        matches!(
            kv::check_endorsement(GENOA_CRL, &revoked, NOW).unwrap_err(),
            CrlError::Revoked { name, serial, .. } if name == "ASVK" && serial == "020001"
        ),
        "a revoked ASVK serial must reject"
    );
}
