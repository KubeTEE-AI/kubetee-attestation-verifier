//! VLEK-signed SNP reports (ARK -> ASVK -> VLEK), fail-closed.
//!
//! VLEK support is tested against sample evidence only: the VLEK-signed
//! Milan report and its VLEK certificate published by the Confidential
//! Containers Trustee project (`deps/verifier/test_data/snp/`), with AMD's
//! Milan ASVK from KDS. It has not been exercised against live KubeTEE
//! hardware: KubeTEE's own SNP hosts sign with the VCEK. Provenance and
//! checksums: `tests/fixtures/amd/SOURCES.md`. No network.

use base64::Engine as _;
use kubetee_attestation_verifier as kv;
use kv::{AcceptedSigningKeys, AmdSigningKey, SnpError};

const VLEK_REPORT: &[u8] = include_bytes!("fixtures/amd/vlek_report_milan.bin");
const VLEK_DER: &[u8] = include_bytes!("fixtures/amd/vlek_milan.der");
const ASVK_MILAN: &str = include_str!("fixtures/amd/asvk_milan.pem");
const ASVK_GENOA: &str = include_str!("fixtures/amd/asvk_genoa.pem");
// The live Genoa capture (VCEK-signed) and its chain.
const GENOA_ARK: &str = include_str!("fixtures/ark.pem");
const GENOA_ASK: &str = include_str!("fixtures/ask.pem");
const LIVE_VCEK: &str = include_str!("fixtures/vcek_v11.pem");
const LIVE_EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");

// Inside the sample VLEK's validity (2024-12-10T22:14:21Z .. 2025-12-10T22:14:21Z).
const NOW: u64 = 1_748_736_000; // 2025-06-01T00:00:00Z
const VLEK_NOT_BEFORE: u64 = 1_733_868_861;
const VLEK_NOT_AFTER: u64 = 1_765_404_861;

fn pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

fn milan_ark() -> String {
    String::from_utf8(sev::certs::snp::builtin::milan::ARK.to_vec()).unwrap()
}

fn milan_ask() -> String {
    String::from_utf8(sev::certs::snp::builtin::milan::ASK.to_vec()).unwrap()
}

fn report() -> kv::SnpReport {
    kv::snp::report_from_bytes(VLEK_REPORT).expect("sample VLEK report parses")
}

fn verify(
    r: &kv::SnpReport,
    intermediate: &str,
    leaf: &str,
    accepted: AcceptedSigningKeys,
    now: u64,
) -> Result<kv::SnpVerified, SnpError> {
    kv::verify_snp_endorsed(r, &milan_ark(), intermediate, leaf, accepted, now)
}

#[test]
fn sample_report_round_trips_and_names_the_vlek() {
    let r = report();
    assert_eq!(kv::snp::report_bytes(&r).unwrap(), VLEK_REPORT);
    assert_eq!(r.key_info, 0x4, "SIGNING_KEY = 1 (VLEK)");
    assert_eq!(kv::report_signing_key(&r).unwrap(), AmdSigningKey::Vlek);
}

#[test]
fn vlek_signed_report_verifies_when_the_caller_accepts_vlek() {
    for accepted in [
        AcceptedSigningKeys::VCEK_AND_VLEK,
        AcceptedSigningKeys::VLEK_ONLY,
    ] {
        let verified = verify(&report(), ASVK_MILAN, &pem(VLEK_DER), accepted, NOW)
            .unwrap_or_else(|e| panic!("{accepted}: {e}"));
        assert_eq!(verified.signing_key, AmdSigningKey::Vlek);
        assert_eq!(verified.product, "Milan");
        assert_eq!(
            verified.csp_id.as_deref(),
            Some("CN=cc-us-east-2.amazonaws.com")
        );
        assert_eq!(
            verified.intermediate_serial,
            vec![0x01, 0x01, 0x01],
            "Milan ASVK"
        );
        assert_eq!(verified.ark_serial, vec![0x01, 0x00, 0x00], "Milan ARK");
    }
}

#[test]
fn vlek_is_refused_by_default() {
    assert_eq!(
        AcceptedSigningKeys::default(),
        AcceptedSigningKeys::VCEK_ONLY
    );
    let error = verify(
        &report(),
        ASVK_MILAN,
        &pem(VLEK_DER),
        AcceptedSigningKeys::default(),
        NOW,
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "report is signed by the VLEK; accepted signing keys: VCEK (fail-closed)"
    );
}

#[test]
fn a_vcek_signed_report_is_refused_by_a_vlek_only_caller() {
    let env = kv::parse_envelope(LIVE_EVIDENCE).unwrap();
    let error = kv::verify_snp_endorsed(
        &env.snp,
        GENOA_ARK,
        GENOA_ASK,
        LIVE_VCEK,
        AcceptedSigningKeys::VLEK_ONLY,
        1_796_688_000,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        SnpError::SigningKeyNotAccepted {
            key: AmdSigningKey::Vcek,
            ..
        }
    ));
}

#[test]
fn the_ask_cannot_stand_in_for_the_asvk() {
    let error = verify(
        &report(),
        &milan_ask(),
        &pem(VLEK_DER),
        AcceptedSigningKeys::VCEK_AND_VLEK,
        NOW,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("ASVK CN \"SEV-Milan\" is not \"SEV-VLEK-Milan\""),
        "{error}"
    );
}

#[test]
fn the_asvk_cannot_stand_in_for_the_ask() {
    // The live VCEK-signed Genoa report with Genoa's ASVK as its intermediate.
    let env = kv::parse_envelope(LIVE_EVIDENCE).unwrap();
    let error = kv::verify_snp_endorsed(
        &env.snp,
        GENOA_ARK,
        ASVK_GENOA,
        LIVE_VCEK,
        AcceptedSigningKeys::VCEK_AND_VLEK,
        1_796_688_000,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("ASK CN \"SEV-VLEK-Genoa\" is not \"SEV-Genoa\""),
        "{error}"
    );
}

#[test]
fn another_products_asvk_or_root_rejects() {
    // Genoa's ASVK under Milan's ARK: wrong product name, then wrong issuer.
    let error = verify(
        &report(),
        ASVK_GENOA,
        &pem(VLEK_DER),
        AcceptedSigningKeys::VCEK_AND_VLEK,
        NOW,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("is not \"SEV-VLEK-Milan\""),
        "{error}"
    );
    // Genoa's ARK and ASVK: a self-consistent AMD chain that did not issue
    // this VLEK.
    let error = kv::verify_snp_endorsed(
        &report(),
        GENOA_ARK,
        ASVK_GENOA,
        &pem(VLEK_DER),
        AcceptedSigningKeys::VCEK_AND_VLEK,
        NOW,
    )
    .unwrap_err();
    assert!(matches!(error, SnpError::ChainInvalid), "{error}");
}

#[test]
fn an_expired_or_not_yet_valid_vlek_rejects() {
    for now in [VLEK_NOT_BEFORE, VLEK_NOT_AFTER] {
        verify(
            &report(),
            ASVK_MILAN,
            &pem(VLEK_DER),
            AcceptedSigningKeys::VCEK_AND_VLEK,
            now,
        )
        .unwrap_or_else(|e| panic!("validity is inclusive at {now}: {e}"));
    }
    for (now, word) in [
        (VLEK_NOT_BEFORE - 1, "not valid before"),
        (VLEK_NOT_AFTER + 1, "expired"),
    ] {
        let error = verify(
            &report(),
            ASVK_MILAN,
            &pem(VLEK_DER),
            AcceptedSigningKeys::VCEK_AND_VLEK,
            now,
        )
        .unwrap_err();
        assert!(
            matches!(&error, SnpError::Validity(m) if m.starts_with("VLEK") && m.contains(word)),
            "{error}"
        );
    }
}

#[test]
fn a_tampered_vlek_or_report_rejects() {
    let mut vlek = VLEK_DER.to_vec();
    let last = vlek.len() - 1;
    vlek[last] ^= 1;
    let error = verify(
        &report(),
        ASVK_MILAN,
        &pem(&vlek),
        AcceptedSigningKeys::VCEK_AND_VLEK,
        NOW,
    )
    .unwrap_err();
    assert!(matches!(error, SnpError::ChainInvalid), "{error}");

    let mut r = report();
    r.report_data[0] ^= 1;
    let error = verify(
        &r,
        ASVK_MILAN,
        &pem(VLEK_DER),
        AcceptedSigningKeys::VCEK_AND_VLEK,
        NOW,
    )
    .unwrap_err();
    assert!(matches!(error, SnpError::SignatureMismatch), "{error}");
}

#[test]
fn the_vlek_must_certify_the_reported_tcb() {
    let mut r = report();
    r.reported_tcb.snp += 1;
    let error = verify(
        &r,
        ASVK_MILAN,
        &pem(VLEK_DER),
        AcceptedSigningKeys::VCEK_AND_VLEK,
        NOW,
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "VLEK certificate does not certify this report: VLEK snpSPL 24 != report reported_tcb 25"
    );
    let mut r = report();
    r.reported_tcb.fmc = Some(0);
    assert!(kv::snp::verify_vlek_binds_report(&pem(VLEK_DER), &r, "Milan").is_err());
}

#[test]
fn key_info_must_name_a_supported_signing_key() {
    for (key_info, expected) in [
        (0x0, "ASK CN \"SEV-VLEK-Milan\" is not \"SEV-Milan\""), // claims VCEK
        (0x8, "chip-secret VCEK (SIGNING_KEY 2) is not supported"),
        (0xc, "SIGNING_KEY 3 is reserved"),
        (0x18, "SIGNING_KEY 6 is reserved"),
        (0x1c, "SIGNING_KEY 7: the report names no signing key"),
        (0x6, "MASK_CHIP_KEY is set: the report is not signed"),
        (0x24, "sets reserved bits"),
        (0x84, "sets reserved bits"),
    ] {
        let mut r = report();
        r.key_info = key_info;
        let error = verify(
            &r,
            ASVK_MILAN,
            &pem(VLEK_DER),
            AcceptedSigningKeys::VCEK_AND_VLEK,
            NOW,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains(expected),
            "key_info 0x{key_info:x}: {error}"
        );
    }
}

#[test]
fn vlek_binding_is_defined_for_milan_and_genoa_only() {
    for product in ["Turin", "Venice"] {
        let error =
            kv::snp::verify_vlek_binds_report(&pem(VLEK_DER), &report(), product).unwrap_err();
        assert!(
            error.to_string().contains("Milan and Genoa only"),
            "{error}"
        );
    }
    // The certificate's productName is Milan, so Genoa rejects too.
    let error = kv::snp::verify_vlek_binds_report(&pem(VLEK_DER), &report(), "Genoa").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("productName \"Milan\" is not Genoa"),
        "{error}"
    );
}

#[test]
fn vlek_extensions_are_checked() {
    // These edits break the VLEK's signature, so the full path rejects them at
    // the chain; the binding function, which reads the extensions only, must
    // reject them on its own too.
    // structVersion 0 -> 1 (OCTET STRING { INTEGER 0 } at DER offset 509).
    let mut struct_version = VLEK_DER.to_vec();
    assert_eq!(&struct_version[509..514], &[0x04, 0x03, 0x02, 0x01, 0x00]);
    struct_version[513] = 0x01;
    let error =
        kv::snp::verify_vlek_binds_report(&pem(&struct_version), &report(), "Milan").unwrap_err();
    assert!(
        error.to_string().contains("structVersion is not 0"),
        "{error}"
    );
    // csp_id OID ...3704.1.5 -> ...3704.1.4 (hwID): a chip-bound VLEK with no
    // csp_id.
    let mut hw_id = VLEK_DER.to_vec();
    assert_eq!(hw_id[701], 0x05);
    hw_id[701] = 0x04;
    let error = kv::snp::verify_vlek_binds_report(&pem(&hw_id), &report(), "Milan").unwrap_err();
    assert!(error.to_string().contains("carries a hwID"), "{error}");
    // csp_id OID -> an unknown OID: csp_id is missing.
    let mut no_csp = VLEK_DER.to_vec();
    no_csp[701] = 0x06;
    let error = kv::snp::verify_vlek_binds_report(&pem(&no_csp), &report(), "Milan").unwrap_err();
    assert!(error.to_string().contains("no csp_id extension"), "{error}");
}

fn entry(label: &str, der: &[u8]) -> kv::CertEntry {
    kv::CertEntry {
        cert_type: label.to_string(),
        der: der.to_vec(),
    }
}

fn der_of(pem: &str) -> Vec<u8> {
    use x509_cert::der::{DecodePem as _, Encode as _};
    x509_cert::Certificate::from_pem(pem.as_bytes())
        .unwrap()
        .to_der()
        .unwrap()
}

#[test]
fn envelope_chains_carry_a_vlek_under_its_own_or_the_ask_label() {
    let ark = der_of(&milan_ark());
    let asvk = der_of(ASVK_MILAN);
    for intermediate in ["ASVK", "ASK", "asvk"] {
        let chain = [
            entry("VLEK", VLEK_DER),
            entry(intermediate, &asvk),
            entry("ARK", &ark),
        ];
        let verified = kv::verify_snp_from_envelope(
            &report(),
            &chain,
            AcceptedSigningKeys::VCEK_AND_VLEK,
            NOW,
        )
        .unwrap_or_else(|e| panic!("{intermediate}: {e}"));
        assert_eq!(verified.signing_key, AmdSigningKey::Vlek);
    }
}

#[test]
fn envelope_chains_fail_closed_on_bad_labels() {
    let ark = der_of(&milan_ark());
    let asvk = der_of(ASVK_MILAN);
    let cases: Vec<(Vec<kv::CertEntry>, &str)> = vec![
        (
            vec![
                entry("VCEK", VLEK_DER),
                entry("ASVK", &asvk),
                entry("ARK", &ark),
            ],
            "labelled VCEK but the report's KEY_INFO names the VLEK",
        ),
        (
            vec![
                entry("VLEK", VLEK_DER),
                entry("VLEK", VLEK_DER),
                entry("ASVK", &asvk),
                entry("ARK", &ark),
            ],
            "more than one leaf",
        ),
        (
            vec![
                entry("VLEK", VLEK_DER),
                entry("ASK", &asvk),
                entry("ASVK", &asvk),
                entry("ARK", &ark),
            ],
            "more than one intermediate",
        ),
        (
            vec![
                entry("VLEK", VLEK_DER),
                entry("ASVK", &asvk),
                entry("ARK", &ark),
                entry("CRL", &ark),
            ],
            "entry type \"CRL\" is not",
        ),
        (
            vec![entry("VLEK", VLEK_DER), entry("ARK", &ark)],
            "not a complete chain",
        ),
    ];
    for (chain, expected) in cases {
        let error = kv::verify_snp_from_envelope(
            &report(),
            &chain,
            AcceptedSigningKeys::VCEK_AND_VLEK,
            NOW,
        )
        .unwrap_err();
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    }
}

// ---- the VLEK sample through `verify()` ----
//
// The sample VLEK expired 2025-12-10 and the only AMD CRLs on file start
// 2026-11-24 (no archived Milan CRL from the VLEK's validity was found), so
// no frozen vector lets a VLEK report pass amd-revocation. These tests show
// what `verify()` does with one: the chain passes and names the VLEK, and
// the verdict then fails closed on the CRL.

const MILAN_CRL: &[u8] = include_bytes!("fixtures/amd/crl_milan.der");

fn verify_vlek_envelope(accepted: AcceptedSigningKeys, crl: kv::AmdCrlInput<'_>) -> String {
    let raw: serde_json::Value = serde_json::from_str(LIVE_EVIDENCE).unwrap();
    let mut env = kv::parse_envelope(LIVE_EVIDENCE).unwrap();
    env.snp = report();
    env.cert_chain = vec![
        entry("VLEK", VLEK_DER),
        entry("ASVK", &der_of(ASVK_MILAN)),
        entry("ARK", &der_of(&milan_ark())),
    ];
    kv::verify(&kv::VerifyInput {
        ear_policy: None,
        raw: &raw,
        envelope: &env,
        ark_pem: None,
        ask_pem: None,
        vcek_pem: None,
        accepted_signing_keys: accepted,
        amd_crl: crl,
        snp_reference: None,
        registry: None,
        tdx_collateral: None,
        tdx_dcap: None,
        registry_history: None,
        min_revision: None,
        min_reference_version: None,
        tls_leaf_der: None,
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url: None,
        now_iso: Some("2025-06-01T00:00:00Z"),
    })
    .report()
}

#[test]
fn verify_runs_a_vlek_report_through_the_chain_and_then_the_crl() {
    let report = verify_vlek_envelope(
        AcceptedSigningKeys::VCEK_AND_VLEK,
        kv::AmdCrlInput::Der(MILAN_CRL),
    );
    assert!(
        report.contains(
            "PASS amd-chain ark->asvk->vlek + report-signature (Milan, signing key VLEK)"
        ) && report.contains(
            "PASS amd-signing-key VLEK csp_id \"CN=cc-us-east-2.amazonaws.com\" (accepted: VCEK, VLEK)"
        ) && report.contains("FAIL amd-revocation: AMD CRL is not yet valid")
            && report.contains("VERDICT FAIL"),
        "{report}"
    );

    let report = verify_vlek_envelope(
        AcceptedSigningKeys::VCEK_AND_VLEK,
        kv::AmdCrlInput::Unavailable("none on file"),
    );
    assert!(
        report.contains("PASS amd-chain ark->asvk->vlek")
            && report.contains("FAIL amd-revocation: no AMD CRL: none on file (fail-closed)")
            && report.contains("VERDICT FAIL"),
        "{report}"
    );
}

#[test]
fn verify_refuses_a_vlek_report_by_default() {
    let report = verify_vlek_envelope(
        AcceptedSigningKeys::default(),
        kv::AmdCrlInput::Der(MILAN_CRL),
    );
    assert!(
        report.contains("FAIL amd-chain")
            && report.contains("report is signed by the VLEK; accepted signing keys: VCEK")
            && report.contains("SKIP amd-revocation amd-chain-unverified")
            && !report.contains("PASS amd-signing-key"),
        "{report}"
    );
}

// ---- validity of every chain certificate, at its boundaries ----

// ARK-Milan: 2020-10-22T17:23:05Z .. 2045-10-22T17:23:05Z.
const ARK_NOT_BEFORE: u64 = 1_603_387_385;
const ARK_NOT_AFTER: u64 = 2_392_305_785;
// ASVK-Milan: 2022-11-16T22:45:24Z .. 2047-11-16T22:45:24Z.
const ASVK_NOT_BEFORE: u64 = 1_668_638_724;

fn validity_error(now: u64) -> String {
    match verify(
        &report(),
        ASVK_MILAN,
        &pem(VLEK_DER),
        AcceptedSigningKeys::VCEK_AND_VLEK,
        now,
    ) {
        Err(SnpError::Validity(m)) => m,
        other => panic!("expected a validity error at {now}, got {other:?}"),
    }
}

#[test]
fn every_chain_certificate_is_checked_at_its_validity_boundaries() {
    // The checks run ARK, then the intermediate, then the leaf, so the first
    // certificate outside its period names the error. Each boundary second
    // is accepted for that certificate (the error moves on to the next one)
    // and the second beyond it rejects.
    assert!(validity_error(ARK_NOT_BEFORE - 1).starts_with("ARK is not valid before"));
    assert!(validity_error(ARK_NOT_BEFORE).starts_with("ASVK is not valid before"));
    assert!(validity_error(ASVK_NOT_BEFORE - 1).starts_with("ASVK is not valid before"));
    assert!(validity_error(ASVK_NOT_BEFORE).starts_with("VLEK is not valid before"));
    assert!(validity_error(ARK_NOT_AFTER).starts_with("VLEK expired"));
    assert!(validity_error(ARK_NOT_AFTER + 1).starts_with("ARK expired"));
    // The ASVK outlives the ARK (2047 > 2045), so with AMD's real
    // certificates its own expiry is never the first one reached.
}

#[test]
fn the_leaf_cn_must_name_the_signing_key() {
    // The VLEK's subject CN "SEV-VLEK" is at DER offset 362 (the issuer's
    // "SEV-VLEK-Milan" is at 200). Change one byte of the subject's CN.
    let mut der = VLEK_DER.to_vec();
    assert_eq!(&der[362..370], b"SEV-VLEK");
    der[369] = b'X';
    let error = verify(
        &report(),
        ASVK_MILAN,
        &pem(&der),
        AcceptedSigningKeys::VCEK_AND_VLEK,
        NOW,
    )
    .unwrap_err();
    assert!(
        matches!(&error, SnpError::Endorsement(m)
            if m.starts_with("leaf CN \"SEV-VLEX\" is not \"SEV-VLEK\"")),
        "{error}"
    );
}
