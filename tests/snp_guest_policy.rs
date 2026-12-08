//! Review 5 N1: SNP guest policy, VMPL, TCB minimum and the reference's own
//! version/status/not_before are compared with the signed reference.
//!
//! The AMD signature covers the report's `policy`, `vmpl` and `reported_tcb`,
//! so a debug-enabled guest of the same image used to pass every check: they
//! were parsed but never compared. The end-to-end cases re-sign a copy of the
//! fixture reference with a test-only Ed25519 key and run the real `verify()`
//! over a real AMD-signed report, offline.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};
use std::process::Command;

mod common;

const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");
const VCEK: &str = include_str!("fixtures/vcek_v11.pem");
const ARK: &str = include_str!("fixtures/ark.pem");
const ASK: &str = include_str!("fixtures/ask.pem");
const TLS_LEAF: &str = include_str!("fixtures/tls_leaf_v11.der.b64");
const EAR_JWKS: &str = include_str!("fixtures/trustee_as_jwks_v11.json");
const NOW: &str = "2026-11-28T12:08:37Z";

/// A named edit of a reference copy.
type Mutation = Box<dyn Fn(&mut Value)>;

fn report() -> kv::SnpReport {
    kv::parse_envelope(EVIDENCE).expect("envelope").snp
}

/// The fixture reference with the TCB minimum its report was captured at.
fn reference() -> Value {
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    common::add_fixture_tcb_minimum(&mut reference);
    reference
}

fn sign(mut reference: Value) -> (Value, String) {
    let signing = SigningKey::from_bytes(&[0x51; 32]);
    reference.as_object_mut().unwrap().remove("signature");
    let signature = signing.sign(kv::envelope::jcs(&reference).as_bytes());
    reference["signature"] = json!({
        "alg": "ed25519",
        "key_id": "snp-guest-policy-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    (
        reference,
        URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes()),
    )
}

fn tls_leaf() -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(
            TLS_LEAF
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        )
        .expect("TLS leaf base64")
}

fn verify(
    envelope: &kv::Envelope,
    reference: &Value,
    key: Option<&str>,
    min_reference_version: Option<u64>,
) -> kv::Verdict {
    let raw: Value = serde_json::from_str(EVIDENCE).expect("evidence JSON");
    let leaf = tls_leaf();
    let jwks: Value = serde_json::from_str(EAR_JWKS).expect("pinned AS JWKS");
    let ear_policy = kv::ear::EarVerificationPolicy {
        jwks: &jwks,
        expected_issuer: "CoCo-Attestation-Service",
        expected_profile: "tag:github.com,2024:confidential-containers/Trustee",
    };
    kv::verify(&kv::VerifyInput {
        ear_policy: Some(&ear_policy),
        raw: &raw,
        envelope,
        ark_pem: Some(ARK),
        ask_pem: Some(ASK),
        vcek_pem: Some(VCEK),
        accepted_signing_keys: Default::default(),
        amd_crl: kv::AmdCrlInput::Der(include_bytes!("fixtures/amd/crl_genoa.der")),
        snp_reference: Some(reference),
        registry: None,
        tdx_collateral: None,
        tdx_dcap: None,
        registry_history: None,
        min_revision: None,
        min_reference_version,
        tls_leaf_der: Some(&leaf),
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url: key,
        now_iso: Some(NOW),
    })
}

fn genuine_envelope() -> kv::Envelope {
    kv::parse_envelope(EVIDENCE).expect("envelope")
}

// ----- end to end -----------------------------------------------------------

#[test]
fn a_signed_reference_admits_the_report_policy_vmpl_and_tcb() {
    let (reference, key) = sign(reference());
    let verdict = verify(&genuine_envelope(), &reference, Some(&key), Some(8));
    let report = verdict.report();
    assert!(
        common::only_fixed_context_binding_failure(&report)
            && report.contains(
                "PASS snp-guest-policy 0x0000000000030000 equals the signed guest_policy; debug and migrate_ma disabled"
            )
            && report.contains("PASS snp-vmpl 0 equals the signed vmpl")
            && report.contains(
                "PASS snp-tcb-minimum reported_tcb bootloader=12 tee=0 snp=28 microcode=88 >= signed minimum bootloader=12 tee=0 snp=28 microcode=88; committed_tcb, launch_tcb and current_tcb also meet it"
            )
            && report.contains(
                "PASS reference-anti-rollback version 8 status active not_before 2026-11-27T02:35:08Z floor Some(8)"
            ),
        "the genuine report must pass every platform check:\n{report}"
    );
}

/// The reviewer's mutant: the same image launched with the debug bit set.
/// Altering the field also breaks the AMD signature here; the guest-policy
/// check fails independently of it.
#[test]
fn a_report_with_the_debug_bit_set_fails_the_guest_policy() {
    let (reference, key) = sign(reference());
    let mut envelope = genuine_envelope();
    envelope.snp.policy |= kv::registry::POLICY_DEBUG;
    let verdict = verify(&envelope, &reference, Some(&key), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL snp-guest-policy: report policy 0x00000000000b0000 allows debugging (bit 19 set)"
            )
            && !report.contains("PASS snp-guest-policy"),
        "a debug-enabled guest must fail closed:\n{report}"
    );
}

#[test]
fn a_report_outside_vmpl_0_fails() {
    let (reference, key) = sign(reference());
    let mut envelope = genuine_envelope();
    envelope.snp.vmpl = 1;
    let verdict = verify(&envelope, &reference, Some(&key), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL snp-vmpl: report vmpl 1 is not 0")
            && !report.contains("PASS snp-vmpl"),
        "a report from VMPL 1 must fail closed:\n{report}"
    );
}

#[test]
fn a_tcb_below_the_signed_minimum_fails() {
    let mut raised = reference();
    raised["snp"]["tcb"]["snp"] = json!(30);
    let (raised, key) = sign(raised);
    let verdict = verify(&genuine_envelope(), &raised, Some(&key), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL snp-tcb-minimum: report reported_tcb snp 28 is below the minimum 30"
            ),
        "a TCB below the signed minimum must fail:\n{report}"
    );
}

#[test]
fn a_reference_policy_other_than_the_report_policy_fails() {
    let mut other = reference();
    other["snp"]["policy"]["guest_policy"] = json!("0x0000000000020000");
    other["snp"]["policy"]["smt_allowed"] = json!(false);
    let (other, key) = sign(other);
    let verdict = verify(&genuine_envelope(), &other, Some(&key), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL snp-guest-policy: report policy 0x0000000000030000 != signed guest_policy 0x0000000000020000"
            ),
        "the report policy must equal the signed one exactly:\n{report}"
    );
}

#[test]
fn an_older_reference_than_the_floor_fails() {
    let (reference, key) = sign(reference());
    let verdict = verify(&genuine_envelope(), &reference, Some(&key), Some(9));
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL reference-anti-rollback: reference version 8 is below the verifier's accepted floor 9"
            )
            && !report.contains("PASS reference-anti-rollback"),
        "a reference below the floor must fail:\n{report}"
    );
}

#[test]
fn a_reference_floor_without_a_signing_key_fails_closed() {
    let verdict = verify(&genuine_envelope(), &reference(), None, Some(1));
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL reference-anti-rollback: a reference version floor needs a pinned signing key (fail-closed)"
            ),
        "an unauthenticated version cannot satisfy a floor:\n{report}"
    );
}

#[test]
fn an_unauthenticated_reference_reports_no_version() {
    let (mut reference, key) = sign(reference());
    reference["version"] = json!(u64::MAX);
    let verdict = verify(&genuine_envelope(), &reference, Some(&key), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL reference-signature")
            && report.contains("SKIP reference-anti-rollback reference-unauthenticated")
            && !report.contains("PASS reference-anti-rollback"),
        "an edited reference must not report its version:\n{report}"
    );
}

#[test]
fn a_revoked_or_upcoming_reference_fails() {
    for status in ["revoked", "upcoming"] {
        let mut changed = reference();
        changed["status"] = json!(status);
        let (changed, key) = sign(changed);
        let verdict = verify(&genuine_envelope(), &changed, Some(&key), None);
        let report = verdict.report();
        assert!(
            !verdict.pass
                && report.contains("FAIL reference-anti-rollback: reference status is not active"),
            "a {status} reference must fail:\n{report}"
        );
    }
}

#[test]
fn a_reference_not_yet_valid_fails() {
    let mut future = reference();
    future["not_before"] = json!("2026-11-29T00:00:00Z");
    let (future, key) = sign(future);
    let verdict = verify(&genuine_envelope(), &future, Some(&key), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL reference-anti-rollback: reference not_before 2026-11-29T00:00:00Z is after the verification time 2026-11-28T12:08:37Z"
            ),
        "a reference not yet valid must fail:\n{report}"
    );
}

#[test]
fn cli_min_reference_version_rejects_an_older_signed_reference() {
    let dir = std::env::temp_dir().join(format!("kubetee-guest-policy-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (reference, key) = sign(reference());
    let reference_path = dir.join("reference.json");
    std::fs::write(&reference_path, serde_json::to_vec(&reference).unwrap()).unwrap();
    let evidence_path = dir.join("evidence.json");
    std::fs::write(&evidence_path, EVIDENCE).unwrap();
    let run = |floor: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"))
            .args([
                "verify",
                "--kds=false",
                "--amd-crl",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/amd/crl_genoa.der"
                ),
                "--now-iso",
                NOW,
                "--signing-key",
                &key,
            ])
            .arg("--evidence")
            .arg(&evidence_path)
            .arg("--reference")
            .arg(&reference_path)
            .args(["--min-reference-version", floor])
            .output()
            .expect("run verifier");
        String::from_utf8(output.stdout).unwrap()
    };
    let at_floor = run("8");
    let above = run("9");
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        at_floor.contains("PASS reference-anti-rollback version 8 status active")
            && at_floor.contains("floor Some(8)"),
        "a floor equal to the version passes:\n{at_floor}"
    );
    assert!(
        above.contains("FAIL reference-anti-rollback: reference version 8 is below the verifier's accepted floor 9")
            && above.contains("VERDICT FAIL"),
        "a floor above the version fails:\n{above}"
    );
}

// ----- unit: guest policy ---------------------------------------------------

#[test]
fn guest_invariants_reject_debug_migration_agent_and_nonzero_vmpl() {
    let genuine = report();
    assert!(kv::registry::check_snp_guest_invariants(&genuine).is_ok());
    let mut debug = genuine.clone();
    debug.policy |= kv::registry::POLICY_DEBUG;
    assert!(kv::registry::check_snp_guest_invariants(&debug).is_err());
    let mut migrate = genuine.clone();
    migrate.policy |= kv::registry::POLICY_MIGRATE_MA;
    assert!(kv::registry::check_snp_guest_invariants(&migrate).is_err());
    let mut vmpl = genuine;
    vmpl.vmpl = 3;
    assert!(kv::registry::check_snp_guest_invariants(&vmpl).is_err());
}

#[test]
fn a_malformed_or_permissive_reference_policy_fails_closed() {
    let report = report();
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "absent",
            Box::new(|r: &mut Value| {
                r["snp"].as_object_mut().unwrap().remove("policy");
            }),
        ),
        (
            "debug allowed",
            Box::new(|r: &mut Value| {
                r["snp"]["policy"]["debug_allowed"] = json!(true);
                r["snp"]["policy"]["guest_policy"] = json!("0x00000000000b0000");
            }),
        ),
        (
            "migration agent allowed",
            Box::new(|r: &mut Value| {
                r["snp"]["policy"]["migrate_ma_allowed"] = json!(true);
                r["snp"]["policy"]["guest_policy"] = json!("0x0000000000070000");
            }),
        ),
        (
            "fields disagree with the bits",
            Box::new(|r: &mut Value| {
                r["snp"]["policy"]["smt_allowed"] = json!(false);
            }),
        ),
        (
            "abi disagrees",
            Box::new(|r: &mut Value| {
                r["snp"]["policy"]["guest_abi_minor"] = json!(1);
            }),
        ),
        (
            "uppercase hex",
            Box::new(|r: &mut Value| {
                r["snp"]["policy"]["guest_policy"] = json!("0x00000000000300A0");
            }),
        ),
        (
            "short hex",
            Box::new(|r: &mut Value| {
                r["snp"]["policy"]["guest_policy"] = json!("0x30000");
            }),
        ),
        (
            "extra field",
            Box::new(|r: &mut Value| {
                r["snp"]["policy"]["single_socket"] = json!(false);
            }),
        ),
        (
            "debug not a boolean",
            Box::new(|r: &mut Value| {
                r["snp"]["policy"]["debug_allowed"] = json!(0);
            }),
        ),
    ];
    for (name, mutate) in cases {
        let mut reference = reference();
        mutate(&mut reference);
        assert!(
            kv::registry::match_snp_guest_policy(&report, &reference).is_err(),
            "reference policy case {name:?} must fail closed"
        );
    }
    assert_eq!(
        kv::registry::match_snp_guest_policy(&report, &reference()).unwrap(),
        0x30000
    );
}

#[test]
fn the_reference_vmpl_must_be_zero_and_equal() {
    let report = report();
    assert_eq!(
        kv::registry::match_snp_vmpl(&report, &reference()).unwrap(),
        0
    );
    let mut one = reference();
    one["snp"]["vmpl"] = json!(1);
    assert!(kv::registry::match_snp_vmpl(&report, &one).is_err());
    let mut absent = reference();
    absent["snp"].as_object_mut().unwrap().remove("vmpl");
    assert!(kv::registry::match_snp_vmpl(&report, &absent).is_err());
    let mut text = reference();
    text["snp"]["vmpl"] = json!("0");
    assert!(kv::registry::match_snp_vmpl(&report, &text).is_err());
    let mut vmpl_two = report.clone();
    vmpl_two.vmpl = 2;
    assert!(kv::registry::match_snp_vmpl(&vmpl_two, &reference()).is_err());
}

// ----- unit: TCB minimum ----------------------------------------------------

#[test]
fn a_malformed_tcb_minimum_fails_closed() {
    let report = report();
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "absent",
            Box::new(|r: &mut Value| {
                r["snp"].as_object_mut().unwrap().remove("tcb");
            }),
        ),
        (
            "missing microcode",
            Box::new(|r: &mut Value| {
                r["snp"]["tcb"].as_object_mut().unwrap().remove("microcode");
            }),
        ),
        (
            "extra fmc",
            Box::new(|r: &mut Value| {
                r["snp"]["tcb"]["fmc"] = json!(1);
            }),
        ),
        (
            "out of range",
            Box::new(|r: &mut Value| {
                r["snp"]["tcb"]["bootloader"] = json!(256);
            }),
        ),
        (
            "text",
            Box::new(|r: &mut Value| {
                r["snp"]["tcb"]["snp"] = json!("28");
            }),
        ),
        (
            "source not text",
            Box::new(|r: &mut Value| {
                r["snp"]["tcb"]["source"] = json!(1);
            }),
        ),
    ];
    for (name, mutate) in cases {
        let mut reference = reference();
        mutate(&mut reference);
        assert!(
            kv::registry::match_snp_tcb_minimum(&report, &reference).is_err(),
            "tcb case {name:?} must fail closed"
        );
    }
}

#[test]
fn each_tcb_component_is_held_to_its_minimum() {
    let report = report();
    assert!(kv::registry::match_snp_tcb_minimum(&report, &reference()).is_ok());
    for (key, raised) in [
        ("bootloader", 13),
        ("tee", 1),
        ("snp", 29),
        ("microcode", 89),
    ] {
        let mut reference = reference();
        reference["snp"]["tcb"][key] = json!(raised);
        assert!(
            kv::registry::match_snp_tcb_minimum(&report, &reference).is_err(),
            "{key} below its minimum must fail"
        );
    }
    let mut turin = report.clone();
    turin.reported_tcb.fmc = Some(1);
    assert!(
        kv::registry::match_snp_tcb_minimum(&turin, &reference()).is_err(),
        "an fmc SPL the reference has no minimum for must fail closed"
    );
}

// ----- unit: VCEK binds the report -----------------------------------------

#[test]
fn the_vcek_certifies_the_reports_tcb_and_chip_id() {
    let genuine = report();
    kv::snp::verify_vcek_binds_report(VCEK, &genuine).expect("genuine VCEK binds its report");
    let mut tcb = genuine.clone();
    tcb.reported_tcb.snp += 2;
    let error = kv::snp::verify_vcek_binds_report(VCEK, &tcb).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("VCEK snpSPL 28 != report reported_tcb 30"),
        "a reported_tcb the VCEK does not certify must fail: {error}"
    );
    for (name, mutate) in [
        (
            "bootloader",
            Box::new(|r: &mut kv::SnpReport| r.reported_tcb.bootloader = Some(13))
                as Box<dyn Fn(&mut kv::SnpReport)>,
        ),
        (
            "tee",
            Box::new(|r: &mut kv::SnpReport| r.reported_tcb.tee = 1),
        ),
        (
            "microcode",
            Box::new(|r: &mut kv::SnpReport| r.reported_tcb.microcode = Some(89)),
        ),
        (
            "fmc",
            Box::new(|r: &mut kv::SnpReport| r.reported_tcb.fmc = Some(0)),
        ),
        (
            "chip_id",
            Box::new(|r: &mut kv::SnpReport| r.chip_id[63] ^= 1),
        ),
    ] {
        let mut changed = genuine.clone();
        mutate(&mut changed);
        assert!(
            kv::snp::verify_vcek_binds_report(VCEK, &changed).is_err(),
            "a report whose {name} the VCEK does not certify must fail"
        );
    }
}

/// `verify()` binds the VCEK before checking the signature: a report whose
/// `reported_tcb` the VCEK does not certify fails at the AMD chain.
#[test]
fn verify_rejects_a_reported_tcb_the_vcek_does_not_certify() {
    let (reference, key) = sign(reference());
    let mut envelope = genuine_envelope();
    envelope.snp.reported_tcb.snp = 30;
    let verdict = verify(&envelope, &reference, Some(&key), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL amd-chain: VCEK certificate does not certify this report: VCEK snpSPL 28 != report reported_tcb 30"
            ),
        "the VCEK must certify the reported TCB:\n{report}"
    );
}

// ----- review 6 -------------------------------------------------------------

/// A reference no pinned key authenticated is never called "signed".
#[test]
fn an_unauthenticated_reference_is_never_called_signed() {
    // Another key than the one that signed it: the signature does not verify.
    let other = URL_SAFE_NO_PAD.encode(
        SigningKey::from_bytes(&[0x52; 32])
            .verifying_key()
            .to_bytes(),
    );
    for (name, key) in [
        ("no signing key", None),
        ("failed signature", Some(other.as_str())),
    ] {
        let (reference, _) = sign(reference());
        let verdict = verify(&genuine_envelope(), &reference, key, None);
        let report = verdict.report();
        assert!(
            !report.contains("signed guest_policy")
                && !report.contains("signed vmpl")
                && !report.contains("signed minimum")
                && report.contains("equals the unauthenticated reference guest_policy")
                && report.contains("PASS snp-vmpl 0 equals the unauthenticated reference vmpl")
                && report.contains(">= unauthenticated reference minimum"),
            "{name}: an unauthenticated reference must not be called signed:\n{report}"
        );
    }
}

/// The minimum is per component: an earlier component above its minimum does
/// not make up for a later one below it (a lexicographic compare would pass).
#[test]
fn a_higher_earlier_component_does_not_excuse_a_lower_later_one() {
    let mut reference = reference();
    reference["snp"]["tcb"]["bootloader"] = json!(11);
    reference["snp"]["tcb"]["snp"] = json!(29);
    let report = report();
    let error = kv::registry::match_snp_tcb_minimum(&report, &reference).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("report reported_tcb snp 28 is below the minimum 29"),
        "bootloader 12 > 11 must not excuse snp 28 < 29: {error}"
    );
    let mut reference = self::reference();
    reference["snp"]["tcb"]["tee"] = json!(1);
    reference["snp"]["tcb"]["bootloader"] = json!(0);
    assert!(kv::registry::match_snp_tcb_minimum(&report, &reference).is_err());
}

/// `committed_tcb`, `launch_tcb` and `current_tcb` are AMD-signed too: a
/// guest launched under older firmware and hot-updated must fail.
#[test]
fn every_signed_tcb_version_is_held_to_the_minimum() {
    let reference = reference();
    for name in ["committed_tcb", "launch_tcb", "current_tcb"] {
        let mut older = report();
        let tcb = match name {
            "committed_tcb" => &mut older.committed_tcb,
            "launch_tcb" => &mut older.launch_tcb,
            _ => &mut older.current_tcb,
        };
        tcb.snp = 27;
        let error = kv::registry::match_snp_tcb_minimum(&older, &reference).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("report {name} snp 27 is below the minimum 28")),
            "{name} below the minimum must fail: {error}"
        );
        let mut fmc = report();
        match name {
            "committed_tcb" => fmc.committed_tcb.fmc = Some(1),
            "launch_tcb" => fmc.launch_tcb.fmc = Some(1),
            _ => fmc.current_tcb.fmc = Some(1),
        }
        assert!(
            kv::registry::match_snp_tcb_minimum(&fmc, &reference).is_err(),
            "an fmc SPL in {name} must fail closed"
        );
    }
    // End to end: the failing line names the TCB version.
    let (reference, key) = sign(self::reference());
    let mut envelope = genuine_envelope();
    envelope.snp.launch_tcb.microcode = Some(87);
    let verdict = verify(&envelope, &reference, Some(&key), None);
    assert!(
        !verdict.pass
            && verdict.report().contains(
                "FAIL snp-tcb-minimum: report launch_tcb microcode 87 is below the minimum 88"
            ),
        "a launch_tcb below the minimum must fail:\n{}",
        verdict.report()
    );
}

/// The reference header's schema is checked before its version is trusted.
#[test]
fn a_reference_of_another_schema_fails() {
    let mut other = reference();
    other["schema"] = json!("kubetee.tee-measurements/1");
    let (other, key) = sign(other);
    let verdict = verify(&genuine_envelope(), &other, Some(&key), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL reference-anti-rollback: reference schema is not kubetee.tee-measurements/2"
            )
            && !report.contains("PASS reference-anti-rollback"),
        "a reference of another schema must fail:\n{report}"
    );
}

/// A Turin VCEK (8-byte hwID) carrying the AMD extensions, built with rcgen.
/// Only the extensions matter here: the binding reads them and does not
/// verify the certificate's signature (the chain check does).
fn turin_vcek(report: &kv::SnpReport, fmc: Option<u8>) -> String {
    let spl = |value: u8| -> Vec<u8> {
        if value < 0x80 {
            vec![0x02, 0x01, value]
        } else {
            vec![0x02, 0x02, 0x00, value]
        }
    };
    let tcb = report.reported_tcb;
    let mut extensions = vec![
        (
            vec![1, 3, 6, 1, 4, 1, 3704, 1, 3, 1],
            spl(tcb.bootloader.unwrap()),
        ),
        (vec![1, 3, 6, 1, 4, 1, 3704, 1, 3, 2], spl(tcb.tee)),
        (vec![1, 3, 6, 1, 4, 1, 3704, 1, 3, 3], spl(tcb.snp)),
        (
            vec![1, 3, 6, 1, 4, 1, 3704, 1, 3, 8],
            spl(tcb.microcode.unwrap()),
        ),
        (
            vec![1, 3, 6, 1, 4, 1, 3704, 1, 4],
            report.chip_id[..8].to_vec(),
        ),
    ];
    if let Some(fmc) = fmc {
        extensions.push((vec![1, 3, 6, 1, 4, 1, 3704, 1, 3, 9], spl(fmc)));
    }
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.custom_extensions = extensions
        .iter()
        .map(|(oid, content)| rcgen::CustomExtension::from_oid_content(oid, content.clone()))
        .collect();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    params.self_signed(&key).expect("certificate").pem()
}

#[test]
fn the_turin_path_binds_the_fmc_spl_and_the_8_byte_hwid() {
    let mut turin = report();
    turin.cpuid_fam_id = Some(0x1A);
    turin.reported_tcb.fmc = Some(3);
    kv::snp::verify_vcek_binds_report(&turin_vcek(&turin, Some(3)), &turin)
        .expect("a Turin VCEK certifying the report's fmc binds it");
    let error =
        kv::snp::verify_vcek_binds_report(&turin_vcek(&turin, Some(2)), &turin).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("VCEK fmcSPL 2 != report reported_tcb 3"),
        "an fmc the VCEK does not certify must fail: {error}"
    );
    assert!(
        kv::snp::verify_vcek_binds_report(&turin_vcek(&turin, None), &turin).is_err(),
        "a report fmc with no VCEK fmcSPL must fail"
    );
    let mut no_fmc = turin.clone();
    no_fmc.reported_tcb.fmc = None;
    assert!(
        kv::snp::verify_vcek_binds_report(&turin_vcek(&turin, Some(3)), &no_fmc).is_err(),
        "a VCEK fmcSPL with no report fmc must fail"
    );
    // The 8-byte hwID is accepted only on Turin.
    let mut genoa = turin.clone();
    genoa.cpuid_fam_id = Some(0x19);
    assert!(
        kv::snp::verify_vcek_binds_report(&turin_vcek(&turin, Some(3)), &genoa).is_err(),
        "an 8-byte hwID must not bind a non-Turin report"
    );
    // And a Turin report with an fmc is still refused by the TCB minimum.
    assert!(kv::registry::match_snp_tcb_minimum(&turin, &reference()).is_err());
}
