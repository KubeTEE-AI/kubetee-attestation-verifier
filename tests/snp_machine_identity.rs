//! Fail-closed AMD SEV-SNP CHIP_ID allowlist behavior.
//!
//! Every pinned reference is re-signed with a test-only Ed25519 key, so these
//! tests exercise the complete `verify()` wiring against a real, AMD-signed
//! report without network access.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};

mod common;

const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");
const VCEK: &str = include_str!("fixtures/vcek_v11.pem");
const ARK: &str = include_str!("fixtures/ark.pem");
const ASK: &str = include_str!("fixtures/ask.pem");
const TLS_LEAF: &str = include_str!("fixtures/tls_leaf_v11.der.b64");
const EAR_JWKS: &str = include_str!("fixtures/trustee_as_jwks_v11.json");

const IDENTITY_SCHEMA: &str = "kubetee.snp-instance-identities/1";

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

fn verify(reference: &Value, signing_key_b64url: &str) -> kv::Verdict {
    verify_with_optional_key(reference, Some(signing_key_b64url))
}

fn verify_with_optional_key(reference: &Value, signing_key_b64url: Option<&str>) -> kv::Verdict {
    let raw: Value = serde_json::from_str(EVIDENCE).expect("evidence JSON");
    let envelope = kv::parse_envelope(EVIDENCE).expect("AMD-signed v2 envelope");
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
        envelope: &envelope,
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
        min_reference_version: None,
        tls_leaf_der: Some(&leaf),
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url,
        now_iso: Some("2026-11-28T12:08:37Z"),
    })
}

fn sign_reference(mut reference: Value) -> (Value, String) {
    let signing = SigningKey::from_bytes(&[0x42; 32]);
    common::add_fixture_tcb_minimum(&mut reference);
    reference
        .as_object_mut()
        .expect("reference object")
        .remove("signature");
    let signature = signing.sign(kv::envelope::jcs(&reference).as_bytes());
    reference["signature"] = json!({
        "alg": "ed25519",
        "key_id": "snp-machine-identity-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    let public_key = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
    (reference, public_key)
}

fn report_chip_id() -> String {
    hex::encode(kv::parse_envelope(EVIDENCE).expect("envelope").snp.chip_id)
}

fn active(chip_id: &str) -> Value {
    json!({"type": "amd-sev-snp-chip-id", "chip_id": chip_id})
}

fn revoked(chip_id: &str) -> Value {
    json!({
        "type": "amd-sev-snp-chip-id",
        "chip_id": chip_id,
        "revoked_at": "2026-11-29T00:00:00Z",
        "reason": "inventory decommission",
    })
}

fn machine_identity(active: Value, revoked: Value) -> Value {
    json!({
        "schema": IDENTITY_SCHEMA,
        "policy": "required",
        "active": active,
        "revoked": revoked,
        "capture": {
            "captured_at": "2026-11-28T18:35:10Z",
            "source": "authenticated-snp-attestation-report",
            "report_sha256": format!("sha256:{}", "22".repeat(32)),
        },
    })
}

fn machine_custody() -> Value {
    json!({
        "custodian": "kubetee-hardware-inventory",
        "inventory_ref": "https://inventory.kubetee.ai/snp/instances",
    })
}

fn pinned_reference_with_custody(identity: Value, custody: Value) -> (Value, String) {
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    reference["attestation"]["machine_identity"] = identity;
    reference["attestation"]["machine_custody"] = custody;
    sign_reference(reference)
}

fn pinned_reference(identity: Value) -> (Value, String) {
    pinned_reference_with_custody(identity, machine_custody())
}

fn initial_identity(chip_id: &str) -> Value {
    machine_identity(json!([active(chip_id)]), json!([]))
}

#[test]
fn active_only_initial_record_passes_after_amd_verification() {
    let (reference, key) = pinned_reference(initial_identity(&report_chip_id()));

    let verdict = verify(&reference, &key);
    let report = verdict.report();
    assert!(
        common::only_fixed_context_binding_failure(&report)
            && report.contains("PASS snp-machine-identity chip_id allowlisted"),
        "an authenticated, active allowlisted CHIP_ID with no revocations must pass:\n{report}"
    );
}

#[test]
fn present_null_machine_identity_rejects_instead_of_downgrading() {
    let (reference, key) = pinned_reference(Value::Null);

    let verdict = verify(&reference, &key);
    let report = verdict.report();
    assert!(
        !verdict.pass && report.contains("snp-machine-identity: malformed"),
        "a present null identity block must not become an unpinned legacy reference:\n{report}"
    );
}

fn assert_identity_rejected(identity: Value) -> String {
    let (reference, key) = pinned_reference(identity);
    let verdict = verify(&reference, &key);
    let report = verdict.report();
    assert!(
        !verdict.pass && report.contains("snp-machine-identity"),
        "signed but invalid machine identity must reject:\n{report}"
    );
    report
}

#[test]
fn malformed_schema_or_policy_rejects() {
    for (field, bad_value) in [
        ("schema", json!("kubetee.snp-instance-identities/0")),
        ("policy", json!("optional")),
    ] {
        let mut identity = initial_identity(&report_chip_id());
        identity[field] = bad_value;
        let report = assert_identity_rejected(identity);
        assert!(report.contains(field), "wrong diagnostic:\n{report}");
    }
}

#[test]
fn empty_active_rejects() {
    let report = assert_identity_rejected(machine_identity(json!([]), json!([])));
    assert!(report.contains("no active"), "wrong diagnostic:\n{report}");
}

#[test]
fn active_entry_missing_chip_id_rejects() {
    let mut entry = active(&report_chip_id());
    entry.as_object_mut().unwrap().remove("chip_id");
    assert_identity_rejected(machine_identity(json!([entry]), json!([])));
}

#[test]
fn all_entry_types_and_chip_ids_are_validated() {
    let chip_id = report_chip_id();
    let mut wrong_active_type = active(&chip_id);
    wrong_active_type["type"] = json!("host-label");
    let mut wrong_revoked_type = revoked(&chip_id);
    wrong_revoked_type["type"] = json!("host-label");
    for identity in [
        machine_identity(json!([wrong_active_type]), json!([])),
        machine_identity(
            json!([active(&"a5".repeat(64))]),
            json!([wrong_revoked_type]),
        ),
    ] {
        let report = assert_identity_rejected(identity);
        assert!(report.contains("type"), "wrong diagnostic:\n{report}");
    }

    for malformed in [
        chip_id[..126].to_string(),
        chip_id.to_uppercase(),
        format!("g{}", &chip_id[1..]),
    ] {
        for identity in [
            machine_identity(json!([active(&malformed)]), json!([])),
            machine_identity(
                json!([active(&"a5".repeat(64))]),
                json!([revoked(&malformed)]),
            ),
        ] {
            let report = assert_identity_rejected(identity);
            assert!(report.contains("64 bytes"), "wrong diagnostic:\n{report}");
        }
    }
}

#[test]
fn revoked_only_identity_rejects_empty_active_set() {
    let report = assert_identity_rejected(machine_identity(
        json!([]),
        json!([revoked(&report_chip_id())]),
    ));
    assert!(
        report.contains("no active"),
        "revocation-only metadata must diagnose the empty active set:\n{report}"
    );
}

#[test]
fn revocation_metadata_is_required_and_nonempty() {
    for field in ["revoked_at", "reason"] {
        let mut entry = revoked(&"5a".repeat(64));
        entry.as_object_mut().unwrap().remove(field);
        assert_identity_rejected(machine_identity(
            json!([active(&report_chip_id())]),
            json!([entry]),
        ));

        let mut entry = revoked(&"5a".repeat(64));
        entry[field] = json!("");
        let report = assert_identity_rejected(machine_identity(
            json!([active(&report_chip_id())]),
            json!([entry]),
        ));
        assert!(report.contains(field), "wrong diagnostic:\n{report}");
    }
}

#[test]
fn deny_unknown_fields_rejects_extra_members_everywhere() {
    // Every identity/custody struct is `deny_unknown_fields`: an unknown
    // member is a FAIL, never silently ignored (no smuggling data past the
    // pin inside a signed document).
    let mut top_level = initial_identity(&report_chip_id());
    top_level["extra"] = json!("smuggled");
    let report = assert_identity_rejected(top_level);
    assert!(
        report.contains("unknown field"),
        "wrong diagnostic:\n{report}"
    );

    let mut entry = active(&report_chip_id());
    entry["extra"] = json!("smuggled");
    let report = assert_identity_rejected(machine_identity(json!([entry]), json!([])));
    assert!(
        report.contains("unknown field"),
        "wrong diagnostic:\n{report}"
    );

    let mut entry = revoked(&"5a".repeat(64));
    entry["extra"] = json!("smuggled");
    let report = assert_identity_rejected(machine_identity(
        json!([active(&report_chip_id())]),
        json!([entry]),
    ));
    assert!(
        report.contains("unknown field"),
        "wrong diagnostic:\n{report}"
    );

    let mut capture_extra = initial_identity(&report_chip_id());
    capture_extra["capture"]["extra"] = json!("smuggled");
    let report = assert_identity_rejected(capture_extra);
    assert!(
        report.contains("unknown field"),
        "wrong diagnostic:\n{report}"
    );

    let mut custody = machine_custody();
    custody["extra"] = json!("smuggled");
    let (reference, key) =
        pinned_reference_with_custody(initial_identity(&report_chip_id()), custody);
    let verdict = verify(&reference, &key);
    let report = verdict.report();
    assert!(
        !verdict.pass && report.contains("machine-custody") && report.contains("unknown field"),
        "an unknown custody member must reject:\n{report}"
    );
}

#[test]
fn report_sha256_wrong_prefix_or_uppercase_hex_rejects() {
    // `capture.report_sha256` is exactly `sha256:` plus 64 lowercase hex: a
    // missing/wrong prefix or uppercase hex is a FAIL, not a normalization.
    let digest = "ab".repeat(32);
    for bad in [
        digest.clone(),
        format!("sha512:{digest}"),
        format!("sha256:{}", digest.to_uppercase()),
    ] {
        let mut identity = initial_identity(&report_chip_id());
        identity["capture"]["report_sha256"] = json!(bad);
        let report = assert_identity_rejected(identity);
        assert!(
            report.contains("report_sha256"),
            "wrong diagnostic:\n{report}"
        );
    }
}

#[test]
fn capture_metadata_is_validated() {
    for (field, value) in [
        ("captured_at", json!("")),
        ("source", json!("decoded-1184-byte-report")),
        ("report_sha256", json!("sha256:not-a-digest")),
    ] {
        let mut identity = initial_identity(&report_chip_id());
        identity["capture"][field] = value;
        let report = assert_identity_rejected(identity);
        assert!(report.contains(field), "wrong diagnostic:\n{report}");
    }

    let mut identity = initial_identity(&report_chip_id());
    identity["capture"]["source"] = json!("decoded-1184-byte-report");
    let report = assert_identity_rejected(identity);
    assert!(
        report.contains("authenticated"),
        "wrong diagnostic:\n{report}"
    );
}

#[test]
fn separate_machine_custody_is_required_and_validated() {
    let (reference, key) =
        pinned_reference_with_custody(initial_identity(&report_chip_id()), Value::Null);
    let verdict = verify(&reference, &key);
    assert!(!verdict.pass && verdict.report().contains("machine-custody"));

    for field in ["custodian", "inventory_ref"] {
        let mut custody = machine_custody();
        custody[field] = json!("");
        let (reference, key) =
            pinned_reference_with_custody(initial_identity(&report_chip_id()), custody);
        let verdict = verify(&reference, &key);
        let report = verdict.report();
        assert!(
            !verdict.pass && report.contains(field),
            "empty custody {field} must reject:\n{report}"
        );
    }
}

#[test]
fn custody_without_identity_is_not_an_unpinned_downgrade() {
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    reference["attestation"]["machine_custody"] = machine_custody();
    let (reference, key) = sign_reference(reference);
    let verdict = verify(&reference, &key);
    assert!(!verdict.pass && verdict.report().contains("machine-custody"));
}

#[test]
fn active_chip_id_mismatch_rejects_even_with_custody_metadata() {
    let chip_id = "a5".repeat(64);
    assert_ne!(chip_id, report_chip_id(), "test needs an unlisted chip");
    let report = assert_identity_rejected(initial_identity(&chip_id));
    assert!(
        report.contains("no match"),
        "an unlisted CHIP_ID must diagnose the allowlist mismatch:\n{report}"
    );
}

#[test]
fn replacing_an_active_node_and_revoking_the_report_chip_rejects() {
    let retired_chip_id = report_chip_id();
    let replacement_chip_id = "5a".repeat(64);
    assert_ne!(retired_chip_id, replacement_chip_id);
    let report = assert_identity_rejected(machine_identity(
        json!([active(&replacement_chip_id)]),
        json!([revoked(&retired_chip_id)]),
    ));
    assert!(
        report.contains("revoked CHIP_ID"),
        "a retired report identity must not inherit its replacement's approval:\n{report}"
    );
}

#[test]
fn multi_node_allowlist_accepts_the_matching_active_entry() {
    let live_chip_id = report_chip_id();
    let other_chip_id = "a5".repeat(64);
    assert_ne!(live_chip_id, other_chip_id);
    let (reference, key) = pinned_reference(machine_identity(
        json!([active(&other_chip_id), active(&live_chip_id)]),
        json!([]),
    ));

    let verdict = verify(&reference, &key);
    let report = verdict.report();
    assert!(
        common::only_fixed_context_binding_failure(&report) && report.contains(&live_chip_id),
        "any active entry may match, and diagnostics must identify the CHIP_ID:\n{report}"
    );
}

#[test]
fn legacy_reference_without_machine_identity_is_explicitly_unpinned() {
    let reference: Value = serde_json::from_str(REFERENCE).expect("legacy reference");
    assert!(
        reference.pointer("/attestation/machine_identity").is_none(),
        "fixture must not contain an identity pin"
    );

    let verdict = verify(&reference, kv::registry::DEFAULT_SIGNING_KEY_B64URL);
    let report = verdict.report();
    assert!(
        common::only_v11_capture_age_failures(&report)
            && report.contains("UNPINNED legacy reference"),
        "legacy behavior must pass but disclose that CHIP_ID was not pinned:\n{report}"
    );
}

#[test]
fn identity_pin_is_not_evaluated_before_amd_report_verification() {
    let raw: Value = serde_json::from_str(EVIDENCE).expect("evidence JSON");
    let mut envelope = kv::parse_envelope(EVIDENCE).expect("envelope");
    envelope.snp.chip_id[0] ^= 1;
    let (reference, key) = pinned_reference(initial_identity(&hex::encode(envelope.snp.chip_id)));
    let leaf = tls_leaf();
    let jwks: Value = serde_json::from_str(EAR_JWKS).expect("pinned AS JWKS");
    let ear_policy = kv::ear::EarVerificationPolicy {
        jwks: &jwks,
        expected_issuer: "CoCo-Attestation-Service",
        expected_profile: "tag:github.com,2024:confidential-containers/Trustee",
    };

    let verdict = kv::verify(&kv::VerifyInput {
        ear_policy: Some(&ear_policy),
        raw: &raw,
        envelope: &envelope,
        ark_pem: Some(ARK),
        ask_pem: Some(ASK),
        vcek_pem: Some(VCEK),
        accepted_signing_keys: Default::default(),
        amd_crl: kv::AmdCrlInput::Der(include_bytes!("fixtures/amd/crl_genoa.der")),
        snp_reference: Some(&reference),
        registry: None,
        tdx_collateral: None,
        tdx_dcap: None,
        registry_history: None,
        min_revision: None,
        min_reference_version: None,
        tls_leaf_der: Some(&leaf),
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url: Some(&key),
        now_iso: Some("2026-11-28T12:08:37Z"),
    });
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL amd-chain")
            && report.contains("SKIP snp-machine-identity amd-report-unverified")
            && !report.contains("PASS snp-machine-identity chip_id allowlisted"),
        "an unauthenticated report CHIP_ID must never reach the allowlist decision:\n{report}"
    );
}

#[test]
fn tampered_identity_block_after_signing_fails_closed() {
    // The signed pin names a chip the report does NOT present; an attacker
    // swaps in the live report's CHIP_ID after signing. The edit breaks the
    // Ed25519 reference signature, so the identity decision must be withheld —
    // a tampered identity block must never mint an identity PASS.
    let (mut reference, key) = pinned_reference(initial_identity(&"5a".repeat(64)));
    reference["attestation"]["machine_identity"]["active"][0]["chip_id"] = json!(report_chip_id());

    let verdict = verify(&reference, &key);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL reference-signature")
            && report.contains("SKIP snp-machine-identity reference-unauthenticated")
            && !report.contains("PASS snp-machine-identity chip_id allowlisted"),
        "post-signature identity tampering must fail closed, report the withheld \
         identity decision as a SKIP diagnostic, and never mint an identity PASS:\n{report}"
    );
}

#[test]
fn reference_measurement_failure_emits_the_same_skip_identity_line() {
    // When the signed reference's measurements do not describe this report,
    // the identity decision is withheld exactly like the amd-report-unverified
    // path: a `SKIP snp-machine-identity …` line is emitted (never an identity
    // PASS, never a silent omission).
    let (mut reference, _key) = pinned_reference(initial_identity(&report_chip_id()));
    reference["snp"]["launch_measurement"]["sha384"] = json!(format!("sha384:{}", "ab".repeat(48)));
    let (reference, key) = sign_reference(reference);

    let verdict = verify(&reference, &key);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL reference-measurement")
            && report.contains("SKIP snp-machine-identity reference-measurement-failed")
            && !report.contains("PASS snp-machine-identity"),
        "a reference that does not measure this report must skip the identity \
         decision with a SKIP diagnostic:\n{report}"
    );
}

#[test]
fn unsigned_identity_expectation_fails_closed_without_pinned_key() {
    // A policy=required identity expectation is only meaningful when it comes
    // from a document authenticated against an externally pinned signing key.
    // With no key at all, ANY chip could be attacker-installed — fail closed.
    let (reference, _key) = pinned_reference(initial_identity(&report_chip_id()));

    let verdict = verify_with_optional_key(&reference, None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("snp-machine-identity")
            && report.contains("signing key")
            && !report.contains("PASS snp-machine-identity chip_id allowlisted"),
        "an unauthenticated policy=required identity expectation must fail closed:\n{report}"
    );
}

#[test]
fn custody_only_shape_without_pinned_key_reports_both_or_neither_reason() {
    // machine_custody WITHOUT a non-null machine_identity is not an identity
    // expectation — it is the both-or-neither contract violation, and the FAIL
    // reason must say exactly that (identity-expectation wording would describe
    // a document shape this is not). Still fail-closed without a pinned key.
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    reference["attestation"]["machine_custody"] = machine_custody();
    assert!(reference.pointer("/attestation/machine_identity").is_none());

    let verdict = verify_with_optional_key(&reference, None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.lines().any(|line| line
                == "FAIL snp-machine-custody: machine_custody and machine_identity must \
                    either both be present or both be absent (fail-closed)")
            && !report.contains("identity expectation")
            && !report.contains("PASS snp-machine-identity"),
        "a custody-only reference without a pinned key must fail closed with the \
         both-or-neither reason — never identity-expectation wording — and never \
         mint an identity PASS:\n{report}"
    );
}

#[test]
fn null_identity_shape_without_pinned_key_reports_malformed_reason() {
    // A present-but-null machine_identity block is malformed, not an identity
    // expectation: the FAIL reason must say so, trailing the exact
    // `(fail-closed)` text. Still fail-closed without a pinned key.
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    reference["attestation"]["machine_identity"] = Value::Null;

    let verdict = verify_with_optional_key(&reference, None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.lines().any(|line| line
                == "FAIL snp-machine-identity: malformed: machine_identity must be a \
                    non-null object (fail-closed)")
            && !report.contains("identity expectation")
            && !report.contains("PASS snp-machine-identity"),
        "a null identity block without a pinned key must fail closed with the \
         malformed reason — never identity-expectation wording — and never mint \
         an identity PASS:\n{report}"
    );
}

#[test]
fn legacy_reference_stays_unpinned_without_any_signing_key() {
    // Legacy behavior is preserved ONLY when the identity policy is absent:
    // a reference with no machine_identity block keeps verifying unpinned even
    // when the caller supplies no signing key.
    let reference: Value = serde_json::from_str(REFERENCE).expect("legacy reference");
    assert!(reference.pointer("/attestation/machine_identity").is_none());

    let verdict = verify_with_optional_key(&reference, None);
    let report = verdict.report();
    assert!(
        common::only_v11_capture_age_failures(&report)
            && report.contains("UNPINNED legacy reference"),
        "policy-absent legacy behavior must survive the unauthenticated path:\n{report}"
    );
}

#[test]
fn empty_and_oversized_chip_ids_reject() {
    for malformed in ["", &"ab".repeat(65)] {
        for identity in [
            machine_identity(json!([active(malformed)]), json!([])),
            machine_identity(
                json!([active(&"a5".repeat(64))]),
                json!([revoked(malformed)]),
            ),
        ] {
            let report = assert_identity_rejected(identity);
            assert!(report.contains("64 bytes"), "wrong diagnostic:\n{report}");
        }
    }
}
