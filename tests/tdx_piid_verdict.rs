//! Full-verdict TDX PIID gating over synthetic signed registry metadata.
//!
//! The existing AMD fixture exercises only the independent SNP checks. All TDX
//! claims, PIIDs, quote digests, registry records, signing keys and custody data
//! in this file are synthetic and contain no production identities or secrets.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha384};

const PIID: &str = "00112233445566778899aabbccddeeff";
const RAW_QUOTE: &[u8] = b"SYNTHETIC-TDX-RAW-QUOTE-FOR-PIID-REVIEW";
const OTHER_RAW_QUOTE: &[u8] = b"SYNTHETIC-TDX-OTHER-RAW-QUOTE-FOR-REVIEW";

fn quote_sha256(raw_quote: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(raw_quote)))
}
const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");
const VCEK: &str = include_str!("fixtures/vcek_v11.pem");
const ARK: &str = include_str!("fixtures/ark.pem");
const ASK: &str = include_str!("fixtures/ask.pem");
const TLS_LEAF: &str = include_str!("fixtures/tls_leaf_v11.der.b64");

fn verified_platform() -> kv::VerifiedTdxCollateral {
    kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::PlatformCa,
        Some(PIID),
        &quote_sha256(RAW_QUOTE),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("synthetic post-verification Intel PCK metadata")
}

fn required_identity() -> Value {
    json!({
        "schema": "kubetee.tdx-instance-identities/1",
        "policy": "required",
        "active": [{
            "type": "intel-tdx-platform-instance-id",
            "platform_instance_id": PIID,
        }],
        "revoked": [],
        "capture": {
            "captured_at": "2026-11-29T00:00:00Z",
            "source": "verified-intel-pck-collateral",
            "pck_ca": "platform-ca",
            "quote_sha256": quote_sha256(RAW_QUOTE),
            "verifier": "intel-dcap",
        },
    })
}

fn revoked_identity() -> Value {
    let mut identity = required_identity();
    identity["revoked"] = json!([{
        "type": "intel-tdx-platform-instance-id",
        "platform_instance_id": PIID,
        "revoked_at": "2026-11-29T00:00:00Z",
        "reason": "synthetic latest-revision revocation",
    }]);
    identity
}

fn sign_with_synthetic_key(mut document: Value) -> Value {
    let signing = SigningKey::from_bytes(&[0x24; 32]);
    document.as_object_mut().unwrap().remove("signature");
    let signature = signing.sign(kv::envelope::jcs(&document).as_bytes());
    document["signature"] = json!({
        "alg": "ed25519",
        "key_id": "synthetic-tdx-piid-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    document
}

fn registry_public_key() -> String {
    URL_SAFE_NO_PAD.encode(
        SigningKey::from_bytes(&[0x24; 32])
            .verifying_key()
            .to_bytes(),
    )
}

fn mrtd() -> String {
    "ab".repeat(48)
}

fn signed_registry_revision(
    identity: Option<Value>,
    version: u64,
    previous: Option<&Value>,
) -> Value {
    let mut selected = json!({
        "id": "synthetic-tdx-piid-record",
        "tee": "tdx",
        "status": "active",
        "measurements": {"mrtd": format!("hex:{}", mrtd())},
    });
    if let Some(identity) = identity {
        selected["machine_identity"] = identity;
        selected["machine_custody"] = json!({
            "custodian": "synthetic-test-inventory",
            "inventory_ref": "https://inventory.invalid/synthetic/tdx",
        });
    }
    let mut document = json!({
        "schema": "kubetee.tee-measurements-registry/1",
        "version": version,
        "records": [selected],
    });
    let previous_transition = previous
        .map(|document| {
            document["chain"]["transition_hash"]
                .as_str()
                .expect("previous transition hash")
                .to_string()
        })
        .unwrap_or_else(|| kv::GENESIS_PREVIOUS.to_string());
    let content = kv::content_hash(&document);
    let transition = kv::transition_hash(&content, &previous_transition);
    document["chain"] = json!({
        "content_hash": content,
        "previous_transition_hash": previous_transition,
        "transition_hash": transition,
    });
    sign_with_synthetic_key(document)
}

fn signed_registry(identity: Option<Value>) -> Value {
    signed_registry_revision(identity, 1, None)
}

fn verify_tdx(registry: &Value, collateral: Option<&kv::VerifiedTdxCollateral>) -> kv::Verdict {
    let signing_key = registry_public_key();
    verify_tdx_with_optional_key_and_quote(
        registry,
        collateral,
        Some(&signing_key),
        Some(RAW_QUOTE),
    )
}

fn verify_tdx_with_optional_key(
    registry: &Value,
    collateral: Option<&kv::VerifiedTdxCollateral>,
    signing_key_b64url: Option<&str>,
) -> kv::Verdict {
    verify_tdx_with_optional_key_and_quote(
        registry,
        collateral,
        signing_key_b64url,
        Some(RAW_QUOTE),
    )
}

fn verify_tdx_with_optional_key_and_quote(
    registry: &Value,
    collateral: Option<&kv::VerifiedTdxCollateral>,
    signing_key_b64url: Option<&str>,
    raw_quote: Option<&[u8]>,
) -> kv::Verdict {
    verify_tdx_with_history_and_options(
        Some(registry),
        collateral,
        signing_key_b64url,
        raw_quote,
        None,
    )
}

fn verify_tdx_with_history_and_options(
    registry: Option<&Value>,
    collateral: Option<&kv::VerifiedTdxCollateral>,
    signing_key_b64url: Option<&str>,
    raw_quote: Option<&[u8]>,
    registry_history: Option<&[&Value]>,
) -> kv::Verdict {
    let mut raw: Value = serde_json::from_str(EVIDENCE).expect("SNP fixture JSON");
    raw.as_object_mut().unwrap().remove("appraisal");
    let initdata = "synthetic_tdx_piid = true\n";
    let mr_config_id = hex::encode(Sha384::digest(initdata.as_bytes()));
    raw["evidence"]["backend"] = json!({
        "vm_config": {"initdata_toml": initdata},
        "claims": {"quote": {"body": {
            "mr_td": mrtd(),
            "mr_config_id": mr_config_id,
        }}},
    });
    if let Some(quote) = raw_quote {
        raw["evidence"]["backend"]["quote"] =
            json!(base64::engine::general_purpose::STANDARD.encode(quote));
    }
    let envelope = kv::parse_envelope(&raw.to_string()).expect("synthetic relay envelope");
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("SNP reference JSON");
    reference["attestation"]["machine_identity"] = json!({
        "schema": "kubetee.snp-instance-identities/1",
        "policy": "required",
        "active": [{
            "type": "amd-sev-snp-chip-id",
            "chip_id": hex::encode(envelope.snp.chip_id),
        }],
        "revoked": [],
        "capture": {
            "captured_at": "2026-11-29T00:00:00Z",
            "source": "authenticated-snp-attestation-report",
            "report_sha256": format!("sha256:{}", "22".repeat(32)),
        },
    });
    reference["attestation"]["machine_custody"] = json!({
        "custodian": "synthetic-test-inventory",
        "inventory_ref": "https://inventory.invalid/synthetic/snp",
    });
    let reference = sign_with_synthetic_key(reference);
    let leaf = base64::engine::general_purpose::STANDARD
        .decode(
            TLS_LEAF
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        )
        .expect("TLS leaf base64");
    kv::verify(&kv::VerifyInput {
        ear_policy: None,
        raw: &raw,
        envelope: &envelope,
        ark_pem: Some(ARK),
        ask_pem: Some(ASK),
        vcek_pem: Some(VCEK),
        snp_reference: Some(&reference),
        registry,
        registry_history,
        min_revision: None,
        tls_leaf_der: Some(&leaf),
        tls_domain: "llm.kubetee.ai",
        signing_key_b64url,
        now_iso: Some("2026-11-29T00:00:00Z"),
        tdx_collateral: collateral,
    })
}

#[test]
fn verify_pins_piid_only_after_signature_and_measurement_checks() {
    let registry = signed_registry(Some(required_identity()));
    let verdict = verify_tdx(&registry, Some(&verified_platform()));
    let report = verdict.report();
    assert!(
        verdict.pass
            && report.contains("PASS registry-signature")
            && report.contains("PASS registry-match")
            && report.contains("PASS tdx-machine-identity platform_instance_id allowlisted"),
        "authenticated active PIID must pass end to end:\n{report}"
    );
}

#[test]
fn tdx_backend_without_a_signed_registry_fails_closed() {
    let signing_key = registry_public_key();
    let verdict = verify_tdx_with_history_and_options(
        None,
        Some(&verified_platform()),
        Some(&signing_key),
        Some(RAW_QUOTE),
        None,
    );
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL tdx-registry")
            && report.contains("signed v2 registry is required")
            && !report.contains("PASS tdx-machine-identity"),
        "TDX evidence cannot bypass its mandatory authenticated active identity by omitting the registry:\n{report}"
    );
}

#[test]
fn fresh_current_quote_binds_to_the_stable_piid_not_the_historical_capture_quote() {
    let registry = signed_registry(Some(required_identity()));
    let current = kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::PlatformCa,
        Some(PIID),
        &quote_sha256(OTHER_RAW_QUOTE),
        kv::TdxCollateralVerifier::IntelTrustAuthority,
    )
    .expect("fresh caller-nonced quote verified against the same physical PIID");
    assert_ne!(
        registry["records"][0]["machine_identity"]["capture"]["quote_sha256"],
        json!(current.quote_sha256()),
        "the regression needs distinct historical-capture and current-quote digests"
    );
    let signing_key = registry_public_key();

    let verdict = verify_tdx_with_optional_key_and_quote(
        &registry,
        Some(&current),
        Some(&signing_key),
        Some(OTHER_RAW_QUOTE),
    );
    let report = verdict.report();
    assert!(
        verdict.pass && report.contains("PASS tdx-machine-identity"),
        "a fresh current quote and verifier must bind their exact raw bytes to the stable signed PIID, not replay the discovery quote or verifier:\n{report}"
    );
}

#[test]
fn stale_signed_registry_cannot_accompany_a_newer_history_in_either_order() {
    let current = signed_registry(Some(required_identity()));
    let latest = signed_registry_revision(Some(revoked_identity()), 2, Some(&current));
    let signing_key = registry_public_key();

    for newest_first in [false, true] {
        let history: Vec<&Value> = if newest_first {
            vec![&latest, &current]
        } else {
            vec![&current, &latest]
        };
        let verdict = verify_tdx_with_history_and_options(
            Some(&current),
            Some(&verified_platform()),
            Some(&signing_key),
            Some(RAW_QUOTE),
            Some(&history),
        );
        let report = verdict.report();
        assert!(
            !verdict.pass
                && report.contains("registry-latest-binding")
                && !report.contains("PASS tdx-machine-identity"),
            "signed pre-revocation current must not replace the verified newest_first={newest_first} latest document:\n{report}"
        );
    }
}

#[test]
fn same_version_substitution_is_rejected_by_content_and_transition_digests() {
    let current = signed_registry(Some(required_identity()));
    let latest = signed_registry_revision(Some(required_identity()), 2, Some(&current));
    let mut substituted = latest.clone();
    substituted["records"][0]["id"] = json!("same-version-substituted-record");
    substituted.as_object_mut().unwrap().remove("signature");
    let content = kv::content_hash(&substituted);
    let previous_transition = current["chain"]["transition_hash"].as_str().unwrap();
    let transition = kv::transition_hash(&content, previous_transition);
    substituted["chain"]["content_hash"] = json!(content);
    substituted["chain"]["transition_hash"] = json!(transition);
    let substituted = sign_with_synthetic_key(substituted);
    let history = [&current, &latest];
    let signing_key = registry_public_key();

    let verdict = verify_tdx_with_history_and_options(
        Some(&substituted),
        Some(&verified_platform()),
        Some(&signing_key),
        Some(RAW_QUOTE),
        Some(&history),
    );
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("registry-latest-binding")
            && !report.contains("PASS tdx-machine-identity"),
        "version equality alone must not authenticate a same-version substitution:\n{report}"
    );
}

#[test]
fn genuine_signed_latest_registry_still_passes_in_either_history_order() {
    let current = signed_registry(Some(required_identity()));
    let latest = signed_registry_revision(Some(required_identity()), 2, Some(&current));
    let signing_key = registry_public_key();

    for newest_first in [false, true] {
        let history: Vec<&Value> = if newest_first {
            vec![&latest, &current]
        } else {
            vec![&current, &latest]
        };
        let verdict = verify_tdx_with_history_and_options(
            Some(&latest),
            Some(&verified_platform()),
            Some(&signing_key),
            Some(RAW_QUOTE),
            Some(&history),
        );
        let report = verdict.report();
        assert!(
            verdict.pass
                && report.contains("PASS registry-anti-rollback chain-links revision 2")
                && report.contains("PASS registry-signature")
                && report.contains("PASS tdx-machine-identity"),
            "the authenticated latest document must remain valid newest_first={newest_first}:\n{report}"
        );
    }
}

#[test]
fn valid_collateral_from_a_different_raw_quote_is_rejected() {
    let registry = signed_registry(Some(required_identity()));
    let signing_key = registry_public_key();
    let verdict = verify_tdx_with_optional_key_and_quote(
        &registry,
        Some(&verified_platform()),
        Some(&signing_key),
        Some(OTHER_RAW_QUOTE),
    );
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("raw TDX quote")
            && !report.contains("PASS tdx-machine-identity"),
        "collateral must be bound to the exact presented raw quote bytes:\n{report}"
    );
}

#[test]
fn identity_bearing_evidence_without_raw_quote_is_rejected() {
    let registry = signed_registry(Some(required_identity()));
    let signing_key = registry_public_key();
    let verdict = verify_tdx_with_optional_key_and_quote(
        &registry,
        Some(&verified_platform()),
        Some(&signing_key),
        None,
    );
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("raw TDX quote")
            && !report.contains("PASS tdx-machine-identity"),
        "parsed quote claims cannot substitute for raw quote bytes:\n{report}"
    );
}

#[test]
fn tampered_or_unsigned_identity_record_cannot_produce_an_identity_pass() {
    let mut tampered = signed_registry(Some(required_identity()));
    tampered["records"][0]["machine_identity"]["capture"]["captured_at"] =
        json!("2026-11-29T00:00:01Z");
    let verdict = verify_tdx(&tampered, Some(&verified_platform()));
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL registry-signature")
            && report.contains("SKIP tdx-machine-identity registry-unauthenticated")
            && !report.contains("PASS tdx-machine-identity"),
        "post-signature mutation must withhold the PIID decision:\n{report}"
    );

    let unsigned = signed_registry(Some(required_identity()));
    let verdict = verify_tdx_with_optional_key(&unsigned, Some(&verified_platform()), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("unauthenticated")
            && !report.contains("PASS tdx-machine-identity"),
        "no signing key means no authenticated identity expectation:\n{report}"
    );
}

#[test]
fn required_policy_without_verified_collateral_fails_closed() {
    let registry = signed_registry(Some(required_identity()));
    let verdict = verify_tdx(&registry, None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("PASS registry-match")
            && report
                .lines()
                .any(|line| { line.starts_with("FAIL ") && line.contains("tdx-machine-identity") })
            && report.contains("verified Intel PCK collateral is required")
            && !report.contains("PASS tdx-machine-identity"),
        "required PIID policy cannot be waived by absent collateral:\n{report}"
    );
}

#[test]
fn authenticated_optional_processor_ca_absence_fails_the_production_verdict() {
    let mut identity = required_identity();
    identity["policy"] = json!("optional");
    identity["active"] = json!([]);
    identity["capture"]["pck_ca"] = json!("processor-ca");
    let registry = signed_registry(Some(identity));
    let collateral = kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::ProcessorCa,
        None,
        &quote_sha256(RAW_QUOTE),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("verified Processor CA has no PIID");

    let verdict = verify_tdx(&registry, Some(&collateral));
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("policy must be required")
            && !report.contains("UNAVAILABLE tdx-machine-identity")
            && !report.contains("PASS tdx-machine-identity"),
        "Processor CA PIID absence is diagnostic, never a successful production policy fallback:\n{report}"
    );
}

#[test]
fn measurement_mismatch_withholds_identity_decision_even_after_signature_verifies() {
    let mut registry = signed_registry(Some(required_identity()));
    registry["records"][0]["measurements"]["mrtd"] = json!(format!("hex:{}", "cd".repeat(48)));
    let content = kv::content_hash(&registry);
    let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
    registry["chain"]["content_hash"] = json!(content);
    registry["chain"]["transition_hash"] = json!(transition);
    let registry = sign_with_synthetic_key(registry);

    let verdict = verify_tdx(&registry, Some(&verified_platform()));
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("PASS registry-signature")
            && report.contains("registry-no-match")
            && report.contains("SKIP tdx-machine-identity registry-match-failed")
            && !report.contains("PASS tdx-machine-identity"),
        "a PIID in a nonmeasuring record must never be used:\n{report}"
    );
}

#[test]
fn authenticated_active_record_without_identity_or_custody_fails_closed() {
    let registry = signed_registry(None);
    let verdict = verify_tdx(&registry, None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("tdx-machine-identity")
            && report.contains("machine_identity and machine_custody are required")
            && !report.contains("UNPINNED tdx-machine-identity")
            && !report.contains("PASS tdx-machine-identity"),
        "v2 active records cannot fall back to identity-neutral legacy acceptance:\n{report}"
    );
}

#[test]
fn a_nonmatching_active_record_cannot_hide_missing_identity_behind_a_valid_match() {
    for legacy_first in [false, true] {
        let selected = signed_registry(Some(required_identity()))["records"][0].clone();
        let mut nonmatching = signed_registry(None)["records"][0].clone();
        nonmatching["id"] = json!("nonmatching-active-legacy");
        nonmatching["measurements"]["mrtd"] = json!(format!("hex:{}", "cd".repeat(48)));
        let records = if legacy_first {
            vec![nonmatching, selected]
        } else {
            vec![selected, nonmatching]
        };
        let mut registry = signed_registry(None);
        registry["records"] = json!(records);
        registry.as_object_mut().unwrap().remove("signature");
        let content = kv::content_hash(&registry);
        let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
        registry["chain"]["content_hash"] = json!(content);
        registry["chain"]["transition_hash"] = json!(transition);
        let registry = sign_with_synthetic_key(registry);

        let verdict = verify_tdx(&registry, Some(&verified_platform()));
        let report = verdict.report();
        assert!(
            !verdict.pass
                && report.contains("nonmatching-active-legacy")
                && report.contains("machine_identity and machine_custody are required")
                && !report.contains("PASS tdx-machine-identity"),
            "all active records must be authenticated and valid, not just the measurement match legacy_first={legacy_first}:\n{report}"
        );
    }
}

#[test]
fn a_nonmatching_active_record_cannot_hide_an_optional_policy() {
    let selected = signed_registry(Some(required_identity()))["records"][0].clone();
    let mut nonmatching = selected.clone();
    nonmatching["id"] = json!("nonmatching-active-optional");
    nonmatching["measurements"]["mrtd"] = json!(format!("hex:{}", "cd".repeat(48)));
    nonmatching["machine_identity"]["policy"] = json!("optional");
    nonmatching["machine_identity"]["active"] = json!([]);
    nonmatching["machine_identity"]["capture"]["pck_ca"] = json!("processor-ca");
    let mut registry = signed_registry(None);
    registry["records"] = json!([nonmatching, selected]);
    registry.as_object_mut().unwrap().remove("signature");
    let content = kv::content_hash(&registry);
    let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
    registry["chain"]["content_hash"] = json!(content);
    registry["chain"]["transition_hash"] = json!(transition);
    let registry = sign_with_synthetic_key(registry);

    let verdict = verify_tdx(&registry, Some(&verified_platform()));
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("nonmatching-active-optional")
            && report.contains("policy must be required")
            && !report.contains("PASS tdx-machine-identity"),
        "every active signed identity mandate must be production-required, even on a nonmatching record:\n{report}"
    );
}

#[test]
fn retired_audit_records_may_lack_identity_and_are_never_selected() {
    for retired_first in [false, true] {
        let selected = signed_registry(Some(required_identity()))["records"][0].clone();
        let mut retired = signed_registry(None)["records"][0].clone();
        retired["id"] = json!("retired-audit-without-identity");
        retired["status"] = json!("retired");
        let records = if retired_first {
            vec![retired, selected]
        } else {
            vec![selected, retired]
        };
        let mut registry = signed_registry(None);
        registry["records"] = json!(records);
        registry.as_object_mut().unwrap().remove("signature");
        let content = kv::content_hash(&registry);
        let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
        registry["chain"]["content_hash"] = json!(content);
        registry["chain"]["transition_hash"] = json!(transition);
        let registry = sign_with_synthetic_key(registry);

        let verdict = verify_tdx(&registry, Some(&verified_platform()));
        let report = verdict.report();
        assert!(
            verdict.pass
                && report.contains("PASS registry-match record synthetic-tdx-piid-record")
                && report.contains("PASS tdx-machine-identity")
                && !report.contains("PASS registry-match record retired-audit-without-identity"),
            "only active records require current identity proof; retired audit entries stay unselectable retired_first={retired_first}:\n{report}"
        );
    }
}

#[test]
fn malformed_identity_measurements_cannot_downgrade_to_legacy_unpinned_in_either_order() {
    for mutation in ["missing", "null", "array", "numeric-mrtd"] {
        for identity_first in [false, true] {
            let mut identity_record =
                signed_registry(Some(required_identity()))["records"][0].clone();
            match mutation {
                "missing" => {
                    identity_record
                        .as_object_mut()
                        .unwrap()
                        .remove("measurements");
                }
                "null" => identity_record["measurements"] = Value::Null,
                "array" => identity_record["measurements"] = json!([]),
                "numeric-mrtd" => identity_record["measurements"]["mrtd"] = json!(42),
                _ => unreachable!(),
            }
            let legacy = signed_registry(None)["records"][0].clone();
            let records = if identity_first {
                vec![identity_record, legacy]
            } else {
                vec![legacy, identity_record]
            };
            let mut registry = signed_registry(None);
            registry["records"] = json!(records);
            registry.as_object_mut().unwrap().remove("signature");
            let content = kv::content_hash(&registry);
            let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
            registry["chain"]["content_hash"] = json!(content);
            registry["chain"]["transition_hash"] = json!(transition);
            let registry = sign_with_synthetic_key(registry);

            let verdict = verify_tdx(&registry, None);
            let report = verdict.report();
            assert!(
                !verdict.pass
                    && report.contains("registry-records")
                    && !report.contains("UNPINNED tdx-machine-identity"),
                "malformed identity measurements mutation={mutation}, identity_first={identity_first} must reject rather than downgrade:\n{report}"
            );
        }
    }
}

#[test]
fn malformed_identity_ids_cannot_downgrade_to_legacy_unpinned_in_either_order() {
    for bad_id in [None, Some(json!(42))] {
        for identity_first in [false, true] {
            let mut identity_record =
                signed_registry(Some(required_identity()))["records"][0].clone();
            match bad_id {
                None => {
                    identity_record.as_object_mut().unwrap().remove("id");
                }
                Some(ref id) => identity_record["id"] = id.clone(),
            }
            let legacy = signed_registry(None)["records"][0].clone();
            let records = if identity_first {
                vec![identity_record, legacy]
            } else {
                vec![legacy, identity_record]
            };
            let mut registry = signed_registry(None);
            registry["records"] = json!(records);
            registry.as_object_mut().unwrap().remove("signature");
            let content = kv::content_hash(&registry);
            let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
            registry["chain"]["content_hash"] = json!(content);
            registry["chain"]["transition_hash"] = json!(transition);
            let registry = sign_with_synthetic_key(registry);

            let verdict = verify_tdx(&registry, None);
            let report = verdict.report();
            assert!(
                !verdict.pass
                    && !report.contains("UNPINNED tdx-machine-identity")
                    && report.contains("registry-match"),
                "malformed identity id={bad_id:?}, identity_first={identity_first} must fail closed:\n{report}"
            );
        }
    }
}

#[test]
fn revoked_identity_with_empty_after_prefix_mrtd_cannot_downgrade_to_unpinned_in_either_order() {
    for identity_first in [false, true] {
        let mut revoked = signed_registry(Some(revoked_identity()))["records"][0].clone();
        revoked["id"] = json!("revoked-empty-after-prefix");
        revoked["status"] = json!("revoked");
        revoked["measurements"]["mrtd"] = json!("hex:");

        let mut legacy = signed_registry(None)["records"][0].clone();
        legacy["id"] = json!("matching-legacy");
        let records = if identity_first {
            vec![revoked, legacy]
        } else {
            vec![legacy, revoked]
        };
        let mut registry = signed_registry(None);
        registry["records"] = json!(records);
        registry.as_object_mut().unwrap().remove("signature");
        let content = kv::content_hash(&registry);
        let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
        registry["chain"]["content_hash"] = json!(content);
        registry["chain"]["transition_hash"] = json!(transition);
        let registry = sign_with_synthetic_key(registry);

        let verdict = verify_tdx(&registry, None);
        let report = verdict.report();
        assert!(
            !verdict.pass
                && report.contains("registry-records")
                && report.contains("measurements.mrtd")
                && !report.contains("UNPINNED tdx-machine-identity"),
            "revoked malformed identity record identity_first={identity_first} must reject before lifecycle filtering:\n{report}"
        );
    }
}
