//! Synthetic Intel TDX Platform Instance ID (PIID) identity vectors.
//!
//! No production PCK certificates, quote bytes, platform identities, or secrets
//! are used. `VerifiedTdxCollateral` is the caller's post-verification boundary;
//! these fixtures assert only how its already-authenticated metadata is consumed.

use base64::Engine as _;
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const PIID: &str = "00112233445566778899aabbccddeeff";
const OTHER_PIID: &str = "ffeeddccbbaa99887766554433221100";
const RAW_QUOTE: &[u8] = b"SYNTHETIC-TDX-UNIT-RAW-QUOTE";

fn quote_sha256() -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(RAW_QUOTE)))
}

fn evidence() -> Value {
    json!({"quote": base64::engine::general_purpose::STANDARD.encode(RAW_QUOTE)})
}

fn match_identity(
    record: &kv::Record,
    collateral: Option<&kv::VerifiedTdxCollateral>,
) -> Result<kv::TdxIdentityMatch, kv::RegistryError> {
    kv::match_tdx_machine_identity(record, &evidence(), collateral)
}

fn verified_platform() -> kv::VerifiedTdxCollateral {
    kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::PlatformCa,
        Some(PIID),
        &quote_sha256(),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("synthetic verified Intel PCK metadata")
}

fn identity(policy: &str, pck_ca: &str, active: Value, revoked: Value) -> Value {
    json!({
        "schema": "kubetee.tdx-instance-identities/1",
        "policy": policy,
        "active": active,
        "revoked": revoked,
        "capture": {
            "captured_at": "2026-11-29T00:00:00Z",
            "source": "verified-intel-pck-collateral",
            "pck_ca": pck_ca,
            "quote_sha256": quote_sha256(),
            "verifier": "intel-dcap",
        },
    })
}

fn active(piid: &str) -> Value {
    json!({"type": "intel-tdx-platform-instance-id", "platform_instance_id": piid})
}

fn revoked(piid: &str) -> Value {
    json!({
        "type": "intel-tdx-platform-instance-id",
        "platform_instance_id": piid,
        "revoked_at": "2026-11-29T00:00:00Z",
        "reason": "synthetic decommission",
    })
}

fn machine_custody() -> Value {
    json!({
        "custodian": "synthetic-test-inventory",
        "inventory_ref": "https://inventory.invalid/synthetic/tdx",
    })
}

fn record(identity: Value) -> kv::Record {
    kv::Record {
        id: "synthetic-tdx-piid-record".to_string(),
        tee: "tdx".to_string(),
        status: "active".to_string(),
        valid_until: None,
        measurements: [("mrtd".to_string(), "ab".repeat(48))].into(),
        machine_identity: Some(identity),
        machine_custody: Some(machine_custody()),
        attestation: None,
    }
}

#[test]
fn registry_matcher_returns_the_selected_records_identity_without_breaking_id_api() {
    let selected = record(identity(
        "required",
        "platform-ca",
        json!([active(PIID)]),
        json!([]),
    ));
    let document = json!({
        "records": [
            {
                "id": "nonmatching",
                "tee": "tdx",
                "status": "active",
                "measurements": {"mrtd": "cd".repeat(48)},
                "machine_identity": selected.machine_identity.clone().unwrap(),
                "machine_custody": selected.machine_custody.clone().unwrap(),
            },
            {
                "id": "selected",
                "tee": "tdx",
                "status": "active",
                "measurements": {"mrtd": "ab".repeat(48)},
                "machine_identity": selected.machine_identity.unwrap(),
                "machine_custody": selected.machine_custody.unwrap(),
            },
        ],
    });
    let records = kv::registry_records(&document).expect("well-formed registry records");
    let observed = [("mrtd".to_string(), "ab".repeat(48))].into();

    let selected =
        kv::match_any_active_record_with_identity(&observed, &records, "2026-11-29T00:00:00Z")
            .expect("selected active record");
    assert_eq!(selected.id, "selected");
    assert!(selected.machine_identity.is_some());
    assert!(selected.machine_custody.is_some());
    assert_eq!(
        kv::match_any_active_record(&observed, &records, "2026-11-29T00:00:00Z")
            .expect("legacy-compatible id-only API"),
        "selected"
    );
}

#[test]
fn required_policy_pins_an_active_platform_ca_piid() {
    let record = record(identity(
        "required",
        "platform-ca",
        json!([active(PIID)]),
        json!([]),
    ));
    let collateral = verified_platform();

    let matched = match_identity(&record, Some(&collateral))
        .expect("active PIID from verified Platform CA collateral matches");

    assert_eq!(
        matched,
        kv::TdxIdentityMatch::Pinned {
            platform_instance_id: PIID.to_string(),
        }
    );
}

#[test]
fn current_pck_ca_piid_and_signed_allowlist_must_all_match() {
    let signed = record(identity(
        "required",
        "platform-ca",
        json!([active(PIID)]),
        json!([]),
    ));
    let current_processor = kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::ProcessorCa,
        None,
        &quote_sha256(),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("synthetic current Processor CA result");
    let ca_error = match_identity(&signed, Some(&current_processor))
        .expect_err("a different current PCK CA must reject");
    assert!(
        ca_error
            .to_string()
            .contains("does not match verified collateral")
    );

    let wrong_current_piid = kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::PlatformCa,
        Some(OTHER_PIID),
        &quote_sha256(),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("syntactically valid but nonallowlisted current PIID");
    let piid_error = match_identity(&signed, Some(&wrong_current_piid))
        .expect_err("the actual current PIID must be allowlisted");
    assert!(
        piid_error
            .to_string()
            .contains("no match in active allowlist")
    );

    let wrong_signed_list = record(identity(
        "required",
        "platform-ca",
        json!([active(OTHER_PIID)]),
        json!([]),
    ));
    let list_error = match_identity(&wrong_signed_list, Some(&verified_platform()))
        .expect_err("the actual current PIID must appear in this signed list");
    assert!(
        list_error
            .to_string()
            .contains("no match in active allowlist")
    );
}

#[test]
fn optional_policy_is_rejected_for_a_production_active_record() {
    let record = record(identity("optional", "processor-ca", json!([]), json!([])));
    let collateral = kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::ProcessorCa,
        None,
        &quote_sha256(),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("Processor CA legitimately has no PIID");

    let error = match_identity(&record, Some(&collateral))
        .expect_err("Optional and Processor CA absence are only a negative test class");
    assert!(
        error.to_string().contains("policy must be required"),
        "{error}"
    );
}

#[test]
fn revoked_piid_rejects_even_when_it_is_also_active() {
    let record = record(identity(
        "required",
        "platform-ca",
        json!([active(PIID)]),
        json!([revoked(PIID)]),
    ));
    let error = match_identity(&record, Some(&verified_platform()))
        .expect_err("revocation takes precedence over an active entry");
    assert!(error.to_string().contains("revoked"));
}

#[test]
fn every_allowlist_and_revocation_entry_is_fully_validated() {
    let collateral = verified_platform();
    let mut cases: Vec<(&str, Value)> = Vec::new();
    for malformed in [
        "",
        &PIID[..31],
        &format!("{PIID}00"),
        &PIID.to_uppercase(),
        "g0112233445566778899aabbccddeeff",
    ] {
        cases.push((
            "active platform_instance_id",
            identity(
                "required",
                "platform-ca",
                json!([active(malformed), active(PIID)]),
                json!([]),
            ),
        ));
        cases.push((
            "revoked platform_instance_id",
            identity(
                "required",
                "platform-ca",
                json!([active(PIID)]),
                json!([revoked(malformed)]),
            ),
        ));
    }
    let mut wrong_active_type = active(OTHER_PIID);
    wrong_active_type["type"] = json!("kubernetes-node-name");
    cases.push((
        "active type",
        identity(
            "required",
            "platform-ca",
            json!([wrong_active_type, active(PIID)]),
            json!([]),
        ),
    ));
    let mut wrong_revoked_type = revoked(OTHER_PIID);
    wrong_revoked_type["type"] = json!("kubernetes-node-name");
    cases.push((
        "revoked type",
        identity(
            "required",
            "platform-ca",
            json!([active(PIID)]),
            json!([wrong_revoked_type]),
        ),
    ));
    for field in ["revoked_at", "reason"] {
        let mut empty_metadata = revoked(OTHER_PIID);
        empty_metadata[field] = json!("");
        cases.push((
            field,
            identity(
                "required",
                "platform-ca",
                json!([active(PIID)]),
                json!([empty_metadata]),
            ),
        ));
    }

    let mut accepted = Vec::new();
    for (label, identity) in cases {
        if match_identity(&record(identity), Some(&collateral)).is_ok() {
            accepted.push(label);
        }
    }
    assert!(
        accepted.is_empty(),
        "every entry must be validated, not only the matching one: {accepted:?}"
    );
}

#[test]
fn machine_custody_is_separate_and_nonempty() {
    for field in ["custodian", "inventory_ref"] {
        let mut record = record(identity(
            "required",
            "platform-ca",
            json!([active(PIID)]),
            json!([]),
        ));
        record.machine_custody.as_mut().unwrap()[field] = json!("");
        let error = match_identity(&record, Some(&verified_platform()))
            .expect_err("custody is provenance, not a substitute for validation");
        assert!(error.to_string().contains("machine-custody"));
        assert!(error.to_string().contains(field));
    }
}

#[test]
fn signed_identity_schema_capture_and_pck_ca_must_be_valid() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut wrong_schema = identity("required", "platform-ca", json!([active(PIID)]), json!([]));
    wrong_schema["schema"] = json!("kubetee.tdx-instance-identities/0");
    cases.push(("schema", wrong_schema));
    for (field, value) in [
        ("captured_at", json!("")),
        ("source", json!("host-label")),
        ("pck_ca", json!("processor-ca")),
        ("quote_sha256", json!("sha256:not-a-digest")),
    ] {
        let mut malformed = identity("required", "platform-ca", json!([active(PIID)]), json!([]));
        malformed["capture"][field] = value;
        cases.push((field, malformed));
    }

    let collateral = verified_platform();
    let mut accepted = Vec::new();
    for (label, identity) in cases {
        if match_identity(&record(identity), Some(&collateral)).is_ok() {
            accepted.push(label);
        }
    }
    assert!(
        accepted.is_empty(),
        "invalid capture provenance or mismatched current PCK CA must not match: {accepted:?}"
    );
}

#[test]
fn piid_present_rejects_a_missing_empty_or_null_active_allowlist() {
    let mut missing = identity("required", "platform-ca", json!([active(PIID)]), json!([]));
    missing.as_object_mut().unwrap().remove("active");
    let empty = identity("required", "platform-ca", json!([]), json!([]));
    let null = identity("required", "platform-ca", Value::Null, json!([]));
    for malformed in [missing, empty, null] {
        assert!(
            match_identity(&record(malformed), Some(&verified_platform())).is_err(),
            "PIID presence requires an active allowlist match"
        );
    }
}

#[test]
fn processor_absence_and_required_identity_without_collateral_fail_closed() {
    let required = record(identity("required", "processor-ca", json!([]), json!([])));
    let processor = kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::ProcessorCa,
        None,
        &quote_sha256(),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("synthetic verified Processor CA metadata");
    assert!(match_identity(&required, Some(&processor)).is_err());

    let required = record(identity(
        "required",
        "platform-ca",
        json!([active(PIID)]),
        json!([]),
    ));
    let error = match_identity(&required, None)
        .expect_err("production v2 cannot waive current verified collateral");
    assert!(error.to_string().contains("verified Intel PCK collateral"));
}

#[test]
fn malformed_or_extended_identity_shapes_never_downgrade_to_legacy_unpinned() {
    let mut custody_only = record(identity(
        "required",
        "platform-ca",
        json!([active(PIID)]),
        json!([]),
    ));
    custody_only.machine_identity = None;

    let mut null_identity = record(identity(
        "required",
        "platform-ca",
        json!([active(PIID)]),
        json!([]),
    ));
    null_identity.machine_identity = Some(Value::Null);
    let null_attestation = kv::Record {
        attestation: Some(Value::Null),
        ..record(identity(
            "required",
            "platform-ca",
            json!([active(PIID)]),
            json!([]),
        ))
    };
    for malformed in [custody_only, null_identity, null_attestation] {
        assert!(match_identity(&malformed, Some(&verified_platform())).is_err());
    }

    let mut wrong_policy = identity("required", "platform-ca", json!([active(PIID)]), json!([]));
    wrong_policy["policy"] = json!("disabled");
    let mut unknown_top = identity("required", "platform-ca", json!([active(PIID)]), json!([]));
    unknown_top["verified"] = json!(true);
    let mut unknown_capture = identity("required", "platform-ca", json!([active(PIID)]), json!([]));
    unknown_capture["capture"]["verified"] = json!(true);
    let mut unknown_entry = active(PIID);
    unknown_entry["verified"] = json!(true);
    let unknown_active = identity("required", "platform-ca", json!([unknown_entry]), json!([]));
    for malformed in [wrong_policy, unknown_top, unknown_capture, unknown_active] {
        assert!(match_identity(&record(malformed), Some(&verified_platform())).is_err());
    }

    let mut unknown_custody = record(identity(
        "required",
        "platform-ca",
        json!([active(PIID)]),
        json!([]),
    ));
    unknown_custody.machine_custody.as_mut().unwrap()["verified"] = json!(true);
    assert!(match_identity(&unknown_custody, Some(&verified_platform())).is_err());
}

#[test]
fn processor_ca_capture_is_rejected_even_with_nonempty_active() {
    let record = record(identity(
        "required",
        "processor-ca",
        json!([active(PIID)]),
        json!([]),
    ));
    let processor = kv::VerifiedTdxCollateral::from_verified_intel_pck(
        kv::TdxPckCa::ProcessorCa,
        None,
        &quote_sha256(),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("synthetic Processor CA metadata");
    let error = match_identity(&record, Some(&processor))
        .expect_err("Processor CA cannot satisfy the mandatory Platform CA PIID policy");
    assert!(error.to_string().contains("platform-ca"), "{error}");
}

#[test]
fn optional_platform_ca_policy_is_rejected_before_piid_absence() {
    let record = record(identity("optional", "platform-ca", json!([]), json!([])));
    let error = match_identity(&record, Some(&verified_platform()))
        .expect_err("production active policy is required, never optional");
    assert!(
        error.to_string().contains("policy must be required"),
        "{error}"
    );
}

#[test]
fn capture_and_revocation_timestamps_must_be_rfc3339() {
    for field in ["captured_at", "revoked_at"] {
        for bad_timestamp in [
            "2026-11-29 00:00:00Z",
            "2026-11-29T00:00:00",
            "2026-11-29",
            "2026-11-29T25:00:00Z",
        ] {
            let mut identity = identity(
                "required",
                "platform-ca",
                json!([active(PIID)]),
                json!([revoked(OTHER_PIID)]),
            );
            if field == "captured_at" {
                identity["capture"][field] = json!(bad_timestamp);
            } else {
                identity["revoked"][0][field] = json!(bad_timestamp);
            }
            let result = match_identity(&record(identity), Some(&verified_platform()));
            assert!(
                result.is_err(),
                "{field} accepted non-RFC3339 {bad_timestamp:?}: {result:?}"
            );
            let error = result.expect_err("non-RFC3339 identity metadata must be malformed");
            assert!(error.to_string().contains("RFC3339"), "{error}");
        }
    }
}

#[test]
fn inventory_ref_uses_the_shared_strict_absolute_uri_vectors() {
    let vectors: Value = serde_json::from_str(include_str!("fixtures/strict_uri_vectors.json"))
        .expect("shared strict URI vectors");
    let with_uri = |uri: &str| {
        let mut record = record(identity(
            "required",
            "platform-ca",
            json!([active(PIID)]),
            json!([]),
        ));
        record.machine_custody.as_mut().unwrap()["inventory_ref"] = json!(uri);
        record
    };
    for bad_uri in vectors["invalid"].as_array().unwrap() {
        let bad_uri = bad_uri.as_str().unwrap();
        let result = match_identity(&with_uri(bad_uri), Some(&verified_platform()));
        let error = match result {
            Ok(matched) => panic!("accepted invalid shared URI {bad_uri:?}: {matched:?}"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("inventory_ref"),
            "accepted normalized URI {bad_uri:?}: {error}"
        );
    }
    for good_uri in vectors["valid"].as_array().unwrap() {
        let good_uri = good_uri.as_str().unwrap();
        assert_eq!(
            match_identity(&with_uri(good_uri), Some(&verified_platform()))
                .expect("valid strict absolute URI"),
            kv::TdxIdentityMatch::Pinned {
                platform_instance_id: PIID.to_string()
            },
            "valid URI rejected: {good_uri:?}"
        );
    }
}

#[test]
fn parsed_claims_and_malformed_base64_are_not_raw_quote_evidence() {
    for bad_evidence in [
        json!({}),
        json!({"quote": Value::Null}),
        json!({"quote": {"body": {"mr_td": "ab"}}}),
        json!({"quote": "not base64!"}),
    ] {
        let record = record(identity(
            "required",
            "platform-ca",
            json!([active(PIID)]),
            json!([]),
        ));
        let error =
            kv::match_tdx_machine_identity(&record, &bad_evidence, Some(&verified_platform()))
                .expect_err("only exact base64 raw quote bytes may bind collateral");
        assert!(error.to_string().contains("raw TDX quote"), "{error}");
    }
}

#[test]
fn collateral_metadata_rejects_ca_piid_and_quote_shape_violations() {
    for (pck_ca, piid) in [
        (kv::TdxPckCa::ProcessorCa, Some(PIID)),
        (kv::TdxPckCa::PlatformCa, None),
    ] {
        let error = kv::VerifiedTdxCollateral::from_verified_intel_pck(
            pck_ca,
            piid,
            &quote_sha256(),
            kv::TdxCollateralVerifier::IntelDcap,
        )
        .expect_err("Platform and Processor CA PIID rules are mandatory");
        assert!(error.to_string().contains("platform_instance_id"));
    }

    for malformed in [
        "",
        &PIID[..31],
        &format!("{PIID}00"),
        &PIID.to_uppercase(),
        "g0112233445566778899aabbccddeeff",
    ] {
        let error = kv::VerifiedTdxCollateral::from_verified_intel_pck(
            kv::TdxPckCa::PlatformCa,
            Some(malformed),
            &quote_sha256(),
            kv::TdxCollateralVerifier::IntelDcap,
        )
        .expect_err("PIID must be exactly 32 lowercase hexadecimal characters");
        assert!(error.to_string().contains("platform_instance_id"));
    }

    for malformed in [
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        "sha256:not-a-digest",
        "sha256:00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff",
    ] {
        let error = kv::VerifiedTdxCollateral::from_verified_intel_pck(
            kv::TdxPckCa::PlatformCa,
            Some(PIID),
            malformed,
            kv::TdxCollateralVerifier::IntelDcap,
        )
        .expect_err("quote digest shape is strict");
        assert!(error.to_string().contains("quote_sha256"));
    }
}
