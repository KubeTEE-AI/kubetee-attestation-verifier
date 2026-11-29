//! Synthetic order-independent measurement/identity selection regressions.

use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};

const NOW: &str = "2026-11-29T00:00:00Z";
const MEASUREMENT: &str = "ab";
const PIID: &str = "00112233445566778899aabbccddeeff";

fn identity(revoked: bool) -> Value {
    json!({
        "schema": "kubetee.tdx-instance-identities/1",
        "policy": "required",
        "active": [{"type": "intel-tdx-platform-instance-id", "platform_instance_id": if revoked { "ffeeddccbbaa99887766554433221100" } else { PIID }}],
        "revoked": if revoked { json!([{
            "type": "intel-tdx-platform-instance-id",
            "platform_instance_id": PIID,
            "revoked_at": "2026-11-29T00:00:00Z",
            "reason": "synthetic review revocation"
        }]) } else { json!([]) },
        "capture": {
            "captured_at": "2026-11-29T00:00:00Z",
            "source": "verified-intel-pck-collateral",
            "pck_ca": "platform-ca",
            "quote_sha256": format!("sha256:{}", "22".repeat(32)),
            "verifier": "intel-dcap"
        }
    })
}

fn record(id: &str, mrtd_byte: &str, identity: Option<Value>) -> Value {
    let mut record = json!({
        "id": id,
        "tee": "tdx",
        "status": "active",
        "measurements": {"mrtd": format!("hex:{}", mrtd_byte.repeat(48))}
    });
    if let Some(identity) = identity {
        record["machine_identity"] = identity;
        record["machine_custody"] = json!({
            "custodian": "synthetic-review-inventory",
            "inventory_ref": "https://inventory.invalid/synthetic/review"
        });
    }
    record
}

fn select_at(records: Vec<Value>, now: &str) -> Result<String, String> {
    let registry = kv::registry_records(&json!({"records": records})).expect("well-formed records");
    let observed = [("mrtd".to_string(), MEASUREMENT.repeat(48))].into();
    kv::match_any_active_record_with_identity(&observed, &registry, now)
        .map(|record| record.id.clone())
        .map_err(|error| error.to_string())
}

fn select(records: Vec<Value>) -> Result<String, String> {
    select_at(records, NOW)
}

fn expiring_record(id: &str, valid_until: &str) -> Value {
    let mut record = record(id, MEASUREMENT, Some(identity(false)));
    record["valid_until"] = json!(valid_until);
    record
}

#[test]
fn exact_instant_equality_is_expired_even_with_distinct_offsets() {
    let error = select(vec![expiring_record(
        "equal-instant",
        "2026-11-29T02:00:00+02:00",
    )])
    .expect_err("valid_until must be strictly greater than now, not lexicographically greater");
    assert!(error.contains("registry-no-active-record"), "{error}");
}

#[test]
fn positive_offset_expired_record_is_rejected() {
    let error = select(vec![expiring_record(
        "positive-offset-expired",
        "2026-11-29T00:30:00+02:00",
    )])
    .expect_err("00:30+02:00 is 22:30Z on the previous day and is already expired");
    assert!(error.contains("registry-no-active-record"), "{error}");
}

#[test]
fn negative_offset_expired_record_is_rejected() {
    let error = select_at(
        vec![expiring_record(
            "negative-offset-expired",
            "2026-11-29T00:30:00-01:00",
        )],
        "2026-11-28T23:00:00-05:00",
    )
    .expect_err("00:30-01:00 is 01:30Z, before 23:00-05:00 at 04:00Z");
    assert!(error.contains("registry-no-active-record"), "{error}");
}

#[test]
fn positive_offset_future_record_is_accepted() {
    let selected = select_at(
        vec![expiring_record(
            "positive-offset-future",
            "2026-11-29T01:30:00+02:00",
        )],
        "2026-11-29T03:00:00+05:00",
    )
    .expect("01:30+02:00 is 23:30Z, after 03:00+05:00 at 22:00Z");
    assert_eq!(selected, "positive-offset-future");
}

#[test]
fn mixed_offset_records_select_the_actual_future_record_in_both_orders() {
    for expired_first in [false, true] {
        let expired = expiring_record("expired", "2026-11-29T00:30:00+02:00");
        let future = expiring_record("future", "2026-11-29T02:00:00+01:00");
        let records = if expired_first {
            vec![expired, future]
        } else {
            vec![future, expired]
        };
        let selected = select(records).expect("only the actual future record is active");
        assert_eq!(selected, "future", "expired_first={expired_first}");
    }
}

#[test]
fn malformed_now_is_rejected_before_record_selection() {
    let error = select_at(
        vec![record("no-expiry", MEASUREMENT, Some(identity(false)))],
        "not-a-timestamp",
    )
    .expect_err("a malformed comparison clock must fail closed");
    assert!(
        error.contains("now") && error.contains("RFC3339"),
        "{error}"
    );
}

#[test]
fn malformed_record_timestamp_is_rejected_before_lifecycle_filtering() {
    let registry = kv::registry_records(&json!({
        "records": [record("manually-mutated", MEASUREMENT, Some(identity(false)))]
    }))
    .expect("the source document is valid");
    let mut malformed = registry[0].clone();
    malformed.valid_until = Some("not-a-timestamp".to_string());
    let observed = [("mrtd".to_string(), MEASUREMENT.repeat(48))].into();
    let error = kv::match_any_active_record_with_identity(&observed, &[malformed], NOW)
        .expect_err("a malformed Record timestamp must fail closed");
    assert!(error.to_string().contains("RFC3339"), "{error}");
}

#[test]
fn empty_after_prefix_and_blank_measurements_are_rejected_before_lifecycle_filtering() {
    for status in ["active", "revoked"] {
        for bad_value in [
            json!(null),
            json!(42),
            json!(true),
            json!({}),
            json!([]),
            json!(""),
            json!("hex:"),
            json!(" \t\n"),
            json!("hex: \t\n"),
        ] {
            let mut malformed = record("bad-measurement", MEASUREMENT, Some(identity(false)));
            malformed["status"] = json!(status);
            malformed["measurements"]["mrtd"] = bad_value.clone();
            let error = kv::registry_records(&json!({
                "records": [record("matching-legacy", MEASUREMENT, None), malformed]
            }))
            .expect_err("invalid non-metadata values must reject active and revoked records");
            assert!(
                error.to_string().contains("measurements.mrtd"),
                "status={status}, bad_value={bad_value}: {error}"
            );
        }

        let mut missing = record("missing-measurements", MEASUREMENT, Some(identity(false)));
        missing["status"] = json!(status);
        missing.as_object_mut().unwrap().remove("measurements");
        kv::registry_records(&json!({"records": [missing]}))
            .expect_err("missing measurements must reject active and revoked records");
    }
}

#[test]
fn legacy_records_are_rejected_before_duplicate_selection_in_both_orders() {
    for records in [
        vec![
            record("legacy-first", MEASUREMENT, None),
            record("required-second", MEASUREMENT, Some(identity(false))),
        ],
        vec![
            record("required-first", MEASUREMENT, Some(identity(false))),
            record("legacy-second", MEASUREMENT, None),
        ],
    ] {
        let error = select(records).expect_err("legacy active records are never eligible");
        assert!(
            error.contains("machine_identity and machine_custody are required"),
            "{error}"
        );
    }
}

#[test]
fn later_revocation_cannot_be_bypassed_by_an_earlier_active_record() {
    let error = select(vec![
        record("active-first", MEASUREMENT, Some(identity(false))),
        record("revoked-later", MEASUREMENT, Some(identity(true))),
    ])
    .expect_err("different revocation metadata is ambiguous");
    assert!(error.contains("ambiguous"), "{error}");
}

#[test]
fn a_mismatch_before_a_valid_record_does_not_participate() {
    let selected = select(vec![
        record("mismatch-first", "cd", Some(identity(true))),
        record("valid-second", MEASUREMENT, Some(identity(false))),
    ])
    .expect("the mismatched record must be ignored");
    assert_eq!(selected, "valid-second");
}

#[test]
fn malformed_records_and_ids_are_rejected_before_any_measurement_selection() {
    let mut empty_id = record("temporary", MEASUREMENT, Some(identity(false)));
    empty_id["id"] = json!("");
    let mut numeric_id = record("temporary", MEASUREMENT, Some(identity(false)));
    numeric_id["id"] = json!(42);
    let mut missing_id = record("temporary", MEASUREMENT, Some(identity(false)));
    missing_id.as_object_mut().unwrap().remove("id");

    for malformed in [
        json!(null),
        json!("record"),
        empty_id,
        numeric_id,
        missing_id,
    ] {
        let error = kv::registry_records(&json!({
            "records": [record("would-otherwise-match", MEASUREMENT, None), malformed]
        }))
        .expect_err("every record must be parsed before selection");
        assert!(error.to_string().contains("registry-records"), "{error}");
    }
}

#[test]
fn all_structural_fields_are_strict_on_active_and_revoked_records() {
    for status in ["active", "revoked"] {
        let mut cases = Vec::new();
        for bad_tee in [
            json!(null),
            json!(""),
            json!("TDX"),
            json!("snp"),
            json!(42),
        ] {
            let mut malformed = record("bad-tee", MEASUREMENT, Some(identity(false)));
            malformed["tee"] = bad_tee;
            cases.push(malformed);
        }
        let mut missing_tee = record("missing-tee", MEASUREMENT, Some(identity(false)));
        missing_tee.as_object_mut().unwrap().remove("tee");
        cases.push(missing_tee);

        for bad_status in [
            json!(null),
            json!(""),
            json!("ACTIVE"),
            json!("unknown"),
            json!(true),
        ] {
            let mut malformed = record("bad-status", MEASUREMENT, Some(identity(false)));
            malformed["status"] = bad_status;
            cases.push(malformed);
        }
        let mut missing_status = record("missing-status", MEASUREMENT, Some(identity(false)));
        missing_status.as_object_mut().unwrap().remove("status");
        cases.push(missing_status);

        for bad_measurements in [
            json!(null),
            json!({}),
            json!([]),
            json!("mrtd"),
            json!(42),
            json!({"mrtd": null}),
            json!({"mrtd": 42}),
            json!({"mrtd": true}),
            json!({"mrtd": {}}),
            json!({"mrtd": []}),
            json!({"mrtd": ""}),
            json!({"_capture_note": ""}),
        ] {
            let mut malformed = record("bad-measurements", MEASUREMENT, Some(identity(false)));
            malformed["measurements"] = bad_measurements;
            cases.push(malformed);
        }
        let mut missing_measurements =
            record("missing-measurements", MEASUREMENT, Some(identity(false)));
        missing_measurements
            .as_object_mut()
            .unwrap()
            .remove("measurements");
        cases.push(missing_measurements);

        for bad_valid_until in [
            json!(null),
            json!(42),
            json!(""),
            json!("not-a-timestamp"),
            json!("2026-11-29 00:00:00Z"),
            json!("2026-11-29T00:00:00"),
            json!("2026-11-29T25:00:00Z"),
        ] {
            let mut malformed = record("bad-valid-until", MEASUREMENT, Some(identity(false)));
            malformed["valid_until"] = bad_valid_until;
            cases.push(malformed);
        }

        for mut malformed in cases {
            let id = malformed["id"].as_str().unwrap_or("").to_string();
            if !matches!(id.as_str(), "bad-status" | "missing-status") {
                malformed["status"] = json!(status);
            }
            let error = kv::registry_records(&json!({
                "records": [record("matching-legacy", MEASUREMENT, None), malformed]
            }))
            .expect_err("malformed structural records must fail before selection");
            assert!(error.to_string().contains("registry-records"), "{error}");
        }
    }
}

#[test]
fn nonempty_underscore_metadata_is_preserved_but_not_a_hardware_expectation() {
    let mut metadata_record = record("metadata", MEASUREMENT, Some(identity(false)));
    metadata_record["valid_until"] = json!("2030-01-01T02:00:00+02:00");
    metadata_record["measurements"]["_capture_note"] = json!("synthetic metadata, not a register");
    metadata_record["measurements"]["_prefix_only_note"] = json!("hex:");
    metadata_record["measurements"]["_whitespace_note"] = json!(" \t");
    let records = kv::registry_records(&json!({"records": [metadata_record]}))
        .expect("valid strict fields and string underscore metadata");
    assert_eq!(
        records[0]
            .measurements
            .get("_capture_note")
            .map(String::as_str),
        Some("synthetic metadata, not a register")
    );
    assert!(records[0].measurements.contains_key("_prefix_only_note"));
    assert_eq!(
        records[0]
            .measurements
            .get("_whitespace_note")
            .map(String::as_str),
        Some(" \t")
    );
    let observed = [("mrtd".to_string(), MEASUREMENT.repeat(48))].into();
    assert!(
        kv::match_any_active_record_with_identity(&observed, &records, NOW)
            .expect("underscore metadata is not compared as a hardware expectation")
            .id
            == "metadata"
    );
}

#[test]
fn identical_identity_duplicates_are_order_independent() {
    for reverse in [false, true] {
        let mut records = vec![
            record("duplicate-a", MEASUREMENT, Some(identity(false))),
            record("duplicate-b", MEASUREMENT, Some(identity(false))),
        ];
        if reverse {
            records.reverse();
        }
        assert!(select(records).is_ok());
    }
}
