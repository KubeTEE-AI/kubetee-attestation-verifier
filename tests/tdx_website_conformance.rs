//! Cross-repo publication conformance for the synthetic website builder fixture.
//!
//! `website_tdx_piid_registry.json` is produced by kubetee-website's actual
//! `build_registry()` function and freshness-checked by its pytest suite. These
//! tests consume that JSON; no live signature, quote, certificate, or identity is
//! needed for this typed shape/verifier contract.

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const REGISTRY: &str = include_str!("fixtures/website_tdx_piid_registry.json");
const RAW_QUOTE: &[u8] = b"SYNTHETIC-TDX-WEBSITE-CONFORMANCE-RAW-QUOTE";
const PIID: &str = "53594e5448455449432d504949442121";
const QUOTE_SHA256: &str =
    "sha256:f177d962f3f586f7bdd41c0c489f187ef4247a285573f89d41777b8ca23c1dfe";

fn records() -> Vec<kv::Record> {
    let document: Value = serde_json::from_str(REGISTRY).expect("website builder registry JSON");
    let records = kv::registry_records(&document).expect("website records must be well formed");
    assert_eq!(records.len(), 4, "all builder-generated shapes must parse");
    assert!(records.iter().all(|record| record.attestation.is_none()));
    records
}

fn record<'a>(records: &'a [kv::Record], id: &str) -> &'a kv::Record {
    records.iter().find(|record| record.id == id).expect(id)
}

fn evidence() -> Value {
    json!({"quote": base64::engine::general_purpose::STANDARD.encode(RAW_QUOTE)})
}

fn collateral(pck_ca: kv::TdxPckCa) -> kv::VerifiedTdxCollateral {
    assert_eq!(
        format!("sha256:{}", hex::encode(Sha256::digest(RAW_QUOTE))),
        QUOTE_SHA256
    );
    kv::VerifiedTdxCollateral::from_verified_intel_pck(
        pck_ca,
        match pck_ca {
            kv::TdxPckCa::PlatformCa => Some(PIID),
            kv::TdxPckCa::ProcessorCa => None,
        },
        QUOTE_SHA256,
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .expect("synthetic verified collateral")
}

#[test]
fn website_builder_output_is_a_genuine_signed_latest_history_document() {
    let document: Value = serde_json::from_str(REGISTRY).expect("website builder registry JSON");
    let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        SigningKey::from_bytes(&[0x24; 32])
            .verifying_key()
            .to_bytes(),
    );
    kv::verify_registry_signature(&document, &public_key)
        .expect("the actual website builder signature must verify");
    let (content, transition, _) =
        kv::verify_chain_links(&document).expect("builder output has a valid chain");
    let (version, latest_content, latest_transition) =
        kv::verify_history(&[&document], None).expect("builder output is the signed latest member");
    assert_eq!(version, 1);
    assert_eq!(latest_content, content);
    assert_eq!(latest_transition, transition);

    let records = kv::registry_records(&document).expect("latest signed builder records parse");
    let required = record(&records, "website-conformance-required");
    assert_eq!(
        required.valid_until.as_deref(),
        Some("2030-01-01T02:00:00+02:00")
    );
    assert_eq!(
        required
            .measurements
            .get("_capture_note")
            .map(String::as_str),
        Some("synthetic builder metadata, not a hardware expectation")
    );
}

#[test]
fn website_required_record_pins_the_allowlisted_piid() {
    let records = records();
    let matched = kv::match_tdx_machine_identity(
        record(&records, "website-conformance-required"),
        &evidence(),
        Some(&collateral(kv::TdxPckCa::PlatformCa)),
    )
    .expect("builder required shape must verify");
    assert_eq!(
        matched,
        kv::TdxIdentityMatch::Pinned {
            platform_instance_id: PIID.to_string()
        }
    );
}

#[test]
fn website_optional_processor_record_is_rejected_by_production_policy() {
    let records = records();
    let error = kv::match_tdx_machine_identity(
        record(&records, "website-conformance-optional"),
        &evidence(),
        Some(&collateral(kv::TdxPckCa::ProcessorCa)),
    )
    .expect_err("the signed legacy Optional shape is retained only for rejection");
    assert!(
        error.to_string().contains("policy must be required"),
        "{error}"
    );
}

#[test]
fn website_retired_legacy_record_cannot_pin_identity_when_matched_directly() {
    let records = records();
    let legacy = record(&records, "website-conformance-legacy");
    assert!(legacy.machine_identity.is_none() && legacy.machine_custody.is_none());
    let error = kv::match_tdx_machine_identity(legacy, &json!({}), None)
        .expect_err("the signed legacy absence fixture proves rejection, not acceptance");
    assert!(
        error
            .to_string()
            .contains("machine_identity and machine_custody are required"),
        "{error}"
    );
}

#[test]
fn website_revoked_record_rejects_the_revoked_piid() {
    let records = records();
    let error = kv::match_tdx_machine_identity(
        record(&records, "website-conformance-revoked"),
        &evidence(),
        Some(&collateral(kv::TdxPckCa::PlatformCa)),
    )
    .expect_err("builder revoked shape must retain revocation policy");
    assert!(error.to_string().contains("revoked"), "{error}");
}

#[test]
fn website_nested_attestation_identity_is_rejected_not_unpinned() {
    let mut document: Value =
        serde_json::from_str(REGISTRY).expect("website builder registry JSON");
    let record = document["records"][0].as_object_mut().unwrap();
    let identity = record.remove("machine_identity").unwrap();
    let custody = record.remove("machine_custody").unwrap();
    record.insert(
        "attestation".to_string(),
        json!({"machine_identity": identity, "machine_custody": custody}),
    );
    let records = kv::registry_records(&document).expect("nested placement retains a valid id");
    let error = kv::match_tdx_machine_identity(&records[0], &json!({}), None)
        .expect_err("nested identity is malformed in both producer and verifier");
    assert!(error.to_string().contains("attestation"), "{error}");
}
