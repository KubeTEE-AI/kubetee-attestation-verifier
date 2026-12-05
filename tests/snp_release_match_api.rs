//! Library API for SNP release membership: which signed entry admitted a report.
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};

const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");

fn report() -> kv::SnpReport {
    kv::parse_envelope(EVIDENCE)
        .expect("AMD-signed v2 envelope")
        .snp
}

fn image_ref(tag: &str, digest_byte: &str) -> String {
    format!(
        "ghcr.io/kubetee-ai/litellm-database:{tag}@sha256:{}",
        digest_byte.repeat(32)
    )
}

fn entry(tag: &str, digest_byte: &str, host_data: &str) -> Value {
    json!({
        "image_ref": image_ref(tag, digest_byte),
        "measurement": hex::encode(report().measurement),
        "host_data": host_data,
        "measured_at": "2026-12-05T14:18:42Z",
        "pods": ["litellm-test-a"],
    })
}

fn reference_with(release_measurements: Value) -> Value {
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    reference["snp"]["host_data"]["sha384_uncompressed_initdata_toml_prefix32"] =
        json!("cd".repeat(32));
    reference["release_measurements"] = release_measurements;
    reference
}

#[test]
fn library_match_names_the_member_image() {
    let member = entry("9.9.9-test.1", "ab", &hex::encode(report().host_data));
    let current = entry("9.9.9-test.0", "ef", &"cd".repeat(32));
    let reference = reference_with(json!([current, member]));
    assert_eq!(
        kv::match_snp_release(&report(), &reference).expect("member"),
        kv::SnpReleaseMatch::Release {
            image_ref: image_ref("9.9.9-test.1", "ab")
        }
    );
    assert!(kv::match_snp_reference(&report(), &reference).is_ok());

    let legacy: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    assert_eq!(
        kv::match_snp_release(&report(), &legacy).expect("current"),
        kv::SnpReleaseMatch::Current
    );

    let outsider = reference_with(json!([entry("9.9.9-test.0", "ef", &"cd".repeat(32))]));
    assert!(kv::match_snp_release(&report(), &outsider).is_err());
    assert!(kv::match_snp_reference(&report(), &outsider).is_err());
}
