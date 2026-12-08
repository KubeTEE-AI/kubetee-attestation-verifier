//! SNP release membership: a signed `release_measurements` allowlist admits an
//! authenticated report whose launch measurement and HOST_DATA equal exactly
//! one listed entry, whatever the document's current production tuple is.
//!
//! The report is the genuine v11 capture; the reference documents are
//! synthetic edits of its signed fixture, re-signed with a test-only key, so
//! every case runs the complete `verify()` wiring.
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

const OTHER_HOST_DATA: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

fn report() -> kv::SnpReport {
    kv::parse_envelope(EVIDENCE)
        .expect("AMD-signed v2 envelope")
        .snp
}

fn report_measurement() -> String {
    hex::encode(report().measurement)
}

fn report_host_data() -> String {
    hex::encode(report().host_data)
}

fn image_ref(tag: &str, digest_byte: &str) -> String {
    format!(
        "ghcr.io/kubetee-ai/litellm-database:{tag}@sha256:{}",
        digest_byte.repeat(32)
    )
}

fn entry(tag: &str, digest_byte: &str, measurement: &str, host_data: &str) -> Value {
    json!({
        "image_ref": image_ref(tag, digest_byte),
        "measurement": measurement,
        "host_data": host_data,
        "measured_at": "2026-12-05T14:18:42Z",
        "pods": ["litellm-test-a", "litellm-test-b", "litellm-test-c"],
    })
}

/// The entry this report is a member of (the staging tuple in production use).
fn member() -> Value {
    entry(
        "9.9.9-test.1",
        "ab",
        &report_measurement(),
        &report_host_data(),
    )
}

/// The document's current tuple, which this report does not carry.
fn current() -> Value {
    entry("9.9.9-test.0", "ef", &report_measurement(), OTHER_HOST_DATA)
}

fn derived(host_data: &str, staging_host_data: &str) -> Value {
    let mut derived = entry("9.9.9-test.1", "ab", &report_measurement(), host_data);
    derived["derivation"] = json!({
        "kind": "production-initdata-from-staging-measurement",
        "staging_host_data": staging_host_data,
        "staging_measured_at": "2026-12-05T14:18:42Z",
        "fleet_repository": "pamanseau/fleet-kubetee",
        "fleet_commit": "0".repeat(40),
        "initdata_path": "infrastructure/kubetee/infrastructure/litellm/production/initdata-litellm.toml",
        "website_run_id": 1,
        "derived_at": "2026-12-05T14:57:07Z",
    });
    derived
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
        "key_id": "snp-release-membership-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    let public_key = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
    (reference, public_key)
}

/// The signed fixture with its current tuple moved off this report and the
/// given allowlist added.
fn reference_with(release_measurements: Value) -> Value {
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    reference["snp"]["host_data"]["sha384_uncompressed_initdata_toml_prefix32"] =
        json!(OTHER_HOST_DATA);
    reference["release_measurements"] = release_measurements;
    reference
}

/// Which key the verifier is given for the re-signed reference.
#[derive(Clone, Copy)]
enum Key {
    /// The key that signed it.
    Pinned,
    /// No key (`--no-reference-signature`).
    Absent,
    /// Another key: the signature does not verify.
    Other,
}

fn verify(reference: Value) -> String {
    verify_with_key(reference, Key::Pinned)
}

fn verify_with_key(reference: Value, key_mode: Key) -> String {
    let (reference, pinned) = sign_reference(reference);
    let other = URL_SAFE_NO_PAD.encode(
        SigningKey::from_bytes(&[0x52; 32])
            .verifying_key()
            .to_bytes(),
    );
    let key = match key_mode {
        Key::Pinned => Some(pinned.as_str()),
        Key::Absent => None,
        Key::Other => Some(other.as_str()),
    };
    let raw: Value = serde_json::from_str(EVIDENCE).expect("evidence JSON");
    let envelope = kv::parse_envelope(EVIDENCE).expect("AMD-signed v2 envelope");
    let leaf = base64::engine::general_purpose::STANDARD
        .decode(
            TLS_LEAF
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        )
        .expect("TLS leaf base64");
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
        signing_key_b64url: key,
        now_iso: Some("2026-11-28T12:08:37Z"),
    })
    .report()
}

fn assert_admitted(report: &str, image: &str) {
    assert!(
        common::only_fixed_context_binding_failure(report)
            && report.contains(&format!(
                "PASS reference-measurement signed release entry {image}"
            )),
        "the report must be admitted as a member naming {image}:\n{report}"
    );
}

fn assert_rejected(report: &str, reason: &str) {
    let failure = report
        .lines()
        .find(|line| line.starts_with("FAIL reference-measurement"))
        .unwrap_or_else(|| panic!("no reference-measurement FAIL:\n{report}"));
    assert!(
        failure.contains(reason),
        "expected {reason:?} in {failure:?}:\n{report}"
    );
    assert!(
        !report.contains("PASS reference-measurement")
            && report.contains("SKIP snp-machine-identity reference-measurement-failed"),
        "a rejected report must not be admitted nor reach the identity decision:\n{report}"
    );
}

#[test]
fn member_of_the_allowlist_passes_when_the_current_tuple_differs() {
    let report = verify(reference_with(json!([current(), member()])));
    assert_admitted(&report, &image_ref("9.9.9-test.1", "ab"));
}

#[test]
fn derived_production_entry_is_a_member_too() {
    let entry = derived(&report_host_data(), OTHER_HOST_DATA);
    let report = verify(reference_with(json!([entry])));
    assert_admitted(&report, &image_ref("9.9.9-test.1", "ab"));
}

#[test]
fn report_missing_from_the_allowlist_is_rejected() {
    let report = verify(reference_with(json!([current()])));
    assert_rejected(&report, "no signed release entry");
}

#[test]
fn current_tuple_outside_the_allowlist_does_not_admit() {
    let mut reference = reference_with(json!([current()]));
    reference["snp"]["host_data"]["sha384_uncompressed_initdata_toml_prefix32"] =
        json!(report_host_data());
    let report = verify(reference);
    assert_rejected(&report, "no signed release entry");
}

#[test]
fn malformed_sibling_rejects_the_document_in_either_order() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut upper = current();
    upper["host_data"] = json!(OTHER_HOST_DATA.to_uppercase());
    cases.push(("uppercase host_data", upper));
    let mut short = current();
    short["measurement"] = json!(&report_measurement()[..94]);
    cases.push(("short measurement", short));
    let mut prefixed = current();
    prefixed["measurement"] = json!(format!("sha384:{}", report_measurement()));
    cases.push(("prefixed measurement", prefixed));
    let mut foreign = current();
    foreign["image_ref"] = json!(format!(
        "docker.io/evil/litellm:1@sha256:{}",
        "ef".repeat(32)
    ));
    cases.push(("foreign image_ref", foreign));
    let mut tag_only = current();
    tag_only["image_ref"] = json!("ghcr.io/kubetee-ai/litellm-database:9.9.9-test.0");
    cases.push(("tag-only image_ref", tag_only));
    let mut no_pods = current();
    no_pods.as_object_mut().unwrap().remove("pods");
    cases.push(("missing pods", no_pods));
    let mut empty_pods = current();
    empty_pods["pods"] = json!([]);
    cases.push(("empty pods", empty_pods));
    let mut repeated_pods = current();
    repeated_pods["pods"] = json!(["litellm-test-a", "litellm-test-a"]);
    cases.push(("repeated pods", repeated_pods));
    let mut bad_time = current();
    bad_time["measured_at"] = json!("yesterday");
    cases.push(("bad measured_at", bad_time));
    let mut extra = current();
    extra["status"] = json!("active");
    cases.push(("unknown member", extra));
    let mut bad_derivation = derived(OTHER_HOST_DATA, &report_host_data());
    bad_derivation["derivation"]["kind"] = json!("hand-made");
    cases.push(("unknown derivation kind", bad_derivation));
    cases.push((
        "derivation repeating its own host_data",
        derived(OTHER_HOST_DATA, OTHER_HOST_DATA),
    ));
    cases.push((
        "non-object entry",
        json!("ghcr.io/kubetee-ai/litellm-database"),
    ));

    for (name, sibling) in cases {
        for order in [
            json!([member(), sibling.clone()]),
            json!([sibling.clone(), member()]),
        ] {
            let report = verify(reference_with(order));
            let failure = report
                .lines()
                .find(|line| line.starts_with("FAIL reference-measurement"))
                .unwrap_or_else(|| panic!("{name}: a malformed sibling must reject:\n{report}"));
            assert!(
                failure.contains("release_measurements"),
                "{name}: the failure must name the malformed allowlist: {failure}"
            );
            assert!(
                !report.contains("PASS reference-measurement"),
                "{name}:\n{report}"
            );
        }
    }
}

#[test]
fn repeated_release_identity_rejects() {
    let report = verify(reference_with(json!([member(), member()])));
    assert_rejected(&report, "release_measurements");
}

#[test]
fn two_images_for_one_measured_tuple_are_ambiguous_in_either_order() {
    let other_image = entry(
        "9.9.9-test.2",
        "cd",
        &report_measurement(),
        &report_host_data(),
    );
    for order in [
        json!([member(), other_image.clone()]),
        json!([other_image.clone(), member()]),
    ] {
        let report = verify(reference_with(order));
        assert_rejected(&report, "ambiguous");
    }
}

#[test]
fn empty_or_non_array_allowlist_rejects() {
    for allowlist in [json!([]), json!({}), json!("member"), json!(null)] {
        let report = verify(reference_with(allowlist.clone()));
        assert_rejected(&report, "release_measurements");
    }
}

#[test]
fn report_version_is_still_enforced_for_members() {
    let mut reference = reference_with(json!([member()]));
    reference["snp"]["report_version"] = json!(4);
    let report = verify(reference);
    assert_rejected(&report, "report_version");
}

#[test]
fn reference_without_allowlist_keeps_the_current_tuple_match() {
    let reference: Value = serde_json::from_str(REFERENCE).expect("reference JSON");
    let report = verify(reference);
    assert!(
        common::only_fixed_context_binding_failure(&report)
            && report
                .contains("PASS reference-measurement launch_measurement+host_data+report_version"),
        "a document without release_measurements keeps the current-tuple contract:\n{report}"
    );
}

/// Review 6: a release entry of a document no pinned key authenticated is
/// never called "signed" (the verdict still fails on the reference checks).
#[test]
fn an_unauthenticated_release_entry_is_never_called_signed() {
    let image = image_ref("9.9.9-test.1", "ab");
    for (name, key) in [
        ("no signing key", Key::Absent),
        ("failed signature", Key::Other),
    ] {
        let report = verify_with_key(reference_with(json!([current(), member()])), key);
        assert!(
            report.contains(&format!(
                "PASS reference-measurement unauthenticated reference release entry {image} "
            )) && !report.contains("signed release entry"),
            "{name}: an unauthenticated release entry must not be called signed:\n{report}"
        );
    }
    let report = verify(reference_with(json!([current(), member()])));
    assert!(
        report.contains(&format!(
            "PASS reference-measurement signed release entry {image} "
        )),
        "a pinned key still names the entry signed:\n{report}"
    );
}
