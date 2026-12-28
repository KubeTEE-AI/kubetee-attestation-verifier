//! Optional Trustee v0.23.0 EAR verification, wired through the complete
//! verifier. Every signed test token uses a deterministic test-only P-256 key;
//! the live capture remains the independently produced draft-04 fixture.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use kubetee_attestation_verifier as kv;
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use serde_json::{Value, json};
use std::process::Command;

mod common;

const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");
const VCEK: &str = include_str!("fixtures/vcek_v11.pem");
const ARK: &str = include_str!("fixtures/ark.pem");
const ASK: &str = include_str!("fixtures/ask.pem");
const DRAFT04: &str = include_str!("fixtures/trustee_ear_draft04_v11.json");
const LEGACY: &str = include_str!("fixtures/trustee_ear_legacy_v11.json");
const LIVE_JWKS: &str = include_str!("fixtures/trustee_as_jwks_v11.json");
const TLS_LEAF: &str = include_str!("fixtures/tls_leaf_v11.der.b64");
const ISSUER: &str = "CoCo-Attestation-Service";
const PROFILE: &str = "tag:github.com,2024:confidential-containers/Trustee";
const NOW: &str = "2026-11-28T12:08:37Z";
const TEST_SEED: u8 = 0x42;
const ATTACKER_SEED: u8 = 0x99;

fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("fixture JSON")
}

fn live_raw() -> Value {
    json(EVIDENCE)
}

fn live_token() -> String {
    live_raw()["appraisal"]["ear_token"]
        .as_str()
        .expect("live EAR token")
        .to_string()
}

fn tls_leaf() -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(
            TLS_LEAF
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        )
        .expect("live TLS leaf base64")
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).expect("fixed P-256 test scalar")
}

fn jwks(seed: u8, kid: Option<&str>) -> Value {
    let point = signing_key(seed).verifying_key().to_sec1_point(false);
    let mut key = json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "x": URL_SAFE_NO_PAD.encode(point.x().expect("x coordinate")),
        "y": URL_SAFE_NO_PAD.encode(point.y().expect("y coordinate")),
    });
    if let Some(kid) = kid {
        key["kid"] = json!(kid);
    }
    json!({"keys": [key]})
}

/// Sign a structurally real EAR with a test key. The embedded JWK and x5c are
/// deliberately unrelated attacker input: verification must use only policy.
fn sign_claims_with_header(
    claims: &Value,
    seed: u8,
    update_header: impl FnOnce(&mut Value),
) -> String {
    let mut header = json!({
        "typ": "JWT",
        "alg": "ES256",
        "jwk": {
            "kty": "EC", "crv": "P-256", "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode([0x11; 32]),
            "y": URL_SAFE_NO_PAD.encode([0x22; 32]),
            "x5c": ["attacker-supplied-certificate"],
        },
        "x5c": ["attacker-supplied-certificate"],
    });
    update_header(&mut header);
    let encode = |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap());
    let protected = encode(&header);
    let payload = encode(claims);
    let message = format!("{protected}.{payload}");
    let signature: Signature = signing_key(seed).sign(message.as_bytes());
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn sign_claims(claims: &Value) -> String {
    sign_claims_with_header(claims, TEST_SEED, |_| {})
}

fn run_raw(
    mut raw: Value,
    token: Option<&str>,
    pinned_jwks: Option<Value>,
    expected_issuer: &str,
    expected_profile: &str,
    now_iso: Option<&str>,
) -> kv::Verdict {
    match token {
        Some(token) => raw["appraisal"]["ear_token"] = json!(token),
        None => {
            raw.as_object_mut().unwrap().remove("appraisal");
        }
    }
    verify_raw(
        &raw,
        pinned_jwks,
        expected_issuer,
        expected_profile,
        now_iso,
    )
}

fn verify_raw(
    raw: &Value,
    pinned_jwks: Option<Value>,
    expected_issuer: &str,
    expected_profile: &str,
    now_iso: Option<&str>,
) -> kv::Verdict {
    let envelope = kv::parse_envelope(&raw.to_string()).expect("v2 envelope parses");
    let reference = json(REFERENCE);
    let policy = pinned_jwks.as_ref().map(|jwks| kv::EarVerificationPolicy {
        jwks,
        expected_issuer,
        expected_profile,
    });
    let leaf = tls_leaf();
    kv::verify(&kv::VerifyInput {
        raw,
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
        signing_key_b64url: Some(kv::registry::DEFAULT_SIGNING_KEY_B64URL),
        now_iso,
        ear_policy: policy.as_ref(),
    })
}

fn run(token: Option<&str>, pinned_jwks: Option<Value>, now_iso: Option<&str>) -> kv::Verdict {
    run_raw(live_raw(), token, pinned_jwks, ISSUER, PROFILE, now_iso)
}

fn run_claims(claims: &Value) -> kv::Verdict {
    run(
        Some(&sign_claims(claims)),
        Some(jwks(TEST_SEED, None)),
        Some(NOW),
    )
}

/// The report line of a present EAR when the caller gave no policy.
const SKIP_NO_POLICY: &str = "SKIP trustee-ear token present, not checked: no policy given";

fn without_ear_line(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter(|line| !line.contains(" trustee-ear"))
        .collect()
}

fn assert_ear_rejected(verdict: &kv::Verdict) {
    let report = verdict.report();
    assert!(
        !verdict.pass && report.contains("FAIL trustee-ear"),
        "EAR must fail closed without changing other verification layers:\n{report}"
    );
}

#[test]
fn absent_appraisal_remains_optional() {
    let verdict = run(None, None, Some(NOW));
    let report = verdict.report();
    assert!(
        common::only_v11_capture_age_failures(&report)
            && report.contains("SKIP trustee-ear optional appraisal absent"),
        "existing non-EAR verification must still pass:\n{report}"
    );
}

/// Without a policy the caller asked nothing about the EAR: a present token is
/// named as not checked, and every other line, the verdict included, is the
/// one the same evidence gets without the token.
#[test]
fn present_ear_without_a_policy_is_skipped_and_changes_no_other_line() {
    let absent = run(None, None, Some(NOW)).report();
    // The token is not read, so a token no policy would accept is no different.
    for token in [live_token(), "not-a-jws".to_string()] {
        let present = run(Some(&token), None, Some(NOW)).report();
        assert!(
            present.lines().any(|line| line == SKIP_NO_POLICY),
            "a present EAR without a policy must be named as not checked:\n{present}"
        );
        assert_eq!(without_ear_line(&present), without_ear_line(&absent));
        assert!(
            common::only_v11_capture_age_failures(&present),
            "the EAR must add no failure:\n{present}"
        );
    }
}

/// The skip is for a token, not for whatever stands in its place.
#[test]
fn malformed_appraisal_without_a_policy_still_rejects() {
    for appraisal in [
        json!("not-an-object"),
        json!([]),
        json!({"ear_token": null}),
        json!({"ear_token": 1}),
        json!({"ear_token": {"token": live_token()}}),
    ] {
        let mut raw = live_raw();
        raw["appraisal"] = appraisal.clone();
        let verdict = verify_raw(&raw, None, ISSUER, PROFILE, Some(NOW));
        assert_ear_rejected(&verdict);
        println!("{appraisal}: {}", verdict.report());
    }
}

/// The caller gave a policy, so the check runs: a token that does not satisfy
/// it is a FAIL, never the skip of a run without a policy.
#[test]
fn present_ear_with_a_policy_is_never_skipped() {
    let policy = || Some(json(LIVE_JWKS));
    let wrong_key = || Some(jwks(ATTACKER_SEED, None));
    for (name, token, keys, issuer, profile) in [
        ("wrong key", live_token(), wrong_key(), ISSUER, PROFILE),
        ("no key", live_token(), Some(json!({})), ISSUER, PROFILE),
        ("wrong issuer", live_token(), policy(), "other", PROFILE),
        ("wrong profile", live_token(), policy(), ISSUER, "other"),
        ("empty issuer", live_token(), policy(), "", PROFILE),
        ("no JWS", "not-a-jws".to_string(), policy(), ISSUER, PROFILE),
        ("empty token", String::new(), policy(), ISSUER, PROFILE),
    ] {
        let verdict = run_raw(live_raw(), Some(&token), keys, issuer, profile, Some(NOW));
        let report = verdict.report();
        assert!(
            !verdict.pass
                && report.contains("FAIL trustee-ear")
                && !report.contains("SKIP trustee-ear"),
            "{name}: a given policy must be enforced:\n{report}"
        );
    }
}

#[test]
fn independently_produced_live_draft04_ear_verifies_with_a_pinned_policy() {
    let verdict = run(Some(&live_token()), Some(json(LIVE_JWKS)), Some(NOW));
    let report = verdict.report();
    assert!(
        common::only_v11_capture_age_failures(&report) && report.contains("PASS trustee-ear"),
        "the real v0.23.0 ES256 EAR must pass all existing gates too:\n{report}"
    );
}

#[test]
fn real_schema_draft04_and_legacy_layouts_verify() {
    for claims in [json(DRAFT04), json(LEGACY)] {
        let verdict = run_claims(&claims);
        assert!(
            common::only_v11_capture_age_failures(&verdict.report()),
            "real-schema EAR must pass:\n{}",
            verdict.report()
        );
    }
}

#[test]
fn equal_dotted_and_underscored_aliases_verify() {
    let mut claims = json(DRAFT04);
    let sub = &mut claims["submods"]["cpu0"];
    sub["ear.status"] = sub["ear_status"].clone();
    sub["ear.trustworthiness-vector"] = sub["ear_trustworthiness_vector"].clone();
    claims["ear.status"] = claims["ear_status"].clone();
    let verdict = run_claims(&claims);
    assert!(
        common::only_v11_capture_age_failures(&verdict.report()),
        "equal aliases are valid:\n{}",
        verdict.report()
    );
}

#[test]
fn token_supplied_jwk_or_x5c_cannot_become_its_own_root() {
    let token = sign_claims_with_header(&json(DRAFT04), ATTACKER_SEED, |header| {
        let point = signing_key(ATTACKER_SEED)
            .verifying_key()
            .to_sec1_point(false);
        header["jwk"]["x"] = json!(URL_SAFE_NO_PAD.encode(point.x().unwrap()));
        header["jwk"]["y"] = json!(URL_SAFE_NO_PAD.encode(point.y().unwrap()));
    });
    let verdict = run(Some(&token), Some(jwks(TEST_SEED, None)), Some(NOW));
    assert_ear_rejected(&verdict);
}

#[test]
fn wrong_pinned_key_rejects() {
    let verdict = run(
        Some(&sign_claims(&json(DRAFT04))),
        Some(jwks(ATTACKER_SEED, None)),
        Some(NOW),
    );
    assert_ear_rejected(&verdict);
}

#[test]
fn tampered_payload_rejects() {
    let token = sign_claims(&json(DRAFT04));
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    let replacement = if parts[1].starts_with('A') { 'B' } else { 'A' };
    parts[1].replace_range(..1, &replacement.to_string());
    verdict_for_tampering(parts.join("."));
}

#[test]
fn tampered_signature_rejects() {
    let token = sign_claims(&json(DRAFT04));
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    let last = parts.len() - 1;
    let replacement = if parts[last].starts_with('A') {
        'B'
    } else {
        'A'
    };
    parts[last].replace_range(..1, &replacement.to_string());
    verdict_for_tampering(parts.join("."));
}

fn verdict_for_tampering(token: String) {
    let verdict = run(Some(&token), Some(jwks(TEST_SEED, None)), Some(NOW));
    assert_ear_rejected(&verdict);
}

#[test]
fn malformed_token_rejects() {
    for token in ["not-a-jws", "not.a.jws", "e30.e30", "e30.e30.extra.segment"] {
        verdict_for_tampering(token.to_string());
    }
}

#[test]
fn wrong_issuer_profile_algorithm_or_kid_rejects() {
    let mut wrong_issuer = json(DRAFT04);
    wrong_issuer["iss"] = json!("attacker-selected-issuer");
    assert_ear_rejected(&run_claims(&wrong_issuer));

    let mut wrong_profile = json(DRAFT04);
    wrong_profile["eat_profile"] = json!("attacker-selected-profile");
    assert_ear_rejected(&run_claims(&wrong_profile));

    let wrong_alg = sign_claims_with_header(&json(DRAFT04), TEST_SEED, |header| {
        header["alg"] = json!("ES384");
    });
    assert_ear_rejected(&run(
        Some(&wrong_alg),
        Some(jwks(TEST_SEED, None)),
        Some(NOW),
    ));

    let wrong_kid = sign_claims_with_header(&json(DRAFT04), TEST_SEED, |header| {
        header["kid"] = json!("attacker-key");
    });
    assert_ear_rejected(&run(
        Some(&wrong_kid),
        Some(jwks(TEST_SEED, Some("expected-key"))),
        Some(NOW),
    ));
}

#[test]
fn incomplete_or_malformed_policy_rejects() {
    let token = sign_claims(&json(DRAFT04));
    let empty_issuer = run(Some(&token), Some(jwks(TEST_SEED, None)), Some(NOW));
    assert!(
        common::only_v11_capture_age_failures(&empty_issuer.report()),
        "control: valid policy passes except the capture's retired fixed context: {}",
        empty_issuer.report()
    );
    let mut encrypt_only_key = jwks(TEST_SEED, None);
    encrypt_only_key["keys"][0]["key_ops"] = json!(["encrypt"]);
    assert_ear_rejected(&run(Some(&token), Some(encrypt_only_key), Some(NOW)));
    for (issuer, profile) in [("", PROFILE), (ISSUER, "")] {
        assert_ear_rejected(&run_raw(
            live_raw(),
            Some(&token),
            Some(jwks(TEST_SEED, None)),
            issuer,
            profile,
            Some(NOW),
        ));
    }
    for malformed in [
        json!({}),
        json!({"keys": []}),
        json!({"keys": [{"kty":"RSA","alg":"RS256","n":"AQAB","e":"AQAB"}]}),
    ] {
        assert_ear_rejected(&run(Some(&token), Some(malformed), Some(NOW)));
    }
}

#[test]
fn missing_malformed_expired_and_future_times_reject() {
    let mutations: Vec<(&str, Value)> = vec![
        ("missing exp", {
            let mut c = json(DRAFT04);
            c.as_object_mut().unwrap().remove("exp");
            c
        }),
        ("missing iat", {
            let mut c = json(DRAFT04);
            c.as_object_mut().unwrap().remove("iat");
            c
        }),
        ("expired", {
            let mut c = json(DRAFT04);
            c["exp"] = json!(c["iat"].as_i64().unwrap());
            c
        }),
        ("future iat", {
            let mut c = json(DRAFT04);
            c["iat"] = json!(c["exp"].as_i64().unwrap() + 1);
            c
        }),
        ("exp precedes iat", {
            let mut c = json(DRAFT04);
            c["exp"] = json!(c["iat"].as_i64().unwrap() - 1);
            c
        }),
        ("string exp", {
            let mut c = json(DRAFT04);
            c["exp"] = json!("1795868016");
            c
        }),
        ("boolean iat", {
            let mut c = json(DRAFT04);
            c["iat"] = json!(true);
            c
        }),
        ("negative exp", {
            let mut c = json(DRAFT04);
            c["exp"] = json!(-1);
            c
        }),
        ("fractional iat", {
            let mut c = json(DRAFT04);
            c["iat"] = json!(1.5);
            c
        }),
    ];
    for (name, claims) in mutations {
        let verdict = run_claims(&claims);
        assert_ear_rejected(&verdict);
        println!("{name}: {}", verdict.report());
    }
    let verdict = run(
        Some(&sign_claims(&json(DRAFT04))),
        Some(jwks(TEST_SEED, None)),
        Some("not-a-time"),
    );
    // A malformed verification time now fails the AMD chain first (the
    // certificate-validity and CRL checks need the time), so the EAR is never
    // read: the verdict still fails closed, earlier.
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL amd-chain: certificate validity: verification time \"not-a-time\" is not RFC 3339 (fail-closed)"
            )
            && report.contains("SKIP trustee-ear amd-report-unverified"),
        "a malformed verification time must fail closed:\n{report}"
    );
}

#[test]
fn future_nbf_rejects() {
    let mut claims = json(DRAFT04);
    claims["nbf"] = claims["exp"].clone();
    let verdict = run_claims(&claims);
    assert_ear_rejected(&verdict);
    assert!(verdict.report().contains("nbf"), "{}", verdict.report());
}

#[test]
fn malformed_nbf_rejects() {
    for nbf in [json!("1795867716"), json!(true), json!(-1), json!(1.5)] {
        let mut claims = json(DRAFT04);
        claims["nbf"] = nbf;
        let verdict = run_claims(&claims);
        assert_ear_rejected(&verdict);
        assert!(verdict.report().contains("nbf"), "{}", verdict.report());
    }
}

#[test]
fn unknown_conflicting_missing_and_non_affirming_statuses_reject() {
    let cases: Vec<(&str, Value)> = vec![
        ("unknown top status", {
            let mut c = json(DRAFT04);
            c["ear_status"] = json!("needs-review");
            c
        }),
        ("conflicting top aliases", {
            let mut c = json(DRAFT04);
            c["ear.status"] = json!("warning");
            c
        }),
        ("unknown submodule status", {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]["ear_status"] = json!("needs-review");
            c
        }),
        ("non-affirming submodule", {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]["ear_status"] = json!("warning");
            c
        }),
        ("conflicting submodule aliases", {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]["ear.status"] = json!("contraindicated");
            c
        }),
        ("missing submodule status", {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]
                .as_object_mut()
                .unwrap()
                .remove("ear_status");
            c
        }),
        ("malformed submodule status", {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]["ear_status"] = json!(["affirming"]);
            c
        }),
        ("nested status is not inherited", {
            let mut c = json(DRAFT04);
            let mut sub = c["submods"]["cpu0"].clone();
            sub.as_object_mut().unwrap().remove("ear_status");
            sub.as_object_mut()
                .unwrap()
                .remove("ear_trustworthiness_vector");
            sub["metadata"] =
                json!({"ear_status":"affirming","ear_trustworthiness_vector":{"hardware":2}});
            c["submods"]["cpu0"] = sub;
            c
        }),
        ("scalar submodule", {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"] = json!("affirming");
            c
        }),
        ("bad peer is not hidden", {
            let mut c = json(DRAFT04);
            c["submods"]["gpu0"] = json!({"ear_status":"affirming"});
            c
        }),
        ("empty submods", {
            let mut c = json(DRAFT04);
            c["submods"] = json!({});
            c
        }),
    ];
    for (name, claims) in cases {
        let verdict = run_claims(&claims);
        assert_ear_rejected(&verdict);
        println!("{name}: rejected");
    }
}

#[test]
fn missing_conflicting_and_malformed_trust_vectors_reject() {
    let malformed_vectors = [
        json!("malformed"),
        json!({}),
        json!({"not-an-ar4si-claim":2}),
        json!({"configuration":"2"}),
        json!({"configuration":true}),
        json!({"configuration":1.5}),
        json!({"configuration":128}),
        json!({"configuration":-129}),
    ];
    for vector in malformed_vectors {
        let mut claims = json(DRAFT04);
        claims["submods"]["cpu0"]["ear_trustworthiness_vector"] = vector;
        assert_ear_rejected(&run_claims(&claims));
    }
    let mut missing = json(DRAFT04);
    missing["submods"]["cpu0"]
        .as_object_mut()
        .unwrap()
        .remove("ear_trustworthiness_vector");
    assert_ear_rejected(&run_claims(&missing));

    let mut conflict = json(DRAFT04);
    conflict["submods"]["cpu0"]["ear.trustworthiness-vector"] = json!({"configuration":3});
    assert_ear_rejected(&run_claims(&conflict));
}

#[test]
fn wrong_chip_id_rejects() {
    let mut claims = json(DRAFT04);
    claims["submods"]["cpu0"]["ear_attester_claims"]["claims"]["chip_id"] = json!("00".repeat(64));
    assert_ear_rejected(&run_claims(&claims));
}

#[test]
fn wrong_launch_measurement_rejects() {
    let mut claims = json(DRAFT04);
    claims["submods"]["cpu0"]["ear_attester_claims"]["claims"]["measurement"] =
        json!("00".repeat(48));
    assert_ear_rejected(&run_claims(&claims));
}

#[test]
fn absent_or_contradictory_linked_identity_rejects() {
    let cases: Vec<Value> = vec![
        {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]["ear_attester_claims"]["claims"]
                .as_object_mut()
                .unwrap()
                .remove("chip_id");
            c
        },
        {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]["ear_attester_claims"]["claims"]
                .as_object_mut()
                .unwrap()
                .remove("measurement");
            c
        },
        {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]
                .as_object_mut()
                .unwrap()
                .remove("ear_attester_claims");
            c
        },
        {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]["ear_attester_claims"]["tee"] = json!("tdx");
            c
        },
        {
            let mut c = json(DRAFT04);
            c["submods"]["cpu0"]["ear.veraison.annotated-evidence"] = json!({"snp":{"chip_id":"00".repeat(64),"measurement":c["submods"]["cpu0"]["ear_attester_claims"]["claims"]["measurement"].clone()}});
            c
        },
    ];
    for claims in cases {
        assert_ear_rejected(&run_claims(&claims));
    }
}

#[test]
fn distinct_boot_rcar_and_current_v2_report_data_is_valid() {
    let claims = json(DRAFT04);
    let boot = claims["submods"]["cpu0"]["ear_attester_claims"]["report_data"]
        .as_str()
        .unwrap();
    let current: String = live_raw()["evidence"]["snp"]["attestation_report"]["report_data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| format!("{:02x}", v.as_u64().unwrap()))
        .collect();
    assert_ne!(
        boot, current,
        "the fixture must exercise distinct binding domains"
    );
    let verdict = run_claims(&claims);
    assert!(
        common::only_v11_capture_age_failures(&verdict.report()),
        "boot RCAR report_data must not be compared to current v2 data:\n{}",
        verdict.report()
    );
}

#[test]
fn valid_boot_ear_never_substitutes_for_sticky_key_possession_failure() {
    let mut raw = live_raw();
    let signature = raw["key_possession"]["signature_b64"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    let flipped = if signature[0] == b'A' { 'B' } else { 'A' };
    let mut tampered = String::from_utf8(signature).unwrap();
    tampered.replace_range(..1, &flipped.to_string());
    raw["key_possession"]["signature_b64"] = json!(tampered);
    let verdict = run_raw(
        raw,
        Some(&sign_claims(&json(DRAFT04))),
        Some(jwks(TEST_SEED, None)),
        ISSUER,
        PROFILE,
        Some(NOW),
    );
    let report = verdict.report();
    assert!(
        !verdict.pass && report.contains("FAIL key-possession"),
        "a valid boot EAR must not waive request possession:\n{report}"
    );
}

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn verifier_command(evidence_name: &str) -> Command {
    verifier_command_for(&fixture_path(evidence_name))
}

fn verifier_command_for(evidence_path: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"));
    command.args([
        "verify",
        "--evidence",
        evidence_path,
        "--kds=false",
        "--amd-crl",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/amd/crl_genoa.der"
        ),
        "--ark",
        &fixture_path("ark.pem"),
        "--ask",
        &fixture_path("ask.pem"),
        "--vcek",
        &fixture_path("vcek_v11.pem"),
        "--reference",
        &fixture_path("reference_v11.json"),
        "--now-iso",
        NOW,
    ]);
    command
}

/// The CLI verdict and exit code with a token and no `--ear-*` option are those
/// of the same evidence without the token.
#[test]
fn cli_present_ear_without_policy_is_skipped() {
    let mut raw = live_raw();
    raw.as_object_mut().unwrap().remove("appraisal");
    let path = std::env::temp_dir().join(format!("kubetee-no-ear-{}.json", std::process::id()));
    std::fs::write(&path, raw.to_string()).expect("write evidence without an EAR");
    let absent = verifier_command_for(&path.display().to_string())
        .output()
        .expect("run verifier CLI");
    let _ = std::fs::remove_file(&path);
    let present = verifier_command("live_evidence_v11.json")
        .output()
        .expect("run verifier CLI");
    let absent_stdout = String::from_utf8_lossy(&absent.stdout);
    let present_stdout = String::from_utf8_lossy(&present.stdout);
    assert!(
        present_stdout.lines().any(|line| line == SKIP_NO_POLICY),
        "stdout: {present_stdout}"
    );
    assert_eq!(
        without_ear_line(&present_stdout),
        without_ear_line(&absent_stdout)
    );
    assert_eq!(present.status.code(), absent.status.code());
}

#[test]
fn cli_wrong_pinned_policy_fails_closed() {
    for (issuer, profile) in [("other", PROFILE), (ISSUER, "other")] {
        let output = verifier_command("live_evidence_v11.json")
            .args([
                "--ear-jwks",
                &fixture_path("trustee_as_jwks_v11.json"),
                "--ear-issuer",
                issuer,
                "--ear-profile",
                profile,
            ])
            .output()
            .expect("run verifier CLI");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(1), "stdout: {stdout}");
        assert!(
            stdout.contains("FAIL trustee-ear") && !stdout.contains("SKIP trustee-ear"),
            "stdout: {stdout}"
        );
    }
}

#[test]
fn cli_complete_pinned_policy_verifies() {
    let output = verifier_command("live_evidence_v11.json")
        .args([
            "--ear-jwks",
            &fixture_path("trustee_as_jwks_v11.json"),
            "--ear-issuer",
            ISSUER,
            "--ear-profile",
            PROFILE,
        ])
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.code() == Some(1)
            && common::only_v11_capture_age_failures(&stdout)
            && stdout.contains("PASS trustee-ear"),
        "EAR policy must pass; only the old fixed context fails\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn cli_partial_pinned_policy_is_a_usage_error() {
    let output = verifier_command("live_evidence_v11.json")
        .args(["--ear-jwks", &fixture_path("trustee_as_jwks_v11.json")])
        .output()
        .expect("run verifier CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ear-issuer"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
