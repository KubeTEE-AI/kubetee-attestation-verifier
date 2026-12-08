//! Deployed `kubetee.attestation.v2` gateway capture (2026-11-28).
//! Real AMD report + VCEK from AMD KDS + TLS leaf + signed reference v8.
//! Its authentic fixed context predates the keyset-bound context requirement;
//! preserve the signed capture unchanged and require its binding rejection.

use base64::Engine as _;
use kubetee_attestation_verifier as kv;

mod common;

const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");
const VCEK: &str = include_str!("fixtures/vcek_v11.pem");
const ARK: &str = include_str!("fixtures/ark.pem");
const ASK: &str = include_str!("fixtures/ask.pem");
const TLS_LEAF: &str = include_str!("fixtures/tls_leaf_v11.der.b64");

fn input<'a>(
    raw: &'a serde_json::Value,
    env: &'a kv::Envelope,
    leaf: &'a [u8],
    reference: &'a serde_json::Value,
    ear_policy: Option<&'a kv::ear::EarVerificationPolicy<'a>>,
) -> kv::VerifyInput<'a> {
    kv::VerifyInput {
        ear_policy,
        raw,
        envelope: env,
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
        tls_leaf_der: Some(leaf),
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url: Some(kv::registry::DEFAULT_SIGNING_KEY_B64URL),
        now_iso: Some("2026-11-28T12:08:37Z"),
    }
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

#[test]
fn genuine_v2_capture_rejects_fixed_context_without_weakening_other_checks() {
    let raw: serde_json::Value = serde_json::from_str(EVIDENCE).expect("live bundle parses");
    let env = kv::parse_envelope(EVIDENCE).expect("v2 envelope parses");
    let reference: serde_json::Value = serde_json::from_str(REFERENCE).expect("reference");
    let leaf = tls_leaf();
    let jwks: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/trustee_as_jwks_v11.json")).unwrap();
    let ear_policy = kv::ear::EarVerificationPolicy {
        jwks: &jwks,
        expected_issuer: "CoCo-Attestation-Service",
        expected_profile: "tag:github.com,2024:confidential-containers/Trustee",
    };
    let verdict = kv::verify(&input(&raw, &env, &leaf, &reference, Some(&ear_policy)));
    let report = verdict.report();
    assert!(
        common::only_v11_capture_age_failures(&report),
        "the genuine capture must fail only its retired fixed context:\n{report}"
    );
    assert!(report.contains("PASS amd-chain"));
    assert!(report.contains("PASS trustee-ear"));
    assert!(report.contains("PASS deployment-config"));
    assert!(report.contains("PASS reference-signature"));
    assert!(report.contains("PASS reference-measurement"));
    assert!(report.contains("PASS key-possession"));
}

#[test]
fn mutations_of_v2_deployment_inputs_do_not_fallback() {
    let jwks: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/trustee_as_jwks_v11.json")).unwrap();
    let ear_policy = kv::ear::EarVerificationPolicy {
        jwks: &jwks,
        expected_issuer: "CoCo-Attestation-Service",
        expected_profile: "tag:github.com,2024:confidential-containers/Trustee",
    };
    // The genuine capture's retired context returns before nonce comparison;
    // the healthy keyset-bound nonce control covers that gate separately.
    for (path, expected_failure) in [
        (
            "/report_data_input",
            "FAIL protocol-label report_data_input",
        ),
        (
            "/evidence/vm_config/initdata_toml",
            "FAIL deployment-config:",
        ),
        ("/key_possession/signature_b64", "FAIL key-possession:"),
    ] {
        let mut raw: serde_json::Value = serde_json::from_str(EVIDENCE).unwrap();
        let node = raw
            .pointer_mut(path)
            .unwrap_or_else(|| panic!("real fixture contains {path}"));
        *node = match node {
            serde_json::Value::String(s) => {
                let mut tampered = s.clone();
                let first = if tampered.starts_with('0') { "1" } else { "0" };
                tampered.replace_range(..1, first);
                serde_json::Value::String(tampered)
            }
            _ => panic!("expected a string at {path}"),
        };
        let parsed = serde_json::to_string(&raw).unwrap();
        let env = kv::parse_envelope(&parsed).unwrap_or_else(|error| {
            panic!("tampered {path} must parse for gate-specific verification: {error:?}")
        });
        let reference: serde_json::Value = serde_json::from_str(REFERENCE).expect("reference");
        let leaf = tls_leaf();
        let verdict = kv::verify(&input(&raw, &env, &leaf, &reference, Some(&ear_policy)));
        let report = verdict.report();
        let failures: Vec<_> = report
            .lines()
            .filter(|line| line.starts_with("FAIL ") && *line != common::V11_NO_TCB_FAILURE)
            .collect();
        assert_eq!(
            failures.len(),
            2,
            "tampered {path} must add only its named failure to the retired context:\n{report}"
        );
        assert!(
            failures
                .iter()
                .any(|line| line.starts_with(expected_failure)),
            "tampered {path} must reach {expected_failure}, not merely fail the retired context:\n{report}"
        );
        let without_mutation_failure = report
            .lines()
            .filter(|line| !line.starts_with(expected_failure))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            common::only_v11_capture_age_failures(&without_mutation_failure),
            "the only other failure for tampered {path} must be the retired fixed context:\n{report}"
        );
    }
}
