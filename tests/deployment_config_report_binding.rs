//! `verify()` compares the served InitData with HOST_DATA inside the AMD
//! report, not with the copy of it the server writes next to the document. The
//! report is the genuine v11 capture throughout: only unsigned members change.

use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};
use sha2::{Digest, Sha384};

mod common;

const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const PASS: &str =
    "PASS deployment-config sha384(vm_config.initdata_toml)[..32] is HOST_DATA of the SNP report";

fn genuine() -> Value {
    serde_json::from_str(EVIDENCE).expect("capture parses")
}

fn host_data_of(document: &str) -> String {
    hex::encode(&Sha384::digest(document.as_bytes())[..32])
}

fn verify(raw: &Value) -> String {
    let envelope = kv::parse_envelope(&raw.to_string()).expect("envelope parses");
    kv::verify(&kv::VerifyInput {
        ear_policy: None,
        raw,
        envelope: &envelope,
        ark_pem: Some(include_str!("fixtures/ark.pem")),
        ask_pem: Some(include_str!("fixtures/ask.pem")),
        vcek_pem: Some(include_str!("fixtures/vcek_v11.pem")),
        accepted_signing_keys: Default::default(),
        amd_crl: kv::AmdCrlInput::Der(include_bytes!("fixtures/amd/crl_genoa.der")),
        snp_reference: None,
        registry: None,
        tdx_collateral: None,
        tdx_dcap: None,
        registry_history: None,
        min_revision: None,
        min_reference_version: None,
        tls_leaf_der: None,
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url: None,
        now_iso: Some("2026-11-28T12:08:37Z"),
    })
    .report()
}

fn deployment_lines(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter(|line| line.contains("deployment-config"))
        .collect()
}

/// The capture without its boot EAR (no policy is pinned here).
fn capture() -> Value {
    let mut raw = genuine();
    raw.as_object_mut().unwrap().remove("appraisal");
    raw
}

#[test]
fn the_genuine_document_passes_against_the_report() {
    let report = verify(&capture());
    assert!(
        report.contains("PASS amd-chain ark->ask->vcek + report-signature"),
        "{report}"
    );
    assert_eq!(deployment_lines(&report), vec![PASS], "{report}");
}

#[test]
fn another_document_with_a_matching_served_host_data_fails() {
    let mut raw = capture();
    let shown = "[data]\nrole = \"not the document this guest runs\"\n";
    raw["evidence"]["vm_config"]["initdata_toml"] = json!(shown);
    raw["evidence"]["vm_config"]["host_data"] = json!(host_data_of(shown));
    let report = verify(&raw);
    assert!(
        report.contains("PASS amd-chain ark->ask->vcek + report-signature"),
        "the report itself is genuine:\n{report}"
    );
    assert_eq!(
        deployment_lines(&report),
        vec![
            "FAIL deployment-config: registry rejected: snp.host_data != sha384(initdata_toml)[..32]"
        ],
        "{report}"
    );
}

#[test]
fn a_served_host_data_that_is_not_the_reports_fails() {
    for served in [
        json!(host_data_of("another document")),
        json!(""),
        json!("hex:"),
        json!(7),
        Value::Null,
    ] {
        let mut raw = capture();
        raw["evidence"]["vm_config"]["host_data"] = served.clone();
        let report = verify(&raw);
        let lines = deployment_lines(&report);
        assert_eq!(lines.len(), 1, "{served}:\n{report}");
        assert!(
            lines[0].starts_with("FAIL deployment-config: "),
            "{served}:\n{report}"
        );
    }
}
