//! CLI: TDX machine identity for a relayed backend quote, offline.
//!
//! The evidence file is the frozen SNP gateway fixture with a real TDX backend
//! capture relayed in it; the collateral is the frozen Intel collateral file.
//! No test here makes a network request: an identity-bearing record is run
//! with `--tdx-collateral` or `--intel-pcs=false`, and a record without
//! identity never asks for collateral. The SNP fixture carries its one known
//! `request-binding` failure, so the exit code is 1 throughout and the tests
//! read the TDX lines.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};
use std::process::{Command, Output};

mod common;
use common::tdx::{self, A1, A2, B1, Capture};

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn write(label: &str, value: &Value) -> String {
    let path = std::env::temp_dir().join(format!(
        "kubetee-cli-tdx-identity-{label}-{}.json",
        std::process::id()
    ));
    std::fs::write(&path, serde_json::to_vec(value).expect("serialize")).expect("write");
    path.to_string_lossy().into_owned()
}

fn evidence(label: &str, capture: &Capture) -> String {
    let mut raw: Value = serde_json::from_str(
        &std::fs::read_to_string(fixture_path("live_evidence_v11.json")).unwrap(),
    )
    .expect("SNP fixture");
    raw.as_object_mut().unwrap().remove("appraisal");
    raw["evidence"]["backend"] = capture.node();
    write(&format!("evidence-{label}"), &raw)
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x51; 32])
}

fn public_key() -> String {
    URL_SAFE_NO_PAD.encode(signing_key().verifying_key().to_bytes())
}

/// A one-record registry for machine A's measurements listing `active`,
/// signed with a throwaway key.
fn identity_registry(label: &str, active: &[&str]) -> String {
    let mut document = json!({
        "schema": "kubetee.tee-measurements-registry/1",
        "version": 1,
        "records": [{
            "id": "test-record",
            "tee": "tdx",
            "status": "active",
            "measurements": tdx::measurements(&A1),
            "machine_identity": {
                "schema": "kubetee.tdx-instance-identities/1",
                "policy": "required",
                "active": active.iter().map(|piid| json!({
                    "type": "intel-tdx-platform-instance-id", "platform_instance_id": piid,
                })).collect::<Vec<_>>(),
                "revoked": [],
                "capture": {
                    "captured_at": "2026-12-08T17:00:16Z",
                    "source": "verified-intel-pck-collateral",
                    "pck_ca": "platform-ca",
                    "quote_sha256": A1.quote_sha256,
                    "verifier": "intel-dcap",
                },
            },
            "machine_custody": {
                "custodian": "test-inventory",
                "inventory_ref": "https://inventory.invalid/tdx",
            },
        }],
    });
    let content = kv::content_hash(&document);
    let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
    document["chain"] = json!({
        "content_hash": content,
        "previous_transition_hash": kv::GENESIS_PREVIOUS,
        "transition_hash": transition,
    });
    let signature = signing_key().sign(kv::envelope::jcs(&document).as_bytes());
    document["signature"] = json!({
        "alg": "ed25519",
        "key_id": "throwaway-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    write(&format!("registry-{label}"), &document)
}

fn run(evidence: &str, registry: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"))
        .args([
            "verify",
            "--evidence",
            evidence,
            "--kds=false",
            "--ark",
            &fixture_path("ark.pem"),
            "--ask",
            &fixture_path("ask.pem"),
            "--vcek",
            &fixture_path("vcek_v11.pem"),
            "--registry",
            registry,
            "--amd-crl",
            &fixture_path("amd/crl_genoa.der"),
            "--now-iso",
            tdx::NOW,
        ])
        .args(extra)
        .output()
        .expect("run the verifier")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn tdx_failures(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter(|line| line.starts_with("FAIL ") && !line.starts_with("FAIL request-binding"))
        .collect()
}

#[test]
fn a_collateral_file_verifies_a_fresh_quote_from_a_listed_machine() {
    let key = public_key();
    let output = run(
        &evidence("fresh", &A2),
        &identity_registry("fresh", &[A1.piid]),
        &[
            "--signing-key",
            &key,
            "--tdx-collateral",
            &fixture_path("tdx/intel_collateral_20261208.json"),
            "--tdx-nonce",
            A2.nonce,
            "--intel-pcs=false",
        ],
    );
    let report = stdout(&output);
    assert!(
        tdx_failures(&report).is_empty(),
        "{report}\n{}",
        stderr(&output)
    );
    assert!(report.contains("PASS tdx-quote intel-dcap"), "{report}");
    assert!(report.contains("PASS tdx-evidence-binding"), "{report}");
    assert!(
        report.contains(&format!(
            "PASS tdx-machine-identity platform_instance_id allowlisted platform_instance_id={}",
            A1.piid
        )),
        "{report}"
    );
}

#[test]
fn an_unlisted_machine_fails_with_a_collateral_file() {
    let key = public_key();
    let output = run(
        &evidence("unlisted", &A2),
        &identity_registry("unlisted", &[B1.piid]),
        &[
            "--signing-key",
            &key,
            "--tdx-collateral",
            &fixture_path("tdx/intel_collateral_20261208.json"),
            "--tdx-nonce",
            A2.nonce,
        ],
    );
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(report.contains("PASS tdx-quote"), "{report}");
    assert_eq!(
        tdx_failures(&report),
        vec![format!(
            "FAIL registry rejected: tdx-machine-identity: platform_instance_id no match in active allowlist: {}",
            A1.piid
        )]
    );
}

#[test]
fn without_collateral_an_identity_record_fails_closed_and_makes_no_request() {
    let key = public_key();
    let output = run(
        &evidence("no-collateral", &A2),
        &identity_registry("no-collateral", &[A1.piid]),
        &[
            "--signing-key",
            &key,
            "--tdx-nonce",
            A2.nonce,
            "--intel-pcs=false",
        ],
    );
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(!report.contains("tdx-quote"), "{report}");
    assert!(
        !stderr(&output).contains("Intel collateral fetch"),
        "{}",
        stderr(&output)
    );
    assert_eq!(
        tdx_failures(&report),
        vec![
            "FAIL registry rejected: tdx-machine-identity: verified Intel PCK collateral is required (fail-closed)"
        ]
    );
}

#[test]
fn the_envelope_nonce_is_the_default_so_a_replayed_capture_fails() {
    let key = public_key();
    let output = run(
        &evidence("replay", &A1),
        &identity_registry("replay", &[A1.piid]),
        &[
            "--signing-key",
            &key,
            "--tdx-collateral",
            &fixture_path("tdx/intel_collateral_20261208.json"),
        ],
    );
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        report.contains(
            "FAIL tdx-evidence-binding: report_data: report_data[32..] is not the expected nonce"
        ),
        "{report}"
    );
    assert!(
        report.contains("SKIP tdx-machine-identity tdx-quote-unverified"),
        "{report}"
    );
    assert!(!report.contains("PASS tdx-machine-identity"), "{report}");
}

/// The published v3 registry (production key, built-in pin) has no identity
/// on any record: the result is UNPINNED as before, and the CLI asks for no
/// collateral although Intel PCS is enabled by default.
#[test]
fn the_published_v3_registry_stays_unpinned_and_needs_no_collateral() {
    let output = run(
        &evidence("v3", &A1),
        &fixture_path("tdx/registry_v3.json"),
        &[],
    );
    let report = stdout(&output);
    assert!(tdx_failures(&report).is_empty(), "{report}");
    assert!(
        report.contains("PASS registry-signature ed25519"),
        "{report}"
    );
    assert!(report.contains("PASS registry-match record "), "{report}");
    assert!(
        report.contains(
            "UNPINNED tdx-machine-identity legacy registry record (platform_instance_id not checked)"
        ),
        "{report}"
    );
    assert!(!report.contains("tdx-quote"), "{report}");
    assert!(!stderr(&output).contains("Intel"), "{}", stderr(&output));
}

#[test]
fn malformed_tdx_inputs_are_usage_errors() {
    let key = public_key();
    let evidence = evidence("usage", &A1);
    let registry = identity_registry("usage", &[A1.piid]);
    let collateral = fixture_path("tdx/intel_collateral_20261208.json");
    for extra in [
        vec!["--tdx-accept-tcb-status", "Revoked"],
        vec!["--tdx-accept-tcb-status", "Anything"],
        vec!["--tdx-collateral", &evidence],
        vec![
            "--tdx-collateral",
            &collateral,
            "--save-tdx-collateral",
            "/dev/null",
        ],
    ] {
        let mut args = vec!["--signing-key", key.as_str(), "--intel-pcs=false"];
        args.extend(&extra);
        let output = run(&evidence, &registry, &args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{extra:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn accepting_another_tcb_status_does_not_weaken_an_up_to_date_result() {
    let key = public_key();
    let output = run(
        &evidence("status", &A2),
        &identity_registry("status", &[A1.piid]),
        &[
            "--signing-key",
            &key,
            "--tdx-collateral",
            &fixture_path("tdx/intel_collateral_20261208.json"),
            "--tdx-nonce",
            A2.nonce,
            "--tdx-accept-tcb-status",
            "SWHardeningNeeded",
        ],
    );
    let report = stdout(&output);
    assert!(report.contains("tcb_status=UpToDate"), "{report}");
    assert!(report.contains("PASS tdx-machine-identity"), "{report}");
}
