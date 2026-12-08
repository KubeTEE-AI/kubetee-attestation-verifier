//! CLI `--signing-key` / `--no-reference-signature` contract.
//!
//! Reference signature verification against a pinned key is what makes the
//! `attestation.machine_identity` block tamper-evident. Omitting
//! `--signing-key` FAILS CLOSED: the CLI verifies against the built-in pinned
//! `DEFAULT_SIGNING_KEY_B64URL`. Only the explicit `--no-reference-signature`
//! opt-out runs unpinned (legacy debugging), and identity-carrying references
//! still fail closed there. The two flags conflict.
use kubetee_attestation_verifier as kv;
use serde_json::Value;
use std::process::Command;

mod common;

const ISSUER: &str = "CoCo-Attestation-Service";
const PROFILE: &str = "tag:github.com,2024:confidential-containers/Trustee";
const NOW: &str = "2026-11-28T12:08:37Z";

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn write_reference(label: &str, reference: &Value) -> String {
    let path = std::env::temp_dir().join(format!(
        "kubetee-cli-signing-key-{label}-{}.json",
        std::process::id()
    ));
    std::fs::write(
        &path,
        serde_json::to_vec(reference).expect("serialize reference"),
    )
    .expect("write reference");
    path.to_string_lossy().into_owned()
}

fn reference_fixture() -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixture_path("reference_v11.json")).unwrap())
        .expect("reference JSON")
}

/// The fixture reference with its `signature` member stripped — the legacy
/// document form. With no explicit flags it must FAIL CLOSED (verified against
/// the built-in pinned key, no signature to check); only
/// `--no-reference-signature` may accept it unpinned.
fn write_unsigned_legacy_reference(label: &str) -> String {
    let mut reference = reference_fixture();
    reference
        .as_object_mut()
        .expect("reference object")
        .remove("signature");
    write_reference(label, &reference)
}

/// The fixture reference with one character of its Ed25519 signature flipped —
/// a post-signature tamper of an otherwise valid signed document.
fn write_tampered_signature_reference(label: &str) -> String {
    let mut reference = reference_fixture();
    let sig = reference
        .pointer("/signature/sig")
        .and_then(Value::as_str)
        .expect("signed fixture carries an ed25519 sig")
        .to_string();
    let mut flipped: Vec<u8> = sig.into_bytes();
    flipped[8] = if flipped[8] == b'A' { b'B' } else { b'A' };
    reference["signature"]["sig"] =
        Value::String(String::from_utf8(flipped).expect("base64url ascii"));
    write_reference(label, &reference)
}

/// The fixture reference carrying a machine-identity expectation
/// (`attestation.machine_identity` + `attestation.machine_custody`) — the
/// shape whose tamper-evidence depends entirely on reference-signature
/// verification.
fn write_identity_reference(label: &str) -> String {
    let mut reference = reference_fixture();
    reference
        .as_object_mut()
        .expect("reference object")
        .remove("signature");
    reference["attestation"]["machine_identity"] = serde_json::json!({
        "schema": "kubetee.snp-instance-identities/1",
        "policy": "required",
        "active": [{"type": "amd-sev-snp-chip-id", "chip_id": "ab".repeat(64)}],
        "revoked": [],
        "capture": {
            "captured_at": "2026-11-28T12:08:37Z",
            "source": "authenticated-snp-attestation-report",
            "report_sha256": format!("sha256:{}", "11".repeat(32)),
        },
    });
    reference["attestation"]["machine_custody"] = serde_json::json!({
        "custodian": "kubetee-hardware-inventory",
        "inventory_ref": "https://inventory.example.invalid/snp/instances",
    });
    write_reference(label, &reference)
}

fn verifier_command(reference_path: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"));
    command.args([
        "verify",
        "--evidence",
        &fixture_path("live_evidence_v11.json"),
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
        reference_path,
        "--now-iso",
        NOW,
        "--ear-jwks",
        &fixture_path("trustee_as_jwks_v11.json"),
        "--ear-issuer",
        ISSUER,
        "--ear-profile",
        PROFILE,
    ]);
    command
}

#[test]
fn omitted_signing_key_fails_closed_against_the_built_in_pinned_key() {
    let reference_path = write_unsigned_legacy_reference("omitted");
    let output = verifier_command(&reference_path)
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "omitting --signing-key must fail closed (built-in pinned key): an unsigned \
         reference has no signature to verify\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("FAIL reference-signature"),
        "the default verifies the reference signature and must FAIL an unsigned \
         reference:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("PASS reference-signature"),
        "an unsigned reference must never mint a reference-signature PASS:\n{stdout}"
    );
}

#[test]
fn signed_reference_verifies_under_the_built_in_default_key() {
    let reference_path = write_reference("signed", &reference_fixture());
    let output = verifier_command(&reference_path)
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.code() == Some(1)
            && common::only_v11_capture_age_failures(&stdout)
            && stdout.contains("PASS reference-signature ed25519"),
        "the built-in default key must pass the reference signature; the genuine \
         fixture's only failure is its old fixed context\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn tampered_signed_reference_fails_closed_by_default() {
    let reference_path = write_tampered_signature_reference("tampered");
    let output = verifier_command(&reference_path)
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "a tampered signature must fail closed under the default key\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("FAIL reference-signature"),
        "the reference-signature check is what catches the tamper:\n{stdout}"
    );
}

#[test]
fn explicit_no_reference_signature_is_the_only_unpinned_mode() {
    let reference_path = write_unsigned_legacy_reference("opt-out");
    let output = verifier_command(&reference_path)
        .args(["--no-reference-signature"])
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.code() == Some(1)
            && common::only_v11_capture_age_failures(&stdout)
            && stdout.contains("UNPINNED legacy reference"),
        "--no-reference-signature preserves the legacy unpinned behavior for \
         identity-less references; only the old fixed context fails\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("reference-signature"),
        "no reference-signature check may run in the explicit opt-out mode:\n{stdout}"
    );
}

#[test]
fn identity_carrying_reference_fails_closed_under_the_explicit_opt_out() {
    let reference_path = write_identity_reference("identity-opt-out");
    let output = verifier_command(&reference_path)
        .args(["--no-reference-signature"])
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "identity-carrying references still fail closed in the unpinned mode\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains(
            "snp-machine-identity: policy=required identity expectation is unauthenticated \
             without a pinned signing key (fail-closed)"
        ),
        "the identity decision must be withheld, never trusted from an unauthenticated \
         reference:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("PASS snp-machine-identity chip_id"),
        "an unauthenticated identity expectation must never mint an identity PASS:\n{stdout}"
    );
}

#[test]
fn identity_carrying_reference_fails_closed_by_default_when_unsigned() {
    let reference_path = write_identity_reference("identity-default");
    let output = verifier_command(&reference_path)
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "the default key must fail closed on an unsigned identity-carrying reference\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("FAIL reference-signature"),
        "default verification must reject the unsigned reference:\n{stdout}"
    );
    assert!(
        stdout.contains("SKIP snp-machine-identity reference-unauthenticated"),
        "the identity decision is withheld, never derived from an unauthenticated \
         reference:\n{stdout}"
    );
    assert!(
        !stdout.contains("PASS snp-machine-identity chip_id"),
        "an unauthenticated identity expectation must never mint an identity PASS:\n{stdout}"
    );
}

#[test]
fn explicit_signing_key_still_enforces_the_reference_signature() {
    let reference_path = write_unsigned_legacy_reference("pinned");
    let output = verifier_command(&reference_path)
        .args(["--signing-key", kv::registry::DEFAULT_SIGNING_KEY_B64URL])
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.code() == Some(1) && stdout.contains("FAIL reference-signature"),
        "pinning the signing key must fail closed on a reference that does not verify \
         under it — this check is what makes the identity block tamper-evident\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn conflicting_signing_key_and_opt_out_flags_are_a_usage_error() {
    let reference_path = write_unsigned_legacy_reference("conflict");
    let output = verifier_command(&reference_path)
        .args([
            "--signing-key",
            kv::registry::DEFAULT_SIGNING_KEY_B64URL,
            "--no-reference-signature",
        ])
        .output()
        .expect("run verifier CLI");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(2),
        "--signing-key and --no-reference-signature must be rejected as conflicting \
         flags (usage error)\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("cannot be used with"),
        "the usage error must name the conflict:\nstderr: {stderr}"
    );
}
