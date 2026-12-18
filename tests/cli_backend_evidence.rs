//! CLI: `verify-backend` over the frozen 2026-12-17 header captures, offline.
//!
//! The header files are the `X-KubeTEE-Backend-Evidence` values as served, the
//! registry is the published revision 7 (checked against the built-in pinned
//! key) and the collateral is the frozen Intel collateral file. No test here
//! makes a network request: every run passes `--tdx-collateral` or
//! `--intel-pcs=false`.

use std::process::{Command, Output};

const NONCE_1: &str = "cd74fb40faba95e84caef4901d16450355947afed78a1131e3385b3bb4b9cf57";
const NONCE_2: &str = "273b72165fc70ea15b942faf400b35466cea45742de5e4a2af1abc822c824997";
const NOW: &str = "2026-12-17T11:00:00Z";

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn header_1() -> String {
    fixture("backend_evidence/kimi_20261217T104414Z.header.txt")
}

fn temp_file(label: &str, contents: &str) -> String {
    let path = std::env::temp_dir().join(format!(
        "kubetee-cli-backend-evidence-{label}-{}",
        std::process::id()
    ));
    std::fs::write(&path, contents).expect("write");
    path.to_string_lossy().into_owned()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"))
        .arg("verify-backend")
        .args(args)
        .output()
        .expect("run verifier")
}

/// A run on the first capture with the frozen collateral and time, plus
/// `extra`. The nonce and the registry are the caller's to choose.
fn offline(evidence: &str, nonce: &str, registry: &str, extra: &[&str]) -> Output {
    let collateral = fixture("backend_evidence/intel_collateral_20261217.json");
    let mut args = vec![
        "--backend-evidence",
        evidence,
        "--nonce",
        nonce,
        "--registry",
        registry,
        "--tdx-collateral",
        &collateral,
        "--now-iso",
        NOW,
    ];
    args.extend_from_slice(extra);
    run(&args)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const EXPECTED_PASS: &str = "\
PASS backend-evidence-format schema kubetee.tdx-evidence/1 tee tdx
PASS registry-signature ed25519
PASS registry-anti-rollback chain-links revision 7 transition f5ef9e61f43b42c9fffcdfbeb7a09e0470678162d3d65bc94e43359186745840 floor None
PASS tdx-quote intel-dcap pinned-root+crls+pck-chain+qe-report+quote-signature+tcb-info+qe-identity tcb_status=UpToDate advisories=- fmspc=00a06d080000 td_attributes=0000001000000000 (no DEBUG) trailing_zero_bytes=307
PASS tdx-evidence-binding report_data = SHA-256(statement)||nonce for the caller's nonce; statement purpose; keyset_digest; event log digests replay to RTMR0-3; the digest, report_data and epoch members equal the quote and its statement; statement issued_at=2026-12-17T10:44:14Z
PASS registry-match record kimi-k3.1-pro-mtls-evidence-freshgpu-3117f580-20261127-initdata-ed5d68f2 (mrtd, rtmr0-3 and mrconfigid read from the verified quote)
UNPINNED tdx-machine-identity the machine is not pinned: the matched record lists no machine_identity, so any genuine Intel TDX platform that launches these measurements passes (platform_instance_id of this quote, not checked: a41586c446ffbdf5b41e1b8781292405)
UNPROVEN backend-deployment-config the evidence carries no vm_config.initdata_toml: MRCONFIGID of the verified quote is ed5d68f2999a99e0df9a1537c756feab06bd6ba613e771668d6bc6f88f5c963354979cee3acd0616c8d7540a58cc5399 (it equals the mrconfigid of the matched signed record), but the InitData document it is the SHA-384 of was not presented, so its content was not checked
UNVERIFIED gpu-evidence present and not verified: count=8 arch=BLACKWELL evidence_digest=sha256:0cb00cf346aeac13044385de551e3f063e2c3d233ea53442aff2437973985eb2; the per-GPU reports are not in the evidence and the TDX quote does not cover this block
VERDICT PASS backend-evidence (not proven: machine identity, deployment config, GPU evidence)
";

#[test]
fn the_header_as_served_passes_end_to_end_against_the_published_registry() {
    let registry = fixture("backend_evidence/registry_v7.json");
    let output = offline(&header_1(), NONCE_1, &registry, &[]);
    assert_eq!(stdout(&output), EXPECTED_PASS, "{}", stderr(&output));
    // No check failed, and the verdict lists what was not proven: exit 3,
    // never the 0 of a complete pass.
    assert_eq!(output.status.code(), Some(3));

    // The floor a caller persisted from an earlier run.
    let output = offline(&header_1(), NONCE_1, &registry, &["--min-revision", "7"]);
    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
    assert!(stdout(&output).contains("revision 7 transition"));
    assert!(stdout(&output).contains("floor Some(7)"));
}

#[test]
fn the_decoded_object_and_the_whole_header_line_are_the_same_input() {
    let registry = fixture("backend_evidence/registry_v7.json");
    let value = std::fs::read_to_string(header_1()).expect("header fixture");
    let decoded = kubetee_attestation_verifier::decode_backend_evidence(&value)
        .expect("decodes")
        .to_string();
    for (label, contents) in [
        ("json", decoded),
        (
            "line",
            format!("X-KubeTEE-Backend-Evidence: {}\r\n", value.trim()),
        ),
        ("padded", format!("{}==", value.trim())),
    ] {
        let path = temp_file(label, &contents);
        let output = offline(&path, NONCE_1, &registry, &[]);
        assert_eq!(
            stdout(&output),
            EXPECTED_PASS,
            "{label}: {}",
            stderr(&output)
        );
        assert_eq!(output.status.code(), Some(3), "{label}");
        std::fs::remove_file(path).ok();
    }
}

#[test]
fn dropping_the_unsigned_gpu_block_gives_no_better_verdict_or_exit_code() {
    let registry = fixture("backend_evidence/registry_v7.json");
    let value = std::fs::read_to_string(header_1()).expect("header fixture");
    let mut evidence =
        kubetee_attestation_verifier::decode_backend_evidence(&value).expect("decodes");
    evidence
        .as_object_mut()
        .expect("an object")
        .remove("gpu")
        .expect("the capture carries a gpu block");
    let path = temp_file("no-gpu", &evidence.to_string());
    let output = offline(&path, NONCE_1, &registry, &[]);
    std::fs::remove_file(path).ok();

    let report = stdout(&output);
    let expected_verdict = EXPECTED_PASS.lines().last().expect("a verdict line");
    assert_eq!(report.lines().last(), Some(expected_verdict), "{report}");
    assert!(
        report.contains(
            "\nUNPROVEN gpu-evidence the evidence carries no gpu block: the block is not signed, \
             so its absence does not show that this backend has no GPUs, and nothing about its \
             GPUs was verified\n"
        ),
        "{report}"
    );
    assert!(!report.contains("SKIP gpu-evidence"), "{report}");
    assert_eq!(output.status.code(), Some(3), "{report}");
}

#[test]
fn a_nonce_that_is_not_the_callers_fails() {
    let registry = fixture("backend_evidence/registry_v7.json");
    let output = offline(&header_1(), NONCE_2, &registry, &[]);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(
        report.contains(
            "FAIL tdx-evidence-binding: report_data: report_data[32..] is not the expected nonce: \
             the quote was not minted for this request"
        ),
        "{report}"
    );
    assert!(
        report.ends_with("VERDICT FAIL backend-evidence\n"),
        "{report}"
    );

    // The other capture verifies under its own nonce and not under this one.
    let second = fixture("backend_evidence/kimi_20261217T104540Z.header.txt");
    assert_eq!(
        offline(&second, NONCE_2, &registry, &[]).status.code(),
        Some(3)
    );
    assert_eq!(
        offline(&second, NONCE_1, &registry, &[]).status.code(),
        Some(1)
    );
}

#[test]
fn there_is_no_run_without_intel_collateral() {
    let registry = fixture("backend_evidence/registry_v7.json");
    let output = run(&[
        "--backend-evidence",
        &header_1(),
        "--nonce",
        NONCE_1,
        "--registry",
        &registry,
        "--intel-pcs=false",
        "--now-iso",
        NOW,
    ]);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(
        report.contains(
            "FAIL tdx-quote: no Intel collateral: --intel-pcs=false and no --tdx-collateral FILE (fail-closed)"
        ),
        "{report}"
    );
    assert!(report.contains("SKIP registry-match tdx-quote-unverified"));
    assert!(!report.contains("PASS registry-match"), "{report}");
    assert!(!report.contains("PASS tdx-"), "{report}");
}

#[test]
fn an_older_published_registry_does_not_match_and_a_floor_refuses_it() {
    let stale = fixture("tdx/registry_v3.json");
    let output = offline(&header_1(), NONCE_1, &stale, &[]);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(
        report.contains(
            "FAIL registry-match: registry rejected: registry-no-match: live registers match no active record"
        ),
        "{report}"
    );

    let output = offline(&header_1(), NONCE_1, &stale, &["--min-revision", "7"]);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(report.contains("FAIL registry-anti-rollback: "), "{report}");
    assert!(
        report.contains("SKIP registry-match registry-unauthenticated"),
        "{report}"
    );
}

#[test]
fn the_callers_requirements_and_tcb_flags_apply() {
    let registry = fixture("backend_evidence/registry_v7.json");

    // The published record pins no machine: a caller that requires a pin fails.
    let output = offline(
        &header_1(),
        NONCE_1,
        &registry,
        &["--require-tdx-machine-identity"],
    );
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(
        report.contains(
            "FAIL tdx-machine-identity: the matched record pins no machine, and the caller requires one \
             (platform_instance_id of this quote: a41586c446ffbdf5b41e1b8781292405)"
        ),
        "{report}"
    );

    // Accepting one more TCB status changes no check for an UpToDate
    // platform, and the verdict line says that the caller accepts it.
    let output = offline(
        &header_1(),
        NONCE_1,
        &registry,
        &["--tdx-accept-tcb-status", "OutOfDate"],
    );
    assert_eq!(
        stdout(&output),
        EXPECTED_PASS.replace(
            "VERDICT PASS backend-evidence (not proven: ",
            "VERDICT PASS backend-evidence (the caller also accepts Intel TCB status OutOfDate, \
             this quote is UpToDate; not proven: "
        )
    );
    assert_eq!(output.status.code(), Some(3));

    // Revoked cannot be accepted, and an unknown status is a usage error.
    for status in ["Revoked", "Fine"] {
        let output = offline(
            &header_1(),
            NONCE_1,
            &registry,
            &["--tdx-accept-tcb-status", status],
        );
        assert_eq!(output.status.code(), Some(2), "{status}");
        assert!(stdout(&output).is_empty(), "{status}");
    }

    // A key that did not sign the registry.
    let output = offline(
        &header_1(),
        NONCE_1,
        &registry,
        &[
            "--signing-key",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ],
    );
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(report.contains("FAIL registry-signature: "), "{report}");
    assert!(!report.contains("PASS registry-match"), "{report}");
}

#[test]
fn input_that_cannot_be_read_is_a_usage_error_and_prints_no_verdict() {
    let registry = fixture("backend_evidence/registry_v7.json");
    let garbage = temp_file("garbage", "this is not a header value\n");
    let truncated_registry = temp_file("registry", "{\"schema\": \"kubetee.tee-meas");
    let empty = temp_file("empty", "\n");

    for (evidence, registry, needle) in [
        (garbage.as_str(), registry.as_str(), "not base64url"),
        (empty.as_str(), registry.as_str(), "is empty"),
        (
            header_1().as_str(),
            truncated_registry.as_str(),
            "cannot parse registry",
        ),
        (
            header_1().as_str(),
            "/nonexistent/registry.json",
            "cannot read",
        ),
    ] {
        let output = offline(evidence, NONCE_1, registry, &[]);
        assert_eq!(output.status.code(), Some(2), "{needle}");
        assert!(stdout(&output).is_empty(), "{needle}: {}", stdout(&output));
        assert!(stderr(&output).contains(needle), "{}", stderr(&output));
    }

    // The registry and the nonce are required arguments.
    let output = run(&["--backend-evidence", &header_1(), "--nonce", NONCE_1]);
    assert_eq!(output.status.code(), Some(2));
    let output = run(&["--backend-evidence", &header_1(), "--registry", &registry]);
    assert_eq!(output.status.code(), Some(2));

    for path in [garbage, truncated_registry, empty] {
        std::fs::remove_file(path).ok();
    }
}
