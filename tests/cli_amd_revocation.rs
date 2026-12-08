//! The CLI's AMD revocation and signing-key flags. No network: every run
//! passes `--amd-crl`, or is refused before a CRL would be fetched.

use std::process::{Command, Output};

const CRL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/amd/crl_genoa.der"
);
const MILAN_CRL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/amd/crl_milan.der"
);
const EVIDENCE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/live_evidence_v4.json"
);

fn run(extra: &[&str]) -> (Output, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"))
        .args(["verify", "--evidence", EVIDENCE, "--kds=false"])
        .args(extra)
        .output()
        .expect("run verifier CLI");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    (output, stdout)
}

#[test]
fn an_offline_crl_file_passes_the_revocation_check() {
    let (_, stdout) = run(&["--amd-crl", CRL, "--now-iso", "2026-12-08T00:00:00Z"]);
    assert!(
        stdout.contains("PASS amd-signing-key VCEK (accepted: VCEK)")
            && stdout.contains("PASS amd-revocation ARK-Genoa CRL number 13"),
        "{stdout}"
    );
}

#[test]
fn a_pem_crl_file_is_read_too() {
    use base64::Engine as _;
    let der = std::fs::read(CRL).unwrap();
    let path = std::env::temp_dir().join(format!("kubetee-crl-{}.pem", std::process::id()));
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    std::fs::write(
        &path,
        format!("-----BEGIN X509 CRL-----\n{b64}\n-----END X509 CRL-----\n"),
    )
    .unwrap();
    let (_, stdout) = run(&[
        "--amd-crl",
        path.to_str().unwrap(),
        "--now-iso",
        "2026-12-08T00:00:00Z",
    ]);
    let _ = std::fs::remove_file(&path);
    assert!(stdout.contains("PASS amd-revocation ARK-Genoa"), "{stdout}");
}

#[test]
fn an_unreadable_stale_or_foreign_crl_fails_the_verdict() {
    for (crl, now, expected) in [
        (
            "/nonexistent/amd.crl",
            "2026-12-08T00:00:00Z",
            "FAIL amd-revocation: no AMD CRL: cannot read --amd-crl /nonexistent/amd.crl",
        ),
        (
            CRL,
            "2027-02-01T00:00:00Z",
            "FAIL amd-revocation: AMD CRL is stale",
        ),
        (
            MILAN_CRL,
            "2026-12-08T00:00:00Z",
            "FAIL amd-revocation: AMD CRL issuer is not the pinned ARK-Genoa",
        ),
    ] {
        let (output, stdout) = run(&["--amd-crl", crl, "--now-iso", now]);
        assert_eq!(output.status.code(), Some(1), "{stdout}");
        assert!(stdout.contains(expected), "{expected}:\n{stdout}");
    }
}

#[test]
fn a_vlek_only_caller_refuses_a_vcek_report_without_fetching_a_crl() {
    // No --amd-crl: the report's key is not accepted, so nothing is fetched.
    let (output, stdout) = run(&[
        "--accept-signing-key",
        "vlek",
        "--now-iso",
        "2026-12-08T00:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains(
            "FAIL amd-chain: report is signed by the VCEK; accepted signing keys: VLEK (fail-closed)"
        ) && stdout.contains("SKIP amd-revocation amd-chain-unverified"),
        "{stdout}"
    );
}

#[test]
fn accepting_both_keys_still_verifies_a_vcek_report() {
    let (_, stdout) = run(&[
        "--accept-signing-key",
        "vcek,vlek",
        "--amd-crl",
        CRL,
        "--now-iso",
        "2026-12-08T00:00:00Z",
    ]);
    assert!(
        stdout.contains("PASS amd-signing-key VCEK (accepted: VCEK, VLEK)"),
        "{stdout}"
    );
}

#[test]
fn an_unknown_signing_key_name_is_a_usage_error() {
    let (output, _) = run(&["--accept-signing-key", "csvcek", "--amd-crl", CRL]);
    assert_eq!(output.status.code(), Some(2));
}
