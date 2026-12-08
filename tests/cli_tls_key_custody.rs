//! CLI default for TLS-key custody: whenever `--tls-leaf` is given, the
//! connection's key must be the quote-bound per-boot key, so a client that
//! omits a flag still gets the zero-operator-possession check. Only the
//! explicit `--allow-kbs-tls-key` opt-out reports a KBS-released serving key
//! as UNPROVEN, and it conflicts with `--require-guest-tls-key`.
use base64::Engine;
use std::process::{Command, Output};

mod common;

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// The captured gateway leaf: its key is a KBS-released serving key, not the
/// quote-bound per-boot key of the captured evidence.
fn kbs_leaf_path(label: &str) -> String {
    let der = common::B64
        .decode(common::TLS_LEAF_B64.trim())
        .expect("fixture leaf is base64");
    let path = std::env::temp_dir().join(format!(
        "kubetee-cli-custody-{label}-{}.der",
        std::process::id()
    ));
    std::fs::write(&path, der).expect("write leaf");
    path.display().to_string()
}

fn verify(extra: &[&str], label: &str) -> (Output, String) {
    let leaf = kbs_leaf_path(label);
    let output = Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"))
        .args([
            "verify",
            "--evidence",
            &fixture_path("live_evidence_v4.json"),
            "--kds=false",
            "--amd-crl",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/amd/crl_genoa.der"
            ),
            "--now-iso",
            "2026-12-08T00:00:00Z",
            "--tls-leaf",
            &leaf,
        ])
        .args(extra)
        .output()
        .expect("run verifier CLI");
    let _ = std::fs::remove_file(&leaf);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    (output, stdout)
}

fn has_line(report: &str, prefix: &str) -> bool {
    report.lines().any(|line| line.starts_with(prefix))
}

#[test]
fn a_supplied_leaf_must_carry_the_quote_bound_key_by_default() {
    let (output, stdout) = verify(&[], "default");
    assert!(has_line(&stdout, "FAIL tls-key-custody:"), "{stdout}");
    assert!(!has_line(&stdout, "UNPROVEN tls-key-custody"), "{stdout}");
    assert!(stdout.contains("VERDICT FAIL"), "{stdout}");
    assert_eq!(output.status.code(), Some(1), "{stdout}");
}

#[test]
fn the_explicit_opt_out_reports_a_kbs_released_key_as_unproven() {
    let (_, stdout) = verify(&["--allow-kbs-tls-key"], "opt-out");
    assert!(has_line(&stdout, "UNPROVEN tls-key-custody:"), "{stdout}");
    assert!(!has_line(&stdout, "FAIL tls-key-custody"), "{stdout}");
}

#[test]
fn the_opt_out_conflicts_with_requiring_the_guest_key() {
    let (output, stdout) = verify(
        &["--allow-kbs-tls-key", "--require-guest-tls-key"],
        "conflict",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stdout}{stderr}");
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

/// A `--tls-leaf` that cannot be read is an IO error (exit 2), never a
/// silently skipped TLS check, with or without the opt-out.
#[test]
fn an_unreadable_leaf_is_an_io_error_not_a_skipped_check() {
    for extra in [&[][..], &["--allow-kbs-tls-key"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"))
            .args([
                "verify",
                "--evidence",
                &fixture_path("live_evidence_v4.json"),
                "--kds=false",
                "--amd-crl",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/amd/crl_genoa.der"
                ),
                "--now-iso",
                "2026-12-08T00:00:00Z",
                "--tls-leaf",
                "/nonexistent/kubetee-tls-leaf.der",
            ])
            .args(extra)
            .output()
            .expect("run verifier CLI");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(2), "{extra:?}: {stdout}{stderr}");
        assert!(stderr.contains("cannot read TLS leaf"), "{stderr}");
        assert!(!stdout.contains("VERDICT"), "{stdout}");
    }
}
