//! The evidence of the response headers, in both forms the gateway serves:
//! `X-KubeTEE-Attestation-SNP` in one value (the default) and the short values
//! a client gets with `X-KubeTEE-Evidence-Format: compact`.
//!
//! The golden files were written by the gateway's own code from evidence this
//! repository already publishes (`tests/fixtures/evidence_headers/SOURCES.md`).
//! The gateway capture predates the keyset-bound context, so no run over it can
//! pass: as in `live_v11.rs`, the tests require exactly that rejection and no
//! other. The binding itself is covered with a synthetic envelope, whose report
//! carries no AMD signature.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::process::{Command, Output};

mod common;

const DEFAULT: &str = include_str!("fixtures/evidence_headers/gateway_v11.default.headers.txt");
const COMPACT: &str = include_str!("fixtures/evidence_headers/gateway_v11.compact.headers.txt");
const ENVELOPE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");
const BACKEND_WHOLE: &str =
    include_str!("fixtures/backend_evidence/kimi_20261217T104414Z.header.txt");
const BACKEND_PARTS: &str =
    include_str!("fixtures/evidence_headers/kimi_20261217T104414Z.compact.headers.txt");
const CRL: &[u8] = include_bytes!("fixtures/amd/crl_genoa.der");
const NOW: &str = "2026-11-28T12:08:37Z";
const BACKEND: &str = "x-kubetee-backend-evidence";
const SNP: &str = "x-kubetee-attestation-snp";

type Fields = Vec<(String, String)>;

/// Header lines as `(name, value)`, without the status line.
fn fields(text: &str) -> Fields {
    text.lines()
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

fn text(fields: &Fields) -> String {
    let lines: String = fields
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    format!("HTTP/2 200\r\n{lines}\r\n")
}

fn value<'a>(fields: &'a mut Fields, name: &str) -> &'a mut String {
    let found = fields.iter_mut().find(|(field, _)| field == name);
    &mut found.unwrap_or_else(|| panic!("no header {name}")).1
}

fn without(mut fields: Fields, name: &str) -> Fields {
    let before = fields.len();
    fields.retain(|(field, _)| field != name);
    assert_eq!(fields.len() + 1, before, "no header {name}");
    fields
}

fn with(mut fields: Fields, name: &str, value: &str) -> Fields {
    fields.push((name.to_string(), value.to_string()));
    fields
}

/// Swap one character of a base64 value for another, away from the ends.
fn flip(value: &mut String) {
    let at = value.len() / 2;
    let other = if &value[at..=at] == "A" { "B" } else { "A" };
    value.replace_range(at..=at, other);
}

fn capture_nonce() -> String {
    let envelope: Value = serde_json::from_str(ENVELOPE).unwrap();
    envelope["nonce"].as_str().unwrap().to_string()
}

/// The capture's reference with the TCB minimum of its time, signed with a
/// key made for tests.
fn reference() -> (Value, String) {
    let signing = SigningKey::from_bytes(&[0x52; 32]);
    let mut reference: Value = serde_json::from_str(REFERENCE).unwrap();
    common::add_fixture_tcb_minimum(&mut reference);
    reference.as_object_mut().unwrap().remove("signature");
    let signature = signing.sign(kv::envelope::jcs(&reference).as_bytes());
    reference["signature"] = json!({
        "alg": "ed25519",
        "key_id": "evidence-headers-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    let key = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
    (reference, key)
}

fn verify(headers: &str, nonce: &str, leaf: Option<&[u8]>) -> kv::GatewayVerdict {
    let evidence = kv::read_gateway_evidence(headers).expect("the headers read");
    let (reference, key) = reference();
    kv::verify_gateway_evidence(&kv::GatewayEvidenceInput {
        evidence: &evidence,
        nonce_hex: nonce,
        accepted_signing_keys: Default::default(),
        amd_crl: kv::AmdCrlInput::Der(CRL),
        reference: &reference,
        signing_key_b64url: &key,
        min_reference_version: None,
        tls_leaf_der: leaf,
        now_iso: Some(NOW),
    })
}

fn failures(verdict: &kv::GatewayVerdict) -> Vec<&str> {
    let lines = verdict.lines.iter().map(String::as_str);
    lines.filter(|line| line.starts_with("FAIL ")).collect()
}

/// The refusal of a header block, or a panic when it reads.
fn refusal(fields: &Fields) -> String {
    match kv::read_gateway_evidence(&text(fields)) {
        Ok(_) => panic!("the headers were accepted"),
        Err(e) => e.to_string(),
    }
}

/// An envelope as the compact headers a gateway would send for it.
fn compact_fields(envelope: &kv::Envelope) -> Fields {
    let proof = envelope.key_possession.as_ref().unwrap();
    let labels: Vec<&str> = envelope
        .cert_chain
        .iter()
        .map(|entry| entry.cert_type.as_str())
        .collect();
    let mut out: Vec<(String, String)> = [
        ("x-kubetee-nonce", envelope.nonce.clone()),
        ("x-kubetee-attestation-tee", "snp".to_string()),
        ("x-kubetee-report-data-input", kv::PURPOSE_V2.to_string()),
        (
            "x-kubetee-attestation-report-data",
            common::B64.encode(envelope.snp.report_data),
        ),
        (
            "x-kubetee-attestation-snp-encoding",
            "base64url-parts".to_string(),
        ),
        (
            "x-kubetee-attestation-snp-report",
            URL_SAFE_NO_PAD.encode(kv::snp::report_bytes(&envelope.snp).unwrap()),
        ),
        ("x-kubetee-attestation-snp-certs", labels.join(",")),
        (
            "x-kubetee-binding-version",
            envelope.bindings.version.clone(),
        ),
        (
            "x-kubetee-binding-statement",
            envelope.bindings.report_data_statement.clone(),
        ),
        (
            "x-kubetee-binding-keyset-digest",
            envelope.bindings.keyset_digest.clone(),
        ),
        ("x-kubetee-key-possession-input", proof.input.clone()),
        ("x-kubetee-key-possession-alg", proof.alg.clone()),
        (
            "x-kubetee-key-possession-signature",
            proof.signature_b64.clone(),
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value))
    .collect();
    for (index, entry) in envelope.cert_chain.iter().enumerate() {
        out.push((
            format!("{SNP}-cert-{}", index + 1),
            URL_SAFE_NO_PAD.encode(&entry.der),
        ));
    }
    out
}

// ----- reading ---------------------------------------------------------------

#[test]
fn both_forms_read_as_the_evidence_of_the_envelope() {
    let envelope = kv::parse_envelope(ENVELOPE).unwrap();
    for (label, headers, encoding) in [
        ("default", DEFAULT, "base64url-json"),
        ("compact", COMPACT, "base64url-parts"),
    ] {
        let evidence = kv::read_gateway_evidence(headers).expect(label);
        assert_eq!(evidence.encoding, encoding, "{label}");
        assert_eq!(
            kv::snp::report_bytes(&evidence.snp).unwrap(),
            kv::snp::report_bytes(&envelope.snp).unwrap(),
            "{label}"
        );
        let chain = |entries: &[kv::CertEntry]| -> Vec<(String, Vec<u8>)> {
            let entries = entries.iter();
            entries
                .map(|entry| (entry.cert_type.clone(), entry.der.clone()))
                .collect()
        };
        assert_eq!(
            chain(&evidence.cert_chain),
            chain(&envelope.cert_chain),
            "{label}"
        );
        assert_eq!(evidence.nonce, envelope.nonce, "{label}");
        assert_eq!(
            evidence.bindings.report_data_statement, envelope.bindings.report_data_statement,
            "{label}"
        );
        assert_eq!(
            evidence.key_possession.unwrap().signature_b64,
            envelope.key_possession.as_ref().unwrap().signature_b64,
            "{label}"
        );
    }
}

#[test]
fn only_the_compact_form_fits_a_client_with_a_limit_of_8190_bytes_a_value() {
    let longest = |headers: &str| fields(headers).iter().map(|(_, v)| v.len()).max().unwrap();
    assert!(longest(DEFAULT) > 8190, "{}", longest(DEFAULT));
    assert!(longest(COMPACT) <= 6000, "{}", longest(COMPACT));
    assert!(longest(BACKEND_PARTS) <= 6000, "{}", longest(BACKEND_PARTS));
}

#[test]
fn the_final_answer_of_a_file_with_several_header_blocks_is_read() {
    let file = format!("HTTP/1.1 100 Continue\r\nx-kubetee-nonce: other\r\n\r\n{COMPACT}");
    let evidence = kv::read_gateway_evidence(&file).unwrap();
    assert_eq!(evidence.nonce, capture_nonce());
}

#[test]
fn text_after_the_headers_is_refused() {
    // `curl -i` saves the answer too, and a model can write a header line.
    let file = format!("{COMPACT}x-kubetee-nonce: {}\r\n", "0".repeat(64));
    let refused = kv::read_gateway_evidence(&file).unwrap_err().to_string();
    assert!(refused.contains("after the headers"), "{refused}");
}

#[test]
fn a_missing_compact_header_is_refused() {
    let all = fields(COMPACT);
    assert!(kv::read_gateway_evidence(&text(&all)).is_ok());
    for name in all.iter().map(|(name, _)| name) {
        if ["content-type", "x-kubetee-runtime-class"].contains(&name.as_str())
            || name.starts_with("x-kubetee-key-possession-")
        {
            continue; // not evidence, or its own check (below)
        }
        let refused = refusal(&without(all.clone(), name));
        assert!(
            refused.to_ascii_lowercase().contains(name.as_str()),
            "{name}: {refused}"
        );
    }
}

#[test]
fn a_repeated_an_extra_and_a_mixed_header_are_refused() {
    let compact = fields(COMPACT);
    let cert = value(&mut compact.clone(), &format!("{SNP}-cert-1")).clone();
    let default_value = value(&mut fields(DEFAULT), SNP).clone();
    for (label, changed, expected) in [
        (
            "the same header twice",
            with(compact.clone(), &format!("{SNP}-cert-1"), &cert),
            "more than once",
        ),
        (
            "one certificate more than the list names",
            with(compact.clone(), &format!("{SNP}-cert-4"), &cert),
            "cert-4",
        ),
        (
            "both forms in one answer",
            with(compact.clone(), SNP, &default_value),
            "both forms",
        ),
        (
            "a compact part beside the default form",
            with(fields(DEFAULT), &format!("{SNP}-cert-1"), &cert),
            "both forms",
        ),
    ] {
        let refused = refusal(&changed).to_ascii_lowercase();
        assert!(refused.contains(expected), "{label}: {refused}");
    }
}

#[test]
fn malformed_values_are_refused() {
    for (name, replacement) in [
        (format!("{SNP}-encoding"), "base64url-zlib"),
        (format!("{SNP}-report"), "AAAA"),
        (format!("{SNP}-report"), "not base64"),
        (format!("{SNP}-certs"), "VCEK,ASK"),
        (format!("{SNP}-certs"), "VCEK,,ARK"),
        (format!("{SNP}-certs"), "none"),
        (format!("{SNP}-cert-2"), ""),
        ("x-kubetee-attestation-tee".to_string(), "tdx"),
        ("x-kubetee-attestation-report-data".to_string(), "AAAA"),
    ] {
        let mut changed = fields(COMPACT);
        *value(&mut changed, &name) = replacement.to_string();
        let refused = refusal(&changed).to_ascii_lowercase();
        assert!(
            refused.contains(name.trim_end_matches("s")),
            "{name}={replacement:?}: {refused}"
        );
    }
}

#[test]
fn a_default_value_whose_raw_report_is_not_its_report_is_refused() {
    let mut changed = fields(DEFAULT);
    let evidence = value(&mut changed, SNP);
    let mut document: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(evidence.as_str()).unwrap()).unwrap();
    document["attestation_report"]["vmpl"] = json!(1);
    *evidence = URL_SAFE_NO_PAD.encode(document.to_string());
    let refused = refusal(&changed);
    assert!(refused.contains("raw_report"), "{refused}");
}

// ----- verifying ---------------------------------------------------------------

#[test]
fn both_forms_get_the_same_checks_and_the_same_result() {
    let nonce = capture_nonce();
    let default = verify(DEFAULT, &nonce, None);
    let compact = verify(COMPACT, &nonce, None);
    assert_eq!(default.lines[1..], compact.lines[1..]);
    assert!(default.lines[0].contains("base64url-json"));
    assert!(compact.lines[0].contains("base64url-parts"));
    let report = compact.report();
    assert!(
        common::only_fixed_context_binding_failure(&report),
        "the capture must fail only its retired fixed context:\n{report}"
    );
    for check in [
        "PASS protocol-label",
        "PASS amd-chain ark->ask->vcek",
        "PASS amd-revocation",
        "PASS reference-signature",
        "PASS reference-measurement",
        "PASS snp-guest-policy",
        "PASS snp-vmpl",
        "PASS snp-tcb-minimum",
        "PASS key-possession",
    ] {
        assert!(report.contains(check), "{check}:\n{report}");
    }
    assert_eq!(compact.exit_code(), 1);
}

#[test]
fn the_binding_the_possession_and_the_connection_key_hold_for_the_callers_nonce() {
    let key = common::BootKey::from_seed(0x21);
    let nonce = common::nonce_hex(0xa7);
    let headers = text(&compact_fields(&common::v2_keyset_bound_envelope(
        &key, &nonce,
    )));
    let leaf = common::leaf_for(&key, "llm.kubetee.ai");
    let verdict = verify(&headers, &nonce, Some(&leaf));
    let report = verdict.report();
    for check in [
        "PASS request-binding",
        "PASS key-possession",
        "PASS tls-key-custody",
    ] {
        assert!(report.contains(check), "{check}:\n{report}");
    }
    // The report data was rewritten for this test, so AMD's signature is gone.
    assert!(
        report.contains("FAIL amd-chain") && !verdict.pass,
        "{report}"
    );

    // A nonce the caller did not send, and a connection with another key.
    let other = verify(&headers, &common::nonce_hex(0xa8), Some(&leaf)).report();
    assert!(other.contains("FAIL request-binding"), "{other}");
    let other_leaf = common::leaf_for(&common::BootKey::from_seed(0x41), "llm.kubetee.ai");
    let other = verify(&headers, &nonce, Some(&other_leaf)).report();
    assert!(other.contains("FAIL tls-key-custody"), "{other}");
    assert!(other.contains("PASS request-binding"), "{other}");
}

#[test]
fn a_changed_header_fails_its_check() {
    let key = common::BootKey::from_seed(0x21);
    let nonce = common::nonce_hex(0xa7);
    let bound = compact_fields(&common::v2_keyset_bound_envelope(&key, &nonce));
    assert!(
        verify(&text(&bound), &nonce, None)
            .report()
            .contains("PASS request-binding")
    );
    let zeros = "0".repeat(64);
    for (name, replacement, check) in [
        (
            "x-kubetee-nonce",
            zeros.clone(),
            "FAIL request-binding: X-KubeTEE-Nonce",
        ),
        (
            "x-kubetee-attestation-report-data",
            common::B64.encode([7u8; 64]),
            "FAIL request-binding: X-KubeTEE-Attestation-Report-Data",
        ),
        (
            "x-kubetee-binding-keyset-digest",
            format!("sha256:{zeros}"),
            "FAIL request-binding",
        ),
        (
            "x-kubetee-binding-version",
            "kubetee.attestation.v1".to_string(),
            "FAIL protocol-label",
        ),
        (
            "x-kubetee-report-data-input",
            "kubetee.attestation.v1".to_string(),
            "FAIL protocol-label",
        ),
        (
            "x-kubetee-key-possession-alg",
            "none".to_string(),
            "FAIL key-possession",
        ),
        (
            "x-kubetee-key-possession-signature",
            common::B64.encode(common::BootKey::from_seed(0x41).sign(&[7u8; 64])),
            "FAIL key-possession",
        ),
    ] {
        let mut changed = bound.clone();
        *value(&mut changed, name) = replacement;
        let report = verify(&text(&changed), &nonce, None).report();
        assert!(report.contains(check), "{name}:\n{report}");
    }
    let mut no_proof = bound.clone();
    no_proof.retain(|(name, _)| !name.starts_with("x-kubetee-key-possession-"));
    let report = verify(&text(&no_proof), &nonce, None).report();
    assert!(report.contains("FAIL key-possession"), "{report}");
}

#[test]
fn a_changed_report_or_certificate_fails_the_amd_chain() {
    let nonce = capture_nonce();
    let control = verify(COMPACT, &nonce, None);
    assert!(control.report().contains("PASS amd-chain"));
    for name in ["report", "cert-1", "cert-2", "cert-3"] {
        let mut changed = fields(COMPACT);
        flip(value(&mut changed, &format!("{SNP}-{name}")));
        // Either the bytes no longer read as a report, or the chain fails.
        match kv::read_gateway_evidence(&text(&changed)) {
            Err(e) => assert!(name == "report", "{name}: {e}"),
            Ok(_) => {
                let report = verify(&text(&changed), &nonce, None).report();
                assert!(report.contains("FAIL amd-chain"), "{name}:\n{report}");
            }
        }
    }
    // Certificates under each other's label.
    let mut swapped = fields(COMPACT);
    let first = value(&mut swapped, &format!("{SNP}-cert-1")).clone();
    let second = value(&mut swapped, &format!("{SNP}-cert-2")).clone();
    *value(&mut swapped, &format!("{SNP}-cert-1")) = second;
    *value(&mut swapped, &format!("{SNP}-cert-2")) = first;
    let report = verify(&text(&swapped), &nonce, None).report();
    assert!(report.contains("FAIL amd-chain"), "{report}");
}

#[test]
fn the_report_of_another_answer_fails_the_binding() {
    let key = common::BootKey::from_seed(0x21);
    let (nonce, other_nonce) = (common::nonce_hex(0xa7), common::nonce_hex(0xa8));
    let mut mixed = compact_fields(&common::v2_keyset_bound_envelope(&key, &nonce));
    let mut other = compact_fields(&common::v2_keyset_bound_envelope(&key, &other_nonce));
    for name in [
        format!("{SNP}-report"),
        "x-kubetee-attestation-report-data".to_string(),
    ] {
        *value(&mut mixed, &name) = value(&mut other, &name).clone();
    }
    let verdict = verify(&text(&mixed), &nonce, None);
    let failed = failures(&verdict).join("\n");
    assert!(failed.contains("FAIL request-binding"), "{failed}");
    assert!(failed.contains("FAIL key-possession"), "{failed}");
}

#[test]
fn an_answer_without_certificates_fails_closed() {
    let mut bare = fields(COMPACT);
    bare.retain(|(name, _)| !name.starts_with(&format!("{SNP}-cert-")));
    *value(&mut bare, &format!("{SNP}-certs")) = "none".to_string();
    let report = verify(&text(&bare), &capture_nonce(), None).report();
    assert!(report.contains("FAIL amd-chain"), "{report}");
}

#[test]
fn what_the_headers_do_not_carry_is_named_and_is_never_exit_code_0() {
    let verdict = verify(COMPACT, &capture_nonce(), None);
    let report = verdict.report();
    for line in [
        "UNPROVEN deployment-config",
        "UNPROVEN keyset",
        "UNPROVEN tls-key-custody",
    ] {
        assert!(report.contains(line), "{line}:\n{report}");
    }
    // The reference of that day pins no machine.
    assert_eq!(
        verdict.not_proven,
        [
            "keyset",
            "deployment config",
            "machine identity",
            "TLS key custody"
        ]
    );
    let passed = kv::GatewayVerdict {
        pass: true,
        ..verdict
    };
    assert_eq!(passed.exit_code(), 3);
    let complete = kv::GatewayVerdict {
        not_proven: vec![],
        ..passed
    };
    assert_eq!(complete.exit_code(), 0);
}

// ----- a value split into parts ------------------------------------------------

#[test]
fn a_split_value_joins_to_the_value_that_was_split() {
    let whole = BACKEND_WHOLE.trim();
    let name = kv::BACKEND_EVIDENCE_HEADER;
    // assert! and not assert_eq!: a failure must not print the evidence.
    let reads_as_whole =
        |headers: &str| kv::header_value(headers, name).unwrap().as_deref() == Some(whole);
    assert!(reads_as_whole(BACKEND_PARTS));
    assert!(reads_as_whole(&text(&vec![(
        name.to_string(),
        whole.to_string()
    )])));
    assert!(kv::header_value(COMPACT, name).unwrap().is_none());
    let absent = kv::decode_backend_evidence(COMPACT)
        .unwrap_err()
        .to_string();
    assert!(absent.contains("carry no X-KubeTEE-Backend-Evidence"));
}

#[test]
fn cut_mixed_reordered_and_changed_parts_are_refused() {
    let parts = fields(BACKEND_PARTS);
    let part = |n: usize| format!("{BACKEND}-part-{n}");
    let count = format!("{BACKEND}-parts");
    let digest = value(&mut parts.clone(), &count)
        .split_once("sha256=")
        .unwrap()
        .1
        .to_string();
    let mut swapped = parts.clone();
    let (first, second) = (
        value(&mut swapped, &part(1)).clone(),
        value(&mut swapped, &part(2)).clone(),
    );
    *value(&mut swapped, &part(1)) = second;
    *value(&mut swapped, &part(2)) = first;
    let mut changed = parts.clone();
    flip(value(&mut changed, &part(2)));
    let set_count = |text: String| {
        let mut fields = parts.clone();
        *value(&mut fields, &count) = text;
        fields
    };
    let other = Sha256::digest(b"another value");
    for (label, fields) in [
        (
            "the first part is missing",
            without(parts.clone(), &part(1)),
        ),
        ("the last part is missing", without(parts.clone(), &part(3))),
        ("the count is missing", without(parts.clone(), &count)),
        (
            "one part more than the count",
            with(parts.clone(), &part(4), "AAAA"),
        ),
        ("a part twice", with(parts.clone(), &part(2), "AAAA")),
        ("a part 0", with(parts.clone(), &part(0), "AAAA")),
        ("two parts swapped", swapped),
        ("one character changed", changed),
        (
            "the whole value beside its parts",
            with(parts.clone(), BACKEND, BACKEND_WHOLE.trim()),
        ),
        (
            "a digest of another value",
            set_count(format!("3;sha256={}", hex::encode(other))),
        ),
        ("no digest", set_count("3".to_string())),
        (
            "a short digest",
            set_count(format!("3;sha256={}", &digest[..32])),
        ),
        ("a count of 0", set_count(format!("0;sha256={digest}"))),
        ("a count of 2", set_count(format!("2;sha256={digest}"))),
        ("a count of +3", set_count(format!("+3;sha256={digest}"))),
        (
            "a huge count",
            set_count(format!("99999999999999999999;sha256={digest}")),
        ),
    ] {
        let read = kv::header_value(&text(&fields), kv::BACKEND_EVIDENCE_HEADER);
        assert!(read.is_err(), "{label}: accepted");
        // `verify-backend` reads its input with this function.
        assert!(
            kv::decode_backend_evidence(&text(&fields)).is_err(),
            "{label}: decoded"
        );
    }
}

// ----- the command line ----------------------------------------------------------

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn temp_file(label: &str, contents: &str) -> String {
    let path = std::env::temp_dir().join(format!(
        "kubetee-evidence-headers-{label}-{}",
        std::process::id()
    ));
    std::fs::write(&path, contents).expect("write");
    path.to_string_lossy().into_owned()
}

fn run(command: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kubetee-attestation-verifier"))
        .arg(command)
        .args(args)
        .output()
        .expect("run verifier")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn verify_headers(headers: &str, extra: &[&str]) -> Output {
    let (nonce, reference, crl) = (
        capture_nonce(),
        fixture("reference_v11.json"),
        fixture("amd/crl_genoa.der"),
    );
    let mut args = vec![
        "--headers",
        headers,
        "--nonce",
        &nonce,
        "--reference",
        &reference,
        "--amd-crl",
        &crl,
        "--now-iso",
        NOW,
    ];
    args.extend_from_slice(extra);
    run("verify-headers", &args)
}

#[test]
fn cli_verify_headers_reads_both_forms() {
    let default = verify_headers(
        &fixture("evidence_headers/gateway_v11.default.headers.txt"),
        &[],
    );
    let compact = verify_headers(
        &fixture("evidence_headers/gateway_v11.compact.headers.txt"),
        &[],
    );
    for (label, output) in [("default", &default), ("compact", &compact)] {
        let report = stdout(output);
        // The published reference of that day, against the built-in key.
        assert!(
            common::only_v11_capture_age_failures(&report),
            "{label}:\n{report}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.status.code(), Some(1), "{label}");
    }
    let rest = |output: &Output| stdout(output).split_once('\n').unwrap().1.to_string();
    assert_eq!(rest(&default), rest(&compact));
}

#[test]
fn cli_verify_headers_refuses_a_cut_answer_as_input_error() {
    let cut = text(&without(fields(COMPACT), &format!("{SNP}-cert-2")));
    let output = verify_headers(&temp_file("cut", &cut), &[]);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    let reason = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        reason.contains("X-KubeTEE-Attestation-SNP-Cert-2 is missing"),
        "{reason}"
    );
}

#[test]
fn cli_verify_backend_reads_the_parts_like_the_whole_value() {
    let args = |evidence: &str| -> Output {
        run(
            "verify-backend",
            &[
                "--backend-evidence",
                evidence,
                "--nonce",
                "cd74fb40faba95e84caef4901d16450355947afed78a1131e3385b3bb4b9cf57",
                "--registry",
                &fixture("backend_evidence/registry_v7.json"),
                "--tdx-collateral",
                &fixture("backend_evidence/intel_collateral_20261217.json"),
                "--now-iso",
                "2026-12-17T11:00:00Z",
            ],
        )
    };
    let whole = args(&fixture(
        "backend_evidence/kimi_20261217T104414Z.header.txt",
    ));
    let parts = args(&fixture(
        "evidence_headers/kimi_20261217T104414Z.compact.headers.txt",
    ));
    assert_eq!(whole.status.code(), Some(3), "{}", stdout(&whole));
    assert_eq!(
        stdout(&parts),
        stdout(&whole),
        "{}",
        String::from_utf8_lossy(&parts.stderr)
    );
    assert_eq!(parts.status.code(), Some(3));
}
