//! `verify_backend_evidence` over real captures, offline.
//!
//! Two sets of vectors:
//!
//!   * `fixtures/backend_evidence/`: two `X-KubeTEE-Backend-Evidence` header
//!     values as served on 2026-12-17, the Intel collateral fetched for them
//!     and the registry published then (revision 7, the publisher's own
//!     signature, checked against the built-in pinned key).
//!   * `fixtures/tdx/`: the 2026-12-08 captures of two machines, which are
//!     the same object decoded. They bring a second machine and the InitData
//!     document; their registries are signed in the test with a throwaway key.
//!
//! Every negative case asserts the line that names its own reason, and that
//! no later check passed on input the failed check had not authenticated.

use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use ed25519_dalek::{Signer as _, SigningKey};
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};

mod common;
use common::tdx::{self, A1, A2, B1, Capture};

const HEADER_1: &str = include_str!("fixtures/backend_evidence/kimi_20261217T104414Z.header.txt");
const NONCE_1: &str = "cd74fb40faba95e84caef4901d16450355947afed78a1131e3385b3bb4b9cf57";
const HEADER_2: &str = include_str!("fixtures/backend_evidence/kimi_20261217T104540Z.header.txt");
const NONCE_2: &str = "273b72165fc70ea15b942faf400b35466cea45742de5e4a2af1abc822c824997";
const COLLATERAL_1217: &str =
    include_str!("fixtures/backend_evidence/intel_collateral_20261217.json");
const REGISTRY_V7: &str = include_str!("fixtures/backend_evidence/registry_v7.json");
const REGISTRY_V3: &str = include_str!("fixtures/tdx/registry_v3.json");
const NOW_1217: &str = "2026-12-17T11:00:00Z";
const KIMI_RECORD: &str =
    "kimi-k3.1-pro-mtls-evidence-freshgpu-3117f580-20261127-initdata-ed5d68f2";
const PIID_A: &str = "a41586c446ffbdf5b41e1b8781292405";

fn decode(header: &str) -> Value {
    kv::decode_backend_evidence(header).expect("header value decodes")
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).expect("fixture JSON")
}

fn collateral_1217() -> kv::tdx_dcap::IntelQuoteCollateral {
    serde_json::from_str(COLLATERAL_1217).expect("Intel collateral fixture")
}

/// One run. Defaults: the 2026-12-17 collateral and time, the published
/// registry and the built-in key.
struct Run<'a> {
    evidence: &'a Value,
    nonce: &'a str,
    registry: &'a Value,
    key: String,
    collateral: Option<kv::tdx_dcap::IntelQuoteCollateral>,
    now: &'a str,
    require_machine_identity: bool,
    min_revision: Option<u64>,
    policy: kv::tdx_dcap::TdxQuotePolicy,
}

impl<'a> Run<'a> {
    fn live(evidence: &'a Value, nonce: &'a str, registry: &'a Value) -> Self {
        Run {
            evidence,
            nonce,
            registry,
            key: kv::registry::DEFAULT_SIGNING_KEY_B64URL.to_string(),
            collateral: Some(collateral_1217()),
            now: NOW_1217,
            require_machine_identity: false,
            min_revision: None,
            policy: Default::default(),
        }
    }

    /// A 2026-12-08 capture against a registry signed with the test key.
    fn capture(evidence: &'a Value, nonce: &'a str, registry: &'a Value) -> Self {
        Run {
            key: public_key(),
            collateral: Some(tdx::collateral()),
            now: tdx::NOW,
            ..Run::live(evidence, nonce, registry)
        }
    }

    fn go(&self) -> kv::BackendVerdict {
        let verdict = kv::verify_backend_evidence(&kv::BackendEvidenceInput {
            evidence: self.evidence,
            nonce_hex: self.nonce,
            collateral: match &self.collateral {
                Some(collateral) => kv::IntelCollateralInput::Collateral(collateral),
                None => kv::IntelCollateralInput::Unavailable("none supplied by the test"),
            },
            policy: &self.policy,
            registry: self.registry,
            registry_history: None,
            min_revision: self.min_revision,
            signing_key_b64url: &self.key,
            require_machine_identity: self.require_machine_identity,
            now_iso: Some(self.now),
        });
        // The verdict line and the flag never disagree.
        let last = verdict.lines.last().expect("a verdict line");
        assert_eq!(
            verdict.pass,
            last.starts_with("VERDICT PASS backend-evidence"),
            "{}",
            verdict.report()
        );
        assert_eq!(
            !verdict.pass,
            last == "VERDICT FAIL backend-evidence",
            "{}",
            verdict.report()
        );
        // A pass names every open item on the verdict line, and only the bare
        // verdict line is a complete one.
        if verdict.pass {
            assert!(
                last.ends_with(&format!("not proven: {})", verdict.not_proven.join(", "))),
                "{}",
                verdict.report()
            );
        }
        // The bare verdict line is only ever a complete pass.
        if last == "VERDICT PASS backend-evidence" {
            assert!(verdict.complete(), "{}", verdict.report());
        }
        assert_eq!(
            verdict.exit_code(),
            match (verdict.pass, verdict.complete()) {
                (false, _) => 1,
                (true, true) => 0,
                (true, false) => 3,
            }
        );
        // GPU evidence is never shown by this verifier.
        assert!(verdict.not_proven.iter().any(|open| open == "GPU evidence"));
        assert!(!verdict.complete());
        verdict
    }
}

fn line<'a>(verdict: &'a kv::BackendVerdict, name: &str) -> &'a str {
    let found: Vec<&String> = verdict
        .lines
        .iter()
        .filter(|line| {
            line.split(' ')
                .nth(1)
                .is_some_and(|word| word.trim_end_matches(':') == name)
        })
        .collect();
    assert_eq!(found.len(), 1, "one {name} line in:\n{}", verdict.report());
    found[0]
}

fn failures(verdict: &kv::BackendVerdict) -> Vec<&str> {
    verdict
        .lines
        .iter()
        .filter(|line| line.starts_with("FAIL "))
        .map(String::as_str)
        .collect()
}

/// The run failed, on exactly this check, with this reason.
fn assert_only_failure(verdict: &kv::BackendVerdict, name: &str, reason: &str) {
    assert!(!verdict.pass, "{}", verdict.report());
    let failed = failures(verdict);
    assert_eq!(failed.len(), 1, "{}", verdict.report());
    assert!(
        failed[0].starts_with(&format!("FAIL {name}: ")) && failed[0].contains(reason),
        "expected FAIL {name}: ...{reason}... in:\n{}",
        verdict.report()
    );
}

// --- throwaway-key registries for the 2026-12-08 captures --------------------

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x6b; 32])
}

fn public_key() -> String {
    URL_SAFE_NO_PAD.encode(signing_key().verifying_key().to_bytes())
}

fn sign(mut document: Value) -> Value {
    document.as_object_mut().unwrap().remove("signature");
    let signature = signing_key().sign(kv::envelope::jcs(&document).as_bytes());
    document["signature"] = json!({
        "alg": "ed25519",
        "key_id": "throwaway-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    document
}

fn identity(active: &[&str], revoked: &[&str]) -> Value {
    json!({
        "schema": "kubetee.tdx-instance-identities/1",
        "policy": "required",
        "active": active.iter().map(|piid| json!({
            "type": "intel-tdx-platform-instance-id", "platform_instance_id": piid,
        })).collect::<Vec<_>>(),
        "revoked": revoked.iter().map(|piid| json!({
            "type": "intel-tdx-platform-instance-id", "platform_instance_id": piid,
            "revoked_at": "2026-12-08T00:00:00Z", "reason": "test revocation",
        })).collect::<Vec<_>>(),
        "capture": {
            "captured_at": "2026-12-08T17:00:16Z",
            "source": "verified-intel-pck-collateral",
            "pck_ca": "platform-ca",
            "quote_sha256": A1.quote_sha256,
            "verifier": "intel-dcap",
        },
    })
}

/// A signed one-record registry for the measurements of `capture`.
fn registry(capture: &Capture, identity: Option<Value>) -> Value {
    registry_with(tdx::measurements(capture), identity)
}

fn registry_with(measurements: Value, identity: Option<Value>) -> Value {
    let mut record = json!({
        "id": "test-record",
        "tee": "tdx",
        "status": "active",
        "measurements": measurements,
    });
    if let Some(identity) = identity {
        record["machine_identity"] = identity;
        record["machine_custody"] = json!({
            "custodian": "test-inventory",
            "inventory_ref": "https://inventory.invalid/tdx",
        });
    }
    let mut document = json!({
        "schema": "kubetee.tee-measurements-registry/1",
        "version": 1,
        "records": [record],
    });
    let content = kv::content_hash(&document);
    let transition = kv::transition_hash(&content, kv::GENESIS_PREVIOUS);
    document["chain"] = json!({
        "content_hash": content,
        "previous_transition_hash": kv::GENESIS_PREVIOUS,
        "transition_hash": transition,
    });
    sign(document)
}

// --- the live header, as served ---------------------------------------------

#[test]
fn the_live_header_passes_and_names_what_it_did_not_prove() {
    let registry = json_of(REGISTRY_V7);
    for (header, nonce, issued_at, gpu_digest) in [
        (
            HEADER_1,
            NONCE_1,
            "2026-12-17T10:44:14Z",
            "sha256:0cb00cf346aeac13044385de551e3f063e2c3d233ea53442aff2437973985eb2",
        ),
        (
            HEADER_2,
            NONCE_2,
            "2026-12-17T10:45:40Z",
            "sha256:a6e62304360893d3044c7d1f315584ef742968e77b3fa6bc72df8ccc0c360056",
        ),
    ] {
        let evidence = decode(header);
        let verdict = Run::live(&evidence, nonce, &registry).go();
        let expected = [
            "PASS backend-evidence-format schema kubetee.tdx-evidence/1 tee tdx".to_string(),
            "PASS registry-signature ed25519".to_string(),
            "PASS registry-anti-rollback chain-links revision 7 transition \
             f5ef9e61f43b42c9fffcdfbeb7a09e0470678162d3d65bc94e43359186745840 floor None"
                .to_string(),
            "PASS tdx-quote intel-dcap pinned-root+crls+pck-chain+qe-report+quote-signature+tcb-info+qe-identity \
             tcb_status=UpToDate advisories=- fmspc=00a06d080000 td_attributes=0000001000000000 (no DEBUG) \
             trailing_zero_bytes=307"
                .to_string(),
            format!(
                "PASS tdx-evidence-binding report_data = SHA-256(statement)||nonce for the caller's nonce; \
                 statement purpose; keyset_digest; event log digests replay to RTMR0-3; \
                 the digest, report_data and epoch members equal the quote and its statement; \
                 statement issued_at={issued_at}"
            ),
            format!(
                "PASS registry-match record {KIMI_RECORD} \
                 (mrtd, rtmr0-3 and mrconfigid read from the verified quote)"
            ),
            format!(
                "UNPINNED tdx-machine-identity the machine is not pinned: the matched record lists no \
                 machine_identity, so any genuine Intel TDX platform that launches these measurements \
                 passes (platform_instance_id of this quote, not checked: {PIID_A})"
            ),
            "UNPROVEN backend-deployment-config the evidence carries no vm_config.initdata_toml: \
             MRCONFIGID of the verified quote is \
             ed5d68f2999a99e0df9a1537c756feab06bd6ba613e771668d6bc6f88f5c963354979cee3acd0616c8d7540a58cc5399 \
             (it equals the mrconfigid of the matched signed record), but the InitData document \
             it is the SHA-384 of was not presented, so its content was not checked"
                .to_string(),
            format!(
                "UNVERIFIED gpu-evidence present and not verified: count=8 arch=BLACKWELL \
                 evidence_digest={gpu_digest}; the per-GPU reports are not in the evidence and \
                 the TDX quote does not cover this block"
            ),
            "VERDICT PASS backend-evidence (not proven: machine identity, deployment config, GPU evidence)"
                .to_string(),
        ];
        assert_eq!(verdict.lines, expected, "{}", verdict.report());
        assert!(verdict.pass);
    }
}

/// The header carries no register as JSON: the match can only have read the
/// quote. Registers of a listed machine added as JSON claims do not help a
/// quote whose own registers are not listed.
#[test]
fn the_registry_match_reads_the_quote_and_never_relayed_claims() {
    let evidence = decode(HEADER_1);
    assert!(kv::tdx_regs(&evidence).is_empty(), "no relayed registers");

    // Machine B's evidence, relabelled with machine A's registers as claims,
    // against a registry that lists machine A only.
    let registry = registry(&A1, None);
    let mut forged = B1.envelope();
    let claims: serde_json::Map<String, Value> = tdx::registers(&A1.quote())
        .into_iter()
        .map(|(name, value)| (name.to_string(), json!(value)))
        .collect();
    forged["claims"] = json!({"quote": {"body": claims}});
    let verdict = Run::capture(&forged, B1.nonce, &registry).go();
    assert!(!verdict.pass);
    assert!(line(&verdict, "tdx-quote").starts_with("PASS tdx-quote "));
    assert_eq!(
        line(&verdict, "tdx-evidence-binding"),
        "FAIL tdx-evidence-binding: relayed registers: rtmr0 differs from the verified quote"
    );
    assert_eq!(
        line(&verdict, "registry-match"),
        "FAIL registry-match: registry rejected: registry-no-match: live registers match no active record (1 active checked)"
    );
    assert_eq!(
        line(&verdict, "tdx-machine-identity"),
        "SKIP tdx-machine-identity registry-match-failed"
    );

    // The same claims as `tdx.regs`, the other form a relay uses.
    let mut forged = B1.envelope();
    let claims: serde_json::Map<String, Value> = tdx::registers(&A1.quote())
        .into_iter()
        .map(|(name, value)| (name.to_string(), json!(value)))
        .collect();
    forged["tdx"] = json!({"regs": claims});
    let verdict = Run::capture(&forged, B1.nonce, &registry).go();
    assert!(line(&verdict, "registry-match").starts_with("FAIL registry-match: "));
    assert!(!verdict.report().contains("PASS registry-match"));
}

#[test]
fn a_wrong_nonce_fails_the_binding() {
    let registry = json_of(REGISTRY_V7);
    let evidence = decode(HEADER_1);
    let verdict = Run::live(&evidence, NONCE_2, &registry).go();
    assert!(!verdict.pass);
    assert_eq!(
        line(&verdict, "tdx-evidence-binding"),
        "FAIL tdx-evidence-binding: report_data: report_data[32..] is not the expected nonce: \
         the quote was not minted for this request"
    );
    // The quote is genuine, so its registers are still reported; no identity
    // decision is made for evidence that is not bound to this request.
    assert!(line(&verdict, "registry-match").starts_with("PASS registry-match "));
    assert_eq!(
        line(&verdict, "tdx-machine-identity"),
        "SKIP tdx-machine-identity tdx-evidence-unbound"
    );
    assert_eq!(
        line(&verdict, "gpu-evidence"),
        "FAIL gpu-evidence: gpu.nonce_echoed is not the nonce of this request"
    );

    for malformed in ["", "cd74", &NONCE_1[..63], &format!("{NONCE_1}00"), "zz"] {
        let verdict = Run::live(&evidence, malformed, &registry).go();
        assert!(
            line(&verdict, "tdx-evidence-binding").starts_with(
                "FAIL tdx-evidence-binding: report_data: the expected nonce must be 64 hex characters"
            ),
            "{malformed:?}: {}",
            verdict.report()
        );
    }

    // The caller's nonce in upper case is the same nonce.
    let verdict = Run::live(&evidence, &NONCE_1.to_ascii_uppercase(), &registry).go();
    assert!(verdict.pass, "{}", verdict.report());
}

#[test]
fn an_edited_statement_fails_the_binding() {
    let registry = json_of(REGISTRY_V7);
    let genuine = decode(HEADER_1);
    let statement = genuine["report_data_statement"].as_str().unwrap();

    // The statement of another request, a changed time, and one changed byte.
    let other = decode(HEADER_2)["report_data_statement"]
        .as_str()
        .unwrap()
        .to_string();
    for edited in [
        other,
        statement.replace("2026-12-17T10:44:14Z", "2026-12-17T10:44:15Z"),
        statement.replace("kubetee.attestation.v1", "kubetee.attestation.v2"),
        format!("{statement} "),
    ] {
        assert_ne!(edited, statement);
        let mut evidence = genuine.clone();
        evidence["report_data_statement"] = json!(edited);
        let verdict = Run::live(&evidence, NONCE_1, &registry).go();
        assert_only_failure(
            &verdict,
            "tdx-evidence-binding",
            "report_data[..32] is not SHA-256(report_data_statement)",
        );
    }

    let mut evidence = genuine.clone();
    evidence
        .as_object_mut()
        .unwrap()
        .remove("report_data_statement");
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert_only_failure(&verdict, "tdx-evidence-binding", "no report_data_statement");
}

/// The quote of another request to the same guest: genuine, same machine,
/// same measurements, 86 seconds later.
#[test]
fn a_quote_for_another_request_fails_the_binding() {
    let registry = json_of(REGISTRY_V7);
    let first = decode(HEADER_1);
    let second = decode(HEADER_2);

    // Only the quote swapped in.
    let mut evidence = first.clone();
    evidence["quote"] = second["quote"].clone();
    evidence["digest"] = second["digest"].clone();
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert!(line(&verdict, "tdx-quote").starts_with("PASS tdx-quote "));
    assert_only_failure(
        &verdict,
        "tdx-evidence-binding",
        "report_data[..32] is not SHA-256(report_data_statement)",
    );

    // The quote and the statement it commits swapped in: the pair is
    // consistent, and it is for the other nonce.
    evidence["report_data_statement"] = second["report_data_statement"].clone();
    evidence["report_data"] = second["report_data"].clone();
    evidence["epoch"] = second["epoch"].clone();
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert_only_failure(
        &verdict,
        "tdx-evidence-binding",
        "report_data[32..] is not the expected nonce",
    );

    // The quote swapped in without the digest member following it.
    let mut evidence = first.clone();
    evidence["quote"] = second["quote"].clone();
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert_only_failure(
        &verdict,
        "tdx-evidence-binding",
        "digest is not the SHA-256 of the quote",
    );
}

#[test]
fn registers_that_match_no_record_fail() {
    let evidence = decode(HEADER_1);

    // Genuine: the registry published on 2026-12-08 has no active record for
    // these registers.
    let stale = json_of(REGISTRY_V3);
    let verdict = Run::live(&evidence, NONCE_1, &stale).go();
    assert_only_failure(
        &verdict,
        "registry-match",
        "registry-no-match: live registers match no active record (3 active checked)",
    );
    assert_eq!(
        line(&verdict, "tdx-machine-identity"),
        "SKIP tdx-machine-identity registry-match-failed"
    );
    assert!(
        line(&verdict, "backend-deployment-config").contains("(no record was matched)"),
        "{}",
        verdict.report()
    );
    // A caller that persisted revision 7 refuses the older registry outright.
    let mut run = Run::live(&evidence, NONCE_1, &stale);
    run.min_revision = Some(7);
    let verdict = run.go();
    assert!(
        line(&verdict, "registry-anti-rollback").starts_with("FAIL registry-anti-rollback: "),
        "{}",
        verdict.report()
    );
    assert_eq!(
        line(&verdict, "registry-match"),
        "SKIP registry-match registry-unauthenticated"
    );

    // One register of an otherwise matching record changed, each in turn.
    let capture = A1.envelope();
    for register in ["mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3", "mrconfigid"] {
        let mut measurements = tdx::measurements(&A1);
        let value = measurements[register].as_str().unwrap().to_string();
        let flipped = if value.ends_with('0') { "1" } else { "0" };
        measurements[register] = json!(format!("{}{flipped}", &value[..value.len() - 1]));
        let registry = registry_with(measurements, None);
        let verdict = Run::capture(&capture, A1.nonce, &registry).go();
        assert_only_failure(&verdict, "registry-match", "registry-no-match");
    }

    // A record that is no longer active.
    for status in ["retired", "revoked", "deprecated"] {
        let mut document = registry(&A1, None);
        document["records"][0]["status"] = json!(status);
        let content = kv::content_hash(&document);
        document["chain"]["content_hash"] = json!(content);
        document["chain"]["transition_hash"] =
            json!(kv::transition_hash(&content, kv::GENESIS_PREVIOUS));
        let document = sign(document);
        let verdict = Run::capture(&capture, A1.nonce, &document).go();
        assert_only_failure(&verdict, "registry-match", "registry-no-active-record");
    }
}

// --- the quote is always verified -------------------------------------------

#[test]
fn without_collateral_nothing_is_read_from_the_quote() {
    let registry = json_of(REGISTRY_V7);
    let evidence = decode(HEADER_1);
    let mut run = Run::live(&evidence, NONCE_1, &registry);
    run.collateral = None;
    let verdict = run.go();
    assert_eq!(
        &verdict.lines[3..],
        [
            "FAIL tdx-quote: no Intel collateral: none supplied by the test (fail-closed)",
            "SKIP tdx-evidence-binding tdx-quote-unverified",
            "SKIP registry-match tdx-quote-unverified",
            "SKIP tdx-machine-identity tdx-quote-unverified",
            "SKIP backend-deployment-config tdx-quote-unverified",
            "UNVERIFIED gpu-evidence present and not verified: count=8 arch=BLACKWELL \
             evidence_digest=sha256:0cb00cf346aeac13044385de551e3f063e2c3d233ea53442aff2437973985eb2; \
             the per-GPU reports are not in the evidence and the TDX quote does not cover this block",
            "VERDICT FAIL backend-evidence",
        ],
        "{}",
        verdict.report()
    );
}

#[test]
fn a_quote_that_does_not_verify_is_not_matched() {
    let registry = json_of(REGISTRY_V7);
    let genuine = decode(HEADER_1);
    let quote = STANDARD.decode(genuine["quote"].as_str().unwrap()).unwrap();

    // One bit in a register, in the report data, and in the signature.
    for at in [tdx::BODY + 136, tdx::BODY + 520, tdx::SIGNATURE_DATA + 10] {
        let mut altered = quote.clone();
        altered[at] ^= 0x01;
        let mut evidence = genuine.clone();
        tdx::set_quote(&mut evidence, &altered);
        let verdict = Run::live(&evidence, NONCE_1, &registry).go();
        assert_only_failure(&verdict, "tdx-quote", "Intel DCAP verification failed");
        for name in [
            "tdx-evidence-binding",
            "registry-match",
            "tdx-machine-identity",
        ] {
            assert_eq!(
                line(&verdict, name),
                format!("SKIP {name} tdx-quote-unverified"),
                "byte {at}"
            );
        }
    }

    // No quote, a quote that is not base64, and the header's own encoding
    // (base64url) where standard base64 is expected.
    for (member, reason) in [
        (Value::Null, "no raw quote at evidence.quote"),
        (json!(""), "no raw quote at evidence.quote"),
        (json!("not base64!"), "quote base64 is malformed"),
        (
            json!(URL_SAFE_NO_PAD.encode(&quote)),
            "quote base64 is malformed",
        ),
    ] {
        let mut evidence = genuine.clone();
        evidence["quote"] = member;
        let verdict = Run::live(&evidence, NONCE_1, &registry).go();
        assert_only_failure(&verdict, "tdx-quote", reason);
        assert!(!verdict.report().contains("PASS registry-match"));
    }

    // Collateral outside its validity window, and a TCB status the caller
    // does not accept.
    let mut run = Run::live(&genuine, NONCE_1, &registry);
    run.now = "2027-02-01T00:00:00Z";
    assert_only_failure(&run.go(), "tdx-quote", "Intel DCAP verification failed");
    let mut run = Run::live(&genuine, NONCE_1, &registry);
    run.policy.accepted_tcb_statuses.clear();
    assert_only_failure(
        &run.go(),
        "tdx-quote",
        "TCB status UpToDate is not accepted",
    );
    let mut run = Run::live(&genuine, NONCE_1, &registry);
    run.now = "yesterday";
    assert!(
        line(&run.go(), "tdx-quote").starts_with("FAIL tdx-quote: verification time"),
        "a time that is not RFC 3339"
    );
}

// --- the registry is authenticated before it is read -------------------------

#[test]
fn an_unauthenticated_registry_is_never_matched() {
    let evidence = decode(HEADER_1);

    // The published registry with a record edited after signing.
    let mut edited = json_of(REGISTRY_V7);
    edited["records"][0]["status"] = json!("retired");
    // The published registry checked against a key that did not sign it.
    let genuine = json_of(REGISTRY_V7);
    // A registry with this evidence's registers, signed by the test key and
    // checked against the built-in key.
    let quote = STANDARD
        .decode(evidence["quote"].as_str().unwrap())
        .unwrap();
    let measurements: serde_json::Map<String, Value> = tdx::registers(&quote)
        .into_iter()
        .map(|(name, value)| (name.replace('_', ""), json!(format!("hex:{value}"))))
        .collect();
    let self_signed = registry_with(Value::Object(measurements), None);

    for (registry, key) in [
        (
            &edited,
            kv::registry::DEFAULT_SIGNING_KEY_B64URL.to_string(),
        ),
        (&genuine, public_key()),
        (
            &self_signed,
            kv::registry::DEFAULT_SIGNING_KEY_B64URL.to_string(),
        ),
    ] {
        let mut run = Run::live(&evidence, NONCE_1, registry);
        run.key = key;
        let verdict = run.go();
        assert!(!verdict.pass);
        assert_eq!(
            line(&verdict, "registry-signature"),
            "FAIL registry-signature: registry signature invalid: Ed25519 signature does NOT verify"
        );
        assert_eq!(
            line(&verdict, "registry-match"),
            "SKIP registry-match registry-unauthenticated"
        );
        assert_eq!(
            line(&verdict, "tdx-machine-identity"),
            "SKIP tdx-machine-identity registry-unauthenticated"
        );
    }

    // The self-signed registry does match under its own key: the refusal
    // above is the signature, not the registers.
    let mut run = Run::live(&evidence, NONCE_1, &self_signed);
    run.key = public_key();
    let verdict = run.go();
    assert!(verdict.pass, "{}", verdict.report());
    assert_eq!(
        line(&verdict, "registry-match"),
        "PASS registry-match record test-record (mrtd, rtmr0-3 and mrconfigid read from the verified quote)"
    );

    // A registry without a chain is refused whatever its signature.
    let mut chainless = json_of(REGISTRY_V7);
    chainless.as_object_mut().unwrap().remove("chain");
    let verdict = Run::live(&evidence, NONCE_1, &chainless).go();
    assert!(!verdict.pass);
    assert!(!verdict.report().contains("PASS registry-match"));
}

// --- machine identity ---------------------------------------------------------

#[test]
fn a_listed_machine_passes_and_an_unlisted_or_revoked_one_fails() {
    // A fresh quote (A2) of the machine the record was published from (A1).
    let evidence = A2.envelope();
    let pinned = registry(&A1, Some(identity(&[A1.piid], &[])));
    let verdict = Run::capture(&evidence, A2.nonce, &pinned).go();
    assert!(verdict.pass, "{}", verdict.report());
    assert_eq!(
        line(&verdict, "tdx-machine-identity"),
        format!(
            "PASS tdx-machine-identity platform_instance_id allowlisted platform_instance_id={}",
            A1.piid
        )
    );
    assert_eq!(
        verdict.lines.last().unwrap(),
        "VERDICT PASS backend-evidence (not proven: deployment config, GPU evidence)"
    );

    // The record lists another machine only.
    let other = registry(&A1, Some(identity(&[B1.piid], &[])));
    let verdict = Run::capture(&evidence, A2.nonce, &other).go();
    assert_only_failure(
        &verdict,
        "tdx-machine-identity",
        &format!(
            "platform_instance_id no match in active allowlist: {}",
            A1.piid
        ),
    );

    // Revocation wins over the allowlist.
    let revoked = registry(&A1, Some(identity(&[A1.piid], &[A1.piid])));
    let verdict = Run::capture(&evidence, A2.nonce, &revoked).go();
    assert_only_failure(
        &verdict,
        "tdx-machine-identity",
        &format!("revoked platform_instance_id presented: {}", A1.piid),
    );

    // Identity without custody is malformed, not unpinned.
    let mut malformed = registry(&A1, Some(identity(&[A1.piid], &[])));
    malformed["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("machine_custody");
    let content = kv::content_hash(&malformed);
    malformed["chain"]["content_hash"] = json!(content);
    malformed["chain"]["transition_hash"] =
        json!(kv::transition_hash(&content, kv::GENESIS_PREVIOUS));
    let malformed = sign(malformed);
    let verdict = Run::capture(&evidence, A2.nonce, &malformed).go();
    assert_only_failure(
        &verdict,
        "tdx-machine-identity",
        "machine_custody and machine_identity must both be present or both be absent",
    );
}

#[test]
fn an_unpinned_record_says_so_and_fails_only_when_the_caller_requires_a_pin() {
    let evidence = A1.envelope();
    let unpinned = registry(&A1, None);

    let verdict = Run::capture(&evidence, A1.nonce, &unpinned).go();
    assert!(verdict.pass, "{}", verdict.report());
    let identity_line = line(&verdict, "tdx-machine-identity");
    assert!(
        identity_line.starts_with("UNPINNED tdx-machine-identity the machine is not pinned: ")
            && identity_line.ends_with(&format!("not checked: {})", A1.piid)),
        "{identity_line}"
    );
    // The quote was verified all the same.
    assert!(line(&verdict, "tdx-quote").starts_with("PASS tdx-quote intel-dcap "));
    assert!(
        verdict
            .lines
            .last()
            .unwrap()
            .contains("not proven: machine identity")
    );

    let mut run = Run::capture(&evidence, A1.nonce, &unpinned);
    run.require_machine_identity = true;
    let verdict = run.go();
    assert_only_failure(
        &verdict,
        "tdx-machine-identity",
        "the matched record pins no machine, and the caller requires one",
    );

    // With the flag, a pinned record still passes.
    let pinned = registry(&A1, Some(identity(&[A1.piid], &[])));
    let mut run = Run::capture(&evidence, A1.nonce, &pinned);
    run.require_machine_identity = true;
    assert!(run.go().pass);
}

// --- deployment config, GPU block, repeated members ---------------------------

#[test]
fn an_initdata_document_in_the_evidence_must_hash_to_mrconfigid() {
    let unpinned = registry(&A1, None);

    let mut evidence = A1.envelope();
    evidence["vm_config"] = json!({"initdata_toml": tdx::INITDATA});
    let verdict = Run::capture(&evidence, A1.nonce, &unpinned).go();
    assert!(verdict.pass, "{}", verdict.report());
    assert_eq!(
        line(&verdict, "backend-deployment-config"),
        "PASS backend-deployment-config sha384(vm_config.initdata_toml) is MRCONFIGID of the verified quote; \
         the content of the document is not evaluated against a policy"
    );
    assert_eq!(
        verdict.lines.last().unwrap(),
        "VERDICT PASS backend-evidence (not proven: machine identity, GPU evidence)"
    );

    evidence["vm_config"] = json!({"initdata_toml": format!("{}\n", tdx::INITDATA)});
    let verdict = Run::capture(&evidence, A1.nonce, &unpinned).go();
    assert_only_failure(
        &verdict,
        "backend-deployment-config",
        "sha384(vm_config.initdata_toml) is not MRCONFIGID of the verified quote",
    );

    for empty in [
        json!({}),
        json!({"initdata_toml": ""}),
        json!({"initdata_toml": 7}),
        json!("x"),
    ] {
        evidence["vm_config"] = empty;
        let verdict = Run::capture(&evidence, A1.nonce, &unpinned).go();
        assert_only_failure(
            &verdict,
            "backend-deployment-config",
            "vm_config carries no initdata_toml",
        );
    }

    // Absent, as the gateway serves it today: named, and not a pass.
    evidence.as_object_mut().unwrap().remove("vm_config");
    let verdict = Run::capture(&evidence, A1.nonce, &unpinned).go();
    assert!(verdict.pass);
    assert!(line(&verdict, "backend-deployment-config").starts_with(
        "UNPROVEN backend-deployment-config the evidence carries no vm_config.initdata_toml: "
    ));
    // A record that declares no mrconfigid does not pin the document either.
    let mut measurements = tdx::measurements(&A1);
    measurements.as_object_mut().unwrap().remove("mrconfigid");
    let registry = registry_with(measurements, None);
    let verdict = Run::capture(&evidence, A1.nonce, &registry).go();
    assert!(
        line(&verdict, "backend-deployment-config")
            .contains("(the matched record declares no mrconfigid)"),
        "{}",
        verdict.report()
    );
}

#[test]
fn the_gpu_block_is_never_a_pass() {
    let registry = json_of(REGISTRY_V7);
    let genuine = decode(HEADER_1);

    // The block is unsigned: dropping it from the header must not make the
    // verdict read better than the genuine one.
    let genuine_verdict = Run::live(&genuine, NONCE_1, &registry).go();
    for absent in [None, Some(Value::Null)] {
        let mut evidence = genuine.clone();
        match absent {
            None => evidence.as_object_mut().unwrap().remove("gpu"),
            Some(null) => evidence.as_object_mut().unwrap().insert("gpu".into(), null),
        };
        let verdict = Run::live(&evidence, NONCE_1, &registry).go();
        assert!(verdict.pass);
        assert_eq!(
            line(&verdict, "gpu-evidence"),
            "UNPROVEN gpu-evidence the evidence carries no gpu block: the block is not signed, \
             so its absence does not show that this backend has no GPUs, and nothing about \
             its GPUs was verified"
        );
        assert_eq!(
            verdict.lines.last().unwrap(),
            "VERDICT PASS backend-evidence (not proven: machine identity, deployment config, GPU evidence)"
        );
        assert_eq!(verdict.lines.last(), genuine_verdict.lines.last());
        assert_eq!(verdict.not_proven, genuine_verdict.not_proven);
        assert_eq!(verdict.exit_code(), 3);
        assert!(!verdict.report().contains("SKIP gpu-evidence"));
    }

    // With the machine pinned and the InitData document present, GPU evidence
    // is still open, with the block and without it: no bare PASS.
    let pinned = registry_with(tdx::measurements(&A1), Some(identity(&[A1.piid], &[])));
    for drop_gpu in [false, true] {
        let mut evidence = A2.envelope();
        evidence["vm_config"] = json!({"initdata_toml": tdx::INITDATA});
        if drop_gpu {
            evidence.as_object_mut().unwrap().remove("gpu");
        }
        let verdict = Run::capture(&evidence, A2.nonce, &pinned).go();
        assert!(verdict.pass, "{}", verdict.report());
        assert!(line(&verdict, "tdx-machine-identity").starts_with("PASS "));
        assert!(line(&verdict, "backend-deployment-config").starts_with("PASS "));
        assert_eq!(
            verdict.lines.last().unwrap(),
            "VERDICT PASS backend-evidence (not proven: GPU evidence)"
        );
        assert_eq!(verdict.not_proven, ["GPU evidence"]);
        assert!(!verdict.complete());
        assert_eq!(verdict.exit_code(), 3);
    }

    let mut evidence = genuine.clone();
    evidence["gpu"]["nonce_echoed"] = json!(NONCE_2);
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert_only_failure(
        &verdict,
        "gpu-evidence",
        "gpu.nonce_echoed is not the nonce of this request",
    );

    let mut evidence = genuine.clone();
    evidence["gpu"] = json!("8 GPUs, verified");
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert_only_failure(&verdict, "gpu-evidence", "the gpu member is not an object");

    // Whatever the block claims, the line stays UNVERIFIED.
    let mut evidence = genuine.clone();
    evidence["gpu"]["verified"] = json!(true);
    evidence["gpu"]["count"] = json!(64);
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert!(
        line(&verdict, "gpu-evidence").starts_with(
            "UNVERIFIED gpu-evidence present and not verified: count=64 arch=BLACKWELL "
        )
    );
    assert!(!verdict.report().contains("PASS gpu-evidence"));
}

#[test]
fn unsigned_members_must_agree_with_the_quote() {
    let registry = json_of(REGISTRY_V7);
    let genuine = decode(HEADER_1);
    let other = decode(HEADER_2);

    type Edit = fn(&mut Value, &Value);
    let cases: [(Edit, &str, &str); 8] = [
        (
            |evidence, _| evidence["schema"] = json!("kubetee.tdx-evidence/2"),
            "backend-evidence-format",
            "schema is Some(\"kubetee.tdx-evidence/2\")",
        ),
        (
            |evidence, _| evidence["tee"] = json!("snp"),
            "backend-evidence-format",
            "tee is Some(\"snp\")",
        ),
        (
            |evidence, other| evidence["report_data"] = other["report_data"].clone(),
            "tdx-evidence-binding",
            "the report_data member is not the quote's report data",
        ),
        (
            |evidence, other| evidence["epoch"]["id"] = other["epoch"]["id"].clone(),
            "tdx-evidence-binding",
            "epoch.id is not the epoch_id of the quote-bound statement",
        ),
        (
            |evidence, _| evidence["epoch"]["issued_at"] = json!("2026-12-17T10:44:15Z"),
            "tdx-evidence-binding",
            "epoch.issued_at is not the issued_at of the quote-bound statement",
        ),
        (
            |evidence, other| {
                evidence["keyset"] = {
                    let mut keyset = other["keyset"].clone();
                    keyset["not_after"] = json!("2030-01-01T00:00:00Z");
                    keyset
                }
            },
            "tdx-evidence-binding",
            "sha256(JCS(keyset)) is not the keyset_digest in the quote-bound statement",
        ),
        (
            |evidence, _| {
                evidence.as_object_mut().unwrap().remove("event_log");
            },
            "tdx-evidence-binding",
            "the evidence carries no event log",
        ),
        (
            |evidence, _| evidence["digest"] = json!("00".repeat(32)),
            "tdx-evidence-binding",
            "digest is not the SHA-256 of the quote",
        ),
    ];
    for (edit, name, reason) in cases {
        let mut evidence = genuine.clone();
        edit(&mut evidence, &other);
        let verdict = Run::live(&evidence, NONCE_1, &registry).go();
        assert_only_failure(&verdict, name, reason);
    }

    // An event log whose digests no longer replay to the quote's RTMRs.
    let mut evidence = genuine.clone();
    let mut log = STANDARD
        .decode(evidence["event_log"].as_str().unwrap())
        .unwrap();
    let last = log.len() - 80;
    log[last] ^= 0x01;
    evidence["event_log"] = json!(STANDARD.encode(&log));
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert!(
        line(&verdict, "tdx-evidence-binding")
            .starts_with("FAIL tdx-evidence-binding: event log: "),
        "{}",
        verdict.report()
    );

    // Something that is not an object at all.
    let verdict = Run::live(&json!([1, 2]), NONCE_1, &registry).go();
    assert_eq!(
        line(&verdict, "backend-evidence-format"),
        "FAIL backend-evidence-format: the evidence is not a JSON object"
    );
    assert!(!verdict.pass);
}

#[test]
fn a_widened_tcb_policy_is_named_on_the_verdict_line() {
    use kv::tdx_dcap::TdxTcbStatus;
    let registry = json_of(REGISTRY_V7);
    let evidence = decode(HEADER_1);

    // The default policy: nothing about TCB statuses on the verdict line.
    let verdict = Run::live(&evidence, NONCE_1, &registry).go();
    assert!(!verdict.lines.last().unwrap().contains("TCB"));
    assert_eq!(verdict.accepted_tcb_status, None);

    // The caller also accepts weaker statuses. This platform is UpToDate, so
    // nothing weaker was accepted, and the verdict still says what the policy was.
    let mut run = Run::live(&evidence, NONCE_1, &registry);
    run.policy.accepted_tcb_statuses = vec![
        TdxTcbStatus::UpToDate,
        TdxTcbStatus::SWHardeningNeeded,
        TdxTcbStatus::OutOfDate,
    ];
    let verdict = run.go();
    assert!(verdict.pass, "{}", verdict.report());
    assert!(line(&verdict, "tdx-quote").contains("tcb_status=UpToDate"));
    assert_eq!(
        verdict.lines.last().unwrap(),
        "VERDICT PASS backend-evidence (the caller also accepts Intel TCB status \
         SWHardeningNeeded, OutOfDate, this quote is UpToDate; not proven: machine identity, \
         deployment config, GPU evidence)"
    );
    assert_eq!(verdict.accepted_tcb_status, None);
    // Every other line is the same as under the default policy.
    let default = Run::live(&evidence, NONCE_1, &registry).go();
    assert_eq!(
        verdict.lines[..verdict.lines.len() - 1],
        default.lines[..default.lines.len() - 1]
    );
}
