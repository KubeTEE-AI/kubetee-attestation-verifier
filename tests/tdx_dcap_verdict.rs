//! Full-verdict TDX machine identity over real captures: the SNP half is the
//! frozen gateway fixture, the relayed TDX node is a real backend capture, and
//! the registry is signed in the test with a throwaway key.
//!
//! The SNP fixture and the TDX captures come from different requests, so the
//! TDX nonce is passed explicitly (`TdxDcapInput::nonce_hex`) except where a
//! test wants the envelope's own nonce. The SNP fixture always carries its one
//! known `request-binding` failure (see `common::only_fixed_context_binding_failure`).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};

mod common;
use common::tdx::{self, A1, A2, B1, Capture};

const EVIDENCE: &str = include_str!("fixtures/live_evidence_v11.json");
const REFERENCE: &str = include_str!("fixtures/reference_v11.json");
const VCEK: &str = include_str!("fixtures/vcek_v11.pem");
const ARK: &str = include_str!("fixtures/ark.pem");
const ASK: &str = include_str!("fixtures/ask.pem");

fn sign(mut document: Value) -> Value {
    let signing = SigningKey::from_bytes(&[0x42; 32]);
    document.as_object_mut().unwrap().remove("signature");
    let signature = signing.sign(kv::envelope::jcs(&document).as_bytes());
    document["signature"] = json!({
        "alg": "ed25519",
        "key_id": "throwaway-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    document
}

fn public_key() -> String {
    URL_SAFE_NO_PAD.encode(
        SigningKey::from_bytes(&[0x42; 32])
            .verifying_key()
            .to_bytes(),
    )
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
        // The capture the record was published from is A1's quote, whichever
        // quote is presented.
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
    let mut record = json!({
        "id": "test-record",
        "tee": "tdx",
        "status": "active",
        "measurements": tdx::measurements(capture),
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

enum Nonce<'a> {
    Of(&'a Capture),
    Envelope,
}

fn verify(node: Value, registry: &Value, with_collateral: bool, nonce: Nonce<'_>) -> String {
    verify_relay("backend", node, registry, with_collateral, nonce)
}

fn verify_at(member: &str, value: Value, registry: &Value, capture: &Capture) -> String {
    verify_relay(member, value, registry, true, Nonce::Of(capture))
}

fn verify_relay(
    member: &str,
    value: Value,
    registry: &Value,
    with_collateral: bool,
    nonce: Nonce<'_>,
) -> String {
    let mut raw: Value = serde_json::from_str(EVIDENCE).expect("SNP fixture JSON");
    raw.as_object_mut().unwrap().remove("appraisal");
    raw["evidence"][member] = value;
    let envelope = kv::parse_envelope(&raw.to_string()).expect("relay envelope");
    let mut reference: Value = serde_json::from_str(REFERENCE).expect("SNP reference JSON");
    common::add_fixture_tcb_minimum(&mut reference);
    let reference = sign(reference);
    let key = public_key();
    let collateral = tdx::collateral();
    let policy = kv::tdx_dcap::TdxQuotePolicy::default();
    let dcap = kv::TdxDcapInput {
        collateral: &collateral,
        policy: &policy,
        nonce_hex: match nonce {
            Nonce::Of(capture) => Some(capture.nonce),
            Nonce::Envelope => None,
        },
    };
    kv::verify(&kv::VerifyInput {
        ear_policy: None,
        raw: &raw,
        envelope: &envelope,
        ark_pem: Some(ARK),
        ask_pem: Some(ASK),
        vcek_pem: Some(VCEK),
        accepted_signing_keys: Default::default(),
        amd_crl: kv::AmdCrlInput::Der(include_bytes!("fixtures/amd/crl_genoa.der")),
        snp_reference: Some(&reference),
        registry: Some(registry),
        registry_history: None,
        min_revision: None,
        min_reference_version: None,
        tls_leaf_der: None,
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url: Some(&key),
        now_iso: Some(tdx::NOW),
        tdx_collateral: None,
        tdx_dcap: with_collateral.then_some(&dcap),
    })
    .report()
}

fn failures(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter(|line| line.starts_with("FAIL ") && !line.starts_with("FAIL request-binding"))
        .collect()
}

fn line<'a>(report: &'a str, prefix: &str) -> &'a str {
    report
        .lines()
        .find(|line| line.starts_with(prefix))
        .unwrap_or_else(|| panic!("no line starting {prefix:?} in:\n{report}"))
}

#[test]
fn a_fresh_quote_from_a_listed_machine_passes_every_tdx_check() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    // A2 is a later quote than the record's capture quote, same machine.
    for fresh in [&A2, &A1] {
        let report = verify(fresh.node(), &registry, true, Nonce::Of(fresh));
        assert!(
            common::only_fixed_context_binding_failure(&report),
            "only the SNP fixture's known failure may remain:\n{report}"
        );
        assert!(line(&report, "PASS tdx-quote").contains("tcb_status=UpToDate"));
        line(&report, "PASS tdx-evidence-binding");
        line(&report, "PASS registry-match record test-record");
        assert_eq!(
            line(&report, "PASS tdx-machine-identity"),
            format!(
                "PASS tdx-machine-identity platform_instance_id allowlisted platform_instance_id={}",
                A1.piid
            )
        );
    }
}

#[test]
fn a_machine_that_is_not_listed_fails_identity() {
    // The registers match, the quote verifies, the machine is not in the list:
    // what a pod on a machine the registry has not captured yet looks like.
    let registry = registry(&A1, Some(identity(&[B1.piid], &[])));
    let report = verify(A2.node(), &registry, true, Nonce::Of(&A2));
    line(&report, "PASS tdx-quote");
    line(&report, "PASS registry-match");
    assert_eq!(
        failures(&report),
        vec![format!(
            "FAIL registry rejected: tdx-machine-identity: platform_instance_id no match in active allowlist: {}",
            A1.piid
        )]
    );
}

#[test]
fn a_revoked_machine_fails_identity() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[A1.piid])));
    let report = verify(A2.node(), &registry, true, Nonce::Of(&A2));
    assert_eq!(failures(&report).len(), 1, "{report}");
    assert!(failures(&report)[0].contains("revoked platform_instance_id presented"));
}

#[test]
fn without_collateral_an_identity_record_fails_closed() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    let report = verify(A2.node(), &registry, false, Nonce::Of(&A2));
    assert!(!report.contains("tdx-quote"), "{report}");
    assert_eq!(
        failures(&report),
        vec![
            "FAIL registry rejected: tdx-machine-identity: verified Intel PCK collateral is required (fail-closed)"
        ]
    );
}

#[test]
fn a_record_without_identity_stays_unpinned() {
    let registry = registry(&A1, None);
    // No collateral: exactly the lines a legacy record always produced.
    let report = verify(A2.node(), &registry, false, Nonce::Of(&A2));
    assert!(
        common::only_fixed_context_binding_failure(&report),
        "{report}"
    );
    assert!(!report.contains("tdx-quote") && !report.contains("tdx-evidence-binding"));
    assert_eq!(
        line(&report, "UNPINNED"),
        "UNPINNED tdx-machine-identity legacy registry record (platform_instance_id not checked)"
    );
    // Collateral supplied anyway: the quote is verified, the record is still
    // UNPINNED, never an identity PASS.
    let report = verify(A2.node(), &registry, true, Nonce::Of(&A2));
    assert!(
        common::only_fixed_context_binding_failure(&report),
        "{report}"
    );
    line(&report, "PASS tdx-quote");
    line(&report, "UNPINNED tdx-machine-identity");
    assert!(!report.contains("PASS tdx-machine-identity"));
}

#[test]
fn a_quote_minted_for_another_request_fails_and_withholds_identity() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    // Default nonce = the envelope's: the capture was minted for another one.
    let report = verify(A1.node(), &registry, true, Nonce::Envelope);
    line(&report, "PASS tdx-quote");
    assert_eq!(failures(&report).len(), 1, "{report}");
    assert!(failures(&report)[0].starts_with(
        "FAIL tdx-evidence-binding: report_data: report_data[32..] is not the expected nonce"
    ));
    assert_eq!(
        line(&report, "SKIP tdx-machine-identity"),
        "SKIP tdx-machine-identity tdx-quote-unverified"
    );
    assert!(!report.contains("PASS tdx-machine-identity"));
}

#[test]
fn a_flipped_quote_body_fails_the_quote_and_withholds_identity() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    let mut envelope = A1.envelope();
    let mut quote = A1.quote();
    quote[tdx::BODY + 520] ^= 0x01; // report_data: registers stay the record's
    tdx::set_quote(&mut envelope, &quote);
    let report = verify(tdx::node_from(envelope), &registry, true, Nonce::Of(&A1));
    assert_eq!(failures(&report).len(), 1, "{report}");
    assert!(failures(&report)[0].starts_with("FAIL tdx-quote: Intel DCAP verification failed"));
    line(&report, "SKIP tdx-machine-identity tdx-quote-unverified");
}

#[test]
fn a_debug_td_fails_the_quote() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    let mut envelope = A1.envelope();
    let mut quote = A1.quote();
    quote[tdx::BODY + 120] |= 0x01;
    tdx::set_quote(&mut envelope, &quote);
    let report = verify(tdx::node_from(envelope), &registry, true, Nonce::Of(&A1));
    assert!(
        failures(&report)
            .iter()
            .any(|failure| failure.starts_with("FAIL tdx-quote: TD attributes have DEBUG set")),
        "{report}"
    );
    assert!(!report.contains("PASS tdx-machine-identity"));
}

#[test]
fn altered_initdata_fails_the_deployment_config() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    let mut node = A1.node();
    let altered = tdx::INITDATA.replace(
        "default ExecProcessRequest := false",
        "default ExecProcessRequest := true",
    );
    assert_ne!(altered, tdx::INITDATA);
    node["vm_config"]["initdata_toml"] = json!(altered);
    let report = verify(node, &registry, true, Nonce::Of(&A1));
    assert_eq!(
        failures(&report),
        vec![
            "FAIL backend-deployment-config: registry rejected: tdx.mrconfigid != sha384(backend.initdata_toml)"
        ],
        "{report}"
    );
}

fn backend_deployment_lines(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter(|line| line.contains("deployment-config"))
        .collect()
}

const SNP_DEPLOYMENT_PASS: &str =
    "PASS deployment-config sha384(vm_config.initdata_toml)[..32] is HOST_DATA of the SNP report";

/// The backend's InitData replaced by another document, with a `regs` member
/// whose `mr_config_id` matches it. The quote, the event log, the statement
/// and the relayed claims stay the capture's own.
fn node_showing_another_document(capture: &Capture) -> Value {
    let shown = "[data]\nrole = \"not the document this guest runs\"\n";
    let digest = <sha2::Sha384 as sha2::Digest>::digest(shown.as_bytes());
    let mut node = capture.node();
    node["vm_config"]["initdata_toml"] = json!(shown);
    node["regs"] = json!({"mr_config_id": hex::encode(digest)});
    node
}

#[test]
fn the_genuine_backend_document_passes_against_the_quote() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    let report = verify(A1.node(), &registry, true, Nonce::Of(&A1));
    assert_eq!(
        backend_deployment_lines(&report),
        vec![
            SNP_DEPLOYMENT_PASS,
            "PASS backend-deployment-config sha384(vm_config.initdata_toml) is MRCONFIGID of the verified quote",
        ],
        "{report}"
    );
}

#[test]
fn another_backend_document_with_a_matching_served_register_fails() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    let node = node_showing_another_document(&A1);
    let report = verify(node, &registry, true, Nonce::Of(&A1));
    line(&report, "PASS tdx-quote");
    line(&report, "PASS tdx-evidence-binding");
    line(&report, "PASS registry-match");
    assert_eq!(
        failures(&report),
        vec![
            "FAIL backend-deployment-config: registry rejected: MRCONFIGID of the verified quote != sha384(backend.initdata_toml)"
        ],
        "{report}"
    );
    assert!(
        !report.contains("PASS backend-deployment-config"),
        "{report}"
    );
}

#[test]
fn a_backend_document_without_a_verified_quote_is_never_a_pass() {
    // No collateral: only the node's own JSON names a MRCONFIGID, so a forged
    // pair and the genuine one look the same. Neither may read as checked.
    let legacy = registry(&A1, None);
    for node in [A1.node(), node_showing_another_document(&A1)] {
        let report = verify(node, &legacy, false, Nonce::Of(&A1));
        assert!(
            common::only_fixed_context_binding_failure(&report),
            "{report}"
        );
        assert_eq!(
            backend_deployment_lines(&report),
            vec![
                SNP_DEPLOYMENT_PASS,
                "UNVERIFIED backend-deployment-config sha384(vm_config.initdata_toml) equals the node's own \
                 mr_config_id, and this run verified no quote that signs it",
            ],
            "{report}"
        );
    }
    // A quote that does not verify proves no register either.
    let pinned = registry(&A1, Some(identity(&[A1.piid], &[])));
    let mut envelope = A1.envelope();
    let mut quote = A1.quote();
    quote[tdx::BODY + 520] ^= 0x01;
    tdx::set_quote(&mut envelope, &quote);
    let report = verify(tdx::node_from(envelope), &pinned, true, Nonce::Of(&A1));
    line(&report, "FAIL tdx-quote");
    assert_eq!(
        backend_deployment_lines(&report),
        vec![
            SNP_DEPLOYMENT_PASS,
            "SKIP backend-deployment-config tdx-quote-unverified",
        ],
        "{report}"
    );
}

#[test]
fn a_backend_node_in_the_evidence_list_is_checked_like_any_other() {
    // `tdx_evidence_node` also reads `evidence.attestation_evidence[]`, so the
    // quote and the registers of such a node are checked, and its InitData too.
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    let mut node = node_showing_another_document(&A1);
    node["tee"] = json!("tdx");
    let report = verify_at("attestation_evidence", json!([node]), &registry, &A1);
    line(&report, "PASS tdx-quote");
    assert_eq!(
        failures(&report),
        vec![
            "FAIL backend-deployment-config: registry rejected: MRCONFIGID of the verified quote != sha384(backend.initdata_toml)"
        ],
        "{report}"
    );
}

#[test]
fn relayed_registers_that_are_not_the_quotes_fail() {
    // Machine B's quote under machine A's registers: the registry match is
    // made on the JSON claims, so they must equal the verified quote.
    let registry = registry(&A1, Some(identity(&[A1.piid, B1.piid], &[])));
    let mut node = B1.node();
    node["claims"] = A1.node()["claims"].clone();
    let report = verify(node, &registry, true, Nonce::Of(&B1));
    line(&report, "PASS registry-match");
    assert!(
        failures(&report).iter().any(|failure| failure
            .starts_with("FAIL tdx-evidence-binding: relayed registers: rtmr0 differs")),
        "{report}"
    );
    line(&report, "SKIP tdx-machine-identity tdx-quote-unverified");
}

#[test]
fn a_missing_keyset_or_event_log_fails_the_binding() {
    let registry = registry(&A1, Some(identity(&[A1.piid], &[])));
    for (member, expect) in [
        (
            "keyset",
            "FAIL tdx-evidence-binding: keyset: the evidence carries no keyset",
        ),
        (
            "event_log",
            "FAIL tdx-evidence-binding: event log: the evidence carries no event log",
        ),
    ] {
        let mut node = A1.node();
        node.as_object_mut().unwrap().remove(member);
        let report = verify(node, &registry, true, Nonce::Of(&A1));
        assert_eq!(failures(&report).len(), 1, "{report}");
        assert!(failures(&report)[0].starts_with(expect), "{report}");
    }
}

#[test]
fn collateral_without_a_tdx_relay_is_reported_not_ignored() {
    let registry = registry(&A1, None);
    let mut raw: Value = serde_json::from_str(EVIDENCE).expect("SNP fixture JSON");
    raw.as_object_mut().unwrap().remove("appraisal");
    let envelope = kv::parse_envelope(&raw.to_string()).expect("envelope");
    let key = public_key();
    let collateral = tdx::collateral();
    let policy = kv::tdx_dcap::TdxQuotePolicy::default();
    let dcap = kv::TdxDcapInput {
        collateral: &collateral,
        policy: &policy,
        nonce_hex: None,
    };
    let report = kv::verify(&kv::VerifyInput {
        ear_policy: None,
        raw: &raw,
        envelope: &envelope,
        ark_pem: Some(ARK),
        ask_pem: Some(ASK),
        vcek_pem: Some(VCEK),
        accepted_signing_keys: Default::default(),
        amd_crl: kv::AmdCrlInput::Der(include_bytes!("fixtures/amd/crl_genoa.der")),
        snp_reference: None,
        registry: Some(&registry),
        registry_history: None,
        min_revision: None,
        min_reference_version: None,
        tls_leaf_der: None,
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url: Some(&key),
        now_iso: Some(tdx::NOW),
        tdx_collateral: None,
        tdx_dcap: Some(&dcap),
    })
    .report();
    line(
        &report,
        "SKIP tdx-quote (no TDX backend relay in this envelope)",
    );
    line(&report, "SKIP registry-match");
}
