//! Phase 6 §3.2 anti-rollback WIRING regression tests (2026-11-27).
//!
//! `verify_chain_links` / `verify_history` were implemented and unit-tested but
//! never called from the `verify()` entry point — so a chain-less or
//! rolled-back registry sailed through as long as its Ed25519 signature
//! verified. These tests pin the WIRING: the trust root is held to the
//! chain + monotonic floor through `verify()`, fail-closed, for any supplied
//! registry (even a pure-SNP envelope with no TDX backend).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as _, SigningKey};
use kubetee_attestation_verifier as kv;

pub const EVIDENCE_V4: &str = include_str!("fixtures/live_evidence_v4.json");

fn envelope() -> kv::Envelope {
    kv::parse_envelope(EVIDENCE_V4).expect("evidence parses")
}

/// Build a chain-linked registry doc (a minimal one — `verify_history` checks
/// the chain + floor, not record contents). `prev` chains from the prior doc.
fn chained(version: u64, prev: Option<&serde_json::Value>) -> serde_json::Value {
    let mut doc = serde_json::json!({
        "schema": "kubetee.tee-measurements-registry/1",
        "version": version,
        "records": [],
    });
    let (prev_trans, prev_version) = match prev {
        None => (kv::GENESIS_PREVIOUS.to_string(), None),
        Some(p) => {
            let c = p["chain"]["transition_hash"].as_str().unwrap().to_string();
            (c, Some(p["version"].as_u64().unwrap()))
        }
    };
    let content = kv::content_hash(&doc);
    let transition = kv::transition_hash(&content, &prev_trans);
    let mut chain = serde_json::json!({
        "algorithm": "sha256",
        "content_hash": content,
        "previous_transition_hash": prev_trans,
        "transition_hash": transition,
    });
    if let Some(v) = prev_version {
        chain["previous_version"] = serde_json::json!(v);
    }
    doc["chain"] = chain;
    sign(doc)
}

/// Synthetic registry signing key (tests only; never a production key).
fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x37; 32])
}

fn public_key() -> String {
    URL_SAFE_NO_PAD.encode(signing_key().verifying_key().to_bytes())
}

/// Sign `jcs(doc minus signature)` like the publisher does.
fn sign(mut doc: serde_json::Value) -> serde_json::Value {
    doc.as_object_mut().unwrap().remove("signature");
    let signature = signing_key().sign(kv::envelope::jcs(&doc).as_bytes());
    doc["signature"] = serde_json::json!({
        "alg": "ed25519",
        "key_id": "synthetic-anti-rollback-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    doc
}

/// Recompute a document's unkeyed chain hashes after an edit, leaving its
/// (now stale) signature in place: what anyone can do without the key.
fn rechain_keeping_stale_signature(doc: &mut serde_json::Value) {
    let previous = doc["chain"]["previous_transition_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let content = kv::content_hash(doc);
    doc["chain"]["content_hash"] = serde_json::json!(content);
    doc["chain"]["transition_hash"] = serde_json::json!(kv::transition_hash(&content, &previous));
}

fn verify_with_registry(
    registry: &serde_json::Value,
    history: Option<&[&serde_json::Value]>,
    min_revision: Option<u64>,
) -> kv::Verdict {
    let key = public_key();
    verify_with_registry_and_key(registry, history, min_revision, Some(&key))
}

fn verify_with_registry_and_key(
    registry: &serde_json::Value,
    history: Option<&[&serde_json::Value]>,
    min_revision: Option<u64>,
    signing_key_b64url: Option<&str>,
) -> kv::Verdict {
    let env = envelope();
    let mut raw: serde_json::Value = serde_json::from_str(EVIDENCE_V4).unwrap();
    // This suite exercises only registry history; make optional EAR absence explicit.
    raw.as_object_mut().unwrap().remove("appraisal");
    kv::verify(&kv::VerifyInput {
        ear_policy: None,
        raw: &raw,
        envelope: &env,
        ark_pem: None,
        ask_pem: None,
        vcek_pem: None,
        accepted_signing_keys: Default::default(),
        amd_crl: kv::AmdCrlInput::Der(include_bytes!("fixtures/amd/crl_genoa.der")),
        snp_reference: None,
        registry: Some(registry),
        tdx_collateral: None,
        tdx_dcap: None,
        registry_history: history,
        min_revision,
        min_reference_version: None,
        tls_leaf_der: None,
        tls_domain: "llm.kubetee.ai",
        require_guest_tls_key: false,
        signing_key_b64url,
        // Fixed: the frozen AMD CRL (fixtures/amd) is current until 2027-01-09.
        now_iso: Some("2026-12-08T00:00:00Z"),
    })
}

/// A registry with NO `chain` member must be rejected outright (no silent
/// downgrade to the un-chained form — CVE-2026-100833 class).
#[test]
fn a_chainless_registry_is_rejected_by_verify() {
    let chainless = serde_json::json!({
        "schema": "kubetee.tee-measurements-registry/1",
        "version": 1,
        "records": [],
    });
    let verdict = verify_with_registry(&chainless, None, None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("registry-anti-rollback")
            && report.contains("no chain member"),
        "chain-less registry must FAIL the anti-rollback gate:\n{report}"
    );
}

/// A correctly chain-linked registry passes the anti-rollback gate (and the
/// PASS line names the verified revision + floor).
#[test]
fn a_chained_registry_passes_the_anti_rollback_gate() {
    let v1 = chained(1, None);
    let verdict = verify_with_registry(&v1, None, None);
    let report = verdict.report();
    assert!(
        report.contains("PASS registry-anti-rollback chain-links revision 1"),
        "chained registry must PASS the anti-rollback gate:\n{report}"
    );
}

/// The monotonic floor rejects any revision below the verifier's high-water
/// mark — the stale-pre-revocation-registry hole (its signature and chain are
/// valid; only the floor catches it).
#[test]
fn a_revision_below_the_floor_is_rejected() {
    let v1 = chained(1, None);
    let v2 = chained(2, Some(&v1));
    // Fresh verifier accepts v2 (the anti-rollback gate PASSES), then persists
    // floor = 2 ...
    let fresh = verify_with_registry(&v2, None, None);
    assert!(
        fresh
            .report()
            .contains("PASS registry-anti-rollback chain-links revision 2"),
        "fresh verifier must accept v2 at the anti-rollback gate:\n{}",
        fresh.report()
    );
    // ... and now REJECTS v1 (rolled back) even though it chains from genesis.
    let rolled_back = verify_with_registry(&v1, None, Some(2));
    let report = rolled_back.report();
    assert!(
        !rolled_back.pass
            && report.contains("registry-anti-rollback")
            && report.contains("below the verifier's accepted floor"),
        "a rolled-back revision must be rejected by the floor:\n{report}"
    );
}

/// A multi-revision served history verifies end-to-end (each chain link +
/// the floor), and terminates at the newest revision.
#[test]
fn a_linked_history_verifies_and_splices_reject() {
    let v1 = chained(1, None);
    let v2 = chained(2, Some(&v1));
    let v3 = chained(3, Some(&v2));

    let run: Vec<&serde_json::Value> = vec![&v3, &v1, &v2]; // unordered
    let verdict = verify_with_registry(&v3, Some(&run), None);
    assert!(
        verdict
            .report()
            .contains("PASS registry-anti-rollback chain-links revision 3"),
        "linked history must verify at the anti-rollback gate:\n{}",
        verdict.report()
    );
    assert!(
        verdict.report().contains("revision 3"),
        "terminates at the newest revision:\n{}",
        verdict.report()
    );

    // Splice: v3 that does NOT chain from v2 must reject.
    let v3_spliced = chained(3, Some(&v1));
    let bad: Vec<&serde_json::Value> = vec![&v2, &v3_spliced];
    let verdict = verify_with_registry(&v3_spliced, Some(&bad), None);
    let report = verdict.report();
    assert!(
        !verdict.pass && report.contains("history spliced"),
        "a spliced history must be rejected:\n{report}"
    );
}

/// Review 5 N2, reproduced: a signed registry edited to `version` 2^64-1 with
/// empty `records`, its unkeyed chain hashes recomputed and its signature left
/// stale. On a pure-SNP envelope it used to PASS the anti-rollback gate, and a
/// caller that persisted the reported revision locked itself out for good.
#[test]
fn a_rechained_registry_with_a_stale_signature_fails_on_the_snp_path() {
    let mut forged = chained(3, None);
    forged["version"] = serde_json::json!(u64::MAX);
    forged["records"] = serde_json::json!([]);
    rechain_keeping_stale_signature(&mut forged);
    assert!(
        kv::verify_chain_links(&forged).is_ok(),
        "the forgery must be chain-consistent, so only the signature can catch it"
    );
    let verdict = verify_with_registry(&forged, None, Some(3));
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL registry-signature: registry signature invalid: Ed25519 signature does NOT verify")
            && !report.contains("PASS registry-anti-rollback")
            && !report.contains(&u64::MAX.to_string())
            && report.contains("SKIP registry-anti-rollback registry-unauthenticated"),
        "a registry no pinned key signed must never report a verified revision:\n{report}"
    );
}

/// The genuinely signed (pre-chain) registry fixture authenticates under the
/// built-in production key, and fails it once its version is edited.
#[test]
fn the_live_registry_rechained_after_an_edit_fails_its_production_signature() {
    let live: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/registry_live.json")).unwrap();
    let genuine = verify_with_registry_and_key(
        &live,
        None,
        None,
        Some(kv::registry::DEFAULT_SIGNING_KEY_B64URL),
    );
    assert!(
        genuine.report().contains("PASS registry-signature ed25519"),
        "the genuine live registry must authenticate:\n{}",
        genuine.report()
    );
    let mut forged = live.clone();
    forged["version"] = serde_json::json!(u64::MAX);
    let verdict = verify_with_registry_and_key(
        &forged,
        None,
        None,
        Some(kv::registry::DEFAULT_SIGNING_KEY_B64URL),
    );
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL registry-signature")
            && !report.contains("PASS registry-anti-rollback"),
        "an edited live registry must fail its production signature:\n{report}"
    );
}

/// With no signing key a supplied registry cannot be authenticated, so it
/// fails closed rather than reporting an unauthenticated revision.
#[test]
fn a_registry_without_a_signing_key_fails_closed() {
    let v1 = chained(1, None);
    let verdict = verify_with_registry_and_key(&v1, None, None, None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains(
                "FAIL registry-signature: a supplied registry needs a pinned signing key"
            )
            && !report.contains("PASS registry-anti-rollback"),
        "an unauthenticated registry must fail closed:\n{report}"
    );
}

/// Every served history revision is authenticated, not only the selected one.
#[test]
fn an_unsigned_revision_in_the_served_history_fails() {
    let v1 = chained(1, None);
    let mut v2 = chained(2, Some(&v1));
    let v3 = chained(3, Some(&v2));
    v2.as_object_mut().unwrap().remove("signature");
    let run: Vec<&serde_json::Value> = vec![&v1, &v2, &v3];
    let verdict = verify_with_registry(&v3, Some(&run), None);
    let report = verdict.report();
    assert!(
        !verdict.pass
            && report.contains("FAIL registry-signature: registry signature invalid: registry has no signature member")
            && !report.contains("PASS registry-anti-rollback"),
        "an unsigned history member must fail the registry signature:\n{report}"
    );
}
