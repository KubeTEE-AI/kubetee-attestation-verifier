//! TLS-key custody: the key that terminates the client's TLS connection must
//! be the quote-bound per-boot key (`pkix_pubkey_b64url`). The guest
//! generates that key and the hardware quote commits it, so a connection
//! terminated by it cannot be terminated by an operator-held copy of a
//! KBS-released serving key, and a replayed document names a key the replayer
//! cannot use.

use kubetee_attestation_verifier as kv;

mod common;
use common::*;

const DOMAIN: &str = "llm.kubetee.ai";

fn raw_without_ear() -> serde_json::Value {
    let mut raw: serde_json::Value = serde_json::from_str(EVIDENCE_V4).unwrap();
    raw.as_object_mut().unwrap().remove("appraisal");
    raw
}

fn report(env: &kv::Envelope, leaf: Option<&[u8]>, require_guest_tls_key: bool) -> String {
    let raw = raw_without_ear();
    let input = kv::VerifyInput {
        ear_policy: None,
        raw: &raw,
        envelope: env,
        ark_pem: None,
        ask_pem: None,
        vcek_pem: None,
        accepted_signing_keys: Default::default(),
        amd_crl: kv::AmdCrlInput::Der(include_bytes!("fixtures/amd/crl_genoa.der")),
        snp_reference: None,
        registry: None,
        tdx_collateral: None,
        tdx_dcap: None,
        registry_history: None,
        min_revision: None,
        min_reference_version: None,
        tls_leaf_der: leaf,
        tls_domain: DOMAIN,
        signing_key_b64url: None,
        // Fixed: the frozen AMD CRL (fixtures/amd) is current until 2027-01-09.
        now_iso: Some("2026-12-08T00:00:00Z"),
        require_guest_tls_key,
    };
    kv::verify(&input).report()
}

fn has_line(report: &str, prefix: &str) -> bool {
    report.lines().any(|line| line.starts_with(prefix))
}

#[test]
fn a_leaf_carrying_the_quote_bound_key_passes() {
    let key = BootKey::from_seed(0x41);
    let leaf = leaf_for(&key, DOMAIN);
    let env = v2_tls_key_envelope(&key, &leaf, &nonce_hex(0xaa));
    kv::verify_tls_key_is_bound_key(&env, &x509_leaf(&leaf))
        .expect("the guest's own key on the leaf is the quote-bound key");
}

/// Today's gateway: the serving key is released by the KBS, the evidence key
/// is generated per boot. Both proofs hold, yet the TLS key is not the bound one.
#[test]
fn a_kbs_released_serving_key_is_not_the_quote_bound_key() {
    let key = BootKey::from_seed(0x42);
    let env = v2_keyset_bound_envelope(&key, &nonce_hex(0xaa));
    assert!(kv::verify_tls_key_is_bound_key(&env, &x509_leaf(&tls_leaf())).is_err());
}

#[test]
fn another_guests_key_is_not_the_quote_bound_key() {
    let bound = BootKey::from_seed(0x43);
    let other = BootKey::from_seed(0x44);
    let env = v2_tls_key_envelope(&bound, &leaf_for(&bound, DOMAIN), &nonce_hex(0xaa));
    let foreign_leaf = leaf_for(&other, DOMAIN);
    assert!(kv::verify_tls_key_is_bound_key(&env, &x509_leaf(&foreign_leaf)).is_err());
}

#[test]
fn required_custody_passes_end_to_end_when_the_connection_key_is_the_bound_key() {
    let key = BootKey::from_seed(0x45);
    let leaf = leaf_for(&key, DOMAIN);
    let env = v2_tls_key_envelope(&key, &leaf, &nonce_hex(0xaa));
    let report = report(&env, Some(&leaf), true);
    assert!(has_line(&report, "PASS request-binding"), "{report}");
    assert!(
        has_line(
            &report,
            "PASS key-possession spki-pin+ecdsa-p256-over-quote-report-data"
        ),
        "{report}"
    );
    assert!(has_line(&report, "PASS tls-key-custody"), "{report}");
    assert!(!report.contains("tls-key-custody:"), "{report}");
}

#[test]
fn required_custody_fails_on_a_kbs_released_serving_key() {
    let key = BootKey::from_seed(0x46);
    let env = v2_keyset_bound_envelope(&key, &nonce_hex(0xaa));
    let report = report(&env, Some(&tls_leaf()), true);
    assert!(has_line(&report, "PASS key-possession"), "{report}");
    assert!(has_line(&report, "FAIL tls-key-custody:"), "{report}");
    assert!(report.contains("VERDICT FAIL"), "{report}");
}

#[test]
fn custody_is_reported_but_not_enforced_by_default() {
    let key = BootKey::from_seed(0x47);
    let env = v2_keyset_bound_envelope(&key, &nonce_hex(0xaa));
    let report = report(&env, Some(&tls_leaf()), false);
    assert!(has_line(&report, "UNPROVEN tls-key-custody:"), "{report}");
    assert!(!has_line(&report, "FAIL tls-key-custody"), "{report}");
}

#[test]
fn required_custody_fails_without_the_connection_leaf() {
    let key = BootKey::from_seed(0x48);
    let env = v2_keyset_bound_envelope(&key, &nonce_hex(0xaa));
    let report = report(&env, None, true);
    assert!(has_line(&report, "FAIL tls-key-custody:"), "{report}");
}
