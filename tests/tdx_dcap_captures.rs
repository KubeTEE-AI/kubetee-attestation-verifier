//! Intel DCAP verification of three real TDX backend captures, offline, and
//! the mutations each check must reject. Sources and checksums:
//! `tests/fixtures/tdx/SOURCES.md`.

use kubetee_attestation_verifier as kv;
use kv::tdx_dcap::{TdxDcapError, TdxQuotePolicy, TdxTcbStatus};
use serde_json::{Value, json};

mod common;
use common::tdx::{self, A1, A2, B1, BODY, Capture, NOW_UNIX, SIGNATURE_DATA};

const QE_REPORT_SIGNATURE: &str = "Signature is invalid for qe_report in quote";
/// The QE report's report_data is SHA-256(attestation key || QE auth data).
const ATTESTATION_KEY_BINDING: &str = "QE report hash mismatch";
const TCB_INFO_SIGNATURE: &str = "Signature is invalid for tcb_info in quote_collateral";
const QE_IDENTITY_SIGNATURE: &str = "Signature is invalid for qe_identity in quote_collateral";

fn verified(capture: &Capture) -> kv::tdx_dcap::VerifiedTdxQuote {
    tdx::verify_quote(&capture.quote())
        .unwrap_or_else(|error| panic!("{} must verify: {error}", capture.name))
}

fn reject(quote: &[u8]) -> TdxDcapError {
    tdx::verify_quote(quote).expect_err("a mutated quote must not verify")
}

fn reject_collateral(edit: impl FnOnce(&mut kv::tdx_dcap::IntelQuoteCollateral)) -> String {
    let mut collateral = tdx::collateral();
    edit(&mut collateral);
    kv::tdx_dcap::verify_tdx_quote(
        &A1.quote(),
        &collateral,
        NOW_UNIX,
        &TdxQuotePolicy::default(),
    )
    .expect_err("tampered collateral must not verify")
    .to_string()
}

fn bind(node: &Value, capture: &Capture, nonce: &str) -> Result<(), TdxDcapError> {
    kv::tdx_dcap::verify_tdx_evidence_binding(node, &verified(capture), nonce)
}

// ---------------------------------------------------------------- positives --

#[test]
fn the_three_captures_verify_and_yield_their_platform_instance_ids() {
    for capture in [&A1, &A2, &B1] {
        let quote = verified(capture);
        assert!(
            quote.quote_sha256.starts_with(capture.quote_sha256),
            "{}: {}",
            capture.name,
            quote.quote_sha256
        );
        assert_eq!(quote.platform_instance_id.as_deref(), Some(capture.piid));
        assert_eq!(quote.pck_ca, kv::TdxPckCa::PlatformCa);
        assert_eq!(quote.tcb_status, TdxTcbStatus::UpToDate);
        assert_eq!(quote.fmspc, "00a06d080000");
        assert_eq!(quote.zero_padding, 307);
        assert_eq!(quote.td_attributes[0] & 1, 0);
        assert_eq!(
            kv::extract_tdx_platform_instance_id(quote.collateral()).unwrap(),
            Some(capture.piid.to_string())
        );
        bind(&capture.node(), capture, capture.nonce)
            .unwrap_or_else(|error| panic!("{} must bind: {error}", capture.name));
    }
    assert_eq!(A1.piid, A2.piid, "two quotes, one machine");
    assert_ne!(A1.piid, B1.piid);
    assert_ne!(verified(&A1).quote_sha256, verified(&A2).quote_sha256);
}

#[test]
fn the_trust_anchor_is_the_pinned_intel_sgx_root_ca() {
    assert_eq!(
        kv::tdx_dcap::INTEL_SGX_ROOT_CA_SHA256,
        "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3"
    );
}

#[test]
fn collateral_request_reads_the_pck_ca_and_fmspc() {
    let request = kv::tdx_dcap::collateral_request(&A1.quote()).expect("request");
    assert_eq!(request.pck_ca, kv::TdxPckCa::PlatformCa);
    assert_eq!(request.fmspc, "00a06d080000");
}

// ------------------------------------------------------ quote mutations ----

#[test]
fn a_flipped_register_byte_breaks_the_quote_signature() {
    for (capture, offset) in [(&A1, 136), (&A1, 424), (&B1, 136), (&B1, 328)] {
        let mut quote = capture.quote();
        quote[BODY + offset] ^= 0x01;
        let error = reject(&quote).to_string();
        assert!(
            error.contains("Intel DCAP verification failed") && error.contains("signature"),
            "{} offset {offset}: {error}",
            capture.name
        );
    }
}

#[test]
fn a_flipped_report_data_byte_breaks_the_quote_signature() {
    let mut quote = A1.quote();
    quote[BODY + 520 + 40] ^= 0x80;
    let error = reject(&quote).to_string();
    assert!(error.contains("signature"), "{error}");
}

#[test]
fn a_flipped_qe_report_byte_breaks_the_qe_report_signature() {
    let mut quote = A1.quote();
    quote[SIGNATURE_DATA + 128 + 6 + 10] ^= 0x01;
    let error = reject(&quote).to_string();
    assert!(error.contains(QE_REPORT_SIGNATURE), "{error}");
}

#[test]
fn an_attestation_key_the_qe_did_not_certify_fails() {
    let mut off_curve = A1.quote();
    off_curve[SIGNATURE_DATA + 64..SIGNATURE_DATA + 128].fill(0xff);
    let error = reject(&off_curve).to_string();
    assert!(error.contains(ATTESTATION_KEY_BINDING), "{error}");

    let mut other_key = A1.quote();
    let key = B1.quote()[SIGNATURE_DATA + 64..SIGNATURE_DATA + 128].to_vec();
    other_key[SIGNATURE_DATA + 64..SIGNATURE_DATA + 128].copy_from_slice(&key);
    let error = reject(&other_key).to_string();
    assert!(error.contains(ATTESTATION_KEY_BINDING), "{error}");
}

#[test]
fn the_other_machines_pck_chain_spliced_in_fails_the_qe_report_signature() {
    for (victim, donor) in [(&A1, &B1), (&B1, &A1)] {
        let donor_quote = donor.quote();
        let (at, len) = tdx::pck_chain_span(&donor_quote);
        let spliced = tdx::with_pck_chain(&victim.quote(), &donor_quote[at..at + len]);
        // The splice is well formed: the unauthenticated reader sees the
        // donor's certificate.
        kv::tdx_dcap::collateral_request(&spliced).expect("spliced quote parses");
        let error = reject(&spliced).to_string();
        assert!(
            error.contains(QE_REPORT_SIGNATURE),
            "{} with {}'s chain: {error}",
            victim.name,
            donor.name
        );
    }
}

#[test]
fn a_debug_td_fails_before_anything_else() {
    for capture in [&A1, &B1] {
        let mut quote = capture.quote();
        quote[BODY + 120] |= 0x01;
        assert!(
            matches!(reject(&quote), TdxDcapError::Debug(_)),
            "{}",
            capture.name
        );
    }
}

#[test]
fn trailing_bytes_must_be_zero_and_headers_must_be_tdx_v4() {
    let mut nonzero = A1.quote();
    *nonzero.last_mut().unwrap() = 0x01;
    let error = reject(&nonzero).to_string();
    assert!(error.contains("not all zero"), "{error}");

    for (at, value, expect) in [
        (0usize, 5u8, "version 5"),
        (2, 3, "attestation key type"),
        (4, 0, "TEE type"),
    ] {
        let mut quote = A1.quote();
        quote[at] = value;
        let error = reject(&quote).to_string();
        assert!(error.contains(expect), "{error}");
    }

    let mut truncated = A1.quote();
    truncated.truncate(2000);
    assert!(matches!(reject(&truncated), TdxDcapError::Layout(_)));
    assert!(matches!(reject(&[]), TdxDcapError::Layout(_)));
}

#[test]
fn extra_zero_padding_changes_the_digest_but_not_the_machine() {
    let mut padded = A1.quote();
    padded.push(0);
    let quote = tdx::verify_quote(&padded).expect("zero padding is not signed");
    assert_eq!(quote.zero_padding, 308);
    assert_ne!(quote.quote_sha256, verified(&A1).quote_sha256);
    assert_eq!(quote.platform_instance_id.as_deref(), Some(A1.piid));
}

// -------------------------------------------------- collateral mutations ----

#[test]
fn tampered_tcb_info_fails_its_signature() {
    let error = reject_collateral(|collateral| {
        assert!(collateral.tcb_info.contains("\"tcbStatus\":\"OutOfDate\""));
        collateral.tcb_info = collateral
            .tcb_info
            .replace("\"tcbStatus\":\"OutOfDate\"", "\"tcbStatus\":\"UpToDate\"");
    });
    assert!(error.contains(TCB_INFO_SIGNATURE), "{error}");

    let error = reject_collateral(|collateral| collateral.tcb_info_signature[5] ^= 0x01);
    assert!(error.contains(TCB_INFO_SIGNATURE), "{error}");
}

#[test]
fn tampered_qe_identity_fails_its_signature() {
    let error = reject_collateral(|collateral| {
        let at = collateral.qe_identity.find("\"isvsvn\":").expect("isvsvn") + 9;
        let digit = collateral.qe_identity.as_bytes()[at];
        let other = if digit == b'0' { "1" } else { "0" };
        collateral.qe_identity.replace_range(at..at + 1, other);
    });
    assert!(error.contains(QE_IDENTITY_SIGNATURE), "{error}");

    let error = reject_collateral(|collateral| collateral.qe_identity_signature[5] ^= 0x01);
    assert!(error.contains(QE_IDENTITY_SIGNATURE), "{error}");
}

#[test]
fn tampered_crls_fail() {
    for which in ["pck", "root"] {
        let error = reject_collateral(|collateral| {
            let crl = if which == "pck" {
                &mut collateral.pck_crl
            } else {
                &mut collateral.root_ca_crl
            };
            let last = crl.len() - 1;
            crl[last] ^= 0x01;
        });
        assert!(
            error.contains("Intel DCAP verification failed"),
            "{which} CRL: {error}"
        );
    }
    // The two CRLs swapped: each is validly signed, by the wrong issuer.
    let error = reject_collateral(|collateral| {
        std::mem::swap(&mut collateral.pck_crl, &mut collateral.root_ca_crl)
    });
    assert!(error.contains("Intel DCAP verification failed"), "{error}");
}

/// A forged Intel hierarchy: a self-signed "Intel SGX Root CA" and an
/// "Intel SGX TCB Signing" certificate it issued, with the signing key.
fn forged_tcb_signing_chain() -> (String, p256::ecdsa::SigningKey) {
    use p256::pkcs8::DecodePrivateKey as _;
    let name = |common_name: &str| {
        let mut name = rcgen::DistinguishedName::new();
        name.push(rcgen::DnType::CommonName, common_name);
        name.push(rcgen::DnType::OrganizationName, "Intel Corporation");
        name
    };
    let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let mut root = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    root.distinguished_name = name("Intel SGX Root CA");
    root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root_cert = root.clone().self_signed(&root_key).expect("root");
    let issuer = rcgen::Issuer::new(root, &root_key);
    let signer_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let mut signer = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    signer.distinguished_name = name("Intel SGX TCB Signing");
    let signer_cert = signer.signed_by(&signer_key, &issuer).expect("signer");
    let key = p256::ecdsa::SigningKey::from_pkcs8_der(&signer_key.serialize_der()).expect("p256");
    (format!("{}{}", signer_cert.pem(), root_cert.pem()), key)
}

fn replace_root(chain: &str, root: &str) -> String {
    let at = chain
        .rfind("-----BEGIN CERTIFICATE-----")
        .expect("PEM chain");
    format!("{}{root}", &chain[..at])
}

#[test]
fn documents_signed_under_a_forged_root_are_refused() {
    use p256::ecdsa::signature::Signer as _;
    // The attack a root pin exists for: rewrite the TCB info (here: call every
    // level UpToDate), sign it with a key whose chain ends in a self-signed
    // certificate named like Intel's root, and present that chain.
    let (chain, key) = forged_tcb_signing_chain();
    let error = reject_collateral(|collateral| {
        collateral.tcb_info = collateral.tcb_info.replace("OutOfDate", "UpToDate");
        let signature: p256::ecdsa::Signature = key.sign(collateral.tcb_info.as_bytes());
        collateral.tcb_info_signature = signature.to_bytes().to_vec();
        collateral.tcb_info_issuer_chain = chain.clone();
    });
    assert!(
        error.contains("Intel DCAP verification failed") && !error.contains("Signature is invalid"),
        "must fail on the chain, before the document signature: {error}"
    );

    let (chain, key) = forged_tcb_signing_chain();
    let error = reject_collateral(|collateral| {
        let signature: p256::ecdsa::Signature = key.sign(collateral.qe_identity.as_bytes());
        collateral.qe_identity_signature = signature.to_bytes().to_vec();
        collateral.qe_identity_issuer_chain = chain.clone();
    });
    assert!(
        error.contains("Intel DCAP verification failed") && !error.contains("Signature is invalid"),
        "{error}"
    );
}

#[test]
fn a_root_appended_to_an_issuer_chain_is_never_a_trust_anchor() {
    // Swapping only the root certificate inside an issuer chain changes
    // nothing: the chain's own root is not consulted, the path is built to
    // the built-in pinned root. The genuine signer still verifies; the forged
    // root gained no authority (the test above shows what it cannot sign).
    let (forged, _) = forged_tcb_signing_chain();
    let forged_root = &forged[forged.rfind("-----BEGIN CERTIFICATE-----").unwrap()..];
    let mut collateral = tdx::collateral();
    collateral.tcb_info_issuer_chain = replace_root(&collateral.tcb_info_issuer_chain, forged_root);
    collateral.qe_identity_issuer_chain =
        replace_root(&collateral.qe_identity_issuer_chain, forged_root);
    let quote = kv::tdx_dcap::verify_tdx_quote(
        &A1.quote(),
        &collateral,
        NOW_UNIX,
        &TdxQuotePolicy::default(),
    )
    .expect("the pinned root still anchors the genuine signer");
    assert_eq!(quote.platform_instance_id.as_deref(), Some(A1.piid));
}

#[test]
fn tcb_info_signed_by_a_certificate_that_is_not_the_tcb_signer_fails() {
    // A valid Intel chain (root -> PCK Platform CA) in place of the TCB
    // signing chain.
    let error = reject_collateral(|collateral| {
        collateral.tcb_info_issuer_chain = collateral.pck_crl_issuer_chain.clone()
    });
    assert!(error.contains("Intel DCAP verification failed"), "{error}");
}

#[test]
fn collateral_may_not_bring_its_own_pck_chain() {
    let error = reject_collateral(|collateral| {
        collateral.pck_certificate_chain = Some(collateral.pck_crl_issuer_chain.clone())
    });
    assert!(
        error.contains("must not carry a PCK certificate chain"),
        "{error}"
    );
}

fn unix(rfc3339: &str) -> u64 {
    time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339)
        .expect("RFC 3339")
        .unix_timestamp() as u64
}

fn reject_at(collateral: &kv::tdx_dcap::IntelQuoteCollateral, now: u64) -> String {
    kv::tdx_dcap::verify_tdx_quote(&A1.quote(), collateral, now, &TdxQuotePolicy::default())
        .expect_err("must be refused")
        .to_string()
}

/// The fixture's dates: TCB info 2026-12-08T16:42:22Z to 2027-01-07T16:42:22Z,
/// QE identity 16:29:04Z to 16:29:04Z, PCK CRL 16:26:32Z to 16:26:32Z. Each
/// boundary is hit one second outside, and one second inside passes, so each
/// date check is exercised on its own.
#[test]
fn each_document_is_refused_outside_its_own_validity_window() {
    let collateral = tdx::collateral();
    let policy = TdxQuotePolicy::default();
    let accepted = |now: &str| {
        kv::tdx_dcap::verify_tdx_quote(&A1.quote(), &collateral, unix(now), &policy)
            .unwrap_or_else(|error| panic!("{now}: {error}"));
    };

    // TCB info is the last document issued: the window opens with it.
    let error = reject_at(&collateral, unix("2026-12-08T16:42:21Z"));
    assert!(
        error.contains("TCBInfo issue date is in the future"),
        "{error}"
    );
    accepted("2026-12-08T16:42:22Z");

    // The PCK CRL is the first to expire, then the QE identity, then the TCB
    // info. At each instant the earlier documents are already out of date,
    // and the reported reason is the first check in the crate's order.
    // A CRL is expired at its nextUpdate; the signed documents one second
    // after theirs.
    accepted("2027-01-07T16:26:31Z");
    let error = reject_at(&collateral, unix("2027-01-07T16:26:32Z"));
    assert!(error.contains("CrlExpired"), "{error}");
    let error = reject_at(&collateral, unix("2027-01-07T16:29:04Z"));
    assert!(error.contains("CrlExpired"), "{error}");
    let error = reject_at(&collateral, unix("2027-01-07T16:29:05Z"));
    assert!(error.contains("QE Identity expired"), "{error}");
    let error = reject_at(&collateral, unix("2027-01-07T16:42:22Z"));
    assert!(error.contains("QE Identity expired"), "{error}");
    let error = reject_at(&collateral, unix("2027-01-07T16:42:23Z"));
    assert!(error.contains("TCBInfo expired"), "{error}");
}

/// Genuine documents for this platform that Intel issued after the
/// verification time are not yet valid.
#[test]
fn documents_issued_after_the_verification_time_are_refused() {
    // A TD QE identity issued at 18:29:04Z, checked at 17:30:00Z.
    let later_identity = tdx::foreign("td_qe_identity_later").as_qe_identity();
    let error = reject_at(&later_identity, NOW_UNIX);
    assert!(
        error.contains("QE Identity issue date is in the future"),
        "{error}"
    );
    // A Platform CA PCK CRL with thisUpdate 18:26:35Z. `dcap-qvl` does not
    // compare a CRL's thisUpdate with the time, so this is refused by this
    // verifier's own window check and by nothing else.
    let later_crl = tdx::foreign("pck_crl_platform_ca_later").as_pck_crl();
    let error = kv::tdx_dcap::verify_tdx_quote(
        &A1.quote(),
        &later_crl,
        NOW_UNIX,
        &TdxQuotePolicy::default(),
    )
    .expect_err("CRL from the future");
    assert!(matches!(error, TdxDcapError::Collateral(_)), "{error}");
    assert!(
        error
            .to_string()
            .contains("outside the collateral validity window"),
        "{error}"
    );
    // Both are accepted once they are valid: they are the right documents.
    for collateral in [&later_identity, &later_crl] {
        kv::tdx_dcap::verify_tdx_quote(
            &A1.quote(),
            collateral,
            tdx::LATER_UNIX,
            &TdxQuotePolicy::default(),
        )
        .expect("valid two hours later");
    }
}

/// Genuine, validly signed Intel documents that belong to something else.
#[test]
fn genuine_intel_documents_for_something_else_are_refused() {
    let at = tdx::LATER_UNIX;
    // TDX TCB info of another platform family (FMSPC 90c06f000000).
    let error = reject_at(&tdx::foreign("tdx_tcb_info_other_fmspc").as_tcb_info(), at);
    assert!(error.contains("Fmspc mismatch"), "{error}");
    // SGX TCB info for this platform's own FMSPC.
    let error = reject_at(&tdx::foreign("sgx_tcb_info_same_fmspc").as_tcb_info(), at);
    assert!(error.contains("TDX quote with non-TDX TCB info"), "{error}");
    // The SGX QE identity where the TD QE identity belongs.
    let error = reject_at(&tdx::foreign("sgx_qe_identity").as_qe_identity(), at);
    assert!(
        error.contains("Unsupported QE Identity id/version"),
        "{error}"
    );
    // The Processor CA's PCK CRL for a Platform CA certificate: it says
    // nothing about this certificate, so its revocation status is unknown.
    let processor_crl = tdx::foreign("pck_crl_processor_ca");
    let error = reject_at(&processor_crl.as_pck_crl(), at);
    assert!(error.contains("UnknownRevocationStatus"), "{error}");
    let mut with_platform_chain = processor_crl.as_pck_crl();
    with_platform_chain.pck_crl_issuer_chain = tdx::collateral().pck_crl_issuer_chain;
    let error = reject_at(&with_platform_chain, at);
    assert!(error.contains("UnknownRevocationStatus"), "{error}");
}

#[test]
fn a_tcb_status_outside_the_accepted_list_fails() {
    let only_out_of_date = TdxQuotePolicy {
        accepted_tcb_statuses: vec![TdxTcbStatus::OutOfDate],
    };
    let error = kv::tdx_dcap::verify_tdx_quote(
        &A1.quote(),
        &tdx::collateral(),
        NOW_UNIX,
        &only_out_of_date,
    )
    .expect_err("UpToDate is not in the list");
    assert!(
        matches!(&error, TdxDcapError::TcbStatus { status, .. } if status == "UpToDate"),
        "{error}"
    );
    let nothing = TdxQuotePolicy {
        accepted_tcb_statuses: vec![],
    };
    kv::tdx_dcap::verify_tdx_quote(&A1.quote(), &tdx::collateral(), NOW_UNIX, &nothing)
        .expect_err("an empty list accepts nothing");
    assert!(kv::tdx_dcap::parse_tcb_status("Revoked").is_err());
    assert!(kv::tdx_dcap::parse_tcb_status("uptodate").is_err());
    assert_eq!(
        kv::tdx_dcap::parse_tcb_status("SWHardeningNeeded").unwrap(),
        TdxTcbStatus::SWHardeningNeeded
    );
}

// ------------------------------------------------- evidence-node binding ----

#[test]
fn a_wrong_nonce_fails_the_report_data_binding() {
    for nonce in [&"00".repeat(32), A2.nonce, "not-hex"] {
        let error = bind(&A1.node(), &A1, nonce).expect_err("wrong nonce");
        assert!(matches!(error, TdxDcapError::ReportData(_)), "{error}");
    }
    // The right nonce passes in either case of hex.
    bind(&A1.node(), &A1, A1.nonce).expect("lowercase nonce");
    bind(&A1.node(), &A1, &A1.nonce.to_ascii_uppercase()).expect("uppercase nonce");
    // A published capture replayed for another request.
    let error = bind(&A1.node(), &A1, B1.nonce)
        .expect_err("replay")
        .to_string();
    assert!(error.contains("not minted for this request"), "{error}");
}

#[test]
fn an_edited_statement_fails_the_report_data_binding() {
    let mut node = A1.node();
    let statement = node["report_data_statement"]
        .as_str()
        .unwrap()
        .replace("purpose", "purpos");
    node["report_data_statement"] = json!(statement);
    let error = bind(&node, &A1, A1.nonce)
        .expect_err("edited statement")
        .to_string();
    assert!(error.contains("SHA-256(report_data_statement)"), "{error}");

    let mut missing = A1.node();
    missing
        .as_object_mut()
        .unwrap()
        .remove("report_data_statement");
    assert!(matches!(
        bind(&missing, &A1, A1.nonce),
        Err(TdxDcapError::ReportData(_))
    ));
}

/// A statement the quote commits but that was written for another purpose,
/// or that names another nonce. No real quote commits such a statement, so
/// the verified `report_data` is replaced with the edited statement's hash.
#[test]
fn a_statement_with_another_purpose_or_nonce_fails() {
    use sha2::Digest as _;
    for (from, to, expected) in [
        (
            "kubetee.attestation.v1",
            "kubetee.attestation.v2",
            "statement purpose",
        ),
        ("\"purpose\"", "\"purpos\"", "statement purpose"),
        (&A1.nonce[..8], "00000000", "statement's nonce"),
    ] {
        let mut node = A1.node();
        let statement = node["report_data_statement"]
            .as_str()
            .unwrap()
            .replace(from, to);
        let mut quote = verified(&A1);
        quote.report_data[..32].copy_from_slice(&sha2::Sha256::digest(statement.as_bytes()));
        node["report_data_statement"] = json!(statement);
        let error = kv::tdx_dcap::verify_tdx_evidence_binding(&node, &quote, A1.nonce)
            .expect_err("edited statement");
        assert!(matches!(error, TdxDcapError::ReportData(_)), "{error}");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn a_missing_or_altered_keyset_fails() {
    let mut missing = A1.node();
    missing.as_object_mut().unwrap().remove("keyset");
    let error = bind(&missing, &A1, A1.nonce)
        .expect_err("no keyset")
        .to_string();
    assert!(error.contains("carries no keyset"), "{error}");

    let mut null = A1.node();
    null["keyset"] = Value::Null;
    assert!(matches!(
        bind(&null, &A1, A1.nonce),
        Err(TdxDcapError::Keyset(_))
    ));

    let mut altered = A1.node();
    altered["keyset"]["tls_public_keys"][0]["spki_sha256"] = json!("00".repeat(32));
    let error = bind(&altered, &A1, A1.nonce)
        .expect_err("altered keyset")
        .to_string();
    assert!(
        error.contains("keyset_digest in the quote-bound statement"),
        "{error}"
    );

    let mut wrong_member = A1.node();
    wrong_member["keyset_digest"] = json!(format!("sha256:{}", "00".repeat(32)));
    assert!(matches!(
        bind(&wrong_member, &A1, A1.nonce),
        Err(TdxDcapError::Keyset(_))
    ));
}

#[test]
fn an_altered_truncated_or_missing_event_log_fails() {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    let log = engine
        .decode(A1.envelope()["event_log"].as_str().unwrap())
        .expect("event log base64");

    let mut truncated = A1.node();
    truncated["event_log"] = json!(engine.encode(&log[..log.len() / 2]));
    assert!(matches!(
        bind(&truncated, &A1, A1.nonce),
        Err(TdxDcapError::EventLog(_))
    ));

    // One bit inside the SHA-384 digest of the first measured event.
    let mut altered_log = log.clone();
    let first_event = 32 + u32::from_le_bytes(log[28..32].try_into().unwrap()) as usize;
    altered_log[first_event + 12 + 2 + 7] ^= 0x01;
    let mut altered = A1.node();
    altered["event_log"] = json!(engine.encode(&altered_log));
    let error = bind(&altered, &A1, A1.nonce)
        .expect_err("altered log")
        .to_string();
    assert!(error.contains("replay does not reproduce rtmr"), "{error}");

    let mut missing = A1.node();
    missing.as_object_mut().unwrap().remove("event_log");
    let error = bind(&missing, &A1, A1.nonce)
        .expect_err("no log")
        .to_string();
    assert!(error.contains("carries no event log"), "{error}");

    // Another machine's log does not replay to this quote's RTMR0.
    let mut other = A1.node();
    other["event_log"] = B1.envelope()["event_log"].clone();
    assert!(matches!(
        bind(&other, &A1, A1.nonce),
        Err(TdxDcapError::EventLog(_))
    ));
}

#[test]
fn relayed_registers_must_be_the_quotes() {
    let mut node = A1.node();
    node["claims"]["quote"]["body"]["rt_mr0"] =
        B1.node()["claims"]["quote"]["body"]["rt_mr0"].clone();
    let error = bind(&node, &A1, A1.nonce)
        .expect_err("claimed register")
        .to_string();
    assert!(
        error.contains("rtmr0 differs from the verified quote"),
        "{error}"
    );
}

#[test]
fn a_verified_quote_does_not_vouch_for_another_evidence_node() {
    let error = bind(&A2.node(), &A1, A2.nonce)
        .expect_err("other node")
        .to_string();
    assert!(error.contains("not the verified quote"), "{error}");

    let mut wrong_digest = A1.node();
    wrong_digest["digest"] = json!("00".repeat(32));
    assert!(matches!(
        bind(&wrong_digest, &A1, A1.nonce),
        Err(TdxDcapError::Evidence(_))
    ));
}

// ------------------------------------------------------ machine identity ----

fn record(active: &[&str], revoked: &[&str], capture: &Capture) -> kv::Record {
    let identity = json!({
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
            "quote_sha256": verified(capture).quote_sha256,
            "verifier": "intel-dcap",
        },
    });
    let registry = json!({"records": [{
        "id": "test-record", "tee": "tdx", "status": "active",
        "measurements": tdx::measurements(capture),
        "machine_identity": identity,
        "machine_custody": {"custodian": "test", "inventory_ref": "https://inventory.invalid/a"},
    }]});
    kv::registry_records(&registry).expect("records").remove(0)
}

fn identity(
    record: &kv::Record,
    evidence: &Capture,
    collateral_of: &Capture,
) -> Result<kv::TdxIdentityMatch, String> {
    kv::match_tdx_machine_identity(
        record,
        &evidence.node(),
        Some(verified(collateral_of).collateral()),
    )
    .map_err(|error| error.to_string())
}

#[test]
fn a_fresh_quote_from_a_listed_machine_passes_identity() {
    // The record names A1 as its capture quote; A2 is a later quote from the
    // same machine and A1's own quote must keep passing.
    let record = record(&[A1.piid], &[], &A1);
    for fresh in [&A2, &A1] {
        assert_eq!(
            identity(&record, fresh, fresh),
            Ok(kv::TdxIdentityMatch::Pinned {
                platform_instance_id: A1.piid.to_string()
            }),
            "{}",
            fresh.name
        );
    }
}

#[test]
fn an_unlisted_machine_fails_identity() {
    let record = record(&[A1.piid], &[], &A1);
    let error = identity(&record, &B1, &B1).expect_err("machine B is not listed");
    assert!(
        error.contains(&format!("no match in active allowlist: {}", B1.piid)),
        "{error}"
    );
}

#[test]
fn a_revoked_machine_fails_identity_even_when_also_active() {
    for active in [vec![A1.piid], vec![B1.piid]] {
        let record = record(&active, &[A1.piid], &A1);
        let error = identity(&record, &A2, &A2).expect_err("revoked");
        assert!(
            error.contains("revoked platform_instance_id presented"),
            "{error}"
        );
    }
}

#[test]
fn collateral_of_another_quote_fails_identity() {
    let record = record(&[A1.piid, B1.piid], &[], &A1);
    // Same machine, other quote: still not this evidence's collateral.
    for (evidence, collateral_of) in [(&A2, &A1), (&A1, &B1), (&B1, &A1)] {
        let error = identity(&record, evidence, collateral_of).expect_err("foreign collateral");
        assert!(
            error.contains("raw TDX quote SHA-256 does not match verified collateral"),
            "{error}"
        );
    }
}

#[test]
fn the_capture_quote_digest_is_still_format_checked() {
    let mut record = record(&[A1.piid], &[], &A1);
    record.machine_identity.as_mut().unwrap()["capture"]["quote_sha256"] = json!("sha256:xyz");
    let error = identity(&record, &A2, &A2).expect_err("malformed capture digest");
    assert!(
        error.contains("capture.quote_sha256 must be sha256:"),
        "{error}"
    );
}
