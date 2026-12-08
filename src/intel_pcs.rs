//! Intel Provisioning Certification Service (PCS) client: fetches the public
//! collateral for one TDX quote. Blocking `reqwest` + rustls, HTTPS only,
//! TLS 1.3 minimum, no redirects, at most [`MAX_PCS_BODY`] bytes per
//! response. `reqwest`'s default proxy handling applies: `HTTPS_PROXY` and
//! `ALL_PROXY` are honoured, as they are by the AMD KDS client.
//!
//! Nothing fetched here is trusted because of where it came from. Every
//! document is signed by Intel and [`crate::tdx_dcap::verify_tdx_quote`]
//! checks each signature against the pinned Intel SGX Root CA; the transport
//! only decides how fresh the documents are.

use crate::tdx_dcap::{CollateralRequest, IntelQuoteCollateral};
use crate::tdx_identity::TdxPckCa;

pub const INTEL_PCS_URL: &str = "https://api.trustedservices.intel.com";
pub const INTEL_ROOT_CRL_URL: &str =
    "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

/// Largest response body this client reads. Intel's documents are a few
/// kilobytes; the PCK CRLs are the largest and stay far below this.
pub const MAX_PCS_BODY: u64 = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum IntelPcsError {
    #[error("Intel PCS request failed: {0}")]
    Http(String),
    #[error("Intel PCS returned {status} for {url}")]
    Status { status: u16, url: String },
    #[error("Intel PCS response for {url}: {why}")]
    Response { url: String, why: String },
}

/// Decode a percent-encoded header value (Intel sends issuer chains as
/// URL-encoded PEM).
pub fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = value.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Split a signed PCS document `{"<member>":{...},"signature":"<hex>"}` into
/// the exact byte range Intel signed and the signature. The member is not
/// re-serialized: the signature covers the bytes as served.
pub fn split_signed_document(body: &str, member: &str) -> Option<(String, Vec<u8>)> {
    let rest = body.strip_prefix(&format!("{{\"{member}\":"))?;
    let (signed, tail) = rest.rsplit_once(",\"signature\":\"")?;
    let signature = hex::decode(tail.strip_suffix("\"}")?).ok()?;
    serde_json::from_str::<serde_json::Value>(signed)
        .ok()
        .filter(serde_json::Value::is_object)?;
    Some((signed.to_string(), signature))
}

/// Read at most [`MAX_PCS_BODY`] + 1 bytes, so a longer body is detected
/// without being buffered.
fn read_capped(reader: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut body = Vec::new();
    reader.take(MAX_PCS_BODY + 1).read_to_end(&mut body)?;
    Ok(body)
}

/// The response body, refused when the declared length or the bytes actually
/// served exceed [`MAX_PCS_BODY`].
fn capped_body(
    url: &str,
    declared: Option<u64>,
    reader: impl std::io::Read,
) -> Result<Vec<u8>, IntelPcsError> {
    let too_large = || IntelPcsError::Response {
        url: url.to_string(),
        why: format!("response body exceeds {MAX_PCS_BODY} bytes"),
    };
    if declared.is_some_and(|length| length > MAX_PCS_BODY) {
        return Err(too_large());
    }
    let body = read_capped(reader).map_err(|error| IntelPcsError::Http(error.to_string()))?;
    if body.len() as u64 > MAX_PCS_BODY {
        return Err(too_large());
    }
    Ok(body)
}

fn get(
    client: &reqwest::blocking::Client,
    url: &str,
    chain_headers: &[&str],
) -> Result<(Vec<u8>, Option<String>), IntelPcsError> {
    let response = client
        .get(url)
        .send()
        .map_err(|error| IntelPcsError::Http(error.to_string()))?;
    if !response.status().is_success() {
        return Err(IntelPcsError::Status {
            status: response.status().as_u16(),
            url: url.to_string(),
        });
    }
    let chain = chain_headers
        .iter()
        .find_map(|name| response.headers().get(*name))
        .and_then(|value| value.to_str().ok())
        .and_then(percent_decode);
    let declared = response.content_length();
    Ok((capped_body(url, declared, response)?, chain))
}

/// Fetch the root CRL, the PCK CRL for the quote's PCK CA, the TDX TCB info
/// for its FMSPC and the TD QE identity.
pub fn fetch_collateral(
    request: &CollateralRequest,
) -> Result<IntelQuoteCollateral, IntelPcsError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .https_only(true)
        .tls_version_min(reqwest::tls::Version::TLS_1_3)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| IntelPcsError::Http(error.to_string()))?;
    let missing_chain = |url: &str| IntelPcsError::Response {
        url: url.to_string(),
        why: "no issuer chain header".to_string(),
    };
    let malformed = |url: &str| IntelPcsError::Response {
        url: url.to_string(),
        why: "not a signed document in the expected form".to_string(),
    };
    let text = |url: &str, body: Vec<u8>| {
        String::from_utf8(body).map_err(|_| IntelPcsError::Response {
            url: url.to_string(),
            why: "not UTF-8".to_string(),
        })
    };

    let (root_ca_crl, _) = get(&client, INTEL_ROOT_CRL_URL, &[])?;

    let ca = match request.pck_ca {
        TdxPckCa::PlatformCa => "platform",
        TdxPckCa::ProcessorCa => "processor",
    };
    let url = format!("{INTEL_PCS_URL}/sgx/certification/v4/pckcrl?ca={ca}&encoding=der");
    let (pck_crl, chain) = get(&client, &url, &["sgx-pck-crl-issuer-chain"])?;
    let pck_crl_issuer_chain = chain.ok_or_else(|| missing_chain(&url))?;

    if request.fmspc.len() != 12 || !request.fmspc.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(IntelPcsError::Http(
            "FMSPC must be 12 hex characters".to_string(),
        ));
    }
    let url = format!(
        "{INTEL_PCS_URL}/tdx/certification/v4/tcb?fmspc={}",
        request.fmspc
    );
    let (body, chain) = get(
        &client,
        &url,
        &["tcb-info-issuer-chain", "sgx-tcb-info-issuer-chain"],
    )?;
    let tcb_info_issuer_chain = chain.ok_or_else(|| missing_chain(&url))?;
    let (tcb_info, tcb_info_signature) =
        split_signed_document(&text(&url, body)?, "tcbInfo").ok_or_else(|| malformed(&url))?;

    let url = format!("{INTEL_PCS_URL}/tdx/certification/v4/qe/identity");
    let (body, chain) = get(&client, &url, &["sgx-enclave-identity-issuer-chain"])?;
    let qe_identity_issuer_chain = chain.ok_or_else(|| missing_chain(&url))?;
    let (qe_identity, qe_identity_signature) =
        split_signed_document(&text(&url, body)?, "enclaveIdentity")
            .ok_or_else(|| malformed(&url))?;

    Ok(IntelQuoteCollateral {
        pck_crl_issuer_chain,
        root_ca_crl,
        pck_crl,
        tcb_info_issuer_chain,
        tcb_info,
        tcb_info_signature,
        qe_identity_issuer_chain,
        qe_identity,
        qe_identity_signature,
        pck_certificate_chain: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_handles_encoded_pem_and_rejects_truncation() {
        assert_eq!(
            percent_decode("-----BEGIN%20CERTIFICATE-----%0AMII").as_deref(),
            Some("-----BEGIN CERTIFICATE-----\nMII")
        );
        assert_eq!(percent_decode("abc%2"), None);
        assert_eq!(percent_decode("abc%zz"), None);
    }

    #[test]
    fn a_body_over_the_cap_is_cut_one_byte_past_it() {
        let body = read_capped(std::io::repeat(0x41)).expect("reads");
        assert_eq!(body.len() as u64, MAX_PCS_BODY + 1);
        assert_eq!(read_capped(&b"abc"[..]).expect("reads"), b"abc");
    }

    #[test]
    fn a_declared_or_served_length_over_the_cap_is_refused() {
        let at_cap = vec![0x41u8; MAX_PCS_BODY as usize];
        assert_eq!(
            capped_body("u", Some(MAX_PCS_BODY), &at_cap[..]).expect("at the cap"),
            at_cap
        );
        assert_eq!(capped_body("u", None, &b"abc"[..]).expect("small"), b"abc");
        // Declared too long: refused before a byte is read.
        let error = capped_body("u", Some(MAX_PCS_BODY + 1), &b"abc"[..]).expect_err("declared");
        assert!(error.to_string().contains("exceeds"), "{error}");
        // No or a false Content-Length, and more bytes than the cap.
        for declared in [None, Some(3)] {
            let error =
                capped_body("u", declared, std::io::repeat(0x41)).expect_err("served too long");
            assert!(error.to_string().contains("exceeds"), "{error}");
        }
    }

    #[test]
    fn split_signed_document_keeps_the_signed_bytes_verbatim() {
        let body = r#"{"tcbInfo":{"id":"TDX","note":"a,\"signature\":\"x"},"signature":"00ff"}"#;
        let (signed, signature) = split_signed_document(body, "tcbInfo").expect("splits");
        assert_eq!(signed, r#"{"id":"TDX","note":"a,\"signature\":\"x"}"#);
        assert_eq!(signature, vec![0x00, 0xff]);
        assert!(split_signed_document(body, "enclaveIdentity").is_none());
        assert!(
            split_signed_document(r#"{"tcbInfo":{"id":1},"signature":"zz"}"#, "tcbInfo").is_none()
        );
        assert!(split_signed_document(r#"{"tcbInfo":[1],"signature":"00"}"#, "tcbInfo").is_none());
    }
}
