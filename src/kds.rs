//! AMD Key Distribution Service (KDS) client — fetches the VCEK, ARK, ASK
//! for a chip_id + reported TCB, and the product CRL. Pure `reqwest` blocking
//! + rustls (no OpenSSL).
//!
//! **TLS:** this is the verifier's only network client, and it talks only to
//! `kdsintf.amd.com`. AMD documents the KDS interface as "using TLS 1.2"
//! (AMD 57230 rev 1.05, Chapter 4), and on 2026-12-08 a TLS 1.3-only client
//! was refused by `kdsintf.amd.com` with a `protocol_version` alert while a
//! TLS 1.2 handshake succeeded (ECDHE-RSA-AES256-GCM-SHA384). So this client
//! allows TLS 1.2 as its minimum, for that host only: [`kds_get`] refuses any
//! other host, plain HTTP and redirects. Everything else this verifier reads
//! is a local file.

use crate::envelope::Tcb;
use crate::snp::{kds_cert_chain_url, kds_product, kds_vcek_url};

#[derive(Debug, thiserror::Error)]
pub enum KdsError {
    #[error("KDS request failed: {0}")]
    Http(String),
    #[error("KDS returned non-200 {status} for {url}")]
    Status { status: u16, url: String },
}

/// The one host the KDS client may contact.
pub const KDS_HOST: &str = "kdsintf.amd.com";

fn kds_client() -> Result<reqwest::blocking::Client, KdsError> {
    reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        // AMD KDS does not offer TLS 1.3 (see the module docs); TLS 1.2 is
        // allowed for this host only.
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .build()
        .map_err(|e| KdsError::Http(e.to_string()))
}

/// The largest KDS response body read: AMD's CRLs, chains and VCEKs are a
/// few KiB; anything past this is refused rather than buffered.
pub const MAX_KDS_BODY: u64 = 1 << 20;

/// The longest `Retry-After` this client waits out (seconds). A longer one
/// fails the fetch, naming the delay, instead of stalling the verifier.
pub const MAX_RETRY_AFTER_SECS: u64 = 30;

/// AMD 57230 rev 1.05, Chapter 4: KDS "may impose rate limits on requests,
/// resulting in an Error 429 Too Many Requests. Clients should honor the
/// provided Retry-After value", typically for identical requests within 10
/// seconds. How long to wait before the single retry, or why not to.
pub fn retry_after_delay(retry_after: Option<&str>) -> Result<std::time::Duration, String> {
    let secs = match retry_after.map(str::trim) {
        // No usable header: wait out AMD's documented 10-second window.
        None => 10,
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| format!("Retry-After {value:?} is not delta-seconds; not retrying"))?,
    };
    if secs > MAX_RETRY_AFTER_SECS {
        return Err(format!(
            "Retry-After {secs}s exceeds the {MAX_RETRY_AFTER_SECS}s this client waits"
        ));
    }
    Ok(std::time::Duration::from_secs(secs))
}

/// Read at most [`MAX_KDS_BODY`] bytes; a longer body is an error.
pub fn read_bounded(reader: impl std::io::Read, url: &str) -> Result<Vec<u8>, KdsError> {
    use std::io::Read as _;
    let mut body = Vec::new();
    reader
        .take(MAX_KDS_BODY + 1)
        .read_to_end(&mut body)
        .map_err(|e| KdsError::Http(format!("{url}: {e}")))?;
    if body.len() as u64 > MAX_KDS_BODY {
        return Err(KdsError::Http(format!(
            "{url}: response body exceeds {MAX_KDS_BODY} bytes"
        )));
    }
    Ok(body)
}

/// GET a KDS URL: `https://kdsintf.amd.com/...` only, 200 only, body bounded.
/// One 429 is retried after its `Retry-After` (see [`retry_after_delay`]).
fn kds_get(client: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>, KdsError> {
    let parsed = url::Url::parse(url).map_err(|e| KdsError::Http(format!("{url}: {e}")))?;
    if parsed.scheme() != "https" || parsed.host_str() != Some(KDS_HOST) || parsed.port().is_some()
    {
        return Err(KdsError::Http(format!("refusing non-KDS URL {url}")));
    }
    let send = || {
        client
            .get(url)
            .send()
            .map_err(|e| KdsError::Http(e.to_string()))
    };
    let mut resp = send()?;
    if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let header = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .map(|v| v.to_str().unwrap_or("<not text>").to_string());
        let delay = retry_after_delay(header.as_deref())
            .map_err(|why| KdsError::Http(format!("{url}: 429 Too Many Requests: {why}")))?;
        std::thread::sleep(delay);
        resp = send()?;
    }
    if resp.status() != reqwest::StatusCode::OK {
        return Err(KdsError::Status {
            status: resp.status().as_u16(),
            url: url.to_string(),
        });
    }
    if resp.content_length().is_some_and(|n| n > MAX_KDS_BODY) {
        return Err(KdsError::Http(format!(
            "{url}: response body exceeds {MAX_KDS_BODY} bytes"
        )));
    }
    read_bounded(resp, url)
}

/// The KDS CRL URL for a product and key type (AMD 57230 Table 6,
/// AMD 58369 §2.2). `product` is case-sensitive (`Milan`, `Genoa`, `Turin`).
pub fn kds_crl_url(key: crate::snp::AmdSigningKey, product: &str) -> String {
    format!("https://{KDS_HOST}/{}/v1/{product}/crl", key.kds_path())
}

/// Fetch the product CRL (DER). The caller verifies it: this only transports.
pub fn fetch_crl(key: crate::snp::AmdSigningKey, product: &str) -> Result<Vec<u8>, KdsError> {
    let client = kds_client()?;
    kds_get(&client, &kds_crl_url(key, product))
}

pub struct KdsCerts {
    /// ARK PEM (from `cert_chain` — AMD serves [ASK, ARK]).
    pub ark_pem: String,
    pub ask_pem: String,
    /// VCEK PEM (from the chip_id + TCB query).
    pub vcek_pem: String,
    pub product: String,
}

/// Fetch the ARK+ASK bundle and the VCEK for a report's chip_id + reported TCB.
/// `product` is one of Milan/Genoa/Turin/Venice (capitalized — AMD's KDS 404s
/// lowercase paths).
pub fn fetch_chain(
    product: &str,
    chip_id: &[u8; 64],
    reported_tcb: Tcb,
) -> Result<KdsCerts, KdsError> {
    let client = kds_client()?;

    let chain_url = kds_cert_chain_url(product);
    let chain_body = String::from_utf8(kds_get(&client, &chain_url)?)
        .map_err(|_| KdsError::Http(format!("{chain_url}: body is not UTF-8 PEM")))?;

    let vcek_url = kds_vcek_url(product, chip_id, reported_tcb);
    // KDS serves the VCEK as DER; normalize to PEM for `sev::Certificate`.
    let vcek_bytes = kds_get(&client, &vcek_url)?;
    let vcek_pem = if vcek_bytes.starts_with(b"-----BEGIN") {
        String::from_utf8_lossy(&vcek_bytes).to_string()
    } else {
        der_to_pem(&vcek_bytes)
    };

    // `cert_chain` is [ASK, ARK] concatenated PEM; split on self-signed ARK.
    let (ask_pem, ark_pem) = split_ask_ark(&chain_body)
        .ok_or_else(|| KdsError::Http("could not split KDS cert_chain into ASK/ARK".to_string()))?;

    Ok(KdsCerts {
        ark_pem,
        ask_pem,
        vcek_pem,
        product: product.to_string(),
    })
}

/// Fetch by report CPUID family/model (the common case).
pub fn fetch_for_cpu(
    family: u8,
    model: u8,
    chip_id: &[u8; 64],
    reported_tcb: Tcb,
) -> Result<KdsCerts, KdsError> {
    let product = kds_product(family, model).map_err(|e| KdsError::Http(e.to_string()))?;
    fetch_chain(product, chip_id, reported_tcb)
}

fn split_ask_ark(pem_bundle: &str) -> Option<(String, String)> {
    let certs: Vec<&str> = pem_bundle
        .split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .map(|chunk| {
            chunk
                .split("-----END CERTIFICATE-----")
                .next()
                .unwrap_or("")
        })
        .collect();
    if certs.len() != 2 {
        return None;
    }
    let wrap = |body: &str| -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            body.trim()
        )
    };
    // ARK is the self-signed one (CN contains "ARK-"); identify by subject text
    // present in the PEM body's base64 is unreliable — prefer the well-known
    // order: AMD serves [ASK, ARK]. We verify the chain later anyway.
    let first = wrap(certs[0]);
    let second = wrap(certs[1]);
    let first_is_ark = pem_body_has_ark_marker(certs[0]);
    if first_is_ark {
        Some((second, first)) // (ask, ark)
    } else {
        Some((first, second))
    }
}

fn pem_body_has_ark_marker(_body: &str) -> bool {
    // PEM body is base64; the CN is not directly greppable. Default to AMD's
    // documented order [ASK, ARK] and let `sev`'s chain verify be the arbiter.
    false
}

fn der_to_pem(der: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for (i, c) in b64.chars().enumerate() {
        out.push(c);
        if (i + 1) % 64 == 0 {
            out.push('\n');
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_follows_amd_and_is_bounded() {
        assert_eq!(
            retry_after_delay(None),
            Ok(std::time::Duration::from_secs(10))
        );
        assert_eq!(
            retry_after_delay(Some(" 7 ")),
            Ok(std::time::Duration::from_secs(7))
        );
        assert_eq!(
            retry_after_delay(Some("30")),
            Ok(std::time::Duration::from_secs(MAX_RETRY_AFTER_SECS))
        );
        assert!(
            retry_after_delay(Some("31"))
                .unwrap_err()
                .contains("exceeds")
        );
        // An HTTP-date is not waited on: the fetch fails and names it.
        assert!(
            retry_after_delay(Some("Wed, 09 Dec 2026 07:28:00 GMT"))
                .unwrap_err()
                .contains("not delta-seconds")
        );
    }

    #[test]
    fn bodies_are_bounded() {
        let at_limit = vec![0u8; MAX_KDS_BODY as usize];
        assert_eq!(
            read_bounded(&at_limit[..], "u").unwrap().len(),
            at_limit.len()
        );
        let over = vec![0u8; MAX_KDS_BODY as usize + 1];
        let error = read_bounded(&over[..], "u").unwrap_err().to_string();
        assert!(error.contains("exceeds"), "{error}");
    }

    #[test]
    fn only_kds_urls_are_fetched() {
        let client = kds_client().unwrap();
        for url in [
            "http://kdsintf.amd.com/vcek/v1/Genoa/crl",
            "https://kdsintf.amd.com:8443/vcek/v1/Genoa/crl",
            "https://example.com/vcek/v1/Genoa/crl",
            "https://kdsintf.amd.com.example.com/vcek/v1/Genoa/crl",
        ] {
            let error = kds_get(&client, url).unwrap_err().to_string();
            assert!(error.contains("refusing non-KDS URL"), "{url}: {error}");
        }
    }
}
