//! The evidence a KubeTEE gateway returns in the headers of an answer.
//!
//! A client that sends `X-KubeTEE-Nonce: <64 hex>` with a request gets the
//! gateway's own SEV-SNP evidence for that nonce in the response headers. It
//! comes in one of two forms, named by `X-KubeTEE-Attestation-SNP-Encoding`:
//!
//!   * `base64url-json`, the default: `X-KubeTEE-Attestation-SNP` is base64url
//!     of the `evidence.snp` object of `/v1/attestation`, about 26,000
//!     characters in one value. Some HTTP clients refuse a value that long.
//!   * `base64url-parts`, for a request with `X-KubeTEE-Evidence-Format:
//!     compact`: the raw report, the list of certificate types and each DER
//!     certificate in a header of its own. In this form any other value above
//!     6,000 characters is split into `<name>-Part-1` to `<name>-Part-N` with
//!     `<name>-Parts: N;sha256=<hex of the joined value>`.
//!
//! [`read_gateway_evidence`] reads both into the same [`GatewayEvidence`], and
//! [`verify_gateway_evidence`] runs the same checks on it whichever form it
//! came in. Reading is strict: a header that is missing, repeated, left over or
//! of the other form is an error, never a shorter evidence.
//!
//! The headers do not carry everything `/v1/attestation` does. What cannot be
//! checked from them is named as not proven, and [`GatewayVerdict::exit_code`]
//! is then not 0. For a complete check of the gateway use [`crate::verify`].

use crate::backend_evidence::{EXIT_COMPLETE, EXIT_FAIL, EXIT_NOT_PROVEN};
use crate::binding::{
    PURPOSE_V2, normalize_nonce, verify_leaf_is_bound_key, verify_possession_proof,
    verify_statement_v2,
};
use crate::envelope::{Bindings, CertEntry, KeyPossession, SnpReport, parse_snp_report};
use crate::{
    AcceptedSigningKeys, AmdCrlInput, AmdReportInput, ReferenceInput, amd_report_steps,
    reference_steps, registry, snp,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};

/// Largest header text this module reads.
pub const MAX_HEADERS_LEN: usize = 1 << 20;

const SNP: &str = "X-KubeTEE-Attestation-SNP";
const ENCODING_JSON: &str = "base64url-json";
const ENCODING_PARTS: &str = "base64url-parts";
/// The `X-KubeTEE-Attestation-SNP-Certs` value of an answer with no chain.
const NO_CERTS: &str = "none";
/// The most parts or certificates a list may announce.
const MAX_ITEMS: usize = 99;

/// Why a header text could not be read. The message names the header, never
/// its value.
#[derive(Debug, thiserror::Error)]
#[error("response headers: {0}")]
pub struct HeaderError(String);

fn refuse<T>(reason: impl Into<String>) -> Result<T, HeaderError> {
    Err(HeaderError(reason.into()))
}

/// The header lines of one answer, names in lower case.
struct HeaderBlock<'a>(Vec<(String, &'a str)>);

impl<'a> HeaderBlock<'a> {
    /// Read what `curl -D FILE` writes: an optional status line and the header
    /// lines. After interim answers and redirects, the last block counts. Any
    /// text after the headers is refused: `curl -i` adds the answer there, and
    /// a line of an answer must not be read as a header.
    fn parse(text: &'a str) -> Result<Self, HeaderError> {
        if text.len() > MAX_HEADERS_LEN {
            return refuse(format!("{} bytes, more than {MAX_HEADERS_LEN}", text.len()));
        }
        let mut fields = Vec::new();
        let mut ended = false;
        for line in text.lines() {
            if line.starts_with("HTTP/") && (ended || fields.is_empty()) {
                fields.clear();
                ended = false;
            } else if line.is_empty() {
                ended = !fields.is_empty();
            } else if ended {
                return refuse("there is text after the headers; save them with `curl -D FILE`");
            } else {
                let Some((name, value)) = line.split_once(':') else {
                    return refuse("a line is not `name: value`");
                };
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
                    return refuse("a header name is not valid");
                }
                fields.push((
                    name.to_ascii_lowercase(),
                    value.trim_matches([' ', '\t'].as_slice()),
                ));
            }
        }
        Ok(Self(fields))
    }

    /// The value of a header, `None` when it is absent. Twice is an error.
    fn get(&self, name: &str) -> Result<Option<&'a str>, HeaderError> {
        let wanted = name.to_ascii_lowercase();
        let mut found = self.0.iter().filter(|(field, _)| *field == wanted);
        match (found.next(), found.next()) {
            (_, Some(_)) => refuse(format!("{name} is there more than once")),
            (first, None) => Ok(first.map(|(_, value)| *value)),
        }
    }

    fn required(&self, name: &str) -> Result<&'a str, HeaderError> {
        match self.get(name)? {
            Some(value) if !value.is_empty() => Ok(value),
            Some(_) => refuse(format!("{name} is empty")),
            None => refuse(format!("{name} is missing")),
        }
    }

    /// The items `<prefix>1` to `<prefix><count>`, each there once, and no
    /// other header with that prefix.
    fn numbered(&self, prefix: &str, count: usize) -> Result<Vec<&'a str>, HeaderError> {
        let lower = prefix.to_ascii_lowercase();
        let known: Vec<String> = (1..=count).map(|n| format!("{lower}{n}")).collect();
        for (field, _) in &self.0 {
            if field.starts_with(&lower) && !known.contains(field) {
                return refuse(format!("{field} is not one of the {count} announced"));
            }
        }
        (1..=count)
            .map(|n| self.required(&format!("{prefix}{n}")))
            .collect()
    }

    /// The value of a header that may come whole or in parts.
    fn whole_or_joined(&self, name: &str) -> Result<Option<String>, HeaderError> {
        let whole = self.get(name)?;
        let count_header = format!("{name}-Parts");
        let prefix = format!("{name}-Part-");
        let Some(announced) = self.get(&count_header)? else {
            // A part without its count is a cut answer.
            self.numbered(&prefix, 0)?;
            return Ok(whole.map(str::to_string));
        };
        if whole.is_some() {
            return refuse(format!("{name} is there whole and in parts"));
        }
        let parsed = announced.split_once(";sha256=").and_then(|(count, hex)| {
            let number = count.parse::<usize>().ok()?;
            (number.to_string() == count).then_some((number, hex))
        });
        let Some((count, digest)) = parsed.filter(|(count, _)| (1..=MAX_ITEMS).contains(count))
        else {
            return refuse(format!("{count_header} is not `<count>;sha256=<hex>`"));
        };
        let joined = self.numbered(&prefix, count)?.concat();
        if hex::encode(Sha256::digest(joined.as_bytes())) != digest {
            return refuse(format!(
                "the parts of {name} do not join to the value that {count_header} names"
            ));
        }
        Ok(Some(joined))
    }
}

/// The value of response header `name` in a saved header text, joined and
/// checked against its digest when it came in parts. `None` when the answer
/// does not carry it.
pub fn header_value(headers: &str, name: &str) -> Result<Option<String>, HeaderError> {
    HeaderBlock::parse(headers)?.whole_or_joined(name)
}

/// The gateway's evidence as read from the headers. Nothing in it is verified.
#[derive(Debug, Clone)]
pub struct GatewayEvidence {
    /// `X-KubeTEE-Attestation-SNP-Encoding`: which form the answer used.
    pub encoding: String,
    /// The nonce the gateway echoes. The caller's own nonce is the one that
    /// counts ([`GatewayEvidenceInput::nonce_hex`]).
    pub nonce: String,
    pub report_data_input: String,
    /// `X-KubeTEE-Attestation-Report-Data`, a copy of the report's own field.
    pub report_data: [u8; 64],
    pub bindings: Bindings,
    pub key_possession: Option<KeyPossession>,
    pub snp: SnpReport,
    pub cert_chain: Vec<CertEntry>,
}

fn base64url(name: &str, value: &str) -> Result<Vec<u8>, HeaderError> {
    URL_SAFE_NO_PAD
        .decode(value.trim_end_matches('='))
        .or_else(|e| refuse(format!("{name} is not base64url: {e}")))
}

fn report_from_raw(name: &str, raw: &[u8]) -> Result<SnpReport, HeaderError> {
    snp::report_from_bytes(raw).or_else(|e| refuse(format!("{name} is not an SNP report: {e}")))
}

/// The report and the chain of the `base64url-parts` form.
fn read_parts(headers: &HeaderBlock<'_>) -> Result<(SnpReport, Vec<CertEntry>), HeaderError> {
    if headers.get(SNP)?.is_some() {
        return refuse(format!("{SNP} is there in both forms"));
    }
    let name = format!("{SNP}-Report");
    let report = report_from_raw(&name, &base64url(&name, headers.required(&name)?)?)?;
    let list_header = format!("{SNP}-Certs");
    let labels: Vec<&str> = match headers.required(&list_header)? {
        NO_CERTS => Vec::new(),
        list => list.split(',').collect(),
    };
    if labels.len() > MAX_ITEMS || labels.iter().any(|label| label.trim().is_empty()) {
        return refuse(format!("{list_header} is not a list of certificate types"));
    }
    let prefix = format!("{SNP}-Cert-");
    let certificates = headers.numbered(&prefix, labels.len())?;
    let chain = labels
        .iter()
        .zip(certificates)
        .enumerate()
        .map(|(index, (label, value))| {
            Ok(CertEntry {
                cert_type: label.to_string(),
                der: base64url(&format!("{prefix}{}", index + 1), value)?,
            })
        })
        .collect::<Result<_, HeaderError>>()?;
    Ok((report, chain))
}

/// The report and the chain of the `base64url-json` form.
fn read_json(headers: &HeaderBlock<'_>) -> Result<(SnpReport, Vec<CertEntry>), HeaderError> {
    for part in ["-report", "-cert"] {
        let prefix = format!("{SNP}{part}").to_ascii_lowercase();
        if headers.0.iter().any(|(name, _)| name.starts_with(&prefix)) {
            return refuse(format!("{SNP} is there in both forms"));
        }
    }
    let evidence: serde_json::Value =
        serde_json::from_slice(&base64url(SNP, headers.required(SNP)?)?)
            .or_else(|e| refuse(format!("{SNP} is not JSON: {e}")))?;
    let report = parse_snp_report(&evidence["attestation_report"])
        .or_else(|e| refuse(format!("{SNP} has no readable attestation_report: {e}")))?;
    // Absent on old gateways. When it is there, it is the same report.
    if let Some(raw) = evidence.get("raw_report").filter(|raw| !raw.is_null()) {
        let raw = raw
            .as_str()
            .and_then(|encoded| STANDARD.decode(encoded).ok());
        if raw.is_none() || raw != snp::report_bytes(&report).ok() {
            return refuse(format!("raw_report in {SNP} is not its attestation_report"));
        }
    }
    let entries = match evidence.get("cert_chain") {
        Some(serde_json::Value::Array(entries)) => entries.as_slice(),
        None | Some(serde_json::Value::Null) => &[],
        Some(_) => return refuse(format!("cert_chain in {SNP} is not a list")),
    };
    let chain: Option<Vec<CertEntry>> = entries.iter().map(crate::envelope::cert_entry).collect();
    match chain {
        Some(chain) => Ok((report, chain)),
        None => refuse(format!("a certificate in {SNP} is not readable")),
    }
}

/// Read the gateway evidence from a saved header text, in either form.
pub fn read_gateway_evidence(headers: &str) -> Result<GatewayEvidence, HeaderError> {
    let headers = HeaderBlock::parse(headers)?;
    let tee_header = "X-KubeTEE-Attestation-Tee";
    if headers.required(tee_header)? != "snp" {
        return refuse(format!("{tee_header} is not snp"));
    }
    let encoding_header = format!("{SNP}-Encoding");
    let encoding = headers.required(&encoding_header)?;
    let (snp, cert_chain) = match encoding {
        ENCODING_JSON => read_json(&headers)?,
        ENCODING_PARTS => read_parts(&headers)?,
        _ => {
            return refuse(format!(
                "{encoding_header} is neither {ENCODING_JSON} nor {ENCODING_PARTS}"
            ));
        }
    };
    let report_data_header = "X-KubeTEE-Attestation-Report-Data";
    let report_data = STANDARD
        .decode(headers.required(report_data_header)?)
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok());
    let Some(report_data) = report_data else {
        return refuse(format!("{report_data_header} is not base64 of 64 bytes"));
    };
    let possession = |member: &str| headers.get(&format!("X-KubeTEE-Key-Possession-{member}"));
    let key_possession = match (
        possession("Input")?,
        possession("Alg")?,
        possession("Signature")?,
    ) {
        (Some(input), Some(alg), Some(signature)) => Some(KeyPossession {
            input: input.to_string(),
            alg: alg.to_string(),
            signature_b64: signature.to_string(),
        }),
        (None, None, None) => None,
        _ => return refuse("a X-KubeTEE-Key-Possession header is missing"),
    };
    Ok(GatewayEvidence {
        encoding: encoding.to_string(),
        nonce: headers
            .required(crate::backend_evidence::NONCE_HEADER)?
            .to_string(),
        report_data_input: headers.required("X-KubeTEE-Report-Data-Input")?.to_string(),
        report_data,
        bindings: Bindings {
            version: headers.required("X-KubeTEE-Binding-Version")?.to_string(),
            report_data_statement: headers.required("X-KubeTEE-Binding-Statement")?.to_string(),
            keyset_digest: headers
                .required("X-KubeTEE-Binding-Keyset-Digest")?
                .to_string(),
        },
        key_possession,
        snp,
        cert_chain,
    })
}

pub struct GatewayEvidenceInput<'a> {
    pub evidence: &'a GatewayEvidence,
    /// The nonce the caller sent in `X-KubeTEE-Nonce`, from its own record and
    /// not from the answer.
    pub nonce_hex: &'a str,
    pub accepted_signing_keys: AcceptedSigningKeys,
    pub amd_crl: AmdCrlInput<'a>,
    /// The signed SNP reference (`tee-measurements.json`).
    pub reference: &'a serde_json::Value,
    /// The pinned measurements signing key. Required: this path has no
    /// unsigned mode.
    pub signing_key_b64url: &'a str,
    pub min_reference_version: Option<u64>,
    /// The TLS leaf (DER) of the connection the answer came over.
    pub tls_leaf_der: Option<&'a [u8]>,
    /// The verification time (defaults to wall-clock UTC).
    pub now_iso: Option<&'a str>,
}

/// The result of [`verify_gateway_evidence`].
#[derive(Debug, Clone)]
pub struct GatewayVerdict {
    /// No check failed. This alone does not say that everything was shown.
    pub pass: bool,
    /// What the headers did not let this run prove. Never empty today: they
    /// carry neither the keyset nor the deployment configuration.
    pub not_proven: Vec<String>,
    pub lines: Vec<String>,
}

impl GatewayVerdict {
    pub fn report(&self) -> String {
        self.lines.join("\n")
    }

    /// The exit code of `verify-headers`, with the meaning of `verify-backend`.
    pub fn exit_code(&self) -> i32 {
        if !self.pass {
            EXIT_FAIL
        } else if self.not_proven.is_empty() {
            EXIT_COMPLETE
        } else {
            EXIT_NOT_PROVEN
        }
    }
}

/// The copies the headers carry of values the report fixes, then the binding.
fn check_binding(evidence: &GatewayEvidence, nonce_hex: &str) -> Result<(), String> {
    let nonce = normalize_nonce(nonce_hex).map_err(|e| e.to_string())?;
    if normalize_nonce(&evidence.nonce).ok().as_ref() != Some(&nonce) {
        return Err("X-KubeTEE-Nonce is not the nonce you sent".to_string());
    }
    if evidence.report_data != evidence.snp.report_data {
        return Err(
            "X-KubeTEE-Attestation-Report-Data is not the report_data of the report".to_string(),
        );
    }
    verify_statement_v2(
        &evidence.bindings.report_data_statement,
        &evidence.bindings.keyset_digest,
        &nonce,
        &evidence.snp.report_data,
    )
    .map_err(|e| e.to_string())
}

/// The connection's leaf against the per-boot key of the statement.
fn check_leaf(evidence: &GatewayEvidence, leaf_der: &[u8]) -> Result<(), String> {
    use x509_cert::der::Decode as _;
    let leaf = x509_cert::Certificate::from_der(leaf_der).map_err(|e| format!("tls-leaf: {e}"))?;
    verify_leaf_is_bound_key(&evidence.bindings.report_data_statement, &leaf)
        .map_err(|e| format!("tls-key-custody: {e}"))
}

/// Verify the gateway evidence of one answer. Every line is one check; `pass`
/// is false as soon as one line is a FAIL.
pub fn verify_gateway_evidence(input: &GatewayEvidenceInput<'_>) -> GatewayVerdict {
    let evidence = input.evidence;
    let report = &evidence.snp;
    let now = input
        .now_iso
        .map(str::to_string)
        .unwrap_or_else(registry::now_iso_utc);
    let mut lines = vec![format!(
        "PASS headers-format {} report and {} certificates",
        evidence.encoding,
        evidence.cert_chain.len()
    )];
    let mut open = vec!["keyset", "deployment config"];

    let labels = [&evidence.report_data_input, &evidence.bindings.version];
    if labels.iter().all(|label| *label == PURPOSE_V2) {
        lines.push(format!(
            "PASS protocol-label report_data_input = {PURPOSE_V2}"
        ));
    } else {
        lines.push(format!(
            "FAIL protocol-label report_data_input {:?} and binding version {:?} are not both {PURPOSE_V2:?}",
            evidence.report_data_input, evidence.bindings.version
        ));
    }

    let report_verified = amd_report_steps(
        &AmdReportInput {
            report,
            cert_chain: &evidence.cert_chain,
            pems: None,
            accepted_signing_keys: input.accepted_signing_keys,
            amd_crl: input.amd_crl,
        },
        &now,
        &mut lines,
    );

    lines.push(match check_binding(evidence, input.nonce_hex) {
        Ok(()) => {
            "PASS request-binding report_data = SHA-384(tag||framed(pkix,nonce,context))||16-zeros \
                   for the caller's nonce"
                .to_string()
        }
        Err(e) => format!("FAIL request-binding: {e}"),
    });

    let machine_pinned = reference_steps(
        &ReferenceInput {
            report,
            report_verified,
            reference: Some(input.reference),
            signing_key_b64url: Some(input.signing_key_b64url),
            min_reference_version: input.min_reference_version,
        },
        &now,
        &mut lines,
    );
    if !machine_pinned {
        open.push("machine identity");
    }

    lines.push(
        match verify_possession_proof(
            evidence.key_possession.as_ref(),
            &evidence.bindings.report_data_statement,
            &report.report_data,
        ) {
            Ok(()) => "PASS key-possession ecdsa-p256-over-quote-report-data".to_string(),
            Err(e) => format!("FAIL key-possession: {e}"),
        },
    );
    match input.tls_leaf_der.map(|leaf| check_leaf(evidence, leaf)) {
        Some(Ok(())) => lines.push(
            "PASS tls-key-custody the connection key is the quote-bound per-boot key".to_string(),
        ),
        Some(Err(e)) => lines.push(format!("FAIL {e}")),
        None => {
            open.push("TLS key custody");
            lines.push(
                "UNPROVEN tls-key-custody no TLS leaf was supplied, so nothing ties this evidence \
                 to the connection the answer came over"
                    .to_string(),
            );
        }
    }
    lines.push(format!(
        "UNPROVEN keyset the headers carry only its digest {}, not the document",
        evidence.bindings.keyset_digest
    ));
    lines.push(format!(
        "UNPROVEN deployment-config the headers carry no initdata_toml: HOST_DATA of the report is {}, \
         the first 32 bytes of the SHA-384 of the InitData document, which was not presented",
        hex::encode(report.host_data)
    ));

    let pass = !lines.iter().any(|line| line.starts_with("FAIL"));
    lines.push(if pass {
        format!(
            "VERDICT PASS gateway-headers (not proven: {})",
            open.join(", ")
        )
    } else {
        "VERDICT FAIL gateway-headers".to_string()
    });
    GatewayVerdict {
        pass,
        not_proven: open.into_iter().map(str::to_string).collect(),
        lines,
    }
}
