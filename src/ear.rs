//! Optional CoCo Trustee v0.23.0 EAR (draft-04 and legacy) verification.
//!
//! A present token is never a substitute for the current request's hardware
//! report or possession proof. Its only trust root is the caller-pinned JWKS;
//! token-supplied `jwk`, `jku`, `x5c`, and `x5u` values are deliberately not
//! consulted. The actual v0.23.0 producer signs ES256 over an EC P-256 key.
//! Without a caller policy a present token is not checked, and the outcome says
//! so; it is never reported as verified.
use crate::envelope::SnpReport;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarVerificationPolicy<'a> {
    /// Externally pinned public JWKS document. No key material is taken from
    /// the token. The CLI obtains this value from an explicit local path.
    pub jwks: &'a Value,
    pub expected_issuer: &'a str,
    pub expected_profile: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarOutcome {
    Absent,
    /// A token is present and the caller gave no policy: nothing was checked.
    NoPolicy,
    Verified {
        submodules: usize,
    },
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct EarError(String);

type EarResult<T> = Result<T, EarError>;

fn reject(message: impl Into<String>) -> EarError {
    EarError(message.into())
}

fn optional_token(raw: &Value) -> EarResult<Option<&str>> {
    let Some(appraisal) = raw.get("appraisal") else {
        return Ok(None);
    };
    if appraisal.is_null() {
        return Ok(None);
    }
    let appraisal = appraisal
        .as_object()
        .ok_or_else(|| reject("appraisal must be an object when present"))?;
    match appraisal.get("ear_token") {
        None => Ok(None),
        Some(Value::String(token)) => Ok(Some(token.as_str())),
        Some(_) => Err(reject("present appraisal.ear_token must be a string")),
    }
}

fn validate_policy(policy: &EarVerificationPolicy<'_>) -> EarResult<()> {
    if policy.expected_issuer.trim().is_empty() || policy.expected_profile.trim().is_empty() {
        return Err(reject(
            "policy expected issuer and profile are required and must be nonempty",
        ));
    }
    Ok(())
}

fn compatible_p256_key(key: &Jwk) -> bool {
    if key
        .common
        .key_operations
        .as_ref()
        .is_some_and(|operations| operations.as_slice() != [KeyOperations::Verify])
    {
        return false;
    }
    if !matches!(key.common.key_algorithm, None | Some(KeyAlgorithm::ES256))
        || !matches!(
            key.common.public_key_use,
            None | Some(PublicKeyUse::Signature)
        )
    {
        return false;
    }
    matches!(
        &key.algorithm,
        AlgorithmParameters::EllipticCurve(parameters)
            if parameters.curve == EllipticCurve::P256
    )
}

fn select_key<'a>(jwks: &'a JwkSet, kid: Option<&str>) -> EarResult<&'a Jwk> {
    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|key| compatible_p256_key(key))
        .filter(|key| match kid {
            Some(kid) => key.common.key_id.as_deref() == Some(kid),
            None => true,
        })
        .collect();
    match candidates.as_slice() {
        [key] => {
            let AlgorithmParameters::EllipticCurve(parameters) = &key.algorithm else {
                unreachable!("compatible key was restricted to EC")
            };
            for (name, coordinate) in [("x", &parameters.x), ("y", &parameters.y)] {
                let decoded = URL_SAFE_NO_PAD.decode(coordinate).map_err(|error| {
                    reject(format!("pinned JWK {name} coordinate is invalid: {error}"))
                })?;
                if decoded.len() != 32 {
                    return Err(reject(format!(
                        "pinned JWK {name} coordinate must be exactly 32 bytes"
                    )));
                }
            }
            Ok(key)
        }
        [] => Err(reject(match kid {
            Some(kid) => format!("no pinned EC P-256/ES256 JWK matches kid {kid:?}"),
            None => "no pinned EC P-256/ES256 JWK is usable".to_string(),
        })),
        _ if kid.is_none() => Err(reject(
            "token has no kid and more than one pinned ES256 key is eligible",
        )),
        _ => Err(reject(format!(
            "multiple pinned JWKs match kid {:?}",
            kid.unwrap_or_default()
        ))),
    }
}

fn decode_and_authenticate(token: &str, policy: &EarVerificationPolicy<'_>) -> EarResult<Value> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|error| reject(format!("malformed JWS header: {error}")))?;
    if header.alg != Algorithm::ES256 {
        return Err(reject(format!(
            "unsupported token alg {:?}; Trustee v0.23.0 ES256 is required",
            header.alg
        )));
    }
    if header.crit.as_ref().is_some_and(|crit| !crit.is_empty()) {
        return Err(reject("JWS critical headers are not supported"));
    }
    let jwks: JwkSet = serde_json::from_value(policy.jwks.clone())
        .map_err(|error| reject(format!("malformed pinned JWKS: {error}")))?;
    let key = select_key(&jwks, header.kid.as_deref())?;
    let decoding_key = DecodingKey::from_jwk(key)
        .map_err(|error| reject(format!("invalid pinned ES256 JWK: {error}")))?;
    let mut validation = Validation::new(Algorithm::ES256);
    // Numeric dates are checked below against VerifyInput.now_iso, never an
    // uncontrolled wall-clock substitution hidden inside a dependency.
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    validation.leeway = 0;
    jsonwebtoken::decode::<Value>(token, &decoding_key, &validation)
        .map(|data| data.claims)
        .map_err(|error| reject(format!("JWS signature/claims verification failed: {error}")))
}

fn exact_string<'a>(object: &'a Map<String, Value>, field: &str) -> EarResult<&'a str> {
    object
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| reject(format!("{field} must be a nonempty string")))
}

fn verify_times(claims: &Map<String, Value>, now_iso: Option<&str>) -> EarResult<()> {
    fn numeric_date(claims: &Map<String, Value>, field: &str) -> EarResult<i64> {
        claims
            .get(field)
            .and_then(Value::as_i64)
            .filter(|value| *value >= 0)
            .ok_or_else(|| reject(format!("{field} must be a nonnegative integer NumericDate")))
    }
    let iat = numeric_date(claims, "iat")?;
    let exp = numeric_date(claims, "exp")?;
    let now = match now_iso {
        Some(value) => OffsetDateTime::parse(value, &Rfc3339)
            .map_err(|error| reject(format!("invalid VerifyInput.now_iso: {error}")))?,
        None => OffsetDateTime::now_utc(),
    }
    .unix_timestamp();
    if claims.contains_key("nbf") {
        let nbf = numeric_date(claims, "nbf")?;
        if nbf > now {
            return Err(reject("nbf is in the future"));
        }
    }
    if iat > now {
        return Err(reject("iat is in the future"));
    }
    if exp <= now {
        return Err(reject("EAR is expired (exp <= now)"));
    }
    if exp <= iat {
        return Err(reject("exp must be later than iat"));
    }
    Ok(())
}

const STATUS_KEYS: [&str; 2] = ["ear_status", "ear.status"];
const VECTOR_KEYS: [&str; 2] = ["ear_trustworthiness_vector", "ear.trustworthiness-vector"];
const VECTOR_MEMBERS: [&str; 8] = [
    "instance-identity",
    "configuration",
    "executables",
    "file-system",
    "hardware",
    "runtime-opaque",
    "storage-opaque",
    "sourced-data",
];

fn verify_statuses(object: &Map<String, Value>, path: &str, required: bool) -> EarResult<()> {
    let statuses: Vec<(&str, &Value)> = STATUS_KEYS
        .into_iter()
        .filter_map(|key| object.get(key).map(|value| (key, value)))
        .collect();
    if statuses.is_empty() {
        if required {
            return Err(reject(format!("{path} has no direct EAR status")));
        }
        return Ok(());
    }
    let mut parsed = Vec::new();
    for (key, value) in statuses {
        let status = value
            .as_str()
            .ok_or_else(|| reject(format!("{path}.{key} must be a string")))?;
        parsed.push(status);
    }
    if parsed.windows(2).any(|pair| pair[0] != pair[1]) {
        return Err(reject(format!(
            "{path} contains conflicting dotted/underscored EAR statuses"
        )));
    }
    if parsed.iter().any(|status| *status != "affirming") {
        return Err(reject(format!(
            "{path} status is unknown or not affirming: {parsed:?}"
        )));
    }
    Ok(())
}

fn verify_vectors(object: &Map<String, Value>, path: &str) -> EarResult<()> {
    let vectors: Vec<(&str, &Map<String, Value>)> = VECTOR_KEYS
        .into_iter()
        .map(|key| {
            object
                .get(key)
                .map(|value| {
                    value
                        .as_object()
                        .ok_or_else(|| reject(format!("{path}.{key} must be an AR4SI object")))
                        .map(|vector| (key, vector))
                })
                .transpose()
        })
        .collect::<EarResult<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    if vectors.is_empty() {
        return Err(reject(format!("{path} has no direct AR4SI trust vector")));
    }
    let mut assignments: Vec<(&str, i64)> = Vec::new();
    for (alias, vector) in &vectors {
        if vector.is_empty() {
            return Err(reject(format!("{path}.{alias} must not be empty")));
        }
        for (member, value) in *vector {
            if !VECTOR_MEMBERS.contains(&member.as_str()) {
                return Err(reject(format!(
                    "{path}.{alias} contains unknown AR4SI member {member:?}"
                )));
            }
            let value = value
                .as_i64()
                .filter(|value| (-128..=127).contains(value))
                .ok_or_else(|| {
                    reject(format!(
                        "{path}.{alias}.{member} must be an integer in the i8 range"
                    ))
                })?;
            if let Some((_, previous)) = assignments.iter().find(|(name, _)| name == member) {
                if *previous != value {
                    return Err(reject(format!(
                        "{path} has conflicting dotted/underscored AR4SI member {member:?}"
                    )));
                }
            } else {
                assignments.push((member, value));
            }
        }
    }
    Ok(())
}

fn linked_identity(cpu: &Map<String, Value>) -> EarResult<(&str, &str)> {
    let mut identities: Vec<(&str, &str)> = Vec::new();
    if let Some(attester) = cpu.get("ear_attester_claims") {
        let attester = attester
            .as_object()
            .ok_or_else(|| reject("cpu0.ear_attester_claims must be an object"))?;
        if exact_string(attester, "tee")? != "snp" {
            return Err(reject("cpu0.ear_attester_claims.tee must be snp"));
        }
        let claims = attester
            .get("claims")
            .and_then(Value::as_object)
            .ok_or_else(|| reject("cpu0 draft-04 SNP claims object is required"))?;
        identities.push((
            exact_string(claims, "chip_id")?,
            exact_string(claims, "measurement")?,
        ));
    }
    if let Some(legacy) = cpu.get("ear.veraison.annotated-evidence") {
        let legacy = legacy
            .as_object()
            .ok_or_else(|| reject("cpu0.ear.veraison.annotated-evidence must be an object"))?;
        let snp = legacy
            .get("snp")
            .and_then(Value::as_object)
            .ok_or_else(|| reject("cpu0 legacy annotated SNP object is required"))?;
        identities.push((
            exact_string(snp, "chip_id")?,
            exact_string(snp, "measurement")?,
        ));
    }
    let Some(&(chip_id, measurement)) = identities.first() else {
        return Err(reject(
            "cpu0 lacks required linked SNP chip_id/launch measurement claims",
        ));
    };
    if identities
        .iter()
        .any(|identity| *identity != (chip_id, measurement))
    {
        return Err(reject(
            "cpu0 draft-04 and legacy SNP linked identities contradict each other",
        ));
    }
    if chip_id.len() != 128 || !chip_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(reject("cpu0 chip_id must encode exactly 64 bytes in hex"));
    }
    if measurement.len() != 96 || !measurement.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(reject(
            "cpu0 launch measurement must encode exactly 48 bytes in hex",
        ));
    }
    Ok((chip_id, measurement))
}

/// Verify an optional EAR against an already authenticated current SNP report.
/// Callers must perform AMD chain and report-signature verification first.
///
/// With a `policy`, a present token must satisfy all of it. Without one the
/// token is not read ([`EarOutcome::NoPolicy`]); an `appraisal` or `ear_token`
/// of the wrong JSON type is an error either way.
pub fn verify_optional(
    raw: &Value,
    current_report: &SnpReport,
    policy: Option<&EarVerificationPolicy<'_>>,
    now_iso: Option<&str>,
) -> EarResult<EarOutcome> {
    let Some(token) = optional_token(raw)? else {
        return Ok(EarOutcome::Absent);
    };
    let Some(policy) = policy else {
        return Ok(EarOutcome::NoPolicy);
    };
    validate_policy(policy)?;
    let claims = decode_and_authenticate(token, policy)?;
    let claims = claims
        .as_object()
        .ok_or_else(|| reject("EAR payload must be a JSON object"))?;
    if exact_string(claims, "iss")? != policy.expected_issuer {
        return Err(reject("EAR issuer does not match the pinned expectation"));
    }
    if exact_string(claims, "eat_profile")? != policy.expected_profile {
        return Err(reject("EAR profile does not match the pinned expectation"));
    }
    verify_times(claims, now_iso)?;
    verify_statuses(claims, "EAR", false)?;
    let submods = claims
        .get("submods")
        .and_then(Value::as_object)
        .filter(|submods| !submods.is_empty())
        .ok_or_else(|| reject("EAR submods must be a nonempty object"))?;
    for (name, value) in submods {
        let submodule = value
            .as_object()
            .ok_or_else(|| reject(format!("submod {name} must be a complete AR4SI object")))?;
        let path = format!("submod {name}");
        verify_statuses(submodule, &path, true)?;
        verify_vectors(submodule, &path)?;
    }
    let cpu = submods
        .get("cpu0")
        .and_then(Value::as_object)
        .ok_or_else(|| reject("EAR has no linked primary cpu0 submodule"))?;
    let (chip_id, measurement) = linked_identity(cpu)?;
    if chip_id != hex::encode(current_report.chip_id) {
        return Err(reject(
            "boot EAR CHIP_ID does not match the current authenticated SNP report",
        ));
    }
    if measurement != hex::encode(current_report.measurement) {
        return Err(reject(
            "boot EAR launch measurement does not match the current authenticated SNP report",
        ));
    }
    // The boot RCAR report_data and current kubetee.attestation.v2 report_data
    // are different binding domains. No equality check between them is valid.
    Ok(EarOutcome::Verified {
        submodules: submods.len(),
    })
}
