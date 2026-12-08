//! Real TDX backend captures (2026-12-08) and the Intel collateral fetched for
//! them: `tests/fixtures/tdx/SOURCES.md` records every source and checksum.
//! Two captures come from one machine (machine A, two requests) and one from
//! another (machine B). Nothing here touches the network.

use base64::Engine as _;
use kubetee_attestation_verifier as kv;
use serde_json::{Value, json};

pub const NOW: &str = "2026-12-08T17:30:00Z";
pub const NOW_UNIX: u64 = 1_796_751_000;
pub const INITDATA: &str = include_str!("../fixtures/tdx/initdata.toml");
const COLLATERAL: &str = include_str!("../fixtures/tdx/intel_collateral_20261208.json");

pub struct Capture {
    pub name: &'static str,
    envelope: &'static str,
    pub nonce: &'static str,
    pub quote_sha256: &'static str,
    pub piid: &'static str,
}

/// Machine A, first request. v4's Kimi record names this quote as its capture.
pub const A1: Capture = Capture {
    name: "machine-A 17:00:16Z",
    envelope: include_str!("../fixtures/tdx/kimi_20261208T170016Z.envelope.json"),
    nonce: "f9ea823d68c56acc7c0e6eff44e920c86ce44bd7ad701a560d61fb3c5980cb94",
    quote_sha256: "sha256:1440468eabb1359a2aa00af0d8a695843676deecec626cacad00a1b1a4caa5a0",
    piid: "a41586c446ffbdf5b41e1b8781292405",
};
/// Machine A, a later request: a fresh quote from the same machine.
pub const A2: Capture = Capture {
    name: "machine-A 17:06:49Z",
    envelope: include_str!("../fixtures/tdx/kimi_20261208T170649Z.envelope.json"),
    nonce: "a535d92a69f8daf89d20b52319705d568f86429b86d730bdb50b36228043f1d2",
    quote_sha256: "sha256:d8f099e7",
    piid: "a41586c446ffbdf5b41e1b8781292405",
};
/// Machine B.
pub const B1: Capture = Capture {
    name: "machine-B 17:08:55Z",
    envelope: include_str!("../fixtures/tdx/mimo_20261208T170855Z.envelope.json"),
    nonce: "3d768357f7ae7cda6d94aadad62f41d793d82f333b18c3f9f4cfcdd649b47370",
    quote_sha256: "sha256:9b166d71",
    piid: "c726a6afbdb596aa189a1bad948b2d33",
};

pub const SIGNATURE_DATA: usize = 636;
pub const BODY: usize = 48;

impl Capture {
    pub fn envelope(&self) -> Value {
        serde_json::from_str(self.envelope).expect("capture envelope JSON")
    }

    pub fn quote(&self) -> Vec<u8> {
        quote_of(&self.envelope())
    }

    /// The node a gateway relays: the backend evidence envelope, its
    /// registers as JSON claims, and the InitData document.
    pub fn node(&self) -> Value {
        node_from(self.envelope())
    }
}

pub fn quote_of(envelope: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(envelope["quote"].as_str().expect("quote"))
        .expect("quote base64")
}

pub fn set_quote(envelope: &mut Value, quote: &[u8]) {
    envelope["quote"] = json!(base64::engine::general_purpose::STANDARD.encode(quote));
    // Keep the convenience digest in step, so a mutation is caught by the
    // check under test and not by the digest comparison.
    envelope["digest"] = json!(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(quote)));
}

/// Registers at their offsets in the TD report body of a version 4 quote.
pub fn registers(quote: &[u8]) -> Vec<(&'static str, String)> {
    [
        ("mr_td", 136),
        ("mr_config_id", 184),
        ("rt_mr0", 328),
        ("rt_mr1", 376),
        ("rt_mr2", 424),
        ("rt_mr3", 472),
    ]
    .into_iter()
    .map(|(name, at)| (name, hex::encode(&quote[BODY + at..BODY + at + 48])))
    .collect()
}

pub fn node_from(mut envelope: Value) -> Value {
    let body: serde_json::Map<String, Value> = registers(&quote_of(&envelope))
        .into_iter()
        .map(|(name, value)| (name.to_string(), json!(value)))
        .collect();
    envelope["claims"] = json!({"quote": {"body": body}});
    envelope["vm_config"] = json!({"initdata_toml": INITDATA});
    envelope
}

/// Record measurements in the registry's form, from a capture's quote.
pub fn measurements(capture: &Capture) -> Value {
    let map: serde_json::Map<String, Value> = registers(&capture.quote())
        .into_iter()
        .map(|(name, value)| (name.replace('_', ""), json!(format!("hex:{value}"))))
        .collect();
    Value::Object(map)
}

pub fn collateral() -> kv::tdx_dcap::IntelQuoteCollateral {
    serde_json::from_str(COLLATERAL).expect("Intel collateral fixture")
}

const FOREIGN: &str = include_str!("../fixtures/tdx/intel_foreign_20261208.json");
/// Two hours after [`NOW`]: inside the validity window of the fixture
/// collateral and of the documents in `intel_foreign_20261208.json`.
pub const LATER_UNIX: u64 = NOW_UNIX + 2 * 3600;

/// One entry of `intel_foreign_20261208.json`: a genuine Intel document that
/// belongs to something other than the captured quotes at [`NOW`].
pub struct Foreign(Value);

pub fn foreign(name: &str) -> Foreign {
    let all: Value = serde_json::from_str(FOREIGN).expect("foreign Intel documents");
    Foreign(all[name].clone())
}

impl Foreign {
    fn text(&self, member: &str) -> String {
        self.0[member].as_str().expect(member).to_string()
    }
    fn bytes(&self, member: &str) -> Vec<u8> {
        hex::decode(self.text(member)).expect(member)
    }
    /// The fixture collateral with this document as its TCB info.
    pub fn as_tcb_info(&self) -> kv::tdx_dcap::IntelQuoteCollateral {
        let mut collateral = collateral();
        collateral.tcb_info = self.text("document");
        collateral.tcb_info_signature = self.bytes("signature");
        collateral.tcb_info_issuer_chain = self.text("issuer_chain");
        collateral
    }
    /// The fixture collateral with this document as its QE identity.
    pub fn as_qe_identity(&self) -> kv::tdx_dcap::IntelQuoteCollateral {
        let mut collateral = collateral();
        collateral.qe_identity = self.text("document");
        collateral.qe_identity_signature = self.bytes("signature");
        collateral.qe_identity_issuer_chain = self.text("issuer_chain");
        collateral
    }
    /// The fixture collateral with this CRL as its PCK CRL.
    pub fn as_pck_crl(&self) -> kv::tdx_dcap::IntelQuoteCollateral {
        let mut collateral = collateral();
        collateral.pck_crl = self.bytes("crl");
        collateral.pck_crl_issuer_chain = self.text("issuer_chain");
        collateral
    }
}

pub fn collateral_json() -> Value {
    serde_json::from_str(COLLATERAL).expect("Intel collateral fixture")
}

pub fn verify_quote(
    quote: &[u8],
) -> Result<kv::tdx_dcap::VerifiedTdxQuote, kv::tdx_dcap::TdxDcapError> {
    kv::tdx_dcap::verify_tdx_quote(
        quote,
        &collateral(),
        NOW_UNIX,
        &kv::tdx_dcap::TdxQuotePolicy::default(),
    )
}

/// The embedded PCK chain of a version 4 quote: (offset, length) of the PEM.
pub fn pck_chain_span(quote: &[u8]) -> (usize, usize) {
    let qe = SIGNATURE_DATA + 128 + 6;
    let auth_size = u16::from_le_bytes([quote[qe + 448], quote[qe + 449]]) as usize;
    let inner = qe + 450 + auth_size;
    let size = u32::from_le_bytes(quote[inner + 2..inner + 6].try_into().unwrap()) as usize;
    (inner + 6, size)
}

/// Rebuild `quote` with another PCK chain, fixing every length field.
pub fn with_pck_chain(quote: &[u8], chain: &[u8]) -> Vec<u8> {
    let (at, old) = pck_chain_span(quote);
    let signature_len = u32::from_le_bytes(quote[632..636].try_into().unwrap()) as usize;
    let outer_size_at = SIGNATURE_DATA + 128 + 2;
    let outer = u32::from_le_bytes(quote[outer_size_at..outer_size_at + 4].try_into().unwrap());
    let delta = chain.len() as i64 - old as i64;
    let mut out = quote[..at].to_vec();
    out.extend_from_slice(chain);
    out.extend_from_slice(&quote[at + old..]);
    out[632..636].copy_from_slice(&((signature_len as i64 + delta) as u32).to_le_bytes());
    out[outer_size_at..outer_size_at + 4]
        .copy_from_slice(&((outer as i64 + delta) as u32).to_le_bytes());
    out[at - 4..at].copy_from_slice(&(chain.len() as u32).to_le_bytes());
    out
}
