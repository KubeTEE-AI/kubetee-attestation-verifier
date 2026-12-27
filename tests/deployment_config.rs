//! A signed reference record is not enough: the full evidence bundle also
//! carries the exact InitData consumed by Kata. Hash that document, never a
//! server-supplied digest mirror, and compare it with the measurement in the
//! AMD report (HOST_DATA) or in the verified Intel quote (MRCONFIGID).

use kubetee_attestation_verifier as kv;
use kv::registry::{verify_backend_deployment_config, verify_deployment_config};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};

mod common;
use common::tdx::{self, A1, B1};

/// A gateway bundle and the report of a guest launched with `initdata`.
fn gateway(initdata: &str) -> (Value, kv::SnpReport) {
    let digest = Sha384::digest(initdata.as_bytes());
    let mut report = kv::parse_envelope(common::EVIDENCE_V4)
        .expect("fixture parses")
        .snp;
    report.host_data.copy_from_slice(&digest[..32]);
    let bundle = json!({
        "evidence": {
            "vm_config": {
                "initdata_toml": initdata,
                "initdata_sha384": hex::encode(digest),
                "host_data": hex::encode(&digest[..32]),
            },
        },
    });
    (bundle, report)
}

#[test]
fn hashes_verbatim_initdata_into_the_reports_host_data() {
    for initdata in [
        "[data]\nrole = \"litellm\"\n",
        "[data]\nrole = \"litellm\"\n# π retained verbatim\n",
    ] {
        let (bundle, report) = gateway(initdata);
        verify_deployment_config(&bundle, &report).expect("genuine bundle verifies");
    }
}

#[test]
fn rejects_an_initdata_change_whatever_the_served_host_data_says() {
    let (genuine, report) = gateway("[data]\nrole = \"litellm\"\n");
    let (mut altered, _) = gateway("[data]\nrole = \"litellm\"\n# different policy\n");
    // Every served digest agrees with the served document; the report does not.
    assert!(verify_deployment_config(&altered, &report).is_err());
    altered["evidence"]["vm_config"]["host_data"] =
        genuine["evidence"]["vm_config"]["host_data"].clone();
    assert!(verify_deployment_config(&altered, &report).is_err());
}

#[test]
fn rejects_a_served_host_data_that_is_not_the_reports() {
    let (genuine, report) = gateway("[data]\nrole = \"litellm\"\n");
    let host_data = hex::encode(report.host_data);
    for accepted in [
        json!(host_data),
        json!(host_data.to_uppercase()),
        json!(format!("hex:{host_data}")),
    ] {
        let mut bundle = genuine.clone();
        bundle["evidence"]["vm_config"]["host_data"] = accepted;
        verify_deployment_config(&bundle, &report).expect("the same 32 bytes");
    }
    for refused in [
        json!("00".repeat(32)),
        json!(&host_data[..62]),
        json!(""),
        json!(7),
        Value::Null,
    ] {
        let mut bundle = genuine.clone();
        bundle["evidence"]["vm_config"]["host_data"] = refused.clone();
        assert!(
            verify_deployment_config(&bundle, &report).is_err(),
            "{refused}"
        );
    }
}

#[test]
fn requires_the_full_gateway_initdata_and_ignores_the_digest_mirror() {
    let (genuine, report) = gateway("[data]\nrole = \"litellm\"\n");
    let mut mirror = genuine.clone();
    mirror["evidence"]["vm_config"]["initdata_sha384"] = json!("00".repeat(48));
    verify_deployment_config(&mirror, &report).expect("mirror values are not accepted or used");
    for remove in ["initdata_toml", "host_data"] {
        let mut altered = genuine.clone();
        altered["evidence"]["vm_config"]
            .as_object_mut()
            .unwrap()
            .remove(remove);
        assert!(
            verify_deployment_config(&altered, &report).is_err(),
            "{remove}"
        );
    }
    let mut altered = genuine;
    altered["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("vm_config");
    assert!(verify_deployment_config(&altered, &report).is_err());
}

#[test]
fn hashes_verbatim_backend_initdata_into_the_quotes_mrconfigid() {
    let quote = tdx::verify_quote(&A1.quote()).expect("genuine quote verifies");
    let genuine = A1.node();
    verify_backend_deployment_config(&genuine, &quote).expect("genuine node verifies");

    let mut register = genuine.clone();
    register["regs"] = json!({"mr_config_id": "00".repeat(48)});
    assert!(verify_backend_deployment_config(&register, &quote).is_err());

    let mut mirror = genuine.clone();
    mirror["vm_config"]["initdata_sha384"] = json!("00".repeat(48));
    verify_backend_deployment_config(&mirror, &quote).expect("mirror values are not used");

    let mut missing = genuine;
    missing.as_object_mut().unwrap().remove("vm_config");
    assert!(verify_backend_deployment_config(&missing, &quote).is_err());
}

#[test]
fn rejects_backend_initdata_that_only_the_nodes_own_register_matches() {
    let shown = "[data]\nrole = \"nim-terminator\"\n# different policy\n";
    let mut node = A1.node();
    node["vm_config"]["initdata_toml"] = json!(shown);
    let digest = hex::encode(Sha384::digest(shown.as_bytes()));
    node["regs"] = json!({"mr_config_id": digest});
    for capture in [&A1, &B1] {
        let quote = tdx::verify_quote(&capture.quote()).expect("genuine quote verifies");
        assert!(
            verify_backend_deployment_config(&node, &quote).is_err(),
            "{}",
            capture.name
        );
    }
}
