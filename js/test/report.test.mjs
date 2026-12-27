import assert from "node:assert/strict";
import { test } from "node:test";

import { fromBase64, toHex } from "../src/bytes.mjs";
import { KubeTeeE2eeError } from "../src/errors.mjs";
import { encodeReport, readReport, reportSignature, REPORT_LENGTH } from "../src/snp-report.mjs";
import { fixtureJson } from "./helpers/fixtures.mjs";

for (const name of ["live_evidence_v11.json", "live_evidence_v4.json"]) {
  test(`the report fields of ${name} encode to the raw report the gateway served`, () => {
    const snp = fixtureJson(name).evidence.snp;
    const encoded = encodeReport(readReport(snp.attestation_report));
    assert.equal(encoded.length, REPORT_LENGTH);
    assert.equal(toHex(encoded), toHex(fromBase64(snp.raw_report)));
  });
}

const fields = () => structuredClone(fixtureJson("live_evidence_v11.json").evidence.snp.attestation_report);
const refused = (change, check) => {
  const node = fields();
  change(node);
  assert.throws(
    () => readReport(node),
    (error) => error instanceof KubeTeeE2eeError && error.check === check,
  );
};

test("a field of the wrong size or type is refused", () => {
  refused((n) => n.measurement.pop(), "envelope");
  refused((n) => (n.measurement[0] = 256), "envelope");
  refused((n) => (n.policy = "196608"), "envelope");
  refused((n) => (n.policy = 2 ** 53), "envelope");
  refused((n) => delete n.chip_id, "envelope");
  refused((n) => (n.reported_tcb.snp = null), "envelope");
  refused((n) => (n.signature = null), "envelope");
});

test("report versions and processors without published reference values are refused", () => {
  refused((n) => (n.version = 2), "amd-chain");
  refused((n) => (n.version = 6), "amd-chain");
  refused((n) => (n.cpuid_fam_id = 0x1a), "amd-chain");
  refused((n) => (n.current_etcb = new Array(16).fill(0)), "amd-chain");
  refused((n) => (n.reported_tcb.fmc = 1), "snp-tcb-minimum");
});

test("a signature that is not a P-384 signature is refused", () => {
  const report = readReport(fields());
  assert.equal(reportSignature(report).length, 96);
  report.signatureR[60] = 1;
  assert.throws(() => reportSignature(report), (error) => error.check === "report-signature");
});
