// The AMD checks over real AMD material: the frozen evidence of the production gateway and AMD's
// own certificates and revocation lists from the Rust verifier's fixtures.

import assert from "node:assert/strict";
import { test } from "node:test";

import { AMD_ROOTS } from "../src/amd-roots.mjs";
import { checkRevocation, verifyHardwareReport } from "../src/amd.mjs";
import { digest, toHex } from "../src/bytes.mjs";
import { KubeTeeE2eeError } from "../src/errors.mjs";
import { FIXTURE_NOW, fixtureBytes, fixtureJson, fixturePem } from "./helpers/fixtures.mjs";

const evidence = () => structuredClone(fixtureJson("live_evidence_v11.json").evidence.snp);
const now = FIXTURE_NOW;

async function refused(promise, check, pattern) {
  await assert.rejects(promise, (error) => {
    assert.ok(error instanceof KubeTeeE2eeError, `${error}`);
    assert.equal(error.check, check, error.message);
    if (pattern) assert.match(error.message, pattern);
    return true;
  });
}

test("the pinned roots are AMD's Milan and Genoa ARK", async () => {
  assert.deepEqual(
    AMD_ROOTS.map((root) => root.product),
    ["Milan", "Genoa"],
  );
  for (const root of AMD_ROOTS) assert.equal(toHex(await digest("SHA-256", root.der)), root.sha256);
  // The Genoa root is the one AMD's KDS served for the frozen evidence.
  assert.equal(toHex(fixturePem("ark.pem")), toHex(AMD_ROOTS[1].der));
});

test("a genuine report verifies: pinned root, chain, VCEK binding, signature", async () => {
  const snp = evidence();
  const verified = await verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now });
  assert.equal(verified.product, "Genoa");
  assert.equal(verified.report.version, 5);
  assert.equal(toHex(verified.arkSerial), "020000");
  await checkRevocation(fixtureBytes("amd/crl_genoa.der"), verified, { now });
});

test("one changed bit in a signed field of the report breaks its signature", async () => {
  for (const field of ["report_data", "measurement", "host_data", "report_id"]) {
    const snp = evidence();
    snp.attestation_report[field][0] ^= 1;
    await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "report-signature");
  }
  const snp = evidence();
  snp.attestation_report.policy ^= 1 << 19;
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "report-signature");
});

test("a chip id or firmware version the VCEK was not issued for is refused", async () => {
  let snp = evidence();
  snp.attestation_report.chip_id[0] ^= 1;
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "vcek-binding", /hwID/);
  snp = evidence();
  snp.attestation_report.reported_tcb.snp += 1;
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "vcek-binding", /snpSPL/);
});

test("a broken AMD chain is refused", async () => {
  const entry = (snp, type) => snp.cert_chain.find((item) => item.cert_type === type);

  // An altered VCEK: the ASK did not sign these bytes.
  let snp = evidence();
  entry(snp, "VCEK").data[entry(snp, "VCEK").data.length - 200] ^= 1;
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain");

  // An altered ASK: the ARK did not sign these bytes.
  snp = evidence();
  entry(snp, "ASK").data[400] ^= 1;
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain");

  // An ARK that is not a pinned root, even by one bit.
  snp = evidence();
  entry(snp, "ARK").data[entry(snp, "ARK").data.length - 1] ^= 1;
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-root");

  // The Milan root in the place of the Genoa one: pinned, but it did not sign this ASK.
  snp = evidence();
  entry(snp, "ARK").data = [...AMD_ROOTS[0].der];
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain");

  // A chain that is not complete, or names a certificate twice, or holds something else.
  snp = evidence();
  snp.cert_chain = snp.cert_chain.filter((item) => item.cert_type !== "ASK");
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain");
  snp = evidence();
  snp.cert_chain.push(entry(snp, "VCEK"));
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain");
  snp = evidence();
  entry(snp, "VCEK").cert_type = "VLEK";
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain");
  snp = evidence();
  snp.cert_chain = [];
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain");

  // The ASVK (the intermediate of VLEK certificates, signed by the same ARK) in the place of the ASK.
  snp = evidence();
  entry(snp, "ASK").data = [...fixturePem("amd/asvk_genoa.pem")];
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain", /SEV-Genoa/);
});

test("a certificate outside its validity is refused", async () => {
  const snp = evidence();
  const chain = (at) => verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now: at });
  await refused(chain(Date.UTC(2020, 0, 1) / 1000), "amd-chain", /not valid before/);
  await refused(chain(Date.UTC(2060, 0, 1) / 1000), "amd-chain", /expired/);
});

test("a report that names another signing key than a VCEK is refused", async () => {
  for (const [keyInfo, pattern] of [
    [1 << 2, /VLEK/],
    [2 << 2, /chip-secret/],
    [7 << 2, /no signing key/],
    [1 << 1, /MASK_CHIP_KEY/],
    [1 << 7, /reserved/],
    [1 << 5, /reserved/],
  ]) {
    const snp = evidence();
    snp.attestation_report.key_info = keyInfo;
    await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-signing-key", pattern);
  }
  const snp = evidence();
  snp.attestation_report.sig_algo = 2;
  await refused(verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now }), "amd-chain", /sig_algo/);
});

test("AMD's revocation list: missing, altered, stale or from another product is refused", async () => {
  const snp = evidence();
  const verified = await verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now });
  const crl = fixtureBytes("amd/crl_genoa.der");

  await refused(checkRevocation(undefined, verified, { now }), "amd-revocation", /no AMD revocation list/);
  await refused(checkRevocation(new Uint8Array(0), verified, { now }), "amd-revocation");

  const altered = crl.slice();
  altered[altered.length - 10] ^= 1;
  await refused(checkRevocation(altered, verified, { now }), "amd-revocation", /signature/);

  const edited = crl.slice();
  edited[60] ^= 1; // inside the signed part
  await refused(checkRevocation(edited, verified, { now }), "amd-revocation");

  await refused(checkRevocation(crl, verified, { now: Date.UTC(2030, 0, 1) / 1000 }), "amd-revocation", /stale/);
  await refused(checkRevocation(crl, verified, { now: Date.UTC(2021, 0, 1) / 1000 }), "amd-revocation", /not yet valid/);
  await refused(checkRevocation(fixtureBytes("amd/crl_milan.der"), verified, { now }), "amd-revocation", /issuer/);
});

test("a chain whose intermediate AMD revoked is refused", async () => {
  const snp = evidence();
  const verified = await verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now });
  // AMD's Genoa list revokes one serial number (020001, an earlier intermediate).
  const revoked = { ...verified, intermediateSerial: Uint8Array.of(0x02, 0x00, 0x01) };
  await refused(checkRevocation(fixtureBytes("amd/crl_genoa.der"), revoked, { now }), "amd-revocation", /REVOKED/);
});
