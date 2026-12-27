// The published reference values ("the published list", tee-measurements.json): its signature,
// its own validity, and what it admits. The rules are those of src/registry.rs.

import assert from "node:assert/strict";
import { test } from "node:test";

import { toHex } from "../src/bytes.mjs";
import { KubeTeeE2eeError } from "../src/errors.mjs";
import { REFERENCE_SIGNING_KEY, admitReport, authenticateReference } from "../src/reference.mjs";
import { readReport } from "../src/snp-report.mjs";
import { fixtureJson } from "./helpers/fixtures.mjs";
import { referenceSigner } from "./helpers/sign.mjs";

const NOW = Date.UTC(2026, 11, 8) / 1000;
const signer = await referenceSigner();
const report = () => readReport(structuredClone(fixtureJson("live_evidence_v11.json").evidence.snp.attestation_report));
const MEASUREMENT = toHex(report().measurement);
const HOST_DATA = toHex(report().hostData);
const CHIP_ID = toHex(report().chipId);
const IMAGE = "ghcr.io/kubetee-ai/litellm-database:1.110.2-kubetee.11@sha256:" + "ab".repeat(32);

/** The frozen production reference with the firmware minimum the publisher now adds. */
function base() {
  const document = structuredClone(fixtureJson("reference_v11.json"));
  delete document.signature;
  document.snp.tcb = { source: "https://example.test/bulletin", bootloader: 12, tee: 0, snp: 28, microcode: 88 };
  return document;
}
const entry = (overrides = {}) => ({
  image_ref: IMAGE,
  measurement: MEASUREMENT,
  host_data: HOST_DATA,
  measured_at: "2026-12-01T10:00:00Z",
  pods: ["litellm-7ffd7d98c4-nwpzd"],
  ...overrides,
});
const identity = () => ({
  machine_identity: {
    schema: "kubetee.snp-instance-identities/1",
    policy: "required",
    active: [{ type: "amd-sev-snp-chip-id", chip_id: CHIP_ID }],
    revoked: [],
    capture: {
      captured_at: "2026-12-01T10:00:00Z",
      source: "authenticated-snp-attestation-report",
      report_sha256: "sha256:" + "cd".repeat(32),
    },
  },
  machine_custody: { custodian: "Example", inventory_ref: "rack-1" },
});

function refusedSync(run, check, pattern) {
  assert.throws(run, (error) => {
    assert.ok(error instanceof KubeTeeE2eeError, `${error}`);
    assert.equal(error.check, check, error.message);
    if (pattern) assert.match(error.message, pattern);
    return true;
  });
}
async function refused(promise, check, pattern) {
  await assert.rejects(promise, (error) => {
    assert.ok(error instanceof KubeTeeE2eeError, `${error}`);
    assert.equal(error.check, check, error.message);
    if (pattern) assert.match(error.message, pattern);
    return true;
  });
}
const authenticate = (document, options = {}) =>
  authenticateReference(document, { signingKey: signer.publicKey, now: NOW, ...options });

// --- signature -------------------------------------------------------------------------------------

test("the frozen production reference verifies under the pinned publisher key", async () => {
  assert.equal(REFERENCE_SIGNING_KEY, fixtureJson("signing_key.json").public_key.x);
  const fresh = await authenticateReference(fixtureJson("reference_v11.json"), { signingKey: REFERENCE_SIGNING_KEY, now: NOW });
  assert.deepEqual(fresh, { version: 8, notBefore: "2026-11-27T02:35:08Z" });
});

test("an unsigned or altered published list is refused", async () => {
  const genuine = fixtureJson("reference_v11.json");
  const pinned = { signingKey: REFERENCE_SIGNING_KEY, now: NOW };

  const unsigned = structuredClone(genuine);
  delete unsigned.signature;
  await refused(authenticateReference(unsigned, pinned), "reference-signature", /no signature/);

  // One changed value anywhere: here the launch measurement an attacker would want to replace.
  const altered = structuredClone(genuine);
  altered.snp.launch_measurement.sha384 = "00" + altered.snp.launch_measurement.sha384.slice(2);
  await refused(authenticateReference(altered, pinned), "reference-signature", /does not verify/);

  // A member added to the list.
  const extended = structuredClone(genuine);
  extended.release_measurements = [entry()];
  await refused(authenticateReference(extended, pinned), "reference-signature");

  // A list signed by somebody else's key, with a valid signature of its own.
  await refused(authenticateReference(await signer.sign(base()), pinned), "reference-signature", /does not verify/);

  // Another algorithm name, a signature of the wrong size, a signature that is not base64url.
  for (const change of [
    (s) => (s.alg = "none"),
    (s) => (s.sig = s.sig.slice(4)),
    (s) => (s.sig = s.sig + "=="),
    (s) => delete s.sig,
  ]) {
    const document = structuredClone(genuine);
    change(document.signature);
    await refused(authenticateReference(document, pinned), "reference-signature");
  }
  await refused(authenticateReference("not a document", pinned), "reference-signature");
  await refused(authenticateReference(null, pinned), "reference-signature");
});

test("a published list that is not active, not yet valid or older than one seen is refused", async () => {
  const signed = async (change) => {
    const document = base();
    change(document);
    return signer.sign(document);
  };
  assert.deepEqual(await authenticate(await signed(() => {})), { version: 8, notBefore: "2026-11-27T02:35:08Z" });
  await refused(authenticate(await signed((d) => (d.status = "revoked"))), "reference-anti-rollback", /not active/);
  await refused(authenticate(await signed((d) => (d.schema = "kubetee.tee-measurements/1"))), "reference-anti-rollback", /schema/);
  await refused(authenticate(await signed((d) => (d.not_before = "2027-01-01T00:00:00Z"))), "reference-anti-rollback", /after/);
  await refused(authenticate(await signed((d) => (d.not_before = "yesterday"))), "reference-anti-rollback");
  await refused(authenticate(await signed((d) => (d.version = "8"))), "reference-anti-rollback", /version/);
  await refused(authenticate(await signed((d) => delete d.version)), "reference-anti-rollback", /version/);
  // An older list, validly signed, served again after this client accepted version 9.
  await refused(authenticate(await signed(() => {}), { minVersion: 9 }), "reference-anti-rollback", /below/);
  assert.equal((await authenticate(await signed(() => {}), { minVersion: 8 })).version, 8);
});

// --- what the list admits ----------------------------------------------------------------------------

test("a report whose measurement and HOST_DATA are a published release is admitted", () => {
  const document = base();
  assert.deepEqual(admitReport(report(), document), { imageRef: null, machineIdentity: "unpinned", referenceVersion: 8 });
  document.release_measurements = [entry({ measurement: "11".repeat(48) }), entry()];
  Object.assign(document.attestation, identity());
  assert.deepEqual(admitReport(report(), document), { imageRef: IMAGE, machineIdentity: "pinned", referenceVersion: 8 });
});

test("an unknown launch measurement or HOST_DATA is refused", () => {
  // The single current tuple of a list without a release allowlist.
  let document = base();
  document.snp.launch_measurement.sha384 = "11".repeat(48);
  refusedSync(() => admitReport(report(), document), "reference-measurement", /launch_measurement/);
  document = base();
  document.snp.host_data.sha384_uncompressed_initdata_toml_prefix32 = "22".repeat(32);
  refusedSync(() => admitReport(report(), document), "reference-measurement", /host_data/);
  document = base();
  document.snp.report_version = 4;
  refusedSync(() => admitReport(report(), document), "reference-measurement", /report_version/);

  // The release allowlist: the pair must be one entry, whatever the current tuple says.
  document = base();
  document.release_measurements = [entry({ measurement: "11".repeat(48) })];
  refusedSync(() => admitReport(report(), document), "reference-measurement", /no signed release entry/);
  document.release_measurements = [entry({ host_data: "22".repeat(32) })];
  refusedSync(() => admitReport(report(), document), "reference-measurement", /no signed release entry/);
  document.release_measurements = [entry(), entry({ image_ref: IMAGE.replace("kubetee.11", "kubetee.12") })];
  refusedSync(() => admitReport(report(), document), "reference-measurement", /ambiguous/);
});

test("a malformed release allowlist rejects the whole list", () => {
  const derivation = {
    kind: "production-initdata-from-staging-measurement",
    staging_host_data: "33".repeat(32),
    staging_measured_at: "2026-12-01T10:00:00Z",
    fleet_repository: "pamanseau/fleet-kubetee",
    fleet_commit: "ab".repeat(20),
    initdata_path: "infrastructure/kubetee/infrastructure/litellm/production/initdata-litellm.toml",
    website_run_id: 12,
    derived_at: "2026-12-01T10:05:00Z",
  };
  const admit = (entries) => {
    const document = base();
    document.release_measurements = entries;
    return admitReport(report(), document);
  };
  assert.equal(admit([entry({ derivation })]).imageRef, IMAGE);
  const other = { measurement: "11".repeat(48) };
  for (const [bad, pattern] of [
    [[], /non-empty/],
    ["x", /non-empty/],
    [[entry(), entry()], /repeats/],
    [[entry(), entry({ ...other, extra: 1 })], /only/],
    [[entry(), (({ pods, ...rest }) => rest)(entry(other))], /only/],
    [[entry(), entry({ ...other, image_ref: "ghcr.io/other/image:1@sha256:" + "ab".repeat(32) })], /image_ref/],
    [[entry(), entry({ ...other, image_ref: IMAGE.replace("@sha256:", "@sha512:") })], /image_ref/],
    [[entry(), entry({ measurement: "AB".repeat(48) })], /measurement/],
    [[entry(), entry({ ...other, host_data: "22".repeat(31) })], /host_data/],
    [[entry(), entry({ ...other, measured_at: "2026-12-01" })], /measured_at/],
    [[entry(), entry({ ...other, pods: [] })], /pods/],
    [[entry(), entry({ ...other, pods: ["pod-a", "pod-a"] })], /distinct/],
    [[entry(), entry({ ...other, pods: ["Bad_Name"] })], /pods/],
    [[entry({ derivation: { ...derivation, kind: "other" } })], /derivation kind/],
    [[entry({ derivation: { ...derivation, staging_host_data: HOST_DATA } })], /repeat the staging/],
    [[entry({ derivation: { ...derivation, staging_measured_at: "2026-12-02T10:00:00Z" } })], /measured_at/],
    [[entry({ derivation: { ...derivation, fleet_repository: "someone/else" } })], /Fleet repository/],
    [[entry({ derivation: { ...derivation, fleet_commit: "abc" } })], /fleet_commit/],
    [[entry({ derivation: { ...derivation, initdata_path: "other.toml" } })], /InitData path/],
    [[entry({ derivation: { ...derivation, website_run_id: 0 } })], /website_run_id/],
    [[entry({ derivation: { ...derivation, extra: true } })], /exactly/],
  ]) {
    refusedSync(() => admit(bad), "reference-measurement", pattern);
  }
});

test("a guest that allows debugging or migration, or is not at VMPL 0, is refused", () => {
  const withPolicy = (policy) => Object.assign(report(), { policy });
  // Bit 19: the host may read and change the guest's memory.
  refusedSync(() => admitReport(withPolicy(0x30000 | (1 << 19)), base()), "snp-guest-policy", /debugging/);
  refusedSync(() => admitReport(withPolicy(0x30000 | (1 << 18)), base()), "snp-guest-policy", /migration agent/);
  refusedSync(() => admitReport(Object.assign(report(), { vmpl: 1 }), base()), "snp-vmpl", /not 0/);
  // Another policy than the published one, with debug still off (here: single-socket only).
  refusedSync(() => admitReport(withPolicy(0x30000 | (1 << 20)), base()), "snp-guest-policy", /!= signed guest_policy/);
});

test("a published guest policy that is not one exact, debug-free policy is refused", () => {
  const admit = (change) => {
    const document = base();
    change(document.snp);
    return admitReport(report(), document);
  };
  refusedSync(() => admit((snp) => delete snp.policy), "snp-guest-policy", /no snp.policy/);
  refusedSync(() => admit((snp) => (snp.policy.extra = 1)), "snp-guest-policy", /exactly/);
  refusedSync(() => admit((snp) => (snp.policy.guest_policy = "0x30000")), "snp-guest-policy", /16 lowercase hex/);
  refusedSync(() => admit((snp) => (snp.policy.debug_allowed = true)), "snp-guest-policy", /allows debugging/);
  refusedSync(() => admit((snp) => (snp.policy.smt_allowed = false)), "snp-guest-policy", /disagree/);
  refusedSync(() => admit((snp) => (snp.policy.guest_abi_minor = 1)), "snp-guest-policy", /disagree/);
  refusedSync(() => admit((snp) => (snp.policy.smt_allowed = "yes")), "snp-guest-policy", /boolean/);
  refusedSync(() => admit((snp) => (snp.vmpl = 1)), "snp-vmpl");
  refusedSync(() => admit((snp) => delete snp.vmpl), "snp-vmpl");
});

test("firmware below the published minimum is refused", () => {
  const admit = (change, tcbChange = () => {}) => {
    const document = base();
    change(document.snp.tcb);
    const subject = report();
    tcbChange(subject);
    return admitReport(subject, document);
  };
  refusedSync(() => admit((tcb) => (tcb.snp = 29)), "snp-tcb-minimum", /reported_tcb snp 28 is below the minimum 29/);
  refusedSync(() => admit((tcb) => (tcb.microcode = 89)), "snp-tcb-minimum", /microcode/);
  // A guest launched under older firmware and then updated: launch_tcb is held to the minimum too.
  refusedSync(() => admit(() => {}, (r) => (r.launchTcb.bootloader = 11)), "snp-tcb-minimum", /launch_tcb bootloader/);
  refusedSync(() => admit(() => {}, (r) => (r.committedTcb.snp = 27)), "snp-tcb-minimum", /committed_tcb/);
  refusedSync(() => admit(() => {}, (r) => (r.currentTcb.snp = 27)), "snp-tcb-minimum", /current_tcb/);
  refusedSync(() => admit((tcb) => delete tcb.source), "snp-tcb-minimum", /exactly/);
  refusedSync(() => admit((tcb) => (tcb.snp = 300)), "snp-tcb-minimum", /0\.\.=255/);
  const document = base();
  delete document.snp.tcb;
  refusedSync(() => admitReport(report(), document), "snp-tcb-minimum", /no snp.tcb/);
});

test("a chip that is not a published machine is refused", () => {
  const admit = (change) => {
    const document = base();
    Object.assign(document.attestation, identity());
    change(document.attestation);
    return admitReport(report(), document);
  };
  const otherChip = "ee".repeat(64);
  refusedSync(() => admit((a) => (a.machine_identity.active[0].chip_id = otherChip)), "snp-machine-identity", /no match/);
  refusedSync(
    () =>
      admit((a) =>
        a.machine_identity.revoked.push({ type: "amd-sev-snp-chip-id", chip_id: CHIP_ID, revoked_at: "2026-12-02T00:00:00Z", reason: "returned" }),
      ),
    "snp-machine-identity",
    /revoked/,
  );
  refusedSync(() => admit((a) => delete a.machine_custody), "snp-machine-identity", /both/);
  refusedSync(() => admit((a) => delete a.machine_identity), "snp-machine-identity", /both/);
  refusedSync(() => admit((a) => (a.machine_identity = null)), "snp-machine-identity");
  refusedSync(() => admit((a) => (a.machine_identity.policy = "optional")), "snp-machine-identity", /required/);
  refusedSync(() => admit((a) => (a.machine_identity.schema = "other/1")), "snp-machine-identity", /schema/);
  refusedSync(() => admit((a) => (a.machine_identity.active = [])), "snp-machine-identity", /no active/);
  refusedSync(() => admit((a) => (a.machine_identity.extra = 1)), "snp-machine-identity", /malformed/);
  refusedSync(() => admit((a) => (a.machine_identity.active[0].chip_id = CHIP_ID.toUpperCase())), "snp-machine-identity", /lowercase/);
  refusedSync(() => admit((a) => (a.machine_identity.active[0].type = "other")), "snp-machine-identity", /type/);
  refusedSync(() => admit((a) => (a.machine_identity.capture.source = "a note")), "snp-machine-identity", /authenticated report/);
  refusedSync(() => admit((a) => (a.machine_identity.capture.report_sha256 = "abc")), "snp-machine-identity", /report_sha256/);
  refusedSync(() => admit((a) => (a.machine_custody.custodian = " ")), "snp-machine-identity", /custodian/);
});
