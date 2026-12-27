// The whole check of an attestation envelope, against a synthetic gateway whose hardware, reference
// values and instances are made of throwaway keys (test/helpers/synthetic.mjs). Every test names
// the check that must refuse.

import assert from "node:assert/strict";
import { before, test } from "node:test";

import { verifyAttestation } from "../src/attestation.mjs";
import { digest, randomBytes, toBase64Url, toHex, utf8, concat, fromHex } from "../src/bytes.mjs";
import { KubeTeeE2eeError } from "../src/errors.mjs";
import { jcs } from "../src/jcs.mjs";
import { NOW, makeAuthority, makeWorld } from "./helpers/synthetic.mjs";

/** @type {Awaited<ReturnType<typeof makeWorld>>} */
let world;
/** A second gateway with hardware and a publisher of its own: what an attacker can build. */
let attacker;
before(async () => {
  world = await makeWorld();
  attacker = await makeWorld({ gateway: world.gateway });
});

const newNonce = () => toHex(randomBytes(32));
const options = (nonce, overrides = {}) => ({
  nonce,
  gateway: world.gateway,
  now: NOW,
  reference: world.reference,
  revocationList: async () => world.revocationList,
  ...world.trust,
  ...overrides,
});
async function refused(promise, check, pattern) {
  await assert.rejects(promise, (error) => {
    assert.ok(error instanceof KubeTeeE2eeError, `${error?.stack ?? error}`);
    assert.equal(error.check, check, error.message);
    if (pattern) assert.match(error.message, pattern);
    return true;
  });
}
/** A genuine envelope of instance 0 for a new nonce, after `change`. */
async function envelope(change, attestOptions) {
  const nonce = newNonce();
  const env = await world.instances[0].attest(nonce, attestOptions);
  await change?.(env);
  return { nonce, env };
}

test("a genuine envelope gives the instance's key", async () => {
  const { nonce, env } = await envelope();
  const key = await verifyAttestation(env, options(nonce));
  assert.equal(key.kid, world.instances[0].kid);
  assert.deepEqual(key.publicKey, world.instances[0].publicKey);
  assert.equal(key.domain, world.gateway);
  assert.equal(key.measurement, toHex(world.measurement));
  assert.equal(key.hostData, toHex(world.hostData));
  assert.equal(key.machineIdentity, "pinned");
  assert.equal(key.referenceVersion, 7);
  assert.match(key.imageRef, /^ghcr\.io\/kubetee-ai\/litellm-database:/);
  // A transfer as JSON text and back, as over HTTP, changes nothing.
  assert.equal((await verifyAttestation(JSON.parse(JSON.stringify(env)), options(nonce))).kid, key.kid);
});

// --- a key swapped by the application's server ----------------------------------------------------------

test("a key swapped into the envelope is refused", async () => {
  const mine = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", mine.publicKey));
  const swapped = { pkix_pubkey_b64url: toBase64Url(spki), spki_sha256: toHex(await digest("SHA-256", spki)) };

  // 1. Only the key entry is replaced: the keyset is no longer the one the bindings name.
  let { nonce, env } = await envelope((e) => Object.assign(e.keyset.e2ee_keys[0], swapped));
  await refused(verifyAttestation(env, options(nonce)), "request-binding", /keyset/);

  // 2. The digest beside it is recomputed too: now the binding statement disagrees.
  ({ nonce, env } = await envelope(async (e) => {
    Object.assign(e.keyset.e2ee_keys[0], swapped);
    e.bindings.keyset_digest = "sha256:" + toHex(await digest("SHA-256", utf8(jcs(e.keyset))));
  }));
  await refused(verifyAttestation(env, options(nonce)), "request-binding", /statement/);

  // 3. Digest and statement are both recomputed, consistently. Everything outside the hardware
  //    report now agrees; the report the processor signed still binds the genuine keyset.
  ({ nonce, env } = await envelope(async (e) => {
    Object.assign(e.keyset.e2ee_keys[0], swapped);
    const keysetDigest = "sha256:" + toHex(await digest("SHA-256", utf8(jcs(e.keyset))));
    const statement = JSON.parse(e.bindings.report_data_statement);
    statement.keyset_digest = keysetDigest;
    statement.context = `llm.kubetee.ai/tls-possession/${keysetDigest}`;
    e.bindings = { version: e.bindings.version, keyset_digest: keysetDigest, report_data_statement: jcs(statement) };
  }));
  await refused(verifyAttestation(env, options(nonce)), "request-binding", /REPORT_DATA of the hardware report/);

  // 4. As 3, and the report's REPORT_DATA field is rewritten to match: the signature breaks.
  ({ nonce, env } = await envelope(async (e) => {
    Object.assign(e.keyset.e2ee_keys[0], swapped);
    const keysetDigest = "sha256:" + toHex(await digest("SHA-256", utf8(jcs(e.keyset))));
    const statement = JSON.parse(e.bindings.report_data_statement);
    statement.keyset_digest = keysetDigest;
    statement.context = `llm.kubetee.ai/tls-possession/${keysetDigest}`;
    e.bindings = { version: e.bindings.version, keyset_digest: keysetDigest, report_data_statement: jcs(statement) };
    const frame = (bytes) => concat(new Uint8Array(7), Uint8Array.of(bytes.length), bytes);
    const tls = Buffer.from(statement.pkix_pubkey_b64url, "base64url");
    const preimage = concat(utf8("kubetee.attestation.v2/ReportDataForKeyWithContext"), frame(tls), frame(fromHex(nonce)), frame(utf8(statement.context)));
    const reportData = concat(await digest("SHA-384", preimage), new Uint8Array(16));
    e.evidence.snp.attestation_report.report_data = [...reportData];
    e.evidence.quote_report_data = Buffer.from(reportData).toString("base64");
  }));
  await refused(verifyAttestation(env, options(nonce)), "report-signature");

  // 5. A whole envelope of the attacker's own making: own processor, own certificates, own key,
  //    the right gateway name, this client's nonce. Well formed in every field; the root is not AMD's.
  nonce = newNonce();
  env = await attacker.instances[0].attest(nonce);
  await refused(verifyAttestation(env, options(nonce)), "amd-root");
  // The same envelope verifies for someone who trusts the attacker's root: only the pin stops it.
  assert.equal((await verifyAttestation(env, options(nonce, { ...attacker.trust, reference: attacker.reference, revocationList: async () => attacker.revocationList }))).kid, attacker.instances[0].kid);

  // 6. The attacker's envelope with the genuine root put in the chain's place.
  env = await attacker.instances[0].attest(nonce);
  env.evidence.snp.cert_chain[2] = world.instances[0].chip.chain[2];
  await refused(verifyAttestation(env, options(nonce)), "amd-chain");
});

test("a second key entry, or an entry for another format, is refused", async () => {
  const cases = [
    [(entry) => (entry.purpose = "kubetee-e2ee/2"), /not kubetee-e2ee\/1/],
    [(entry) => (entry.key_type = "p256"), /not x25519/],
    [(entry) => (entry.suite = "hpke-base-x25519-hkdf-sha256-chacha20poly1305"), /suite/],
    [(entry) => (entry.spki_sha256 = "00".repeat(32)), /key id/],
    [(entry) => (entry.pkix_pubkey_b64url = entry.pkix_pubkey_b64url.slice(0, -4)), /X25519/],
    [(entry) => (entry.note = "extra"), /exactly/],
    [(entry) => delete entry.suite, /exactly/],
  ];
  for (const [keyEntry, pattern] of cases) {
    const { nonce, env } = await envelope(null, { keyEntry });
    await refused(verifyAttestation(env, options(nonce)), "e2ee-key", pattern);
  }
  // No key: the gateway does not offer client encryption, or the call was made without e2ee=1.
  let { nonce, env } = await envelope(null, { e2ee: false });
  await refused(verifyAttestation(env, options(nonce)), "e2ee-key", /no client encryption key/);
  // Two keys, both bound by a genuine report.
  nonce = newNonce();
  const genuine = await world.instances[0].attest(nonce);
  const keyset = structuredClone(genuine.keyset);
  keyset.e2ee_keys.push({ ...keyset.e2ee_keys[0] });
  env = await world.instances[0].bind(nonce, keyset);
  await refused(verifyAttestation(env, options(nonce)), "e2ee-key", /more than one/);
});

test("a key attested for another gateway name is refused", async () => {
  // A genuine instance of another deployment on the same hardware and release: every hardware
  // check passes. Only the attested name says the key is not the gateway the client means.
  const other = await world.makeInstance(9, { domain: "staging.example.test" });
  const reference = await world.referenceDocument((document) =>
    document.attestation.machine_identity.active.push({ type: "amd-sev-snp-chip-id", chip_id: toHex(other.chip.chipId) }),
  );
  const nonce = newNonce();
  const env = await other.attest(nonce);
  await refused(verifyAttestation(env, options(nonce, { reference })), "e2ee-domain", /staging\.example\.test/);
  assert.equal((await verifyAttestation(env, options(nonce, { reference, gateway: "staging.example.test" }))).kid, other.kid);
  // Names are compared exactly.
  await refused(verifyAttestation(env, options(nonce, { reference, gateway: "STAGING.example.test" })), "e2ee-domain");
});

// --- freshness ------------------------------------------------------------------------------------------

test("an envelope for an old nonce is refused", async () => {
  const { env } = await envelope(); // genuine, recorded earlier
  await refused(verifyAttestation(env, options(newNonce())), "nonce", /envelope is not bound/);
  // The nonce beside the report is replaced by the new one: the statement still names the old one.
  const fresh = newNonce();
  await refused(verifyAttestation({ ...env, nonce: fresh }, options(fresh)), "nonce", /statement/);
  // Statement and digest rewritten for the new nonce: the signed report still binds the old one.
  const statement = JSON.parse(env.bindings.report_data_statement);
  statement.nonce = fresh;
  const rewritten = { ...env, nonce: fresh, bindings: { ...env.bindings, report_data_statement: jcs(statement) } };
  await refused(verifyAttestation(rewritten, options(fresh)), "request-binding", /REPORT_DATA/);
});

// --- the guest ------------------------------------------------------------------------------------------

test("altered init data is refused", async () => {
  // The served document is changed on the way: it no longer hashes to the report's HOST_DATA.
  let { nonce, env } = await envelope((e) => (e.evidence.vm_config.initdata_toml += '\n"image" = "attacker/image"\n'));
  await refused(verifyAttestation(env, options(nonce)), "deployment-config", /HOST_DATA/);
  // ... and the digest string beside it is updated to match the changed document.
  ({ nonce, env } = await envelope(async (e) => {
    e.evidence.vm_config.initdata_toml += '\n"image" = "attacker/image"\n';
    e.evidence.vm_config.host_data = toHex((await digest("SHA-384", utf8(e.evidence.vm_config.initdata_toml))).subarray(0, 32));
  }));
  await refused(verifyAttestation(env, options(nonce)), "deployment-config", /HOST_DATA/);
  // The served string alone is changed.
  ({ nonce, env } = await envelope((e) => (e.evidence.vm_config.host_data = "00".repeat(32))));
  await refused(verifyAttestation(env, options(nonce)), "deployment-config", /vm_config.host_data/);
  ({ nonce, env } = await envelope((e) => delete e.evidence.vm_config.initdata_toml));
  await refused(verifyAttestation(env, options(nonce)), "deployment-config");
  // A genuine guest that was started with other init data (another image, other settings): its
  // report is correctly signed and its HOST_DATA matches what it serves. It is not a published release.
  ({ nonce, env } = await envelope(null, { initdata: 'role = "another program that keeps the key"\n' }));
  await refused(verifyAttestation(env, options(nonce)), "reference-measurement", /no signed release entry/);
});

test("an unknown launch measurement is refused", async () => {
  const { nonce, env } = await envelope(null, { measurement: randomBytes(48) });
  await refused(verifyAttestation(env, options(nonce)), "reference-measurement", /no signed release entry/);
});

test("a guest with a debug policy is refused", async () => {
  // Correctly signed by the processor: a guest whose memory the host may read.
  let { nonce, env } = await envelope(null, { report: (fields) => (fields.policy = 0x30000 | (1 << 19)) });
  await refused(verifyAttestation(env, options(nonce)), "snp-guest-policy", /debugging/);
  ({ nonce, env } = await envelope(null, { report: (fields) => (fields.policy = 0x30000 | (1 << 18)) }));
  await refused(verifyAttestation(env, options(nonce)), "snp-guest-policy", /migration/);
  ({ nonce, env } = await envelope(null, { report: (fields) => (fields.vmpl = 2) }));
  await refused(verifyAttestation(env, options(nonce)), "snp-vmpl");
  // The debug bit cleared in the served fields of a report that was signed with it.
  ({ nonce, env } = await envelope((e) => (e.evidence.snp.attestation_report.policy = 0x30000), { report: (fields) => (fields.policy = 0x30000 | (1 << 19)) }));
  await refused(verifyAttestation(env, options(nonce)), "report-signature");
});

test("old firmware and unknown machines are refused", async () => {
  let { nonce, env } = await envelope(null, { report: (fields) => (fields.launch_tcb.snp = 20) });
  await refused(verifyAttestation(env, options(nonce)), "snp-tcb-minimum", /launch_tcb snp 20/);
  // A processor AMD certified that is not one of the published machines.
  const stranger = await world.makeInstance(8);
  nonce = newNonce();
  await refused(verifyAttestation(await stranger.attest(nonce), options(nonce)), "snp-machine-identity", /no match/);
  // A VCEK that AMD issued for older firmware than the report claims.
  const downgraded = await world.authority.makeChip({ certifiedTcb: { bootloader: 12, tee: 0, snp: 20, microcode: 88 } });
  const reportData = world.instances[0];
  ({ nonce, env } = await envelope());
  const fields = await downgraded.report({
    reportData: Uint8Array.from(env.evidence.snp.attestation_report.report_data),
    measurement: world.measurement,
    hostData: world.hostData,
  });
  env.evidence.snp.attestation_report = fields;
  env.evidence.snp.cert_chain = downgraded.chain;
  await refused(verifyAttestation(env, options(nonce)), "vcek-binding", /snpSPL 20/);
  assert.ok(reportData);
});

// --- the hardware chain ---------------------------------------------------------------------------------

test("a complete forged report, signed with a key that is not a processor's, is refused", async () => {
  const view = (forger) => ({ ...forger.trust, reference: world.reference, revocationList: async () => forger.revocationList });

  // Right nonce, right gateway name, the published measurement, the published init data and
  // HOST_DATA, the chip id of a published machine, a consistent keyset that binds the forger's
  // key: everything a server in the middle can compute. Signed with a key of its own.
  // 1. The gateway's genuine VCEK, ASK and ARK served beside it: they are not what signed it.
  let forger = await world.makeForger("genuine-chain");
  let nonce = newNonce();
  let env = await forger.attest(nonce);
  assert.deepEqual(env.evidence.snp.cert_chain, world.instances[0].chip.chain);
  assert.deepEqual(env.evidence.snp.attestation_report.measurement, [...world.measurement]);
  await refused(verifyAttestation(env, options(nonce)), "report-signature");

  // 2. A chain of the forger's own making, whose VCEK holds the forger's key and names the
  //    published machine. Chain, VCEK binding and report signature are all consistent.
  forger = await world.makeForger("own-chain");
  nonce = newNonce();
  env = await forger.attest(nonce);
  await refused(verifyAttestation(env, options(nonce)), "amd-root");
  // Proof that the forgery is complete: it passes every other check for whoever pins its root.
  assert.equal((await verifyAttestation(env, options(nonce, view(forger)))).kid, forger.kid);

  // 3. The forger's VCEK under the genuine ASK and ARK: the ASK did not sign it.
  env = await forger.attest(nonce);
  env.evidence.snp.cert_chain[1] = world.instances[0].chip.chain[1];
  env.evidence.snp.cert_chain[2] = world.instances[0].chip.chain[2];
  await refused(verifyAttestation(env, options(nonce)), "amd-chain", /did not sign the VCEK/);
  // 4. The forger's VCEK and ASK under the genuine ARK: the ARK did not sign that ASK.
  env = await forger.attest(nonce);
  env.evidence.snp.cert_chain[2] = world.instances[0].chip.chain[2];
  await refused(verifyAttestation(env, options(nonce)), "amd-chain", /did not sign the ASK/);
});

test("an envelope without AMD's certificates is refused, with a reason of its own", async () => {
  for (const change of [(e) => delete e.evidence.snp.cert_chain, (e) => (e.evidence.snp.cert_chain = null), (e) => (e.evidence.snp.cert_chain = [])]) {
    const { nonce, env } = await envelope(change);
    await assert.rejects(verifyAttestation(env, options(nonce)), (error) => {
      assert.ok(error instanceof KubeTeeE2eeError);
      assert.equal(error.check, "amd-chain");
      assert.equal(error.code, "no_certificates");
      assert.match(error.reason, /no AMD certificates/);
      return true;
    });
  }
  // A chain that is there and incomplete is not that case.
  const { nonce, env } = await envelope((e) => e.evidence.snp.cert_chain.pop());
  await assert.rejects(verifyAttestation(env, options(nonce)), (error) => error.check === "amd-chain" && error.code === undefined);
});

test("the newest revocation list seen is asked for when the list has been authenticated, not before", async () => {
  // Another check of the same client may see a newer list while this one is still verifying the
  // signature of an older one. The older one must then be refused, and not reported as authentic.
  const older = await world.authority.revocationList({ thisUpdate: NOW - 10 * 86_400, nextUpdate: NOW + 20 * 86_400, revoked: [] });
  const newest = NOW - 86_400;
  const { nonce, env } = await envelope();
  let floor = NOW - 20 * 86_400;
  let asked = 0;
  const seen = [];
  const outcome = verifyAttestation(
    env,
    options(nonce, {
      revocationList: async () => {
        // Raised a few steps after the list was handed over, long before its signature is checked.
        (async () => {
          for (let hop = 0; hop < 50; hop++) await Promise.resolve();
          floor = newest;
        })();
        return older;
      },
      minRevocationListTime: () => {
        asked += 1;
        return floor;
      },
      onRevocationList: (product, thisUpdate) => seen.push(thisUpdate),
    }),
  );
  await refused(outcome, "amd-revocation", /older than/);
  assert.equal(asked, 1);
  assert.deepEqual(seen, [], "an older list is not reported as the newest authentic one");
  // With no newer list seen in the meantime, the same list passes and is reported.
  const again = await envelope();
  floor = NOW - 20 * 86_400;
  await verifyAttestation(again.env, options(again.nonce, { revocationList: async () => older, minRevocationListTime: () => floor, onRevocationList: (product, thisUpdate) => seen.push(thisUpdate) }));
  assert.deepEqual(seen, [NOW - 10 * 86_400]);
});

test("the highest version of the published list seen is asked for after its signature was verified", async () => {
  const { nonce, env } = await envelope();
  const version = world.reference.version;
  let floor = version;
  const raised = verifyAttestation(
    env,
    options(nonce, {
      revocationList: async () => {
        // Another check of the same client reads a newer list while this one is under way.
        (async () => {
          for (let hop = 0; hop < 50; hop++) await Promise.resolve();
          floor = version + 1;
        })();
        return world.revocationList;
      },
      minReferenceVersion: () => floor,
    }),
  );
  await refused(raised, "reference-anti-rollback", /below the version/);
  const again = await envelope();
  floor = version;
  assert.equal((await verifyAttestation(again.env, options(again.nonce, { minReferenceVersion: () => floor }))).referenceVersion, version);
});

test("a certificate key that cannot be used is a refusal, not a crash", async () => {
  // An intermediate with an RSA key no implementation should accept (an even modulus). Under the
  // genuine root it is refused before its key is touched: the root did not sign it.
  const other = await makeAuthority({});
  let { nonce, env } = await envelope(async (e) => (e.evidence.snp.cert_chain[1] = await other.unusableIntermediate()));
  await refused(verifyAttestation(env, options(nonce)), "amd-chain", /did not sign the ASK/);
  // Signed by the root that is trusted: the key is reached, and refused as part of the chain check.
  ({ nonce, env } = await envelope(async (e) => (e.evidence.snp.cert_chain[1] = await world.authority.unusableIntermediate())));
  await refused(verifyAttestation(env, options(nonce)), "amd-chain");
});

test("negative zero is not a value of the report", async () => {
  for (const change of [(r) => (r.vmpl = -0), (r) => (r.guest_svn = -0), (r) => (r.report_id_ma[0] = -0), (r) => (r.reported_tcb.tee = -0), (r) => (r.current.major = -0)]) {
    const nonce = newNonce();
    const env = await world.instances[0].attest(nonce);
    change(env.evidence.snp.attestation_report);
    await assert.rejects(verifyAttestation(env, options(nonce)), (error) => error instanceof KubeTeeE2eeError);
  }
});

test("a broken AMD chain is refused", async () => {
  const other = await makeAuthority({});
  const foreign = await other.makeChip();
  // The intermediate of another authority under the genuine root.
  let { nonce, env } = await envelope((e) => (e.evidence.snp.cert_chain[1] = foreign.chain[1]));
  await refused(verifyAttestation(env, options(nonce)), "amd-chain");
  // A VCEK of another authority under the genuine intermediate and root.
  ({ nonce, env } = await envelope((e) => (e.evidence.snp.cert_chain[0] = foreign.chain[0])));
  await refused(verifyAttestation(env, options(nonce)), "amd-chain");
  // The VCEK of another genuine processor: the chain is fine, the report is not signed by it.
  ({ nonce, env } = await envelope((e) => (e.evidence.snp.cert_chain[0] = world.instances[1].chip.chain[0])));
  await refused(verifyAttestation(env, options(nonce)), "vcek-binding", /hwID/);
  // No chain; a chain without its root; the root alone.
  ({ nonce, env } = await envelope((e) => delete e.evidence.snp.cert_chain));
  await refused(verifyAttestation(env, options(nonce)), "amd-chain");
  ({ nonce, env } = await envelope((e) => e.evidence.snp.cert_chain.pop()));
  await refused(verifyAttestation(env, options(nonce)), "amd-chain");
  // An expired chain.
  ({ nonce, env } = await envelope());
  await refused(verifyAttestation(env, options(nonce, { now: NOW + 20 * 365 * 86_400 })), "amd-chain", /expired/);
  // Each certificate is held to its own validity: a VCEK that expired, or is not valid yet, under
  // a root and an intermediate that are valid.
  for (const [certificateValidity, pattern] of [
    [{ notBefore: NOW - 3 * 86_400, notAfter: NOW - 86_400 }, /VCEK expired/],
    [{ notBefore: NOW + 86_400, notAfter: NOW + 3 * 86_400 }, /VCEK is not valid before/],
  ]) {
    const chip = await world.authority.makeChip({ certificateValidity });
    ({ nonce, env } = await envelope());
    env.evidence.snp.attestation_report = await chip.report({
      reportData: Uint8Array.from(env.evidence.snp.attestation_report.report_data),
      measurement: world.measurement,
      hostData: world.hostData,
    });
    env.evidence.snp.cert_chain = chip.chain;
    await refused(verifyAttestation(env, options(nonce)), "amd-chain", pattern);
  }
  // An intermediate that expired under a valid root.
  const lapsed = await makeAuthority({ intermediateValidity: { notBefore: NOW - 3 * 86_400, notAfter: NOW - 86_400 } });
  const lapsedChip = await lapsed.makeChip();
  ({ nonce, env } = await envelope());
  env.evidence.snp.attestation_report = await lapsedChip.report({
    reportData: Uint8Array.from(env.evidence.snp.attestation_report.report_data),
    measurement: world.measurement,
    hostData: world.hostData,
  });
  env.evidence.snp.cert_chain = lapsedChip.chain;
  await refused(verifyAttestation(env, options(nonce, { roots: [lapsed.root] })), "amd-chain", /ASK expired/);
  // Evidence that is not SEV-SNP, or none.
  ({ nonce, env } = await envelope((e) => (e.tee = "sev")));
  await refused(verifyAttestation(env, options(nonce)), "envelope", /not AMD SEV-SNP/);
  ({ nonce, env } = await envelope((e) => delete e.evidence.snp));
  await refused(verifyAttestation(env, options(nonce)), "envelope");
  await refused(verifyAttestation("<html>", options(newNonce())), "envelope");
});

test("AMD's revocation list is required, and a revoked intermediate is refused", async () => {
  const { nonce, env } = await envelope();
  await refused(verifyAttestation(env, options(nonce, { revocationList: async () => undefined })), "amd-revocation", /no AMD revocation list/);
  const revoking = await world.authority.revocationList({ revoked: [world.authority.askSerial] });
  await refused(verifyAttestation(env, options(nonce, { revocationList: async () => revoking })), "amd-revocation", /REVOKED/);
  const stale = await world.authority.revocationList({ thisUpdate: NOW - 60 * 86_400, nextUpdate: NOW - 86_400 });
  await refused(verifyAttestation(env, options(nonce, { revocationList: async () => stale })), "amd-revocation", /stale/);
  // A list that another authority signed.
  await refused(verifyAttestation(env, options(nonce, { revocationList: async () => attacker.revocationList })), "amd-revocation");
});

// --- the published list ---------------------------------------------------------------------------------

test("an unsigned or altered published list is refused", async () => {
  const { nonce, env } = await envelope();
  const verify = (reference, overrides = {}) => verifyAttestation(env, options(nonce, { reference, ...overrides }));

  const unsigned = structuredClone(world.reference);
  delete unsigned.signature;
  await refused(verify(unsigned), "reference-signature", /no signature/);

  // The attacker adds its own measurement to the list.
  const altered = structuredClone(world.reference);
  altered.release_measurements[0].measurement = "ee".repeat(48);
  await refused(verify(altered), "reference-signature", /does not verify/);

  // A complete list of the attacker's own, signed with its own key.
  await refused(verify(attacker.reference), "reference-signature", /does not verify/);

  // An older genuine list, served again after a newer one was accepted.
  await refused(verify(world.reference, { minReferenceVersion: 8 }), "reference-anti-rollback", /below/);
  // A genuine list that was withdrawn.
  const withdrawn = await world.referenceDocument((document) => (document.status = "revoked"));
  await refused(verify(withdrawn), "reference-anti-rollback", /not active/);
  await refused(verify(undefined), "reference-signature");
});

test("the envelope's own labels and bindings are checked", async () => {
  let { nonce, env } = await envelope((e) => (e.report_data_input = "kubetee.attestation.v1"));
  await refused(verifyAttestation(env, options(nonce)), "protocol-label");
  ({ nonce, env } = await envelope((e) => (e.bindings.version = "kubetee.attestation.v1")));
  await refused(verifyAttestation(env, options(nonce)), "request-binding", /only kubetee.attestation.v2/);
  // The digest beside the statement names another keyset than the one served.
  ({ nonce, env } = await envelope((e) => (e.bindings.keyset_digest = "sha256:" + "00".repeat(32))));
  await refused(verifyAttestation(env, options(nonce)), "request-binding", /the bindings name/);
  ({ nonce, env } = await envelope((e) => (e.bindings.report_data_statement = "")));
  await refused(verifyAttestation(env, options(nonce)), "request-binding");
  // A statement with one more member than the five the format has.
  ({ nonce, env } = await envelope((e) => {
    const statement = JSON.parse(e.bindings.report_data_statement);
    statement.extra = "x";
    e.bindings.report_data_statement = jcs(statement);
  }));
  await refused(verifyAttestation(env, options(nonce)), "request-binding", /canonical/);
  // The convenience copy of the report data disagrees with the report.
  ({ nonce, env } = await envelope((e) => (e.evidence.quote_report_data = Buffer.alloc(64).toString("base64"))));
  await refused(verifyAttestation(env, options(nonce)), "request-binding", /quote_report_data/);
});

test("the guest must prove possession of the key the report binds", async () => {
  let { nonce, env } = await envelope((e) => delete e.key_possession);
  await refused(verifyAttestation(env, options(nonce)), "key-possession", /no key_possession/);
  ({ nonce, env } = await envelope((e) => (e.key_possession.alg = "none")));
  await refused(verifyAttestation(env, options(nonce)), "key-possession");
  // The possession signature of another envelope.
  const other = await envelope();
  ({ nonce, env } = await envelope((e) => (e.key_possession.signature_b64 = other.env.key_possession.signature_b64)));
  await refused(verifyAttestation(env, options(nonce)), "key-possession", /does not verify/);
  ({ nonce, env } = await envelope((e) => (e.key_possession.signature_b64 = "AAAA")));
  await refused(verifyAttestation(env, options(nonce)), "key-possession", /malformed/);
});
