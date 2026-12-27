// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// The whole check of one attestation envelope (`kubetee.attestation.v2`, AMD SEV-SNP), ending in the
// one key a client may encrypt to. It follows "What a client must check before it encrypts to a
// key" of the gateway's CLIENT-E2EE.md, and check by check the Rust verifier of this repository
// (`src/lib.rs` `verify`). js/README.md has the comparison, and names what a browser cannot check.
//
// Nothing here is optional and nothing is skipped: every step either holds or throws a
// KubeTeeE2eeError that names the check. There is no result that says "partly verified".

import { AMD_ROOTS } from "./amd-roots.mjs";
import { checkRevocation, verifyHardwareReport } from "./amd.mjs";
import { bigEndian, concat, digest, equal, fromAnyBase64, fromBase64Url, fromHex, isLowerHex, toHex, utf8 } from "./bytes.mjs";
import { ecdsaSignature } from "./der.mjs";
import { KubeTeeE2eeError, fail } from "./errors.mjs";
import { jcs } from "./jcs.mjs";
import { REFERENCE_SIGNING_KEY, admitReport, authenticateReference } from "./reference.mjs";
import { SUITE, VERSION, keyId, x25519FromSpki } from "./wire.mjs";

const subtle = globalThis.crypto.subtle;

const PROTOCOL = "kubetee.attestation.v2";
const REPORT_DATA_TAG = "kubetee.attestation.v2/ReportDataForKeyWithContext";
/** The context of the binding statement is this prefix and the keyset digest, on every deployment. */
const CONTEXT_PREFIX = "llm.kubetee.ai/tls-possession/";
// SubjectPublicKeyInfo of a P-256 key: this header, then the 65-byte uncompressed point.
const P256_SPKI_PREFIX = fromHex("3059301306072a8648ce3d020106082a8648ce3d030107034200");

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const framed = (bytes) => concat(bigEndian(bytes.length, 8), bytes);

/**
 * @typedef {object} VerifiedKey
 * @property {string} kid                 the key id: hex SHA-256 of the key's SubjectPublicKeyInfo
 * @property {Uint8Array} publicKey       the 32-byte X25519 key of the attested instance
 * @property {string} domain              the gateway name the key is attested for
 * @property {string | null} pod          the instance that answered, as it names itself (not authenticated)
 * @property {string} product             the AMD processor generation of the pinned root
 * @property {string} measurement         launch measurement of the guest, hex
 * @property {string} hostData            HOST_DATA of the report (the init data digest), hex
 * @property {string} chipId              the processor's id, hex
 * @property {string | null} imageRef     the release the published list names for this measurement
 * @property {"pinned" | "unpinned"} machineIdentity  whether the published list names the machines
 * @property {number} referenceVersion    version of the published list that admitted the report
 * @property {number} revocationListTime  `thisUpdate` of AMD's revocation list that was checked, seconds since 1970
 *
 * @typedef {object} VerifyOptions
 * @property {string} nonce               the 64 hex characters this client made for this call
 * @property {string} gateway             the name of the gateway the client means to reach
 * @property {number | (() => number)} now  verification time, seconds since 1970, or a function that gives
 *   it. A function is asked at each use, after the list at hand has arrived: a caller that waits
 *   for an answer must not check it against the time from before the wait.
 * @property {unknown} reference          the published list, parsed (it is authenticated here)
 * @property {(product: string) => Promise<Uint8Array | undefined>} revocationList  AMD's list for the product, DER
 * @property {number | (() => number | undefined)} [minReferenceVersion]  the highest version of the published
 *   list accepted before, or a function that gives it (called once the list's signature is verified)
 * @property {(product: string) => number | undefined} [minRevocationListTime]  `thisUpdate` of the newest
 *   revocation list seen before for the product; an older list is refused. It is called after the
 *   list at hand was authenticated, so a caller that runs several checks at once gives its live value
 * @property {(product: string, thisUpdate: number) => void} [onRevocationList]  called when a revocation
 *   list was authenticated and found current, before its verdict and whatever the later checks say
 * @property {string} [signingKey]        trust root of the published list; the pinned key when absent
 * @property {ReadonlyArray<{product: string, der: Uint8Array}>} [roots]  AMD roots; the pinned ones when absent
 */

function parseStatement(text) {
  if (typeof text !== "string" || text === "") fail("request-binding", "the envelope has no binding statement");
  let statement;
  try {
    statement = JSON.parse(text);
  } catch {
    return fail("request-binding", "the binding statement is not JSON");
  }
  if (!isObject(statement)) fail("request-binding", "the binding statement is not a JSON object");
  for (const name of ["context", "keyset_digest", "nonce", "pkix_pubkey_b64url", "purpose"]) {
    if (typeof statement[name] !== "string") fail("request-binding", `the binding statement has no ${name}`);
  }
  return statement;
}

/**
 * Steps 1 to 3: the nonce, the keyset digest, the binding statement, and the report data they
 * give. Returns the report data the hardware report must carry.
 */
async function expectedReportData(envelope, nonce) {
  if (envelope.report_data_input !== PROTOCOL) {
    fail("protocol-label", `report_data_input is ${JSON.stringify(envelope.report_data_input)}, expected ${PROTOCOL}`);
  }
  const bindings = envelope.bindings;
  if (!isObject(bindings)) fail("request-binding", "the envelope has no bindings");
  if (bindings.version !== PROTOCOL) {
    fail("request-binding", `only ${PROTOCOL} bindings are accepted; got ${JSON.stringify(bindings.version)}`);
  }

  // 1. The nonce is the one this client made for this call. Compared as text: both are lower hex.
  if (!isLowerHex(nonce, 32)) throw new TypeError("the nonce is 64 lower-case hex characters");
  if (envelope.nonce !== nonce) fail("nonce", "the envelope is not bound to the nonce this client sent");
  const statement = parseStatement(bindings.report_data_statement);
  if (statement.nonce !== nonce) fail("nonce", "the binding statement is not bound to the nonce this client sent");

  // 2. The digest of the served keyset.
  if (!isObject(envelope.keyset)) fail("request-binding", "the envelope has no keyset");
  let canonical;
  try {
    canonical = jcs(envelope.keyset);
  } catch (error) {
    return fail("request-binding", `the keyset cannot be canonicalised: ${/** @type {Error} */ (error).message}`);
  }
  const keysetDigest = "sha256:" + toHex(await digest("SHA-256", utf8(canonical)));
  if (bindings.keyset_digest !== keysetDigest) {
    fail("request-binding", "keyset_digest: the served keyset is not the one the bindings name");
  }
  if (statement.keyset_digest !== keysetDigest) {
    fail("request-binding", "keyset_digest: the served keyset is not the one the binding statement names");
  }
  const context = CONTEXT_PREFIX + keysetDigest;
  if (statement.context !== context) {
    fail("request-binding", `the statement's context must be ${JSON.stringify(context)}, got ${JSON.stringify(statement.context)}`);
  }
  // The served statement is the canonical form of exactly these five values, nothing more.
  const recomputed = jcs({
    context,
    keyset_digest: keysetDigest,
    nonce,
    pkix_pubkey_b64url: statement.pkix_pubkey_b64url,
    purpose: PROTOCOL,
  });
  if (bindings.report_data_statement !== recomputed) {
    fail("request-binding", "the binding statement is not the canonical statement of this nonce, keyset and key");
  }
  const attested = envelope.keyset.phase6_key_attestation;
  if (!Array.isArray(attested) || attested[0]?.pkix_pubkey_b64url !== statement.pkix_pubkey_b64url) {
    fail("request-binding", "the key of the binding statement is not the keyset's attested key");
  }

  // 3. The report data.
  let boundKey;
  try {
    boundKey = fromBase64Url(statement.pkix_pubkey_b64url);
  } catch {
    return fail("request-binding", "the key of the binding statement is not base64url");
  }
  const preimage = concat(utf8(REPORT_DATA_TAG), framed(boundKey), framed(fromHex(nonce)), framed(utf8(context)));
  const reportData = concat(await digest("SHA-384", preimage), new Uint8Array(16));
  return { reportData, boundKey };
}

/** The guest holds the private key the report binds: its signature over the report data. */
async function requireKeyPossession(envelope, boundKey, reportData) {
  const no = (message) => fail("key-possession", message);
  const possession = envelope.key_possession;
  if (!isObject(possession)) no("the envelope has no key_possession");
  if (possession.input !== "quote_report_data") no(`key_possession input is ${JSON.stringify(possession.input)}`);
  if (possession.alg !== "ecdsa-secp256r1-sha256") no(`key_possession alg is ${JSON.stringify(possession.alg)}`);
  if (boundKey.length !== 91 || !equal(boundKey.subarray(0, 26), P256_SPKI_PREFIX) || boundKey[26] !== 0x04) {
    no("the bound key is not a P-256 key");
  }
  let signature;
  try {
    const bytes = fromAnyBase64(possession.signature_b64);
    signature = bytes.length === 64 ? bytes : ecdsaSignature(bytes, 32);
  } catch {
    return no("the key_possession signature is malformed");
  }
  let key;
  try {
    key = await subtle.importKey("spki", boundKey, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  } catch {
    return no("the bound key is not a valid P-256 key");
  }
  if (!(await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, reportData))) {
    no("the signature over the report data does not verify under the bound key");
  }
}

/** Step 4, the init data: the served document is what HOST_DATA of the signed report commits. */
async function requireInitData(envelope, report) {
  const no = (message) => fail("deployment-config", message);
  const config = envelope.evidence.vm_config;
  if (!isObject(config)) no("the envelope has no evidence.vm_config");
  if (typeof config.initdata_toml !== "string" || config.initdata_toml === "") no("the envelope serves no init data document");
  const computed = (await digest("SHA-384", utf8(config.initdata_toml))).subarray(0, 32);
  // The field inside the signed report. The Rust verifier compares with the served
  // `vm_config.host_data` string and ties the report's field through the release list; this
  // library compares with the signed field itself, and with the served string as well.
  if (!equal(computed, report.hostData)) {
    no(`the served init data hashes to ${toHex(computed)}, the report's HOST_DATA is ${toHex(report.hostData)}`);
  }
  if (typeof config.host_data !== "string") no("the envelope has no evidence.vm_config.host_data");
  if (config.host_data.replace(/^hex:/i, "").toLowerCase() !== toHex(computed)) {
    no("evidence.vm_config.host_data is not the digest of the served init data");
  }
}

/** Step 5: the one key entry of the keyset the report binds. */
async function readKeyEntry(keyset, gateway) {
  const no = (message) => fail("e2ee-key", message);
  const entries = keyset.e2ee_keys;
  if (!Array.isArray(entries) || entries.length === 0) {
    no("the attested keyset lists no client encryption key (this gateway does not offer it, or the call lacked e2ee=1)");
  }
  if (entries.length !== 1) no("the attested keyset lists more than one client encryption key");
  const entry = entries[0];
  if (!isObject(entry)) no("the key entry is not an object");
  const fields = ["domain", "key_type", "pkix_pubkey_b64url", "purpose", "spki_sha256", "suite"];
  if (Object.keys(entry).length !== fields.length || !fields.every((name) => typeof entry[name] === "string")) {
    no("the key entry does not have exactly domain, key_type, pkix_pubkey_b64url, purpose, spki_sha256 and suite");
  }
  if (entry.purpose !== VERSION) no(`the key is for ${JSON.stringify(entry.purpose)}, not ${VERSION}`);
  if (entry.key_type !== "x25519") no(`the key type is ${JSON.stringify(entry.key_type)}, not x25519`);
  if (entry.suite !== SUITE) no(`the key is for the suite ${JSON.stringify(entry.suite)}, not ${SUITE}`);
  const publicKey = x25519FromSpki(entry.pkix_pubkey_b64url);
  if (!publicKey) no("the key is not an X25519 SubjectPublicKeyInfo");
  if ((await keyId(publicKey)) !== entry.spki_sha256) no("the key id is not the SHA-256 of the key");
  if (entry.domain !== gateway) {
    fail("e2ee-domain", `the key is attested for ${JSON.stringify(entry.domain)}, not for ${JSON.stringify(gateway)}`);
  }
  return { kid: entry.spki_sha256, publicKey, domain: entry.domain };
}

/**
 * Verify an attestation envelope and return the key it attests.
 *
 * In this order:
 *   protocol label; nonce; keyset digest and binding statement ("request-binding");
 *   the AMD chain to a pinned root, the VCEK binding and the report signature;
 *   the report data inside the signed report; AMD's revocation list;
 *   the published list: its signature and validity, then the release (launch measurement and
 *   HOST_DATA), the machine, the guest policy, VMPL and the firmware minimum;
 *   the served init data against HOST_DATA; possession of the bound key;
 *   and only then the key entry and its gateway name.
 *
 * @param {unknown} envelope  the parsed envelope
 * @param {VerifyOptions} options
 * @returns {Promise<VerifiedKey>}
 * @throws {KubeTeeE2eeError} naming the check that failed
 */
export async function verifyAttestation(envelope, options) {
  const { nonce, gateway, now, reference, revocationList, minReferenceVersion, minRevocationListTime } = options;
  if (typeof gateway !== "string" || gateway === "") throw new TypeError("the gateway name is required");
  const clock = typeof now === "function" ? now : () => now;
  if (!Number.isFinite(clock())) throw new TypeError("the verification time is required");
  if (!isObject(envelope)) fail("envelope", "the answer is not an attestation envelope");
  const env = /** @type {Record<string, any>} */ (envelope);
  // AMD SEV-SNP only. Any other kind of evidence, or none, is refused.
  if (env.tee !== "snp") fail("envelope", `the envelope's evidence is ${JSON.stringify(env.tee ?? null)}, not AMD SEV-SNP`);
  if (!isObject(env.evidence) || !isObject(env.evidence.snp)) fail("envelope", "the envelope carries no SEV-SNP evidence");

  const { reportData, boundKey } = await expectedReportData(env, nonce);

  const verified = await verifyHardwareReport(env.evidence.snp.attestation_report, env.evidence.snp.cert_chain, {
    now: clock(),
    roots: options.roots ?? AMD_ROOTS,
  });
  const report = verified.report;
  // The field the hardware signed, not the copy beside it.
  if (!equal(report.reportData, reportData)) {
    fail("request-binding", "REPORT_DATA of the hardware report is not the binding of this nonce, keyset and key");
  }
  const copy = env.evidence.quote_report_data;
  if (copy !== undefined && copy !== null) {
    let bytes;
    try {
      bytes = fromAnyBase64(copy);
    } catch {
      return fail("request-binding", "evidence.quote_report_data is not base64");
    }
    if (!equal(bytes, report.reportData)) fail("request-binding", "evidence.quote_report_data is not the report's REPORT_DATA");
  }

  // The list first, then the time: a list that was held back is checked against the time now.
  const list = await revocationList(verified.product);
  const revocation = await checkRevocation(list, verified, {
    now: clock(),
    // A function, so that the newest list seen is asked for after this list was authenticated.
    minThisUpdate: () => minRevocationListTime?.(verified.product),
    onAuthenticList: (thisUpdate) => options.onRevocationList?.(verified.product, thisUpdate),
  });

  await authenticateReference(reference, {
    signingKey: options.signingKey ?? REFERENCE_SIGNING_KEY,
    now: clock(),
    minVersion: minReferenceVersion,
  });
  const admitted = admitReport(report, reference);

  await requireInitData(env, report);
  await requireKeyPossession(env, boundKey, reportData);

  const key = await readKeyEntry(env.keyset, gateway);
  return {
    ...key,
    pod: typeof env.pod === "string" ? env.pod : null,
    product: verified.product,
    measurement: toHex(report.measurement),
    hostData: toHex(report.hostData),
    chipId: toHex(report.chipId),
    imageRef: admitted.imageRef,
    machineIdentity: admitted.machineIdentity,
    referenceVersion: admitted.referenceVersion,
    revocationListTime: revocation.thisUpdate,
  };
}

export { KubeTeeE2eeError };
