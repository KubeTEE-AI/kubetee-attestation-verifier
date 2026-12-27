// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// The published reference values: https://kubetee.ai/.well-known/tee-measurements.json
// (schema `kubetee.tee-measurements/2`), signed with Ed25519 over the RFC 8785 form of the document
// without its `signature` member. This file treats the document as `src/registry.rs` of the Rust
// verifier does: signature under a pinned key, the document's own validity, then what it admits.

import { fromBase64Url, isLowerHex, toHex, utf8 } from "./bytes.mjs";
import { fail } from "./errors.mjs";
import { jcs } from "./jcs.mjs";

const subtle = globalThis.crypto.subtle;

/** Where the publisher serves the document. Browsers may read it (`access-control-allow-origin: *`). */
export const REFERENCE_URL = "https://kubetee.ai/.well-known/tee-measurements.json";

/**
 * The pinned public key of the publisher (Ed25519, base64url of 32 bytes): `public_key.x` of
 * https://kubetee.ai/.well-known/tee-measurements-signing-key-2026.json, and the same value as
 * `DEFAULT_SIGNING_KEY_B64URL` of the Rust verifier. It is public. A change here is a change of
 * trust root: it needs a reviewed pull request that says why.
 */
export const REFERENCE_SIGNING_KEY = "FekS2fBdTq91Xe6IIUoGWot_ig7uybpX9vhO5WN_1Wc";

const REFERENCE_SCHEMA = "kubetee.tee-measurements/2";
const POLICY_SMT = 2 ** 16;
const POLICY_MIGRATE_MA = 2 ** 18;
const POLICY_DEBUG = 2 ** 19;

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isU64 = (value) => Number.isSafeInteger(value) && value >= 0;
/** Bit test on a value that may be wider than 32 bits. */
const bit = (value, mask) => Math.floor(value / mask) % 2 === 1;

/**
 * An RFC 3339 instant: `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)`.
 * @param {unknown} text @returns {number | null} milliseconds since 1970
 */
function rfc3339(text) {
  if (typeof text !== "string") return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.exec(text);
  if (!match) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    return null;
  }
  let offset = 0;
  if (match[8] !== "Z") {
    const hours = Number(match[8].slice(1, 3));
    const minutes = Number(match[8].slice(4, 6));
    if (hours > 23 || minutes > 59) return null;
    offset = (match[8][0] === "+" ? 1 : -1) * (hours * 60 + minutes) * 60_000;
  }
  return date.getTime() - offset;
}

/**
 * Authenticate the published document: its Ed25519 signature under the pinned key, then its own
 * header (schema, `status` active, `not_before` not in the future, `version` not below the highest
 * version this client accepted before). Nothing of the document may be used before this returns.
 *
 * @param {unknown} document  the parsed JSON document
 * @param {{signingKey?: string, now: number, minVersion?: number | (() => number | undefined)}} options
 *   `now` in seconds; `minVersion` the highest version accepted before, or a function that gives it
 *   (called once the signature is verified)
 * @returns {Promise<{version: number, notBefore: string}>}
 */
export async function authenticateReference(document, { signingKey = REFERENCE_SIGNING_KEY, now, minVersion }) {
  const unsigned = (message, cause) => fail("reference-signature", message, cause === undefined ? undefined : { cause });
  if (!isObject(document)) unsigned("the published list is not a JSON object");
  const doc = /** @type {Record<string, any>} */ (document);
  if (!isObject(doc.signature)) unsigned("the published list has no signature member");
  if (typeof doc.signature.sig !== "string") unsigned("signature.sig is missing");
  if (typeof doc.signature.alg !== "string" || doc.signature.alg.toLowerCase() !== "ed25519") {
    unsigned(`unsupported signature algorithm ${JSON.stringify(doc.signature.alg ?? "")}`);
  }
  let key, signature, preimage;
  try {
    key = fromBase64Url(signingKey);
    signature = fromBase64Url(doc.signature.sig);
    const { signature: _dropped, ...rest } = doc;
    preimage = utf8(jcs(rest));
  } catch (error) {
    return unsigned(/** @type {Error} */ (error).message, error);
  }
  if (key.length !== 32) unsigned("the signing key is not 32 bytes");
  if (signature.length !== 64) unsigned("the signature is not 64 bytes");
  const publicKey = await subtle.importKey("raw", key, { name: "Ed25519" }, false, ["verify"]);
  if (!(await subtle.verify("Ed25519", publicKey, signature, preimage))) {
    unsigned("the Ed25519 signature does not verify under the pinned publisher key");
  }

  const stale = (message) => fail("reference-anti-rollback", message);
  if (doc.schema !== REFERENCE_SCHEMA) stale(`the list's schema is not ${REFERENCE_SCHEMA}`);
  if (doc.status !== "active") stale("the list's status is not active");
  if (!isU64(doc.version)) stale("the list's version is not an integer");
  if (typeof doc.not_before !== "string") stale("the list's not_before is not a string");
  const notBefore = rfc3339(doc.not_before);
  if (notBefore === null) stale("the list's not_before is not an RFC 3339 timestamp");
  if (notBefore > now * 1000) {
    stale(`the list's not_before ${doc.not_before} is after the verification time ${new Date(now * 1000).toISOString()}`);
  }
  // Asked for here, after the signature was verified, and not when the check began: another check
  // of the same caller may have accepted a newer list in the meantime.
  const floor = typeof minVersion === "function" ? minVersion() : minVersion;
  if (floor !== undefined && doc.version < floor) {
    stale(`the list's version ${doc.version} is below the version ${floor} this client accepted before`);
  }
  return { version: doc.version, notBefore: doc.not_before };
}

// --- what the document admits -----------------------------------------------------------------------

const RELEASE_IMAGE_REPOSITORY = "ghcr.io/kubetee-ai/litellm-database:";
const RELEASE_ENTRY_FIELDS = ["image_ref", "measurement", "host_data", "measured_at", "pods"];
const RELEASE_DERIVATION_FIELDS = [
  "kind",
  "staging_host_data",
  "staging_measured_at",
  "fleet_repository",
  "fleet_commit",
  "initdata_path",
  "website_run_id",
  "derived_at",
];
const RELEASE_DERIVATION_KIND = "production-initdata-from-staging-measurement";
const RELEASE_DERIVATION_FLEET_REPOSITORY = "pamanseau/fleet-kubetee";
const RELEASE_DERIVATION_INITDATA_PATH = "infrastructure/kubetee/infrastructure/litellm/production/initdata-litellm.toml";

const release = (message) => fail("reference-measurement", `release_measurements: ${message}`);
const releaseText = (node, field) => (typeof node[field] === "string" ? node[field] : release(`${field} must be a string`));
/** The publisher's timestamp grammar: `T` and `Z` of either case. */
const releaseTime = (text) => rfc3339(text.toUpperCase()) !== null;

function isReleaseImage(value) {
  if (!value.startsWith(RELEASE_IMAGE_REPOSITORY)) return false;
  const rest = value.slice(RELEASE_IMAGE_REPOSITORY.length);
  const at = rest.indexOf("@sha256:");
  if (at < 0) return false;
  return /^[A-Za-z0-9._+-]+$/.test(rest.slice(0, at)) && isLowerHex(rest.slice(at + 8), 32);
}

function validateDerivation(value, hostData, measuredAt) {
  if (
    !isObject(value) ||
    Object.keys(value).length !== RELEASE_DERIVATION_FIELDS.length ||
    !RELEASE_DERIVATION_FIELDS.every((field) => Object.hasOwn(value, field))
  ) {
    release(`derivation must contain exactly ${RELEASE_DERIVATION_FIELDS.join(", ")}`);
  }
  if (releaseText(value, "kind") !== RELEASE_DERIVATION_KIND) release("unknown derivation kind");
  const stagingHostData = releaseText(value, "staging_host_data");
  if (!isLowerHex(stagingHostData, 32)) release("staging_host_data must be 64 lowercase hexadecimal characters");
  if (stagingHostData === hostData) release("a derived entry must not repeat the staging host_data");
  const stagingMeasuredAt = releaseText(value, "staging_measured_at");
  if (!releaseTime(stagingMeasuredAt) || stagingMeasuredAt !== measuredAt) release("a derived entry keeps the staging measured_at");
  if (!releaseTime(releaseText(value, "derived_at"))) release("derived_at must be an RFC 3339 timestamp");
  if (releaseText(value, "fleet_repository") !== RELEASE_DERIVATION_FLEET_REPOSITORY) {
    release("derivation names an unexpected Fleet repository");
  }
  if (!isLowerHex(releaseText(value, "fleet_commit"), 20)) release("fleet_commit must be a 40-hex commit id");
  if (releaseText(value, "initdata_path") !== RELEASE_DERIVATION_INITDATA_PATH) release("derivation names an unexpected InitData path");
  if (!isU64(value.website_run_id) || value.website_run_id < 1) release("website_run_id must be a positive integer");
}

/** The whole allowlist is validated before any entry is used: a malformed entry rejects the list. */
function releaseEntries(value) {
  if (!Array.isArray(value) || value.length === 0) release("must be a non-empty array");
  /** @type {{imageRef: string, measurement: string, hostData: string}[]} */
  const entries = [];
  for (const item of value) {
    if (
      !isObject(item) ||
      !RELEASE_ENTRY_FIELDS.every((field) => Object.hasOwn(item, field)) ||
      !Object.keys(item).every((key) => RELEASE_ENTRY_FIELDS.includes(key) || key === "derivation")
    ) {
      release("entries must contain only image_ref, measurement, host_data, measured_at, pods and an optional derivation");
    }
    const imageRef = releaseText(item, "image_ref");
    if (!isReleaseImage(imageRef)) release("image_ref must name the full LiteLLM tag and digest");
    const measurement = releaseText(item, "measurement");
    if (!isLowerHex(measurement, 48)) release("measurement must be 96 lowercase hexadecimal characters");
    const hostData = releaseText(item, "host_data");
    if (!isLowerHex(hostData, 32)) release("host_data must be 64 lowercase hexadecimal characters");
    const measuredAt = releaseText(item, "measured_at");
    if (!releaseTime(measuredAt)) release("measured_at must be an RFC 3339 timestamp");
    const pods = item.pods;
    if (!Array.isArray(pods) || pods.length === 0) release("pods must be a non-empty array");
    if (!pods.every((pod) => typeof pod === "string" && /^[0-9a-z][0-9a-z.-]+$/.test(pod))) {
      release("pods must name valid pod identities");
    }
    if (new Set(pods).size !== pods.length) release("pods must be distinct");
    if (Object.hasOwn(item, "derivation")) validateDerivation(item.derivation, hostData, measuredAt);
    if (entries.some((seen) => seen.imageRef === imageRef && seen.measurement === measurement && seen.hostData === hostData)) {
      release("an entry repeats a release identity");
    }
    entries.push({ imageRef, measurement, hostData });
  }
  return entries;
}

function matchReportVersion(report, snp) {
  if (isU64(snp.report_version) && snp.report_version !== report.version) {
    fail("reference-measurement", `snp.report_version mismatch: got ${report.version}, expected ${snp.report_version}`);
  }
}

/**
 * The launch measurement and HOST_DATA of the report are a published release: exactly one entry of
 * the signed `release_measurements` allowlist, or, for a document without that list, its single
 * current tuple.
 * @returns {string | null} the image the matching entry names
 */
function matchRelease(report, doc) {
  const mismatch = (message) => fail("reference-measurement", message);
  const measurement = toHex(report.measurement);
  const hostData = toHex(report.hostData);
  if (!isObject(doc.snp)) mismatch("the list has no snp member");
  if (Object.hasOwn(doc, "release_measurements")) {
    const entries = releaseEntries(doc.release_measurements);
    matchReportVersion(report, doc.snp);
    const members = entries.filter((entry) => entry.measurement === measurement && entry.hostData === hostData);
    if (members.length === 0) {
      mismatch(`no signed release entry lists launch measurement ${measurement} with host_data ${hostData}`);
    }
    if (members.length > 1) {
      mismatch(`ambiguous: several signed release entries list launch measurement ${measurement} with host_data ${hostData}`);
    }
    return members[0].imageRef;
  }
  const expectedMeasurement = doc.snp.launch_measurement?.sha384;
  if (typeof expectedMeasurement !== "string") mismatch("the list has no snp.launch_measurement.sha384");
  if (measurement !== expectedMeasurement.replace(/^(sha384:)+/, "").toLowerCase()) {
    mismatch(`snp.launch_measurement drift: got ${measurement}, expected ${expectedMeasurement}`);
  }
  const expectedHostData = doc.snp.host_data?.sha384_uncompressed_initdata_toml_prefix32;
  if (typeof expectedHostData !== "string") mismatch("the list has no snp.host_data prefix32");
  if (hostData !== expectedHostData.replace(/^(sha384:)+/, "").toLowerCase()) {
    mismatch(`snp.host_data drift: got ${hostData}, expected ${expectedHostData}`);
  }
  matchReportVersion(report, doc.snp);
  return null;
}

// --- machine identity (`kubetee.snp-instance-identities/1`) --------------------------------------------

const identity = (message) => fail("snp-machine-identity", message);

/** Exactly these members, each a string unless `kinds` says otherwise. Unknown members are refused. */
function shape(value, fields, what, kinds = {}) {
  if (!isObject(value)) identity(`malformed: ${what} is not an object`);
  for (const key of Object.keys(value)) if (!fields.includes(key)) identity(`malformed: ${what} has an unknown member ${key}`);
  for (const field of fields) {
    const kind = kinds[field] ?? "string";
    const ok = kind === "array" ? Array.isArray(value[field]) : kind === "object" ? isObject(value[field]) : typeof value[field] === "string";
    if (!ok) identity(`malformed: ${what}.${field} is missing or not a ${kind}`);
  }
  return value;
}

/** @returns {"pinned" | "unpinned"} */
function matchMachineIdentity(report, doc) {
  const attestation = isObject(doc.attestation) ? doc.attestation : {};
  const hasIdentity = Object.hasOwn(attestation, "machine_identity");
  const hasCustody = Object.hasOwn(attestation, "machine_custody");
  if (!hasIdentity && !hasCustody) return "unpinned";
  if (!hasIdentity || !hasCustody) identity("machine_custody and machine_identity must either both be present or both be absent");
  const pin = shape(attestation.machine_identity, ["schema", "policy", "active", "revoked", "capture"], "machine_identity", {
    active: "array",
    revoked: "array",
    capture: "object",
  });
  for (const entry of pin.active) shape(entry, ["type", "chip_id"], "an active entry");
  for (const entry of pin.revoked) shape(entry, ["type", "chip_id", "revoked_at", "reason"], "a revoked entry");
  shape(pin.capture, ["captured_at", "source", "report_sha256"], "capture");
  const custody = shape(attestation.machine_custody, ["custodian", "inventory_ref"], "machine_custody");

  if (pin.schema !== "kubetee.snp-instance-identities/1") identity(`schema mismatch: ${pin.schema}`);
  if (pin.policy !== "required") identity(`policy must be required: ${pin.policy}`);
  if (pin.active.length === 0) identity("has no active entries");
  for (const [collection, entries] of [["active", pin.active], ["revoked", pin.revoked]]) {
    for (const entry of entries) {
      if (entry.type !== "amd-sev-snp-chip-id") identity(`${collection} type must be amd-sev-snp-chip-id: ${entry.type}`);
      if (!isLowerHex(entry.chip_id, 64)) identity(`${collection} chip_id must be 128 lowercase hex characters (64 bytes)`);
    }
  }
  for (const entry of pin.revoked) {
    if (entry.revoked_at.trim() === "") identity("revoked_at must be nonempty");
    if (entry.reason.trim() === "") identity("reason must be nonempty");
  }
  if (pin.capture.captured_at.trim() === "") identity("capture.captured_at must be nonempty");
  if (pin.capture.source !== "authenticated-snp-attestation-report") {
    identity(`capture.source must name an authenticated report: ${pin.capture.source}`);
  }
  if (!pin.capture.report_sha256.startsWith("sha256:") || !isLowerHex(pin.capture.report_sha256.slice(7), 32)) {
    identity("capture.report_sha256 must be sha256 plus 64 lowercase hex characters");
  }
  if (custody.custodian.trim() === "") identity("custodian must be nonempty");
  if (custody.inventory_ref.trim() === "") identity("inventory_ref must be nonempty");

  const chip = toHex(report.chipId);
  if (pin.revoked.some((entry) => entry.chip_id === chip)) identity(`revoked CHIP_ID presented: ${chip}`);
  if (!pin.active.some((entry) => entry.chip_id === chip)) identity(`chip_id no match in active allowlist: ${chip}`);
  return "pinned";
}

// --- guest policy, VMPL, firmware minimum ----------------------------------------------------------------

function matchGuestPolicy(report, doc) {
  const no = (message) => fail("snp-guest-policy", message);
  const hex16 = (value) => "0x" + value.toString(16).padStart(16, "0");
  // With or without a list: a guest that allows debugging lets the host read and change its memory.
  if (bit(report.policy, POLICY_DEBUG)) no(`report policy ${hex16(report.policy)} allows debugging (bit 19 set)`);
  if (bit(report.policy, POLICY_MIGRATE_MA)) no(`report policy ${hex16(report.policy)} allows a migration agent (bit 18 set)`);
  if (report.vmpl !== 0) fail("snp-vmpl", `report vmpl ${report.vmpl} is not 0`);

  const policy = doc.snp.policy;
  if (!isObject(policy)) no("the list has no snp.policy object");
  const fields = ["debug_allowed", "migrate_ma_allowed", "smt_allowed", "guest_abi_major", "guest_abi_minor", "guest_policy"];
  if (Object.keys(policy).length !== fields.length || !fields.every((field) => Object.hasOwn(policy, field))) {
    no("the list's snp.policy must have exactly debug_allowed, migrate_ma_allowed, smt_allowed, guest_abi_major, guest_abi_minor and guest_policy");
  }
  if (typeof policy.guest_policy !== "string") no("the list's snp.policy.guest_policy is not a string");
  if (!/^0x[0-9a-f]{16}$/.test(policy.guest_policy)) no("the list's snp.policy.guest_policy is not 0x and 16 lowercase hex digits");
  const expected = Number.parseInt(policy.guest_policy.slice(2), 16);
  if (!Number.isSafeInteger(expected)) no("the list's snp.policy.guest_policy does not fit");
  for (const field of ["debug_allowed", "migrate_ma_allowed", "smt_allowed"]) {
    if (typeof policy[field] !== "boolean") no(`the list's snp.policy.${field} is not a boolean`);
  }
  for (const field of ["guest_abi_major", "guest_abi_minor"]) {
    if (!Number.isInteger(policy[field]) || policy[field] < 0 || policy[field] > 0xff) {
      no(`the list's snp.policy.${field} is not an integer 0..=255`);
    }
  }
  if (policy.debug_allowed || policy.migrate_ma_allowed) no("the list's snp.policy allows debugging or a migration agent");
  const consistent =
    bit(expected, POLICY_DEBUG) === policy.debug_allowed &&
    bit(expected, POLICY_MIGRATE_MA) === policy.migrate_ma_allowed &&
    bit(expected, POLICY_SMT) === policy.smt_allowed &&
    Math.floor(expected / 256) % 256 === policy.guest_abi_major &&
    expected % 256 === policy.guest_abi_minor;
  if (!consistent) no(`the list's snp.policy fields disagree with guest_policy ${hex16(expected)}`);
  if (report.policy !== expected) no(`report policy ${hex16(report.policy)} != signed guest_policy ${hex16(expected)}`);

  if (!isU64(doc.snp.vmpl)) fail("snp-vmpl", "the list has no integer snp.vmpl");
  if (doc.snp.vmpl !== 0) fail("snp-vmpl", `the list's snp.vmpl ${doc.snp.vmpl} is not 0`);
}

/**
 * Every firmware version in the report is at least the published minimum. `reported_tcb` is the
 * one the VCEK was derived for (and the VCEK check has bound it to the certificate); the committed,
 * launch and current versions are covered by the same signature and held to the same minimum.
 */
function matchTcbMinimum(report, doc) {
  const no = (message) => fail("snp-tcb-minimum", message);
  const tcb = doc.snp.tcb;
  if (!isObject(tcb)) no("the list has no snp.tcb object");
  const fields = ["source", "bootloader", "tee", "snp", "microcode"];
  if (Object.keys(tcb).length !== fields.length || !fields.every((field) => Object.hasOwn(tcb, field))) {
    no("the list's snp.tcb must have exactly source, bootloader, tee, snp and microcode");
  }
  if (typeof tcb.source !== "string") no("the list's snp.tcb.source is not a string");
  const parts = /** @type {const} */ (["bootloader", "tee", "snp", "microcode"]);
  for (const part of parts) {
    if (!Number.isInteger(tcb[part]) || tcb[part] < 0 || tcb[part] > 0xff) no(`the list's snp.tcb.${part} is not an integer 0..=255`);
  }
  for (const [name, version] of /** @type {const} */ ([
    ["reported_tcb", report.reportedTcb],
    ["committed_tcb", report.committedTcb],
    ["launch_tcb", report.launchTcb],
    ["current_tcb", report.currentTcb],
  ])) {
    for (const part of parts) {
      if (version[part] < tcb[part]) no(`report ${name} ${part} ${version[part]} is below the minimum ${tcb[part]}`);
    }
  }
}

/**
 * Admit a report against the published document. Callers must first authenticate both: the report
 * with the AMD chain and signature, the document with {@link authenticateReference}.
 *
 * @param {import("./snp-report.mjs").SnpReport} report
 * @param {unknown} document
 * @returns {{imageRef: string | null, machineIdentity: "pinned" | "unpinned", referenceVersion: number}}
 */
export function admitReport(report, document) {
  if (!isObject(document)) fail("reference-measurement", "the published list is not a JSON object");
  const doc = /** @type {Record<string, any>} */ (document);
  const imageRef = matchRelease(report, doc);
  const machineIdentity = matchMachineIdentity(report, doc);
  matchGuestPolicy(report, doc);
  matchTcbMinimum(report, doc);
  return { imageRef, machineIdentity, referenceVersion: doc.version };
}
