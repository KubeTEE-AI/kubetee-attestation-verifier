// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// The AMD side of the hardware report: the certificate chain up to a pinned AMD root, the binding
// of the VCEK to this chip and firmware, the report signature, and AMD's revocation list.
// The rules are those of `src/snp.rs` and `src/revocation.rs` of the Rust verifier in this
// repository; where this file is stricter, the comment says so.

import { AMD_ROOTS } from "./amd-roots.mjs";
import { equal, fromHex, toBase64Url, toHex } from "./bytes.mjs";
import { parseCertificate, parseRevocationList, publicKey } from "./der.mjs";
import { fail } from "./errors.mjs";
import { encodeReport, readReport, reportSignature, SIGNED_LENGTH } from "./snp-report.mjs";

const subtle = globalThis.crypto.subtle;

// RSASSA-PSS with SHA-384, MGF1-SHA-384 and a 48-byte salt: the only signature AMD's certificate
// authorities make. AMD encodes it in two ways that mean the same parameters: the ARK and the ASK
// write the trailer field out, the VCEK and the revocation list leave it at its default.
const PSS_WITH_TRAILER = fromHex(
  "304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648016503040202" +
    "0500a203020130a303020101",
);
const PSS_DEFAULT_TRAILER = fromHex(
  "304106092a864886f70d01010a3034a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648016503040202" +
    "0500a203020130",
);
const PSS_SALT = 48;

// AMD's certificate extensions (VCEK specification 57230, "Certificate Extensions").
const OID_BL_SPL = "1.3.6.1.4.1.3704.1.3.1";
const OID_TEE_SPL = "1.3.6.1.4.1.3704.1.3.2";
const OID_SNP_SPL = "1.3.6.1.4.1.3704.1.3.3";
const OID_UCODE_SPL = "1.3.6.1.4.1.3704.1.3.8";
const OID_FMC_SPL = "1.3.6.1.4.1.3704.1.3.9";
const OID_HW_ID = "1.3.6.1.4.1.3704.1.4";

/**
 * @typedef {import("./snp-report.mjs").SnpReport} SnpReport
 * @typedef {import("./der.mjs").Certificate} Certificate
 *
 * @typedef {object} VerifiedReport
 * @property {SnpReport} report            the fields the hardware signed
 * @property {"Milan" | "Genoa"} product   of the pinned root
 * @property {Certificate} ark             the pinned root
 * @property {CryptoKey} arkKey
 * @property {Uint8Array} arkSerial
 * @property {Uint8Array} intermediateSerial
 */

/**
 * Which key signed the report: KEY_INFO (ABI 56860 rev 1.60, Table 27, offset 48h). Only a VCEK is
 * accepted, as in the Rust verifier's default.
 * @param {SnpReport} report
 */
function requireVcek(report) {
  const info = report.keyInfo;
  // Bit operators would wrap at 32 bits; KEY_INFO is 32 bits wide, so compare without them.
  if (info >= 0x80 || info & 0x20) fail("amd-signing-key", `key_info 0x${info.toString(16).padStart(8, "0")} sets reserved bits`);
  if (info & 0x2) fail("amd-signing-key", "MASK_CHIP_KEY is set: the report is not signed");
  const key = (info >> 2) & 0x7;
  if (key === 0) return;
  if (key === 1) fail("amd-signing-key", "the report is signed by a VLEK; only a VCEK is accepted");
  if (key === 2) fail("amd-signing-key", "a chip-secret VCEK is not supported: its chain is not served by AMD KDS");
  if (key === 7) fail("amd-signing-key", "the report names no signing key");
  fail("amd-signing-key", `SIGNING_KEY ${key} is reserved`);
}

/** `code` of the "amd-revocation" refusal for a list that is past its next update, and for nothing else. */
export const STALE_LIST = "stale_list";

/** `code` of the "amd-chain" refusal for an envelope that carries no certificates at all. */
export const NO_CERTIFICATES = "no_certificates";

/**
 * The three certificates of `evidence.snp.cert_chain`, by role. Entries are
 * `{cert_type: "VCEK" | "ASK" | "ARK", data: [bytes]}`; exactly one per role.
 * Stricter than the Rust verifier: the older form without labels (three PEM strings) is refused.
 * @param {unknown} chain
 * @returns {{ark: Uint8Array, intermediate: Uint8Array, leaf: Uint8Array}}
 */
function chainFromEnvelope(chain) {
  if (chain === undefined || chain === null || (Array.isArray(chain) && chain.length === 0)) {
    // Seen from a gateway instance in its first minutes. It is a failed check like any other: the
    // caller may ask again with a new nonce, and nothing is accepted without the certificates.
    fail("amd-chain", "the envelope carries no AMD certificates (VCEK, ASK, ARK): without them the hardware report cannot be checked", {
      code: NO_CERTIFICATES,
    });
  }
  if (!Array.isArray(chain)) fail("amd-chain", "the envelope's certificate chain is not a list");
  /** @type {Record<string, Uint8Array>} */
  const roles = {};
  for (const entry of chain) {
    const label = typeof entry?.cert_type === "string" ? entry.cert_type.trim().toUpperCase() : "";
    const data = entry?.data;
    if (!Array.isArray(data) || !data.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255)) {
      fail("amd-chain", "a certificate chain entry is not {cert_type, data: [bytes]}");
    }
    let role;
    if (label === "ARK") role = "ark";
    else if (label === "ASK" || label === "ASVK") role = "intermediate";
    else if (label === "VCEK") role = "leaf";
    else if (label === "VLEK") fail("amd-chain", "the chain carries a VLEK; the report's KEY_INFO names the VCEK");
    else fail("amd-chain", `certificate chain entry type ${JSON.stringify(label)} is not ARK, ASK or VCEK`);
    if (roles[role]) fail("amd-chain", `the certificate chain carries more than one ${label}`);
    roles[role] = Uint8Array.from(data);
  }
  if (!roles.ark || !roles.intermediate || !roles.leaf) {
    fail("amd-chain", "the certificate chain is not complete (ARK, ASK and VCEK)");
  }
  return /** @type {any} */ (roles);
}

function parse(der, role) {
  try {
    return parseCertificate(der);
  } catch (error) {
    return fail("amd-chain", `${role}: ${/** @type {Error} */ (error).message}`, { cause: error });
  }
}

async function rsaKey(certificate, role) {
  let key;
  try {
    key = publicKey(certificate.spki);
  } catch (error) {
    return fail("amd-chain", `${role}: ${/** @type {Error} */ (error).message}`, { cause: error });
  }
  if (key.kind !== "rsa") fail("amd-chain", `${role} does not carry an RSA key`);
  try {
    return await subtle.importKey(
      "jwk",
      { kty: "RSA", n: toBase64Url(key.modulus), e: toBase64Url(key.exponent), alg: "PS384", ext: true },
      { name: "RSA-PSS", hash: "SHA-384" },
      false,
      ["verify"],
    );
  } catch (error) {
    // An implementation that checks RSA keys when it imports them.
    return fail("amd-chain", `${role} carries an RSA key that cannot be used`, { cause: error });
  }
}

/** `issuer` signed `certificate`, with AMD's algorithm and under its own name. */
async function requireSignedBy(certificate, role, issuer, issuerRole, issuerKey) {
  const algorithm = certificate.signatureAlgorithm;
  if (
    !(equal(algorithm, PSS_WITH_TRAILER) || equal(algorithm, PSS_DEFAULT_TRAILER)) ||
    !equal(certificate.tbsSignatureAlgorithm, algorithm)
  ) {
    fail("amd-chain", `${role} is not signed with RSASSA-PSS SHA-384 (salt 48)`);
  }
  // Stricter than the Rust verifier, which checks the signatures and the common names only.
  if (!equal(certificate.issuer, issuer.subject)) fail("amd-chain", `${role} was not issued by the ${issuerRole}`);
  const ok = await subtle.verify({ name: "RSA-PSS", saltLength: PSS_SALT }, issuerKey, certificate.signature, certificate.tbs);
  if (!ok) fail("amd-chain", `the ${issuerRole} did not sign the ${role}`);
}

function requireValid(certificate, role, now) {
  if (now < certificate.notBefore) {
    fail("amd-chain", `${role} is not valid before ${iso(certificate.notBefore)} (verification time ${iso(now)})`);
  }
  if (now > certificate.notAfter) {
    fail("amd-chain", `${role} expired at ${iso(certificate.notAfter)} (verification time ${iso(now)})`);
  }
}

const iso = (seconds) => new Date(seconds * 1000).toISOString().replace(".000Z", "Z");

function commonName(certificate, role) {
  if (certificate.subjectCommonNames.length !== 1) fail("amd-chain", `${role} subject does not carry exactly one CN`);
  return certificate.subjectCommonNames[0];
}

/** A firmware version in a VCEK extension: a DER INTEGER of one byte. */
function spl(value, name) {
  if (value.length === 3 && value[0] === 0x02 && value[1] === 0x01 && value[2] < 0x80) return value[2];
  if (value.length === 4 && value[0] === 0x02 && value[1] === 0x02 && value[2] === 0x00 && value[3] >= 0x80) return value[3];
  return fail("vcek-binding", `VCEK ${name} extension is not a DER INTEGER 0..=255`);
}

/**
 * The VCEK is derived for one chip and one firmware level, and AMD writes both into the
 * certificate. Without this check a report signed under a VCEK issued for older, vulnerable
 * firmware could claim any `reported_tcb` and pass the minimum.
 * @param {Certificate} vcek @param {SnpReport} report
 */
function requireVcekBindsReport(vcek, report) {
  const find = (id) => {
    const found = vcek.extensions.filter((extension) => extension.id === id);
    if (found.length > 1) fail("vcek-binding", `VCEK carries extension ${id} more than once`);
    return found[0]?.value;
  };
  const required = (id, name) => {
    const value = find(id);
    if (!value) fail("vcek-binding", `VCEK has no ${name} extension`);
    return spl(value, name);
  };
  const tcb = report.reportedTcb;
  for (const [name, certified, reported] of [
    ["blSPL", required(OID_BL_SPL, "blSPL"), tcb.bootloader],
    ["teeSPL", required(OID_TEE_SPL, "teeSPL"), tcb.tee],
    ["snpSPL", required(OID_SNP_SPL, "snpSPL"), tcb.snp],
    ["ucodeSPL", required(OID_UCODE_SPL, "ucodeSPL"), tcb.microcode],
  ]) {
    if (certified !== reported) fail("vcek-binding", `VCEK ${name} ${certified} != report reported_tcb ${reported}`);
  }
  if (find(OID_FMC_SPL)) fail("vcek-binding", "VCEK certifies an fmcSPL but the report's reported_tcb has none");
  const hwId = find(OID_HW_ID);
  if (!hwId) fail("vcek-binding", "VCEK has no hwID extension");
  if (!equal(hwId, report.chipId)) fail("vcek-binding", "VCEK hwID is not the report's chip_id");
}

/**
 * Verify the hardware report against the certificate chain the envelope carries.
 *
 * In this order, each step a refusal when it does not hold:
 *  1. the report fields are well formed, and KEY_INFO names a VCEK;
 *  2. the served ARK is, byte for byte, a pinned AMD root, of the processor the report names;
 *  3. the ASK is `SEV-{product}` and the leaf `SEV-VCEK` (an ASVK cannot stand in for an ASK);
 *  4. all three certificates are valid at `now`;
 *  5. the ARK signed itself and the ASK, the ASK signed the VCEK;
 *  6. the VCEK names this chip and this reported firmware;
 *  7. the VCEK's key signed the report.
 *
 * AMD's revocation list is a separate step: {@link checkRevocation}.
 *
 * @param {unknown} reportNode  `evidence.snp.attestation_report`
 * @param {unknown} chainNode   `evidence.snp.cert_chain`
 * @param {{now: number, roots?: ReadonlyArray<{product: string, der: Uint8Array}>}} options  `now` in seconds
 * @returns {Promise<VerifiedReport>}
 */
export async function verifyHardwareReport(reportNode, chainNode, { now, roots = AMD_ROOTS }) {
  const report = readReport(reportNode);
  requireVcek(report);
  if (report.sigAlgo !== 1) fail("amd-chain", `sig_algo ${report.sigAlgo} != 1 (only ECDSA P-384 / SHA-384 is supported)`);

  const chain = chainFromEnvelope(chainNode);
  const root = roots.find((candidate) => equal(candidate.der, chain.ark));
  if (!root) fail("amd-root", "the ARK is not a pinned AMD root: refusing to trust another root");
  const product = /** @type {"Milan" | "Genoa"} */ (root.product);
  // Stricter than the Rust verifier: the processor in the report is the one whose root signed.
  if (report.product !== product) {
    fail("amd-chain", `the report is from a ${report.product} processor but the chain ends in the ${product} root`);
  }

  const ark = parse(chain.ark, "ARK");
  const ask = parse(chain.intermediate, "ASK");
  const vcek = parse(chain.leaf, "VCEK");
  const askName = commonName(ask, "ASK");
  if (askName !== `SEV-${product}`) {
    fail("amd-chain", `ASK CN ${JSON.stringify(askName)} is not "SEV-${product}": a VCEK-signed report needs the ${product} ASK`);
  }
  const leafName = commonName(vcek, "VCEK");
  if (leafName !== "SEV-VCEK") fail("amd-chain", `leaf CN ${JSON.stringify(leafName)} is not "SEV-VCEK"`);
  requireValid(ark, "ARK", now);
  requireValid(ask, "ASK", now);
  requireValid(vcek, "VCEK", now);

  // Each key is taken from its certificate only after that certificate's own signature verified
  // under the key above it: no key that the chain does not vouch for is imported or used.
  const arkKey = await rsaKey(ark, "ARK");
  await requireSignedBy(ark, "ARK", ark, "ARK", arkKey);
  await requireSignedBy(ask, "ASK", ark, "ARK", arkKey);
  const askKey = await rsaKey(ask, "ASK");
  await requireSignedBy(vcek, "VCEK", ask, "ASK", askKey);

  requireVcekBindsReport(vcek, report);

  let leafKey;
  try {
    leafKey = publicKey(vcek.spki);
  } catch (error) {
    fail("amd-chain", `VCEK: ${/** @type {Error} */ (error).message}`, { cause: error });
  }
  if (leafKey.kind !== "p384") fail("amd-chain", "VCEK does not carry a P-384 key");
  let vcekKey;
  try {
    vcekKey = await subtle.importKey("raw", leafKey.point, { name: "ECDSA", namedCurve: "P-384" }, false, ["verify"]);
  } catch (error) {
    fail("amd-chain", "VCEK carries a P-384 key that cannot be used", { cause: error });
  }
  const signed = encodeReport(report).subarray(0, SIGNED_LENGTH);
  if (!(await subtle.verify({ name: "ECDSA", hash: "SHA-384" }, vcekKey, reportSignature(report), signed))) {
    fail("report-signature", "the report signature does not verify against the VCEK");
  }
  return { report, product, ark, arkKey, arkSerial: ark.serial, intermediateSerial: ask.serial };
}

/**
 * AMD's revocation list for the product, signed by the pinned root. AMD publishes it at
 * `https://kdsintf.amd.com/vcek/v1/{product}/crl`. It covers what the root issued: itself and the
 * ASK. There is no AMD list for a single VCEK. There is no way to skip this check: without a list
 * the report counts as unverified.
 *
 * @param {Uint8Array | undefined} der  the list, DER
 * @param {Pick<VerifiedReport, "product" | "ark" | "arkKey" | "arkSerial" | "intermediateSerial">} verified
 * @param {{now: number, minThisUpdate?: number | (() => number | undefined), onAuthenticList?: (thisUpdate: number) => void}} options
 *   `minThisUpdate`: the `thisUpdate` of the newest list seen before, or a function that gives it
 *   (called once the list's signature is verified); an older list is refused.
 *   `onAuthenticList`: called once the list is authenticated, current and not older than that,
 *   before its verdict
 * @returns {Promise<{thisUpdate: number, nextUpdate: number}>}
 */
export async function checkRevocation(der, verified, { now, minThisUpdate, onAuthenticList }) {
  const no = (message, cause, code) => fail("amd-revocation", message, { cause, code });
  if (!(der instanceof Uint8Array)) no("no AMD revocation list (there is no unchecked pass)");
  let list;
  try {
    list = parseRevocationList(der);
  } catch (error) {
    return no(`the list is malformed: ${/** @type {Error} */ (error).message}`, error);
  }
  if (list.version !== 1) no("the list is not version 2");
  // Exactly the encoding AMD uses in its lists, as in the Rust verifier.
  if (!equal(list.signatureAlgorithm, PSS_DEFAULT_TRAILER) || !equal(list.tbsSignatureAlgorithm, PSS_DEFAULT_TRAILER)) {
    no("the list is not signed with RSASSA-PSS SHA-384 (salt 48)");
  }
  if (!equal(list.issuer, verified.ark.subject)) no(`the list's issuer is not the pinned ARK-${verified.product}`);
  const ok = await subtle.verify({ name: "RSA-PSS", saltLength: PSS_SALT }, verified.arkKey, list.signature, list.tbs);
  if (!ok) no(`the list's signature does not verify under the pinned ARK-${verified.product}`);

  // Only an authenticated list is read further.
  if (list.thisUpdate > now) no(`the list is not yet valid: thisUpdate ${iso(list.thisUpdate)} is after ${iso(now)}`);
  if (list.nextUpdate === null) no("the list has no nextUpdate");
  if (now >= list.nextUpdate) no(`the list is stale: nextUpdate ${iso(list.nextUpdate)} is not after ${iso(now)}`, undefined, STALE_LIST);
  // A list from before one that was seen earlier would hide what AMD revoked since. The newest
  // one seen is asked for here, after the signature was verified, and not when the check began:
  // another check of the same caller may have seen a newer list in the meantime. From this line to
  // `onAuthenticList` nothing is awaited, so the answer cannot change in between.
  const floor = typeof minThisUpdate === "function" ? minThisUpdate() : minThisUpdate;
  if (floor !== undefined && list.thisUpdate < floor) {
    no(`the list (thisUpdate ${iso(list.thisUpdate)}) is older than one this client has seen before (${iso(floor)}): refusing an older list`);
  }
  // From here on the list is AMD's, current, and not older than one seen: it counts, whatever it
  // says. A caller that remembers it does so now, before the verdict, so that a list that revokes
  // cannot be replaced by an older one on the next call.
  onAuthenticList?.(list.thisUpdate);
  const critical = [...list.extensions, ...list.revoked.flatMap((entry) => entry.extensions)].find((e) => e.critical);
  if (critical) no(`the list carries an unsupported critical extension ${critical.id}`);
  for (const [name, serial] of /** @type {const} */ ([
    ["ARK", verified.arkSerial],
    ["ASK", verified.intermediateSerial],
  ])) {
    const entry = list.revoked.find((candidate) => equal(candidate.serial, serial));
    if (entry) no(`AMD ${name} serial ${toHex(serial)} is REVOKED by the ARK-${verified.product} list (${iso(entry.date)})`);
  }
  return { thisUpdate: list.thisUpdate, nextUpdate: /** @type {number} */ (list.nextUpdate) };
}
