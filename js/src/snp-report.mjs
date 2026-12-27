// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// The AMD SEV-SNP attestation report (SEV-SNP firmware ABI, ATTESTATION_REPORT, 1184 bytes).
//
// The gateway serves the report as parsed fields (`evidence.snp.attestation_report`). As the Rust
// verifier does, this module reads those fields, writes them back into the exact bytes AMD signs,
// and the signature check then proves that the fields are the ones the hardware reported. No field
// is used that the encoding does not cover.
//
// Accepted here: report versions 3 to 5 from Milan and Genoa processors. Version 2 (no CPUID
// fields), version 6 and later, Turin and Venice are refused with a reason; the published reference
// values name version 5 and have no minimum for a Turin firmware.

import { fail } from "./errors.mjs";

/** Offset of the signature; the bytes before it are what AMD signs. */
export const SIGNED_LENGTH = 0x2a0;
export const REPORT_LENGTH = 0x4a0;

/**
 * @typedef {{bootloader: number, tee: number, snp: number, microcode: number}} Tcb
 * @typedef {{major: number, minor: number, build: number}} FirmwareVersion
 *
 * @typedef {object} SnpReport
 * @property {number} version
 * @property {number} guestSvn
 * @property {number} policy
 * @property {Uint8Array} familyId
 * @property {Uint8Array} imageId
 * @property {number} vmpl
 * @property {number} sigAlgo
 * @property {Tcb} currentTcb
 * @property {number} platInfo
 * @property {number} keyInfo
 * @property {Uint8Array} reportData
 * @property {Uint8Array} measurement
 * @property {Uint8Array} hostData
 * @property {Uint8Array} idKeyDigest
 * @property {Uint8Array} authorKeyDigest
 * @property {Uint8Array} reportId
 * @property {Uint8Array} reportIdMa
 * @property {Tcb} reportedTcb
 * @property {number} cpuidFamily
 * @property {number} cpuidModel
 * @property {number} cpuidStep
 * @property {Uint8Array} chipId
 * @property {Tcb} committedTcb
 * @property {FirmwareVersion} current
 * @property {FirmwareVersion} committed
 * @property {Tcb} launchTcb
 * @property {number} launchMitVector
 * @property {number} currentMitVector
 * @property {Uint8Array} signatureR  72 bytes, little-endian, as in the report
 * @property {Uint8Array} signatureS
 * @property {"Milan" | "Genoa"} product
 */

const bad = (field, why) => fail("envelope", `attestation_report.${field} ${why}`);

/** 0 to 255. Negative zero is not a byte: a strict reader of the JSON refuses it for an unsigned field. */
const isByte = (value) => Number.isInteger(value) && !Object.is(value, -0) && value >= 0 && value <= 255;

function integer(node, field, max) {
  const value = node[field];
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < 0 || value > max) bad(field, "is not an integer in range");
  return value;
}

function bytes(node, field, length, label = field) {
  const value = node[field];
  if (!Array.isArray(value) || value.length !== length) bad(label, `is not ${length} bytes`);
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    if (!isByte(value[i])) bad(label, "holds a value that is not a byte");
    out[i] = value[i];
  }
  return out;
}

function object(node, field) {
  const value = node[field];
  if (value === null || typeof value !== "object" || Array.isArray(value)) bad(field, "is not an object");
  return value;
}

function tcb(node, field) {
  const value = object(node, field);
  if (value.fmc !== undefined && value.fmc !== null) {
    // A Turin firmware version. The published reference values have no minimum for it.
    fail("snp-tcb-minimum", `report ${field} carries an fmc version, for which no minimum is published`);
  }
  const part = (name) => {
    if (!isByte(value[name])) bad(`${field}.${name}`, "is not a byte");
    return value[name];
  };
  return { bootloader: part("bootloader"), tee: part("tee"), snp: part("snp"), microcode: part("microcode") };
}

function firmware(node, field) {
  const value = object(node, field);
  const part = (name) => {
    if (!isByte(value[name])) bad(`${field}.${name}`, "is not a byte");
    return value[name];
  };
  return { major: part("major"), minor: part("minor"), build: part("build") };
}

/** AMD's product name for a CPUID family and model, as the Rust verifier and `sev` map them. */
function productOf(family, model) {
  if (family === 0x19 && model <= 0x0f) return "Milan";
  if (family === 0x19 && ((model >= 0x10 && model <= 0x1f) || (model >= 0xa0 && model <= 0xaf))) return "Genoa";
  return fail(
    "amd-chain",
    `a report from CPU family 0x${family.toString(16)} model 0x${model.toString(16)} is not accepted (Milan and Genoa only)`,
  );
}

/**
 * Read and validate `evidence.snp.attestation_report`.
 * @param {unknown} node
 * @returns {SnpReport}
 */
export function readReport(node) {
  if (node === null || typeof node !== "object" || Array.isArray(node)) {
    fail("envelope", "evidence.snp.attestation_report is not an object");
  }
  const n = /** @type {Record<string, any>} */ (node);
  const version = integer(n, "version", 0xffffffff);
  if (version < 3 || version > 5) {
    fail("amd-chain", `report version ${version} is not accepted (3 to 5 only)`);
  }
  for (const field of ["current_etcb", "launch_etcb", "committed_etcb"]) {
    if (n[field] !== undefined && n[field] !== null) fail("amd-chain", "a report with extended TCB fields is not accepted");
  }
  const signature = object(n, "signature");
  const cpuidFamily = integer(n, "cpuid_fam_id", 0xff);
  const cpuidModel = integer(n, "cpuid_mod_id", 0xff);
  const mitigation = (field) => (version >= 5 ? integer(n, field, Number.MAX_SAFE_INTEGER) : 0);
  if (version < 5) {
    for (const field of ["launch_mit_vector", "current_mit_vector"]) {
      if (n[field] !== undefined && n[field] !== null) bad(field, `has no place in a version ${version} report`);
    }
  }
  return {
    version,
    guestSvn: integer(n, "guest_svn", 0xffffffff),
    policy: integer(n, "policy", Number.MAX_SAFE_INTEGER),
    familyId: bytes(n, "family_id", 16),
    imageId: bytes(n, "image_id", 16),
    vmpl: integer(n, "vmpl", 0xffffffff),
    sigAlgo: integer(n, "sig_algo", 0xffffffff),
    currentTcb: tcb(n, "current_tcb"),
    platInfo: integer(n, "plat_info", Number.MAX_SAFE_INTEGER),
    keyInfo: integer(n, "key_info", 0xffffffff),
    reportData: bytes(n, "report_data", 64),
    measurement: bytes(n, "measurement", 48),
    hostData: bytes(n, "host_data", 32),
    idKeyDigest: bytes(n, "id_key_digest", 48),
    authorKeyDigest: bytes(n, "author_key_digest", 48),
    reportId: bytes(n, "report_id", 32),
    reportIdMa: bytes(n, "report_id_ma", 32),
    reportedTcb: tcb(n, "reported_tcb"),
    cpuidFamily,
    cpuidModel,
    cpuidStep: integer(n, "cpuid_step", 0xff),
    chipId: bytes(n, "chip_id", 64),
    committedTcb: tcb(n, "committed_tcb"),
    current: firmware(n, "current"),
    committed: firmware(n, "committed"),
    launchTcb: tcb(n, "launch_tcb"),
    launchMitVector: mitigation("launch_mit_vector"),
    currentMitVector: mitigation("current_mit_vector"),
    signatureR: bytes(signature, "r", 72, "signature.r"),
    signatureS: bytes(signature, "s", 72, "signature.s"),
    product: productOf(cpuidFamily, cpuidModel),
  };
}

/**
 * The 1184 bytes of the report, as AMD's firmware lays them out. The first `SIGNED_LENGTH` bytes
 * are the signed body.
 * @param {SnpReport} report
 * @returns {Uint8Array}
 */
export function encodeReport(report) {
  const out = new Uint8Array(REPORT_LENGTH);
  const view = new DataView(out.buffer);
  const u32 = (at, value) => view.setUint32(at, value, true);
  const u64 = (at, value) => {
    view.setUint32(at, value % 0x100000000, true);
    view.setUint32(at + 4, Math.floor(value / 0x100000000), true);
  };
  // Milan and Genoa: bootloader, tee, four reserved bytes, snp, microcode.
  const tcbAt = (at, value) => out.set([value.bootloader, value.tee, 0, 0, 0, 0, value.snp, value.microcode], at);
  const firmwareAt = (at, value) => out.set([value.build, value.minor, value.major], at);

  u32(0x000, report.version);
  u32(0x004, report.guestSvn);
  u64(0x008, report.policy);
  out.set(report.familyId, 0x010);
  out.set(report.imageId, 0x020);
  u32(0x030, report.vmpl);
  u32(0x034, report.sigAlgo);
  tcbAt(0x038, report.currentTcb);
  u64(0x040, report.platInfo);
  u32(0x048, report.keyInfo);
  out.set(report.reportData, 0x050);
  out.set(report.measurement, 0x090);
  out.set(report.hostData, 0x0c0);
  out.set(report.idKeyDigest, 0x0e0);
  out.set(report.authorKeyDigest, 0x110);
  out.set(report.reportId, 0x140);
  out.set(report.reportIdMa, 0x160);
  tcbAt(0x180, report.reportedTcb);
  out[0x188] = report.cpuidFamily;
  out[0x189] = report.cpuidModel;
  out[0x18a] = report.cpuidStep;
  out.set(report.chipId, 0x1a0);
  tcbAt(0x1e0, report.committedTcb);
  firmwareAt(0x1e8, report.current);
  firmwareAt(0x1ec, report.committed);
  tcbAt(0x1f0, report.launchTcb);
  if (report.version >= 5) {
    u64(0x1f8, report.launchMitVector);
    u64(0x200, report.currentMitVector);
  }
  out.set(report.signatureR, SIGNED_LENGTH);
  out.set(report.signatureS, SIGNED_LENGTH + 72);
  return out;
}

/**
 * The report's ECDSA P-384 signature as `r || s`, big-endian, 48 bytes each: the form WebCrypto
 * verifies. The report stores each value little-endian in 72 bytes.
 * @param {SnpReport} report
 * @returns {Uint8Array}
 */
export function reportSignature(report) {
  const out = new Uint8Array(96);
  for (const [index, value] of [report.signatureR, report.signatureS].entries()) {
    for (let i = 48; i < 72; i++) {
      if (value[i] !== 0) fail("report-signature", "the signature is not a P-384 signature");
    }
    for (let i = 0; i < 48; i++) out[index * 48 + i] = value[47 - i];
  }
  return out;
}
