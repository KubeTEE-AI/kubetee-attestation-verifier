// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// A strict DER reader, and the two structures AMD signs: X.509 certificates and the revocation list.
// Only what the checks need is read. Anything that is not DER (an indefinite or non-minimal length,
// bytes after the end, a structure that does not fill its container) throws.

import { concat, fromUtf8 } from "./bytes.mjs";

/**
 * @typedef {object} Tlv
 * @property {number} tag      the identifier octet
 * @property {Uint8Array} content
 * @property {Uint8Array} raw  identifier, length and content
 * @property {number} end      offset after this element in the buffer it was read from
 */

const SEQUENCE = 0x30;
const SET = 0x31;
const INTEGER = 0x02;
const BIT_STRING = 0x03;
const OCTET_STRING = 0x04;
const OID = 0x06;
const BOOLEAN = 0x01;
const UTC_TIME = 0x17;
const GENERALIZED_TIME = 0x18;

/** @param {Uint8Array} bytes @param {number} [at] @returns {Tlv} */
export function readTlv(bytes, at = 0) {
  if (at + 2 > bytes.length) throw new Error("DER: truncated");
  const tag = bytes[at];
  if ((tag & 0x1f) === 0x1f) throw new Error("DER: multi-byte tags are not used here");
  let length = bytes[at + 1];
  let start = at + 2;
  if (length === 0x80) throw new Error("DER: indefinite length");
  if (length > 0x80) {
    const count = length & 0x7f;
    if (count > 4 || start + count > bytes.length) throw new Error("DER: bad length");
    if (bytes[start] === 0) throw new Error("DER: length is not minimal");
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[start + i];
    if (length < 0x80) throw new Error("DER: length is not minimal");
    start += count;
  }
  const end = start + length;
  if (end > bytes.length) throw new Error("DER: truncated");
  return { tag, content: bytes.subarray(start, end), raw: bytes.subarray(at, end), end };
}

/** One element that fills `bytes` exactly. @param {Uint8Array} bytes @param {number} [tag] @returns {Tlv} */
export function readOnly(bytes, tag) {
  const element = readTlv(bytes);
  if (element.end !== bytes.length) throw new Error("DER: bytes after the end");
  if (tag !== undefined && element.tag !== tag) throw new Error("DER: unexpected element");
  return element;
}

/** The elements that fill `content` exactly. @param {Uint8Array} content @returns {Tlv[]} */
export function readAll(content) {
  const out = [];
  let at = 0;
  while (at < content.length) {
    const element = readTlv(content, at);
    out.push(element);
    at = element.end;
  }
  return out;
}

function expect(element, tag, what) {
  if (!element || element.tag !== tag) throw new Error(`DER: ${what} is missing or of the wrong type`);
  return element;
}

/** @param {Tlv} element @returns {string} dotted decimal */
export function oid(element) {
  expect(element, OID, "an object identifier");
  const bytes = element.content;
  if (bytes.length === 0 || bytes[bytes.length - 1] & 0x80) throw new Error("DER: bad object identifier");
  const arcs = [];
  let value = 0;
  let fresh = true;
  for (const byte of bytes) {
    if (fresh && byte === 0x80) throw new Error("DER: bad object identifier");
    fresh = false;
    value = value * 128 + (byte & 0x7f);
    if (value > Number.MAX_SAFE_INTEGER) throw new Error("DER: bad object identifier");
    if (!(byte & 0x80)) {
      arcs.push(value);
      value = 0;
      fresh = true;
    }
  }
  const first = Math.min(Math.floor(arcs[0] / 40), 2);
  return [first, arcs[0] - first * 40, ...arcs.slice(1)].join(".");
}

/** The content octets of an INTEGER, checked to be minimal. @param {Tlv} element @returns {Uint8Array} */
export function integerBytes(element) {
  expect(element, INTEGER, "an integer");
  const bytes = element.content;
  if (bytes.length === 0) throw new Error("DER: empty integer");
  if (bytes.length > 1 && ((bytes[0] === 0 && !(bytes[1] & 0x80)) || (bytes[0] === 0xff && bytes[1] & 0x80))) {
    throw new Error("DER: integer is not minimal");
  }
  return bytes;
}

/** A non-negative INTEGER without its sign octet. @param {Tlv} element @returns {Uint8Array} */
export function unsignedBytes(element) {
  const bytes = integerBytes(element);
  if (bytes[0] & 0x80) throw new Error("DER: negative integer");
  return bytes.length > 1 && bytes[0] === 0 ? bytes.subarray(1) : bytes;
}

/** A small non-negative INTEGER. @param {Tlv} element @returns {number} */
export function smallInteger(element) {
  const bytes = unsignedBytes(element);
  if (bytes.length > 4) throw new Error("DER: integer too large");
  let value = 0;
  for (const byte of bytes) value = value * 256 + byte;
  return value;
}

/** The octets of a BIT STRING with no unused bits. @param {Tlv} element @returns {Uint8Array} */
export function bitString(element) {
  expect(element, BIT_STRING, "a bit string");
  if (element.content.length === 0 || element.content[0] !== 0) throw new Error("DER: bit string is not octet-aligned");
  return element.content.subarray(1);
}

/** Seconds since 1970 of a UTCTime or GeneralizedTime in the form X.509 requires. @param {Tlv} element */
export function time(element) {
  if (!element || (element.tag !== UTC_TIME && element.tag !== GENERALIZED_TIME)) {
    throw new Error("DER: a time is missing");
  }
  const text = ascii(element.content);
  const match =
    element.tag === UTC_TIME
      ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
      : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
  if (!match) throw new Error("DER: a time is not in the form X.509 requires");
  let year = Number(match[1]);
  if (element.tag === UTC_TIME) year += year >= 50 ? 1900 : 2000;
  const [month, day, hour, minute, second] = match.slice(2).map(Number);
  const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    throw new Error("DER: a time is not a real date");
  }
  return date.getTime() / 1000;
}

function ascii(bytes) {
  let text = "";
  for (const byte of bytes) {
    if (byte < 0x20 || byte > 0x7e) throw new Error("DER: text is not printable ASCII");
    text += String.fromCharCode(byte);
  }
  return text;
}

// --- X.509 ---------------------------------------------------------------------------------------

/**
 * @typedef {object} Extension
 * @property {string} id
 * @property {boolean} critical
 * @property {Uint8Array} value  the content of the extension's OCTET STRING
 *
 * @typedef {object} Certificate
 * @property {Uint8Array} der
 * @property {Uint8Array} tbs                 the signed bytes
 * @property {Uint8Array} signatureAlgorithm  the outer AlgorithmIdentifier, as encoded
 * @property {Uint8Array} tbsSignatureAlgorithm the AlgorithmIdentifier inside the signed bytes
 * @property {Uint8Array} signature
 * @property {Uint8Array} serial              content octets of the serial number
 * @property {Uint8Array} issuer              the issuer Name, as encoded
 * @property {Uint8Array} subject             the subject Name, as encoded
 * @property {string[]} subjectCommonNames
 * @property {number} notBefore               seconds since 1970
 * @property {number} notAfter
 * @property {Uint8Array} spki                SubjectPublicKeyInfo, as encoded
 * @property {Extension[]} extensions
 */

/** @param {Uint8Array} der @returns {Certificate} */
export function parseCertificate(der) {
  const certificate = readOnly(der, SEQUENCE);
  const [tbs, signatureAlgorithm, signature, ...rest] = readAll(certificate.content);
  if (rest.length) throw new Error("X.509: unexpected element");
  expect(tbs, SEQUENCE, "tbsCertificate");
  expect(signatureAlgorithm, SEQUENCE, "signatureAlgorithm");
  const fields = readAll(tbs.content);
  let at = 0;
  const version = fields[at];
  if (!version || version.tag !== 0xa0 || smallInteger(readOnly(version.content, INTEGER)) !== 2) {
    throw new Error("X.509: not a version 3 certificate");
  }
  at++;
  const serial = integerBytes(fields[at++]);
  const tbsSignatureAlgorithm = expect(fields[at++], SEQUENCE, "signature").raw;
  const issuer = expect(fields[at++], SEQUENCE, "issuer").raw;
  const validity = readAll(expect(fields[at++], SEQUENCE, "validity").content);
  if (validity.length !== 2) throw new Error("X.509: bad validity");
  const subjectElement = expect(fields[at++], SEQUENCE, "subject");
  const spki = expect(fields[at++], SEQUENCE, "subjectPublicKeyInfo").raw;
  /** @type {Extension[]} */
  let extensions = [];
  for (; at < fields.length; at++) {
    const field = fields[at];
    if (field.tag === 0x81 || field.tag === 0x82) continue; // issuerUniqueID, subjectUniqueID
    if (field.tag !== 0xa3 || at !== fields.length - 1) throw new Error("X.509: unexpected element");
    extensions = parseExtensions(readOnly(field.content, SEQUENCE));
  }
  return {
    der,
    tbs: tbs.raw,
    signatureAlgorithm: signatureAlgorithm.raw,
    tbsSignatureAlgorithm,
    signature: bitString(signature),
    serial,
    issuer,
    subject: subjectElement.raw,
    subjectCommonNames: commonNames(subjectElement),
    notBefore: time(validity[0]),
    notAfter: time(validity[1]),
    spki,
    extensions,
  };
}

function parseExtensions(sequence) {
  return readAll(sequence.content).map((extension) => {
    const parts = readAll(expect(extension, SEQUENCE, "an extension").content);
    const id = oid(parts[0]);
    let critical = false;
    let at = 1;
    if (parts[at] && parts[at].tag === BOOLEAN) {
      const flag = parts[at].content;
      if (flag.length !== 1 || (flag[0] !== 0x00 && flag[0] !== 0xff)) throw new Error("X.509: bad boolean");
      critical = flag[0] === 0xff;
      at++;
    }
    const value = expect(parts[at], OCTET_STRING, "an extension value").content;
    if (parts.length !== at + 1) throw new Error("X.509: bad extension");
    return { id, critical, value };
  });
}

function commonNames(name) {
  const out = [];
  for (const rdn of readAll(name.content)) {
    for (const attribute of readAll(expect(rdn, SET, "a relative distinguished name").content)) {
      const [type, value, ...rest] = readAll(expect(attribute, SEQUENCE, "a name attribute").content);
      if (!value || rest.length) throw new Error("X.509: bad name attribute");
      if (oid(type) !== "2.5.4.3") continue;
      // UTF8String, PrintableString, IA5String: the string types a common name is written in.
      if (value.tag !== 0x0c && value.tag !== 0x13 && value.tag !== 0x16) throw new Error("X.509: bad common name");
      out.push(fromUtf8(value.content));
    }
  }
  return out;
}

/**
 * The key of a SubjectPublicKeyInfo, for the two kinds AMD uses.
 * @param {Uint8Array} spki
 * @returns {{kind: "rsa", modulus: Uint8Array, exponent: Uint8Array} | {kind: "p384", point: Uint8Array}}
 */
export function publicKey(spki) {
  const [algorithm, key, ...rest] = readAll(readOnly(spki, SEQUENCE).content);
  if (!key || rest.length) throw new Error("X.509: bad subjectPublicKeyInfo");
  const [id, parameters] = readAll(expect(algorithm, SEQUENCE, "a key algorithm").content);
  const name = oid(id);
  const bits = bitString(key);
  if (name === "1.2.840.113549.1.1.1" || name === "1.2.840.113549.1.1.10") {
    const [modulus, exponent, ...more] = readAll(readOnly(bits, SEQUENCE).content);
    if (!exponent || more.length) throw new Error("X.509: bad RSA key");
    return { kind: "rsa", modulus: unsignedBytes(modulus), exponent: unsignedBytes(exponent) };
  }
  if (name === "1.2.840.10045.2.1" && parameters && oid(parameters) === "1.3.132.0.34") {
    if (bits.length !== 97 || bits[0] !== 0x04) throw new Error("X.509: bad P-384 key");
    return { kind: "p384", point: bits };
  }
  throw new Error("X.509: a key that is neither RSA nor P-384");
}

// --- the revocation list (RFC 5280 section 5) -----------------------------------------------------

/**
 * @typedef {object} RevocationList
 * @property {Uint8Array} tbs
 * @property {Uint8Array} signatureAlgorithm
 * @property {Uint8Array} tbsSignatureAlgorithm
 * @property {Uint8Array} signature
 * @property {number | null} version      the encoded value: 1 means v2
 * @property {Uint8Array} issuer
 * @property {number} thisUpdate
 * @property {number | null} nextUpdate
 * @property {{serial: Uint8Array, date: number, extensions: Extension[]}[]} revoked
 * @property {Extension[]} extensions
 */

/** @param {Uint8Array} der @returns {RevocationList} */
export function parseRevocationList(der) {
  const list = readOnly(der, SEQUENCE);
  const [tbs, signatureAlgorithm, signature, ...rest] = readAll(list.content);
  if (rest.length) throw new Error("CRL: unexpected element");
  expect(tbs, SEQUENCE, "tbsCertList");
  expect(signatureAlgorithm, SEQUENCE, "signatureAlgorithm");
  const fields = readAll(tbs.content);
  let at = 0;
  let version = null;
  if (fields[at] && fields[at].tag === INTEGER) version = smallInteger(fields[at++]);
  const tbsSignatureAlgorithm = expect(fields[at++], SEQUENCE, "signature").raw;
  const issuer = expect(fields[at++], SEQUENCE, "issuer").raw;
  const thisUpdate = time(fields[at++]);
  let nextUpdate = null;
  if (fields[at] && (fields[at].tag === UTC_TIME || fields[at].tag === GENERALIZED_TIME)) nextUpdate = time(fields[at++]);
  /** @type {RevocationList["revoked"]} */
  let revoked = [];
  if (fields[at] && fields[at].tag === SEQUENCE) {
    revoked = readAll(fields[at++].content).map((entry) => {
      const [serial, date, extensions, ...more] = readAll(expect(entry, SEQUENCE, "a revoked certificate").content);
      if (more.length) throw new Error("CRL: bad entry");
      return {
        serial: integerBytes(serial),
        date: time(date),
        extensions: extensions ? parseExtensions(expect(extensions, SEQUENCE, "entry extensions")) : [],
      };
    });
  }
  /** @type {Extension[]} */
  let extensions = [];
  if (fields[at] && fields[at].tag === 0xa0) extensions = parseExtensions(readOnly(fields[at++].content, SEQUENCE));
  if (at !== fields.length) throw new Error("CRL: unexpected element");
  return {
    tbs: tbs.raw,
    signatureAlgorithm: signatureAlgorithm.raw,
    tbsSignatureAlgorithm,
    signature: bitString(signature),
    version,
    issuer,
    thisUpdate,
    nextUpdate,
    revoked,
    extensions,
  };
}

/**
 * An ECDSA signature `SEQUENCE { r INTEGER, s INTEGER }` as `r || s`, each `size` bytes, which is
 * the form WebCrypto verifies.
 * @param {Uint8Array} der @param {number} size @returns {Uint8Array}
 */
export function ecdsaSignature(der, size) {
  const [r, s, ...rest] = readAll(readOnly(der, SEQUENCE).content);
  if (!s || rest.length) throw new Error("DER: bad ECDSA signature");
  return concat(leftPad(unsignedBytes(r), size), leftPad(unsignedBytes(s), size));
}

function leftPad(bytes, size) {
  if (bytes.length > size) throw new Error("DER: integer too large");
  const out = new Uint8Array(size);
  out.set(bytes, size - bytes.length);
  return out;
}
