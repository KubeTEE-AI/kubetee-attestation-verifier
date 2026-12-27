// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// Byte helpers. Every decoder here refuses input that is not exactly its alphabet: a value that
// decodes "more or less" is a value two verifiers can read differently.

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** @param {string} text @returns {Uint8Array} */
export function utf8(text) {
  return encoder.encode(text);
}

/** Strict UTF-8 decoding: malformed bytes throw. @param {Uint8Array} bytes @returns {string} */
export function fromUtf8(bytes) {
  return decoder.decode(bytes);
}

/** @param {...Uint8Array} parts @returns {Uint8Array} */
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/**
 * Gathers a body that arrives in pieces into one array. The pieces are copied as they come and
 * not kept: a body that arrives one byte at a time costs its size, not one object for each piece,
 * and their number is not limited by how many arguments a function call takes.
 */
export class ByteCollector {
  constructor() {
    this.buffer = new Uint8Array(4096);
    this.length = 0;
  }

  /** @param {Uint8Array} part */
  push(part) {
    const needed = this.length + part.length;
    if (needed > this.buffer.length) {
      const grown = new Uint8Array(Math.max(needed, this.buffer.length * 2));
      grown.set(this.buffer.subarray(0, this.length));
      this.buffer = grown;
    }
    this.buffer.set(part, this.length);
    this.length = needed;
  }

  /** @returns {Uint8Array} what was gathered, in an array of exactly its size */
  bytes() {
    return this.buffer.slice(0, this.length);
  }
}

/** @param {Uint8Array} a @param {Uint8Array} b @returns {boolean} */
export function equal(a, b) {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}

/** @param {Uint8Array} bytes @returns {string} lower-case hex */
export function toHex(bytes) {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** @param {unknown} text @param {number} [bytes] @returns {text is string} */
export function isLowerHex(text, bytes) {
  return (
    typeof text === "string" &&
    text.length % 2 === 0 &&
    (bytes === undefined || text.length === bytes * 2) &&
    /^[0-9a-f]*$/.test(text)
  );
}

/** Hex of either case. @param {string} text @returns {Uint8Array} */
export function fromHex(text) {
  if (typeof text !== "string" || text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) {
    throw new TypeError("not hexadecimal");
  }
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function binary(bytes) {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return text;
}

function fromBinary(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

/** base64url without padding (RFC 4648 section 5). @param {Uint8Array} bytes @returns {string} */
export function toBase64Url(bytes) {
  return btoa(binary(bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/**
 * base64url without padding, and nothing else: padding, the standard alphabet, white space and a
 * length no encoder produces are refused.
 * @param {string} text @returns {Uint8Array}
 */
export function fromBase64Url(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new TypeError("not base64url without padding");
  }
  const padded = text.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const out = fromBinary(atob(padded));
  if (toBase64Url(out) !== text) throw new TypeError("not canonical base64url");
  return out;
}

/** Standard base64 with padding. @param {string} text @returns {Uint8Array} */
export function fromBase64(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new TypeError("not base64");
  }
  return fromBinary(atob(text));
}

/**
 * Base64 as the attestation envelope carries it in fields a JSON printer may have wrapped: white
 * space is dropped, then the value is read as base64url or standard base64, padded or not.
 * @param {string} text @returns {Uint8Array}
 */
export function fromAnyBase64(text) {
  if (typeof text !== "string") throw new TypeError("not base64");
  const cleaned = text.replace(/\s+/g, "").replace(/=+$/, "");
  if (!/^[A-Za-z0-9+/_-]*$/.test(cleaned) || cleaned.length % 4 === 1) throw new TypeError("not base64");
  if (/[+/]/.test(cleaned) && /[-_]/.test(cleaned)) throw new TypeError("not base64");
  const standard = cleaned.replaceAll("-", "+").replaceAll("_", "/");
  return fromBinary(atob(standard + "=".repeat((4 - (standard.length % 4)) % 4)));
}

/** A non-negative integer as `length` big-endian bytes. @param {number} value @param {number} length */
export function bigEndian(value, length) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError("not a non-negative integer");
  const out = new Uint8Array(length);
  for (let i = length - 1; i >= 0; i--) {
    out[i] = value % 256;
    value = Math.floor(value / 256);
  }
  if (value !== 0) throw new RangeError("the integer does not fit");
  return out;
}

/** @param {Uint8Array} bytes @param {"SHA-256" | "SHA-384"} algorithm @returns {Promise<Uint8Array>} */
export async function digest(algorithm, bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest(algorithm, bytes));
}

/** @param {number} length @returns {Uint8Array} */
export function randomBytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}
