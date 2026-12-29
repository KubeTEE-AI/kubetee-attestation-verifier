// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// The wire format `kubetee-e2ee/1`: sealing a request to the gateway's keys and opening its answer.
// The format is specified in CLIENT-E2EE.md of the gateway (KubeTEE-AI/litellm,
// tools/kubetee-litellm-overlay). Nothing here decides whether a key may be used: that is the
// attestation check. This file only encrypts to the keys it is given and opens what comes back.
//
// HPKE base mode (RFC 9180) with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM is
// written out from WebCrypto's X25519, HMAC-SHA256 and AES-GCM.

import { bigEndian, concat, digest, fromBase64Url, fromHex, fromUtf8, isLowerHex, randomBytes, toBase64Url, toHex, utf8 } from "./bytes.mjs";
import { fail } from "./errors.mjs";

const subtle = globalThis.crypto.subtle;

export const VERSION = "kubetee-e2ee/1";
export const SUITE = "hpke-base-x25519-hkdf-sha256-aes-256-gcm";
export const CONTENT_TYPE = "application/kubetee-e2ee+json";
/**
 * The routes that take an encrypted request, by the name of the client's method. Each has this one
 * name: it is part of what is encrypted, so a request opens on its own route only.
 */
export const PATHS = Object.freeze({
  chat: "/v1/chat/completions",
  responses: "/v1/responses",
  messages: "/v1/messages",
  embeddings: "/v1/embeddings",
  decisions: "/v1/decisions",
  systemone: "/v1/systemone",
  images: "/v1/images/generations",
});
/** The gateway refuses a request with more recipients. */
export const MAX_RECIPIENTS = 16;
/**
 * The gateway refuses a larger request document: 512 MB, as for a plain request. It carries about 384 MB
 * of JSON. A gateway with less memory may take less, and answers that itself.
 */
export const MAX_DOCUMENT_BYTES = 512 * 1024 * 1024;
/** The most of one stream event that is held, in characters. An event is a few kilobytes. */
const MAX_EVENT_LENGTH = 32 * 1024 * 1024;

const SPKI_PREFIX = fromHex("302a300506032b656e032100");
const PKCS8_PREFIX = fromHex("302e020100300506032b656e04220420");
const PAD_BLOCK = 256;
const ZERO_SALT = new Uint8Array(32);
const EMPTY = new Uint8Array(0);

// --- HKDF (RFC 5869) and HPKE base mode (RFC 9180) ---------------------------------------------------

async function hmac(key, data) {
  const imported = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", imported, data));
}
const extract = (salt, ikm) => hmac(salt.length ? salt : ZERO_SALT, ikm);
async function expand(prk, info, length) {
  let out = EMPTY;
  let block = EMPTY;
  for (let counter = 1; out.length < length; counter++) {
    block = await hmac(prk, concat(block, info, Uint8Array.of(counter)));
    out = concat(out, block);
  }
  return out.slice(0, length);
}
async function hkdf(ikm, salt, info, length) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8));
}

const KEM_SUITE = concat(utf8("KEM"), bigEndian(0x0020, 2));
const HPKE_SUITE = concat(utf8("HPKE"), bigEndian(0x0020, 2), bigEndian(0x0001, 2), bigEndian(0x0002, 2));
const labeledExtract = (salt, label, ikm, suite) => extract(salt, concat(utf8("HPKE-v1"), suite, utf8(label), ikm));
const labeledExpand = (prk, label, info, length, suite) =>
  expand(prk, concat(bigEndian(length, 2), utf8("HPKE-v1"), suite, utf8(label), info), length);

/**
 * `enc || ciphertext` of `plaintext` for the X25519 key `recipient` (32 raw bytes).
 * `ephemeral` fixes the sender's private key: for the test vector only.
 */
async function hpkeSeal(recipient, info, plaintext, ephemeral) {
  const recipientKey = await subtle.importKey("raw", recipient, { name: "X25519" }, true, []);
  let senderPrivate;
  let senderPublic;
  if (ephemeral) {
    senderPrivate = await subtle.importKey("pkcs8", concat(PKCS8_PREFIX, ephemeral), { name: "X25519" }, true, ["deriveBits"]);
    senderPublic = fromBase64Url(/** @type {string} */ ((await subtle.exportKey("jwk", senderPrivate)).x));
  } else {
    const pair = /** @type {CryptoKeyPair} */ (await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]));
    senderPrivate = pair.privateKey;
    senderPublic = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  }
  // RFC 9180 section 7.1.4: a shared secret of all zero bytes means the recipient's key is a point
  // of small order; such a key is refused. Some WebCrypto implementations refuse it themselves.
  let dh;
  try {
    dh = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: recipientKey }, senderPrivate, 256));
  } catch (error) {
    return fail("e2ee-key", "the gateway key is not a valid X25519 key", { cause: error });
  }
  if (dh.every((byte) => byte === 0)) fail("e2ee-key", "the gateway key is not a valid X25519 key");
  const eaePrk = await labeledExtract(EMPTY, "eae_prk", dh, KEM_SUITE);
  const sharedSecret = await labeledExpand(eaePrk, "shared_secret", concat(senderPublic, recipient), 32, KEM_SUITE);
  const context = concat(
    Uint8Array.of(0),
    await labeledExtract(EMPTY, "psk_id_hash", EMPTY, HPKE_SUITE),
    await labeledExtract(EMPTY, "info_hash", info, HPKE_SUITE),
  );
  const secret = await labeledExtract(sharedSecret, "secret", EMPTY, HPKE_SUITE);
  const key = await labeledExpand(secret, "key", context, 32, HPKE_SUITE);
  const nonce = await labeledExpand(secret, "base_nonce", context, 12, HPKE_SUITE);
  const imported = await subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  const sealed = await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: EMPTY, tagLength: 128 }, imported, plaintext);
  return concat(senderPublic, new Uint8Array(sealed));
}

// --- padding -------------------------------------------------------------------------------------------

const paddedLength = (length, block) => length + 1 + ((block - ((length + 1) % block)) % block);

/** The content, one byte 0x80, then zero bytes up to the next multiple of the block. */
export function pad(content, block = PAD_BLOCK) {
  const out = new Uint8Array(paddedLength(content.length, block));
  out.set(content);
  out[content.length] = 0x80;
  return out;
}

function unpad(padded) {
  let end = padded.length;
  while (end > 0 && padded[end - 1] === 0) end--;
  if (end === 0 || padded[end - 1] !== 0x80) fail("response", "a decrypted record is not padded as the format says");
  return padded.subarray(0, end - 1);
}

// --- keys ------------------------------------------------------------------------------------------------

/** The key id of an X25519 public key: hex SHA-256 of its 44-byte SubjectPublicKeyInfo. */
export async function keyId(publicKey) {
  return toHex(await digest("SHA-256", concat(SPKI_PREFIX, publicKey)));
}

/**
 * The 32-byte X25519 key of a base64url SubjectPublicKeyInfo, or null when it is not exactly the
 * 44-byte X25519 form.
 * @param {string} spkiB64Url @returns {Uint8Array | null}
 */
export function x25519FromSpki(spkiB64Url) {
  let spki;
  try {
    spki = fromBase64Url(spkiB64Url);
  } catch {
    return null;
  }
  if (spki.length !== 44) return null;
  for (let i = 0; i < SPKI_PREFIX.length; i++) if (spki[i] !== SPKI_PREFIX[i]) return null;
  return spki.slice(SPKI_PREFIX.length);
}

// --- the request ----------------------------------------------------------------------------------------

/**
 * Seal one request to every key in `keys`.
 *
 * @param {string} path  the route the request is for, one of `PATHS`
 * @param {Uint8Array} plaintext  the request as JSON in UTF-8
 * @param {Map<string, Uint8Array>} keys  key id -> 32-byte X25519 public key; every one of them
 *        must have passed the attestation check
 * @param {string} ts  the client's time in Unix seconds, decimal
 * @param {{contentKey?: Uint8Array, ephemeral?: Record<string, Uint8Array>}} [fixed]  for the test vector only
 * @returns {Promise<{document: string, contentKey: Uint8Array}>}  the request document and the
 *          content key that opens the answer. A content key is used for one document.
 */
export async function sealRequest(path, plaintext, keys, ts, fixed = {}) {
  if (keys.size < 1 || keys.size > MAX_RECIPIENTS) fail("request", `a request names 1 to ${MAX_RECIPIENTS} keys`);
  if (!/^[1-9][0-9]*$/.test(ts)) fail("request", "the time is not Unix seconds in decimal");
  const contentKey = fixed.contentKey ?? randomBytes(32);
  const recipients = [];
  for (const [kid, publicKey] of keys) {
    if (!isLowerHex(kid, 32) || publicKey.length !== 32) fail("request", "a gateway key is malformed");
    const wrapped = await hpkeSeal(publicKey, utf8(`${VERSION} key ${kid}`), contentKey, fixed.ephemeral?.[kid]);
    recipients.push({ kid, wk: toBase64Url(wrapped) });
  }
  // Only ASCII without a backslash, as the gateway requires: key ids are hex, the rest is base64url.
  const write = (ct) => JSON.stringify({ v: VERSION, ts, recipients, ct });
  // The size is known before anything is encrypted: a request that is too large costs no memory.
  if (write("").length + Math.ceil(((paddedLength(plaintext.length, PAD_BLOCK) + 16) * 4) / 3) > MAX_DOCUMENT_BYTES) {
    fail("request", "the request is too large to be sent encrypted (the document is over 512 MB)");
  }
  const key = await hkdf(contentKey, ZERO_SALT, utf8(`${VERSION} request key`), 32);
  const iv = await hkdf(contentKey, ZERO_SALT, utf8(`${VERSION} request iv`), 12);
  const aad = utf8(`${VERSION}\nrequest\nPOST\n${path}\n${ts}`);
  const imported = await subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  try {
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, imported, pad(plaintext)));
    return { document: write(toBase64Url(ct)), contentKey };
  } catch (error) {
    // What an engine throws when it has no string or no memory of that length.
    if (error instanceof RangeError) fail("request", "the request is too large for this browser to encrypt");
    throw error;
  }
}

// --- the answer -----------------------------------------------------------------------------------------

/**
 * @typedef {object} Meta  the authenticated first record of an answer
 * @property {number} status                    the HTTP status of the gateway's answer
 * @property {string} contentType               of the decrypted body
 * @property {Record<string, string>} headers   the response headers that were not sent in clear
 * @property {string} kid                       the key id of the instance that opened the request
 */

/** Opens the records of one answer, in order. */
class RecordOpener {
  /** @param {Uint8Array} contentKey @param {Uint8Array} salt */
  static async create(contentKey, salt) {
    if (salt.length !== 32) fail("response", "the answer's salt is not 32 bytes");
    const opener = new RecordOpener();
    const key = await hkdf(contentKey, salt, utf8(`${VERSION} response key`), 32);
    opener.key = await subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
    opener.iv = await hkdf(contentKey, salt, utf8(`${VERSION} response iv`), 12);
    opener.next = 0;
    opener.finished = false;
    return opener;
  }

  /** @param {Uint8Array} record @param {boolean} final @returns {Promise<Uint8Array>} */
  async open(record, final) {
    if (this.finished) fail("response", "a record follows the final one: the answer was altered");
    const nonce = this.iv.slice();
    const counter = bigEndian(this.next, 12);
    for (let i = 0; i < 12; i++) nonce[i] ^= counter[i];
    const aad = utf8(`${VERSION}\nresponse\n${this.next}\n${final ? "final" : "more"}`);
    let opened;
    try {
      opened = await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, this.key, record);
    } catch {
      return fail(
        "response",
        `record ${this.next} does not open: the answer was altered, is out of order, or is not the answer to this request`,
      );
    }
    this.next += 1;
    this.finished = final;
    return unpad(new Uint8Array(opened));
  }
}

function field(node, name, what) {
  const value = node[name];
  if (typeof value !== "string") fail("response", `${what} has no ${name}`);
  try {
    return fromBase64Url(value);
  } catch {
    return fail("response", `${what}.${name} is not base64url`);
  }
}

function exactly(node, names, what) {
  if (node === null || typeof node !== "object" || Array.isArray(node)) fail("response", `${what} is not a JSON object`);
  const keys = Object.keys(node);
  if (keys.length !== names.length || !names.every((name) => Object.hasOwn(node, name))) {
    fail("response", `${what} has a member the format does not have, or lacks one: the answer was altered`);
  }
}

/**
 * The meta record. It is authenticated by the content key, so it comes from an instance that
 * could unwrap that key. `kid` must be one of the keys this request was wrapped to.
 * @param {Uint8Array} content @param {ReadonlySet<string>} kids @returns {Meta}
 */
function readMeta(content, kids) {
  let meta;
  try {
    meta = JSON.parse(fromUtf8(content));
  } catch {
    return fail("response", "the meta record is not JSON");
  }
  if (meta === null || typeof meta !== "object" || Array.isArray(meta)) fail("response", "the meta record is not a JSON object");
  if (!Number.isInteger(meta.status) || meta.status < 100 || meta.status > 599) fail("response", "the meta record has no HTTP status");
  if (typeof meta.content_type !== "string") fail("response", "the meta record has no content type");
  const headers = meta.headers;
  if (headers === null || typeof headers !== "object" || Array.isArray(headers)) fail("response", "the meta record has no headers");
  /** @type {Record<string, string>} */
  const copied = {};
  for (const [name, value] of Object.entries(headers)) {
    if (typeof value !== "string") fail("response", "a header in the meta record is not a string");
    copied[name.toLowerCase()] = value;
  }
  if (typeof meta.kid !== "string" || !kids.has(meta.kid)) {
    fail("response", "the answer names a key this request was not encrypted to");
  }
  return { status: meta.status, contentType: meta.content_type, headers: copied, kid: meta.kid };
}

/**
 * Open an answer that is not a stream.
 * @param {string} text  the response body
 * @param {Uint8Array} contentKey  of the request this answers
 * @param {ReadonlySet<string>} kids  the key ids that request was wrapped to
 * @returns {Promise<{meta: Meta, body: Uint8Array}>}
 */
export async function openDocument(text, contentKey, kids) {
  let document;
  try {
    document = JSON.parse(text);
  } catch {
    return fail("response", "the answer is not a JSON document");
  }
  exactly(document, ["v", "kid", "salt", "meta", "data"], "the answer");
  if (document.v !== VERSION) fail("response", `the answer is not ${VERSION}`);
  // `kid` beside the records is a hint for the application in the middle. It is not authenticated
  // and not acted on; the one in the meta record is.
  if (typeof document.kid !== "string") fail("response", "the answer has no kid");
  const opener = await RecordOpener.create(contentKey, field(document, "salt", "the answer"));
  const meta = readMeta(await opener.open(field(document, "meta", "the answer"), false), kids);
  const body = await opener.open(field(document, "data", "the answer"), true);
  return { meta, body };
}

function isJson(text) {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * Cuts a text that arrives in pieces into the events of an event stream: an event ends with a
 * blank line, written with LF or CRLF. Each piece is looked at once. What has arrived of an
 * unfinished event is kept as the pieces it came in and is put together only when its end is
 * found, so an event of many pieces costs time in proportion to its size.
 */
export class EventSplitter {
  constructor() {
    /** The pieces of the unfinished event. @type {string[]} */
    this.parts = [];
    /** Its length so far, in UTF-16 code units. */
    this.held = 0;
    /** Its last three characters: the end of an event may lie across two pieces. */
    this.tail = "";
  }

  /**
   * @param {string} text  the next piece
   * @returns {string[]} the events that ended in this piece, without their blank line
   */
  push(text) {
    const blocks = [];
    let piece = text;
    for (;;) {
      // An end that was already there would have been found before, so a match ends in `piece`.
      const probe = this.tail + piece;
      const match = /\r?\n\r?\n/.exec(probe);
      if (!match) {
        if (piece !== "") this.parts.push(piece);
        this.held += piece.length;
        this.tail = probe.slice(-3);
        return blocks;
      }
      const start = match.index - this.tail.length; // in `piece`; negative when the end began in the tail
      let block = this.parts.join("") + piece.slice(0, Math.max(start, 0));
      if (start < 0) block = block.slice(0, start);
      blocks.push(block);
      piece = piece.slice(start + match[0].length);
      this.parts = [];
      this.held = 0;
      this.tail = "";
    }
  }

  /** What has arrived of an event that has not ended. @returns {string} */
  rest() {
    return this.parts.join("");
  }
}

/**
 * Opens an encrypted event stream as it arrives. Feed it the bytes of the HTTP body with `push`,
 * call `end` when the body ends. Both return the decrypted pieces of the inner body, in order.
 * A stream that ends without its `end` event was cut: `end` then throws `stream-cut`.
 */
export class StreamOpener {
  /** @param {Uint8Array} contentKey @param {ReadonlySet<string>} kids */
  constructor(contentKey, kids) {
    this.contentKey = contentKey;
    this.kids = kids;
    this.decoder = new TextDecoder("utf-8", { fatal: true });
    this.splitter = new EventSplitter();
    /** @type {RecordOpener | null} */
    this.opener = null;
    /** @type {Meta | null} */
    this.meta = null;
  }

  /** @param {Uint8Array} bytes @returns {Promise<Uint8Array[]>} */
  async push(bytes) {
    let text;
    try {
      text = this.decoder.decode(bytes, { stream: true });
    } catch {
      return fail("response", "the stream is not text");
    }
    const blocks = this.splitter.push(text);
    // An event of megabytes is not this format; bound what is held and what is opened.
    if (this.splitter.held > MAX_EVENT_LENGTH || blocks.some((block) => block.length > MAX_EVENT_LENGTH)) {
      fail("response", "a stream event is too large");
    }
    const pieces = [];
    for (const block of blocks) {
      const piece = await this.event(block);
      if (piece && piece.length) pieces.push(piece);
    }
    return pieces;
  }

  /** @returns {Promise<Uint8Array[]>} */
  async end() {
    let rest = [];
    const buffered = this.splitter.rest();
    if (buffered.trim() !== "") {
      // The connection ended without the blank line that ends an event. What is left is read if it
      // is a whole event. If it is the beginning of one (a line that is not yet "data:" and JSON),
      // the stream was cut inside that event: nothing of it is used, and the answer is incomplete.
      const lines = buffered.split(/\r?\n/).filter((line) => line !== "" && !line.startsWith(":"));
      const begun = lines.length === 1 && ("data:".startsWith(lines[0]) || (lines[0].startsWith("data:") && !isJson(lines[0].slice(5))));
      if (begun && this.opener && !this.opener.finished) {
        fail("stream-cut", "the stream ended in the middle of an event: the answer is incomplete");
      }
      rest = await this.push(utf8("\n\n"));
    }
    if (!this.opener) fail("plain-answer", "the stream holds no encrypted answer");
    if (!this.opener.finished) fail("stream-cut", "the stream ended without its end event: the answer is incomplete");
    return rest;
  }

  /** @param {string} block @returns {Promise<Uint8Array | null>} */
  async event(block) {
    // Comment lines (keep-alives a proxy adds) carry nothing and are dropped unread.
    const lines = block.split(/\r?\n/).filter((line) => line !== "" && !line.startsWith(":"));
    if (lines.length === 0) return null;
    if (lines.length !== 1 || !lines[0].startsWith("data:")) {
      fail(this.opener ? "response" : "plain-answer", "the stream holds something that is not an encrypted event");
    }
    let event;
    try {
      event = JSON.parse(lines[0].slice(5));
    } catch {
      return fail(this.opener ? "response" : "plain-answer", "a stream event is not JSON: the stream is not an encrypted answer");
    }
    if (event === null || typeof event !== "object" || Array.isArray(event)) {
      fail(this.opener ? "response" : "plain-answer", "a stream event is not a JSON object");
    }
    if (!this.opener) {
      if (event.t !== "start") fail("plain-answer", "the stream does not start with an encrypted start event");
      exactly(event, ["t", "v", "kid", "salt", "meta"], "the start event");
      if (event.v !== VERSION) fail("response", `the stream is not ${VERSION}`);
      if (typeof event.kid !== "string") fail("response", "the start event has no kid");
      const opener = await RecordOpener.create(this.contentKey, field(event, "salt", "the start event"));
      this.meta = readMeta(await opener.open(field(event, "meta", "the start event"), false), this.kids);
      this.opener = opener;
      return null;
    }
    if (event.t !== "data" && event.t !== "end") fail("response", "an encrypted stream holds start, data and end events only");
    exactly(event, ["t", "d"], "a stream event");
    const content = await this.opener.open(field(event, "d", "a stream event"), event.t === "end");
    if (event.t === "end" && content.length !== 0) fail("response", "the end event carries content");
    return content;
  }
}
