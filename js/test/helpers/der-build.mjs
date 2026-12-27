// A small DER writer for the tests: enough to make certificates and a revocation list that look
// like AMD's, signed by throwaway keys.

import { concat, utf8 } from "../../src/bytes.mjs";

/** @param {number} tag @param {...Uint8Array} content */
export function tlv(tag, ...content) {
  const body = concat(...content);
  let length;
  if (body.length < 0x80) length = Uint8Array.of(body.length);
  else {
    const bytes = [];
    for (let rest = body.length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
    length = Uint8Array.of(0x80 | bytes.length, ...bytes);
  }
  return concat(Uint8Array.of(tag), length, body);
}

export const sequence = (...content) => tlv(0x30, ...content);
export const set = (...content) => tlv(0x31, ...content);
export const octetString = (bytes) => tlv(0x04, bytes);
export const bitString = (bytes) => tlv(0x03, Uint8Array.of(0), bytes);
export const boolean = (value) => tlv(0x01, Uint8Array.of(value ? 0xff : 0x00));
export const utf8String = (text) => tlv(0x0c, utf8(text));
export const explicit = (number, ...content) => tlv(0xa0 | number, ...content);

/** A non-negative INTEGER from a number or from big-endian bytes. */
export function integer(value) {
  let bytes;
  if (typeof value === "number") {
    bytes = [];
    for (let rest = value; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
    if (bytes.length === 0) bytes = [0];
  } else {
    bytes = [...value];
    while (bytes.length > 1 && bytes[0] === 0) bytes.shift();
  }
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Uint8Array.from(bytes));
}

/** @param {string} dotted */
export function oid(dotted) {
  const arcs = dotted.split(".").map(Number);
  const bytes = [];
  for (const arc of [arcs[0] * 40 + arcs[1], ...arcs.slice(2)]) {
    const group = [arc % 128];
    for (let rest = Math.floor(arc / 128); rest > 0; rest = Math.floor(rest / 128)) group.unshift((rest % 128) | 0x80);
    bytes.push(...group);
  }
  return tlv(0x06, Uint8Array.from(bytes));
}

/** UTCTime of seconds since 1970. */
export function utcTime(seconds) {
  const text = new Date(seconds * 1000).toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z";
  return tlv(0x17, utf8(text));
}

/** A distinguished name with an organisational unit and one common name, as AMD's are. */
export const name = (commonName) =>
  sequence(
    set(sequence(oid("2.5.4.11"), utf8String("Throwaway test authority"))),
    set(sequence(oid("2.5.4.3"), utf8String(commonName))),
  );

/** One certificate extension. `value` is the content of its OCTET STRING. */
export const extension = (id, value, critical = false) =>
  sequence(oid(id), ...(critical ? [boolean(true)] : []), octetString(value));
