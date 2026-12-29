// The wire format against the published test vector of the gateway (test/vector.json, a copy of
// the vector in KubeTEE-AI/litellm), and what a client must refuse in an answer.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { fromBase64Url, fromHex, fromUtf8, toBase64Url, utf8, concat } from "../src/bytes.mjs";
import { KubeTeeE2eeError } from "../src/errors.mjs";
import { MAX_DOCUMENT_BYTES, PATHS, StreamOpener, keyId, openDocument, pad, sealRequest, x25519FromSpki } from "../src/wire.mjs";

const vector = JSON.parse(readFileSync(new URL("./vector.json", import.meta.url), "utf8"));
const publicKey = fromBase64Url(vector.pod_public_key);
const contentKey = fromHex(vector.content_key);
const kids = new Set([vector.kid]);

async function refused(promise, check, pattern) {
  await assert.rejects(Promise.resolve().then(() => promise), (error) => {
    assert.ok(error instanceof KubeTeeE2eeError, `${error}`);
    assert.equal(error.check, check, error.message);
    if (pattern) assert.match(error.message, pattern);
    return true;
  });
}
async function openStream(text, key = fromHex(vector.stream_content_key), chunk = 0) {
  const opener = new StreamOpener(key, kids);
  const bytes = utf8(text);
  const pieces = [];
  if (chunk) for (let at = 0; at < bytes.length; at += chunk) pieces.push(...(await opener.push(bytes.subarray(at, at + chunk))));
  else pieces.push(...(await opener.push(bytes)));
  pieces.push(...(await opener.end()));
  return { meta: opener.meta, body: fromUtf8(concat(...pieces)) };
}

test("the key id is the SHA-256 of the key's SubjectPublicKeyInfo", async () => {
  assert.equal(await keyId(publicKey), vector.kid);
  const spki = toBase64Url(concat(fromHex("302a300506032b656e032100"), publicKey));
  assert.deepEqual(x25519FromSpki(spki), publicKey);
  assert.equal(x25519FromSpki(spki.slice(0, -2)), null);
  assert.equal(x25519FromSpki(toBase64Url(concat(fromHex("302a300506032b6570032100"), publicKey))), null); // Ed25519
  assert.equal(x25519FromSpki("not base64url!"), null);
});

test("the request document is the vector's, byte for byte", async () => {
  const { document } = await sealRequest(PATHS.chat, utf8(vector.request_plaintext), new Map([[vector.kid, publicKey]]), vector.ts, {
    contentKey,
    ephemeral: { [vector.kid]: fromHex(vector.ephemeral_private_key) },
  });
  assert.equal(document, vector.request_document);
});

test("every request gets a new content key and a new encapsulation", async () => {
  const keys = new Map([[vector.kid, publicKey]]);
  const a = await sealRequest(PATHS.chat, utf8("{}"), keys, "1800000000");
  const b = await sealRequest(PATHS.chat, utf8("{}"), keys, "1800000000");
  assert.notDeepEqual(a.contentKey, b.contentKey);
  assert.notEqual(JSON.parse(a.document).recipients[0].wk, JSON.parse(b.document).recipients[0].wk);
  assert.notEqual(JSON.parse(a.document).ct, JSON.parse(b.document).ct);
  assert.match(a.document, /^[\x20-\x5b\x5d-\x7e]+$/); // ASCII, no backslash
});

test("a request is refused before it is built when it cannot be the format", async () => {
  await refused(sealRequest(PATHS.chat, utf8("{}"), new Map(), "1800000000"), "request");
  await refused(sealRequest(PATHS.chat, utf8("{}"), new Map([[vector.kid, publicKey]]), "01800000000"), "request");
  const many = new Map(Array.from({ length: 17 }, (_, i) => [i.toString(16).padStart(64, "0"), publicKey]));
  await refused(sealRequest(PATHS.chat, utf8("{}"), many, "1800000000"), "request");
  // The all-zero key is a point of small order: every shared secret with it is zero.
  await refused(sealRequest(PATHS.chat, utf8("{}"), new Map([[vector.kid, new Uint8Array(32)]]), "1800000000"), "e2ee-key");
});

test("padding hides the exact length", () => {
  assert.equal(pad(new Uint8Array(0)).length, 256);
  assert.equal(pad(new Uint8Array(255)).length, 256);
  assert.equal(pad(new Uint8Array(256)).length, 512);
});

test("the vector's answer opens", async () => {
  const opened = await openDocument(JSON.stringify(vector.response_document), contentKey, kids);
  assert.equal(opened.meta.status, vector.response_status);
  assert.deepEqual(opened.meta.headers, vector.response_headers);
  assert.equal(opened.meta.kid, vector.kid);
  assert.equal(fromUtf8(opened.body), vector.response_body);
});

test("an altered answer is refused", async () => {
  const open = (change, key = contentKey, allowed = kids) => {
    const document = structuredClone(vector.response_document);
    change(document);
    return openDocument(JSON.stringify(document), key, allowed);
  };
  const flip = (text) => text.slice(0, 10) + (text[10] === "A" ? "B" : "A") + text.slice(11);
  await refused(open((d) => (d.data = flip(d.data))), "response", /record 1 does not open/);
  await refused(open((d) => (d.meta = flip(d.meta))), "response", /record 0 does not open/);
  await refused(open((d) => (d.salt = flip(d.salt))), "response", /does not open/);
  await refused(open((d) => ([d.meta, d.data] = [d.data, d.meta])), "response", /does not open/);
  await refused(open((d) => (d.v = "kubetee-e2ee/2")), "response");
  await refused(open((d) => (d.extra = "x")), "response", /member/);
  await refused(open((d) => delete d.kid), "response", /member/);
  await refused(open((d) => (d.data = d.data + "=")), "response", /base64url/);
  await refused(open((d) => (d.salt = "AAAA")), "response", /salt/);
  // The answer of another request: it is encrypted under another content key.
  await refused(open(() => {}, fromHex(vector.stream_content_key)), "response", /does not open/);
  // An answer from a key this request was not encrypted to.
  await refused(open(() => {}, contentKey, new Set(["00".repeat(32)])), "response", /not encrypted to/);
  await refused(openDocument("<html>502</html>", contentKey, kids), "response");
  await refused(openDocument("[]", contentKey, kids), "response");
});

test("the vector's stream opens, whatever the size of the pieces it arrives in", async () => {
  for (const chunk of [0, 1, 7, 100]) {
    const opened = await openStream(vector.response_stream, undefined, chunk);
    assert.equal(opened.body, vector.stream_body);
    assert.equal(opened.meta.status, 200);
  }
  // Keep-alive comments and CRLF line ends of a proxy on the path change nothing.
  const noisy = ": ping\n\n" + vector.response_stream.replaceAll("\n\n", "\r\n\r\n: keep-alive\r\n\r\n");
  assert.equal((await openStream(noisy)).body, vector.stream_body);
});

test("a cut, reordered or altered stream is refused", async () => {
  const events = vector.response_stream.split("\n\n").filter(Boolean);
  assert.ok(events.length >= 4, "the vector's stream has a start, data and an end event");
  const join = (list) => list.map((event) => event + "\n\n").join("");

  // Cut: the end event never arrives.
  await refused(openStream(join(events.slice(0, -1))), "stream-cut", /incomplete/);
  // Cut in the middle of an event: in its JSON, in its "data:" prefix, and right after the prefix.
  await refused(openStream(vector.response_stream.slice(0, vector.response_stream.length - 40)), "stream-cut", /middle of an event/);
  await refused(openStream(join(events.slice(0, 2)) + "dat"), "stream-cut", /middle of an event/);
  await refused(openStream(join(events.slice(0, 2)) + "data:"), "stream-cut", /middle of an event/);
  // The end event without the blank line after it is whole: the answer is complete.
  assert.equal((await openStream(vector.response_stream.trimEnd())).body, vector.stream_body);
  // What is left is a whole event that does not open: altered, not cut.
  await refused(openStream(join(events.slice(0, 2)) + events[1]), "response", /does not open/);
  // Before any start event, half an event is no encrypted answer at all.
  await refused(openStream(events[0].slice(0, 30)), "plain-answer");
  // Only the start event.
  await refused(openStream(join(events.slice(0, 1))), "stream-cut");
  // Nothing at all, or a plain event stream of a model.
  await refused(openStream(""), "plain-answer");
  await refused(openStream('data: {"choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n'), "plain-answer");
  // A data event dropped, two swapped, one repeated.
  await refused(openStream(join([events[0], ...events.slice(2)])), "response", /does not open/);
  await refused(openStream(join([events[0], events[2], events[1], ...events.slice(3)])), "response", /does not open/);
  await refused(openStream(join([events[0], events[1], events[1], ...events.slice(2)])), "response", /does not open/);
  // Something after the final record.
  await refused(openStream(join([...events, events[1]])), "response", /follows the final/);
  // A second start event, an unknown event, an unknown member, another SSE field.
  await refused(openStream(join([events[0], events[0], ...events.slice(1)])), "response");
  await refused(openStream(join([events[0], 'data: {"t":"note","d":"AAAA"}', ...events.slice(1)])), "response");
  await refused(openStream(join([events[0], events[1].replace('{"t"', '{"x":1,"t"'), ...events.slice(2)])), "response", /member/);
  await refused(openStream(join([events[0], "event: message\n" + events[1], ...events.slice(2)])), "response");
  // The stream of another request.
  await refused(openStream(vector.response_stream, contentKey), "response", /does not open/);
});

test("events are split the same way whatever the pieces, line ends included", async () => {
  // The vector's stream with every kind of line end and with comments, in pieces of every small
  // size: the boundary of an event may fall anywhere in a piece, or between two of them.
  const lf = ": ping\n\n" + vector.response_stream.replaceAll("\n\n", "\n\n: keep-alive\n\n");
  const crlf = lf.replaceAll("\n\n", "\r\n\r\n");
  const mixed = lf.replaceAll("\n\n", "\r\n\n");
  const other = lf.replaceAll("\n\n", "\n\r\n");
  for (const text of [lf, crlf, mixed, other]) {
    for (const chunk of [1, 2, 3, 4, 5, 6, 7, 11, 64, 1000]) {
      assert.equal((await openStream(text, undefined, chunk)).body, vector.stream_body, `pieces of ${chunk}`);
    }
  }
  // A stream cut inside an event is still told from one that ended between two events.
  const cut = vector.response_stream.slice(0, vector.response_stream.lastIndexOf("data:") + 20);
  for (const chunk of [0, 1, 3, 50]) await refused(openStream(cut, undefined, chunk), "stream-cut", /middle of an event/);
});

test("an event that never ends costs time in proportion to its size", async () => {
  // 8 MiB without the blank line that ends an event, in pieces of 512 bytes. Looking at all of it
  // again for every piece would take tens of seconds.
  const opener = new StreamOpener(fromHex(vector.stream_content_key), kids);
  await opener.push(utf8(vector.response_stream.slice(0, vector.response_stream.indexOf("\n\n") + 2) + "data: "));
  const piece = utf8("a".repeat(512));
  const started = performance.now();
  for (let sent = 0; sent < 8 * 1024 * 1024; sent += piece.length) await opener.push(piece);
  await refused(opener.end(), "stream-cut", /middle of an event/);
  const took = performance.now() - started;
  assert.ok(took < 3000, `took ${Math.round(took)} ms`);
});

const MIB = 1024 * 1024;

test("a request may be as large as the gateway takes, and a larger one is refused before it is encrypted", async () => {
  assert.equal(MAX_DOCUMENT_BYTES, 512 * MIB);
  const keys = new Map([[vector.kid, publicKey]]);
  const { document } = await sealRequest(PATHS.chat, new Uint8Array(24 * MIB), keys, vector.ts);
  assert.ok(document.length > 32 * MIB);
  // 384 MiB of content is 512 MiB of base64url, without what is around it. Only its length is looked at:
  // an engine has no string for the document, and nothing here can be read.
  const large = Object.freeze({ length: 384 * MIB });
  await refused(sealRequest(PATHS.chat, large, keys, vector.ts), "request", /the document is over 512 MB/);
});

test("a request that the JavaScript engine has no room for is refused as too large", async (t) => {
  const real = globalThis.btoa;
  t.mock.method(globalThis, "btoa", (text) => {
    if (text.length > 1000) throw new RangeError("Invalid string length");
    return real(text);
  });
  await refused(sealRequest(PATHS.chat, new Uint8Array(2000), new Map([[vector.kid, publicKey]]), vector.ts), "request", /too large for this browser/);
});

test("a stream event is held up to 32 MiB, whatever the size of a request", async () => {
  const opener = new StreamOpener(contentKey, kids);
  const piece = utf8(`data: ${"x".repeat(MIB - 6)}`);
  const more = utf8("x".repeat(MIB));
  await opener.push(piece);
  for (let held = 1; held < 32; held++) await opener.push(more);
  await refused(opener.push(utf8("x")), "response", /a stream event is too large/);
});
