// The DER reader is strict: one encoding per value, nothing after the end.

import assert from "node:assert/strict";
import { test } from "node:test";

import { concat, fromHex, toHex } from "../src/bytes.mjs";
import { ecdsaSignature, integerBytes, oid, parseCertificate, parseRevocationList, publicKey, readOnly, readTlv, smallInteger, time } from "../src/der.mjs";
import { jcs } from "../src/jcs.mjs";
import { fixtureBytes, fixturePem } from "./helpers/fixtures.mjs";

test("AMD's certificates and revocation list are read", () => {
  const ark = parseCertificate(fixturePem("ark.pem"));
  assert.deepEqual(ark.subjectCommonNames, ["ARK-Genoa"]);
  assert.equal(toHex(ark.issuer), toHex(ark.subject));
  assert.equal(publicKey(ark.spki).kind, "rsa");
  assert.equal(publicKey(ark.spki).modulus.length, 512);
  const vcek = parseCertificate(fixturePem("vcek_v11.pem"));
  assert.deepEqual(vcek.subjectCommonNames, ["SEV-VCEK"]);
  assert.equal(publicKey(vcek.spki).kind, "p384");
  assert.ok(vcek.extensions.some((extension) => extension.id === "1.3.6.1.4.1.3704.1.4" && extension.value.length === 64));
  const crl = parseRevocationList(fixtureBytes("amd/crl_genoa.der"));
  assert.equal(crl.version, 1);
  assert.deepEqual(crl.revoked.map((entry) => toHex(entry.serial)), ["020001"]);
  assert.ok(crl.nextUpdate > crl.thisUpdate);
});

test("bytes after the end, and encodings that are not DER, are refused", () => {
  const vcek = fixturePem("vcek_v11.pem");
  assert.throws(() => parseCertificate(concat(vcek, Uint8Array.of(0))), /after the end/);
  assert.throws(() => parseCertificate(vcek.subarray(0, vcek.length - 1)), /truncated/);
  assert.throws(() => parseRevocationList(concat(fixtureBytes("amd/crl_genoa.der"), Uint8Array.of(0x30, 0x00))), /after the end/);
  assert.throws(() => readOnly(fromHex("3000ff")), /after the end/);
  assert.throws(() => readTlv(fromHex("3080")), /indefinite/);
  assert.throws(() => readTlv(fromHex("30810100")), /not minimal/); // one byte would do
  assert.throws(() => readTlv(fromHex("3082000100")), /not minimal/); // leading zero
  assert.throws(() => readTlv(fromHex("30")), /truncated/);
  assert.throws(() => readTlv(fromHex("3005aabb")), /truncated/);
  assert.throws(() => readTlv(fromHex("1f8101")), /multi-byte/);
  assert.throws(() => integerBytes(readTlv(fromHex("02020001"))), /not minimal/);
  assert.throws(() => integerBytes(readTlv(fromHex("0200"))), /empty/);
  assert.throws(() => smallInteger(readTlv(fromHex("0201ff"))), /negative/);
  assert.equal(smallInteger(readTlv(fromHex("020200ff"))), 255);
  assert.equal(oid(readTlv(fromHex("06092b060104019c780104"))), "1.3.6.1.4.1.3704.1.4"); // AMD's hwID
  assert.throws(() => oid(readTlv(fromHex("06022b80"))), /object identifier/);
  assert.throws(() => oid(readTlv(fromHex("06032b8001"))), /object identifier/);
});

test("times are read in the one form X.509 allows", () => {
  const utc = (text) => time(readTlv(concat(Uint8Array.of(0x17, text.length), new TextEncoder().encode(text))));
  assert.equal(utc("270115080000Z"), 1_800_000_000);
  assert.equal(utc("700101000000Z"), 0);
  assert.throws(() => utc("2701150800Z"), /form/); // no seconds
  assert.throws(() => utc("270115080000+0100"), /form/);
  assert.throws(() => utc("270231080000Z"), /real date/);
});

test("an ECDSA signature is read as r and s of the curve's size", () => {
  const r = "00" + "ab".repeat(32);
  const s = "01".repeat(31);
  const der = fromHex("30" + (2 + 33 + 2 + 31).toString(16) + "0221" + r + "021f" + s);
  assert.equal(toHex(ecdsaSignature(der, 32)), "ab".repeat(32) + "00" + "01".repeat(31));
  assert.throws(() => ecdsaSignature(concat(der, Uint8Array.of(0)), 32));
  assert.throws(() => ecdsaSignature(der, 16), /too large/);
});

test("the canonical form is the same for every verifier, or refused", () => {
  assert.equal(jcs({ b: [1, "x", null, true], a: { d: "é", c: "\u0001\"" } }), '{"a":{"c":"\\u0001\\"","d":"é"},"b":[1,"x",null,true]}');
  assert.equal(jcs({ B: 1, a: 2, _: 3, 1: 4 }), '{"1":4,"B":1,"_":3,"a":2}');
  assert.throws(() => jcs({ a: 1.5 }), /integer/);
  assert.throws(() => jcs({ a: -0 }), /integer/);
  assert.throws(() => jcs({ a: 2 ** 53 }), /integer/);
  assert.throws(() => jcs({ é: 1 }), /member name/);
  assert.throws(() => jcs({ "a b": 1 }), /member name/);
  assert.throws(() => jcs({ "": 1 }), /member name/);
  assert.throws(() => jcs({ a: "\ud800" }), /surrogate/);
  assert.throws(() => jcs({ a: undefined }), /JSON value/);
});
