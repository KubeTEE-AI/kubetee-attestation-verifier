// The public fixtures of the Rust verifier (../tests/fixtures): frozen evidence of the production
// gateway, AMD's certificates and revocation lists, and signed reference documents. Read only.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../../../tests/fixtures/", import.meta.url);

/** @param {string} name @returns {Uint8Array} */
export function fixtureBytes(name) {
  return new Uint8Array(readFileSync(fileURLToPath(new URL(name, root))));
}

/** @param {string} name @returns {string} */
export function fixtureText(name) {
  return readFileSync(fileURLToPath(new URL(name, root)), "utf8");
}

/** @param {string} name @returns {any} */
export function fixtureJson(name) {
  return JSON.parse(fixtureText(name));
}

/** @param {string} name @returns {Uint8Array} the DER of the first certificate of a PEM file */
export function fixturePem(name) {
  const body = fixtureText(name).split("-----BEGIN CERTIFICATE-----")[1].split("-----END CERTIFICATE-----")[0];
  return new Uint8Array(Buffer.from(body.replace(/\s+/g, ""), "base64"));
}

/** 2026-12-08T00:00:00Z: inside the validity of the frozen AMD revocation lists. */
export const FIXTURE_NOW = 1_796_688_000;
