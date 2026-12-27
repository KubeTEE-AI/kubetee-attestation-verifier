// Throwaway keys for tests. Nothing here is a real key: every key is made when the tests start
// and is gone when they end.

import { toBase64Url, utf8 } from "../../src/bytes.mjs";
import { jcs } from "../../src/jcs.mjs";

const subtle = globalThis.crypto.subtle;

/** A throwaway Ed25519 key that signs reference documents the way the publisher does. */
export async function referenceSigner() {
  const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const publicKey = toBase64Url(new Uint8Array(await subtle.exportKey("raw", pair.publicKey)));
  return {
    publicKey,
    /** @param {any} document @returns {Promise<any>} a signed copy */
    async sign(document) {
      const unsigned = structuredClone(document);
      delete unsigned.signature;
      const signature = new Uint8Array(await subtle.sign("Ed25519", pair.privateKey, utf8(jcs(unsigned))));
      return {
        ...unsigned,
        signature: {
          alg: "ed25519",
          key_id: "throwaway-test-key",
          canonicalization: "RFC8785-without-signature-member",
          sig: toBase64Url(signature),
        },
      };
    },
  };
}
