// A client under test: the code of the library with the synthetic world's trust roots and a clock
// the test moves.

import { PINNED_TRUST, createClientWithTrust } from "../../src/client.mjs";
import { KubeTeeE2eeError } from "../../src/errors.mjs";
import assert from "node:assert/strict";

export const ENDPOINT = "https://app.example.test/api/kubetee";

/** A clock at the world's time. */
export const clockOf = (world) => ({ ms: world.now * 1000 });

export function clientFor(world, { fetch = world.fetch, publicFetch = world.publicFetch, headers = { authorization: `Bearer ${world.apiKey}` }, clock = clockOf(world), storage, gateway = world.gateway } = {}) {
  const trust = {
    ...PINNED_TRUST,
    ...world.trust,
    now: () => clock.ms,
    sleep: async (ms) => {
      clock.ms += ms;
      clock.slept = (clock.slept ?? 0) + ms;
    },
  };
  return createClientWithTrust({ gateway, endpoint: ENDPOINT, fetch, publicFetch, headers, storage }, trust);
}

/**
 * The application's server between the browser and the gateway, as an attacker: `request` may
 * answer in the gateway's place (return a Response), `response` may replace the gateway's answer.
 */
export function inTheMiddle(world, { request, response } = {}) {
  return async (url, init) => {
    const own = await request?.(String(url), init);
    if (own) return own;
    const genuine = await world.fetch(url, init);
    return (await response?.(genuine, String(url), init)) ?? genuine;
  };
}

export async function refused(promise, check, pattern) {
  let caught;
  await assert.rejects(promise, (error) => {
    assert.ok(error instanceof KubeTeeE2eeError, `${error?.stack ?? error}`);
    assert.equal(error.check, check, error.message);
    if (pattern) assert.match(error.message, pattern);
    caught = error;
    return true;
  });
  return caught;
}

export const chatRequests = (world) => world.log.filter((entry) => entry.method === "POST");
export const isChat = (url, init) => (init?.method ?? "GET") === "POST" && url.endsWith("/v1/chat/completions");
export const isAttestation = (url) => url.includes("/v1/attestation");
