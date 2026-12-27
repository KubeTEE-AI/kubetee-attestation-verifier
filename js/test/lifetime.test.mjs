// How long a verified key is used, and what ends its use before the hour: a newer published list,
// a newer AMD revocation list, an answer that was held back, a second tab on the same storage.

import assert from "node:assert/strict";
import { afterEach, before, test } from "node:test";

import { chatRequests, clientFor, clockOf, inTheMiddle, isAttestation, isChat, refused } from "./helpers/client.mjs";
import { NOW, REFERENCE_URL, makeWorld } from "./helpers/synthetic.mjs";

const ask = (content = "made-up text", extra = {}) => ({ model: "example-model", messages: [{ role: "user", content }], ...extra });
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });
const MINUTE = 60 * 1000;
const DAY = 86_400;

/** @type {Awaited<ReturnType<typeof makeWorld>>} */
let world;
let reference, revocationList;
before(async () => {
  world = await makeWorld({ instances: 2 });
  reference = world.reference;
  revocationList = world.revocationList;
});
afterEach(() => {
  world.log.length = 0;
  world.decrypted.length = 0;
  world.route = null;
  world.now = NOW;
  world.reference = reference;
  world.revocationList = revocationList;
});

/** Moves the client's clock and the gateway's together. */
function pass(clock, ms) {
  clock.ms += ms;
  world.now += ms / 1000;
}
const attestations = () => world.log.filter((entry) => entry.method === "GET" && isAttestation(entry.url)).length;
const memory = () => {
  const values = new Map();
  return { values, getItem: (name) => values.get(name) ?? null, setItem: (name, value) => values.set(name, String(value)) };
};

test("a key is not used after this client accepted a published list that revokes its machine", async () => {
  const [first, second] = world.instances;
  const clock = clockOf(world);
  const client = clientFor(world, { clock });
  world.route = () => first;
  await client.verify();
  assert.ok(client.keys().some((key) => key.kid === first.kid));

  // The publisher revokes the first machine in the next version of the list.
  world.reference = await world.referenceDocument((document) => {
    document.version = reference.version + 1;
    const identity = document.attestation.machine_identity;
    identity.revoked = [{ ...identity.active[0], revoked_at: "2026-12-27T00:00:00Z", reason: "compromised" }];
    identity.active = identity.active.slice(1);
  });
  pass(clock, 11 * MINUTE);
  world.route = () => second;
  assert.equal((await client.verify()).referenceVersion, reference.version + 1);
  // The client has now seen the list that revokes the first machine: its key, 11 minutes old, is gone.
  assert.deepEqual(client.keys().map((key) => key.kid), [second.kid]);

  world.route = () => first;
  await refused(client.chat(ask("after the revocation")), "snp-machine-identity");
  assert.ok(!world.decrypted.some((text) => text.includes("after the revocation")), "the revoked machine read the request");
});

test("a key is not used after this client saw AMD's list revoke its chain", async () => {
  const [first, second] = world.instances;
  const clock = clockOf(world);
  const client = clientFor(world, { clock });
  world.route = () => first;
  await client.verify();
  pass(clock, 59 * MINUTE);
  world.route = () => second;
  await client.verify(); // under the list held since the first check
  pass(clock, 3 * MINUTE);
  world.revocationList = await world.authority.revocationList({ revoked: [world.authority.askSerial], thisUpdate: world.now - 60, nextUpdate: world.now + 30 * DAY });
  await refused(client.verify(), "amd-revocation", /REVOKED/);
  // The second key is three minutes old, and was verified under the list from before the revocation.
  assert.deepEqual(client.keys(), []);
  await refused(client.chat(ask("after AMD's revocation")), "amd-revocation", /REVOKED/);
  assert.equal(chatRequests(world).length, 0, "a request was encrypted to a key of the revoked chain");
});

test("a key that grew old while a request waited is not used on the request's next turn", async () => {
  const clock = clockOf(world);
  let posts = 0;
  const client = clientFor(world, {
    clock,
    fetch: inTheMiddle(world, {
      request: async (url, init) => {
        if (!isChat(url, init) || posts++ > 0) return null;
        // The relay holds the first request for seven hours, then answers "busy" in the gateway's place.
        pass(clock, 7 * 60 * MINUTE);
        return json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_busy" } }, 503);
      },
    }),
  });
  const answer = await client.chat(ask());
  assert.equal(answer.status, 200);
  assert.equal(attestations(), 2, "the second document went to a key that was seven hours old");
});

test("an attestation that is answered long after it was asked for is not used", async () => {
  // The relay holds the attestation answer for five days.
  let clock = clockOf(world);
  let client = clientFor(world, {
    clock,
    fetch: inTheMiddle(world, {
      response: async (response, url) => {
        if (isAttestation(url)) clock.ms += 5 * DAY * 1000;
        return response;
      },
    }),
  });
  await refused(client.verify(), "nonce", /after it was asked for/);
  assert.deepEqual(client.keys(), []);

  // The same for the envelope in a 409 answer: its nonce is the one of the request that was held.
  const [first, second] = world.instances;
  world.route = (request) => (request.method === "GET" ? first : second);
  clock = clockOf(world);
  client = clientFor(world, {
    clock,
    fetch: inTheMiddle(world, {
      response: async (response, url, init) => {
        if (isChat(url, init)) pass(clock, 2 * 60 * MINUTE);
        return response;
      },
    }),
  });
  await client.verify();
  await refused(client.chat(ask()), "nonce", /after it was asked for/);
  assert.ok(!client.keys().some((key) => key.kid === second.kid));

  // A key's hour counts from the moment its nonce was made, not from the end of the check.
  clock = clockOf(world);
  world.route = () => first;
  client = clientFor(world, {
    clock,
    fetch: inTheMiddle(world, {
      response: async (response, url) => {
        if (isAttestation(url)) clock.ms += 50 * MINUTE;
        return response;
      },
    }),
  });
  await client.verify();
  clock.ms += 11 * MINUTE; // 61 minutes after the nonce, 11 after the check ended
  assert.deepEqual(client.keys(), []);
});

test("AMD's revocation list is checked against the time at which it arrived", async () => {
  // Whoever passes the list on holds it back until long after its next update.
  const clock = clockOf(world);
  const client = clientFor(world, {
    clock,
    publicFetch: async (url) => {
      const response = await world.publicFetch(url);
      if (String(url) !== REFERENCE_URL) clock.ms += 400 * DAY * 1000;
      return response;
    },
  });
  await refused(client.verify(), "amd-revocation", /next update|nextUpdate|not current|stale/i);
  assert.deepEqual(client.keys(), []);
});

test("a held revocation list is as old as the request for it", async () => {
  // The list takes fifty minutes to arrive. It is held for an hour from the request, so it is
  // read again eleven minutes after it arrived, not an hour after.
  const clock = clockOf(world);
  let lists = 0;
  const client = clientFor(world, {
    clock,
    publicFetch: async (url) => {
      const response = await world.publicFetch(url);
      if (String(url) !== REFERENCE_URL && lists++ === 0) clock.ms += 50 * MINUTE;
      return response;
    },
  });
  await client.verify();
  clock.ms += 11 * MINUTE;
  await client.verify();
  assert.equal(lists, 2);
});

test("two tabs on one storage: what is stored never goes down", async () => {
  const storage = memory();
  const tab1 = clientFor(world, { storage });
  const tab2 = clientFor(world, { storage }); // opened before the first tab has checked anything
  const next = await world.referenceDocument((document) => (document.version = reference.version + 1));
  const older = await world.authority.revocationList({ thisUpdate: world.now - 20 * DAY, nextUpdate: world.now + 5 * DAY });

  world.reference = next;
  await tab1.verify();
  const stored = new Map(storage.values);
  assert.equal(stored.size, 2);

  // The second tab is served the version before, then an older revocation list.
  world.reference = reference;
  await refused(tab2.verify(), "reference-anti-rollback", /below the version/);
  world.reference = next;
  world.revocationList = older;
  await refused(tab2.verify(), "amd-revocation", /older than/);
  assert.deepEqual([...storage.values], [...stored]);

  // A value that was lowered behind the library's back is put right by the tab that knows better.
  const [name] = [...stored.keys()].filter((key) => key.includes("reference"));
  storage.values.set(name, String(reference.version));
  world.revocationList = revocationList;
  await tab1.verify();
  assert.equal(storage.values.get(name), String(next.version));

  // A third tab accepts the newer list; the first two then no longer use keys from the list before.
  world.reference = reference;
  const tab3 = clientFor(world, { storage: memory() });
  await tab3.verify();
  const shared = memory();
  const before = clientFor(world, { storage: shared });
  await before.verify();
  assert.equal(before.keys().length, 1);
  world.reference = next;
  await clientFor(world, { storage: shared }).verify();
  assert.deepEqual(before.keys(), [], "a key from the list before is still held after another tab accepted a newer list");
  // The tab does not then stand still on the copy it holds: it reads the list again and goes on.
  const answer = await before.chat(ask());
  assert.equal(answer.status, 200);
  assert.equal(before.keys()[0].referenceVersion, next.version);

  // The same for AMD's list: another tab accepts a newer one, this tab reads it again.
  const newer = await world.authority.revocationList({ thisUpdate: world.now - 60, nextUpdate: world.now + 30 * DAY });
  world.revocationList = newer;
  await clientFor(world, { storage: shared }).verify();
  assert.deepEqual(before.keys(), []);
  assert.equal((await before.chat(ask())).status, 200);
  assert.equal(before.keys()[0].revocationListTime, world.now - 60);
});

test("an answer says whether the published list names the machines", async () => {
  let answer = await clientFor(world).chat(ask());
  assert.equal(answer.machineIdentity, "pinned");
  // A signed list without the machines (an older one, on a first visit): the answer says so, as verify() does.
  world.reference = await world.referenceDocument((document) => {
    delete document.attestation;
  });
  const client = clientFor(world);
  assert.equal((await client.verify()).machineIdentity, "unpinned");
  answer = await client.chat(ask());
  assert.equal(answer.machineIdentity, "unpinned");
});
