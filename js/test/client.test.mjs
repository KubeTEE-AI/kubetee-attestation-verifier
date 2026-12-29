// The client against a synthetic gateway, with the application's server in the middle: first as
// an honest relay, then as an attacker. Each attack names the check that must stop it, and each
// one ends with the same two questions: was anything encrypted to a key that was not verified, and
// did the prompt leave the client in any other form than ciphertext for verified keys?

import assert from "node:assert/strict";
import { afterEach, before, test } from "node:test";

import { digest, randomBytes, toBase64Url, toHex, utf8 } from "../src/bytes.mjs";
import { KubeTeeE2eeError } from "../src/errors.mjs";
import { jcs } from "../src/jcs.mjs";
import { createRelay } from "../examples/relay.mjs";
import { createClient } from "../kubetee-e2ee.mjs";
import { ENDPOINT, chatRequests, clientFor, clockOf, inTheMiddle, isAttestation, isChat, refused } from "./helpers/client.mjs";
import { NOW, REFERENCE_URL, ROUTES, makeAuthority, makeWorld, revocationUrl } from "./helpers/synthetic.mjs";

const SECRET = "the patient's name is Ada Example and the diagnosis is confidential";
const ask = (content = SECRET, extra = {}) => ({ model: "example-model", messages: [{ role: "user", content }], ...extra });

/** @type {Awaited<ReturnType<typeof makeWorld>>} */
let world;
let attacker;
before(async () => {
  world = await makeWorld();
  attacker = await makeWorld({ gateway: world.gateway });
});

/** The gateway as it was made, with nothing remembered from the test before. */
function reset(target = world) {
  target.log.length = 0;
  target.decrypted.length = 0;
  target.route = null;
  target.plainCalls = 0;
  target.publicLog = [];
  target.now = NOW;
  for (const instance of target.instances) instance.calls = 0;
}

/**
 * After every test, whatever happened in it: nothing that reached the gateway or the relay holds
 * the prompt in clear, no plain chat request was made, and every recipient of every request is a
 * key of a genuine instance.
 */
function assertNothingLeaked(target = world, extraKids = []) {
  const genuine = new Set([...target.instances.map((instance) => instance.kid), ...extraKids]);
  assert.equal(target.plainCalls ?? 0, 0, "a plain chat request reached the gateway");
  for (const entry of target.log) {
    assert.ok(!entry.body.includes("Ada Example"), "the prompt left the client in clear");
    assert.ok(!entry.url.includes("Ada"), "the prompt is in a URL");
    for (const value of Object.values(entry.headers)) assert.ok(!value.includes("Ada"), "the prompt is in a header");
    if (entry.method !== "POST") continue;
    assert.equal(entry.headers["content-type"], "application/kubetee-e2ee+json");
    for (const recipient of JSON.parse(entry.body).recipients) {
      assert.ok(genuine.has(recipient.kid), "a request was encrypted to a key that is not a genuine instance's");
    }
  }
}
afterEach(() => {
  assertNothingLeaked();
  reset();
});

/** Time passes, for the client and for the gateway alike. */
function pass(clock, ms) {
  clock.ms += ms;
  world.now = Math.floor(clock.ms / 1000);
}

/** A key of the attacker's own, as a key entry would name it. */
async function attackerKey() {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  return { pkix_pubkey_b64url: toBase64Url(spki), spki_sha256: toHex(await digest("SHA-256", spki)) };
}
/** Puts `key` into an envelope and makes everything outside the hardware report agree with it. */
async function swapKey(envelope, key) {
  Object.assign(envelope.keyset.e2ee_keys[0], key);
  const keysetDigest = "sha256:" + toHex(await digest("SHA-256", utf8(jcs(envelope.keyset))));
  const statement = JSON.parse(envelope.bindings.report_data_statement);
  statement.keyset_digest = keysetDigest;
  statement.context = `llm.kubetee.ai/tls-possession/${keysetDigest}`;
  envelope.bindings = { version: envelope.bindings.version, keyset_digest: keysetDigest, report_data_statement: jcs(statement) };
  return envelope;
}
const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

// --- the honest path --------------------------------------------------------------------------------------

test("a chat request is encrypted to verified keys and the answer opens", async () => {
  const client = clientFor(world);
  const answer = await client.chat(ask());
  assert.equal(answer.status, 200);
  assert.equal(answer.ok, true);
  assert.equal(answer.stream, false);
  assert.equal(answer.modelGroup, "example-model");
  assert.equal((await answer.json()).choices[0].message.content, `echo: ${SECRET}`);
  // The gateway, inside its guest, read exactly the request.
  assert.deepEqual(world.decrypted.map((text) => JSON.parse(text)), [ask()]);
  // Three instances that share no key: the first attestation gave one key, two instances answered
  // 409 with their own attestation, and the third send was run.
  assert.equal(chatRequests(world).length, 3);
  assert.equal(client.keys().length, 3);
  assert.ok(world.instances.some((instance) => instance.kid === answer.kid));
  // From now on a request costs one round trip wherever it lands, and each has a new nonce.
  for (let i = 0; i < 3; i++) assert.equal((await client.chat(ask(`again ${i}`))).status, 200);
  assert.equal(chatRequests(world).length, 6);
  const nonces = chatRequests(world).map((entry) => entry.headers["x-kubetee-e2ee-nonce"]);
  assert.equal(new Set(nonces).size, nonces.length);
  // Both public sources were read: the signed list and AMD's revocation list.
  assert.deepEqual([...new Set(world.publicLog)].sort(), [REFERENCE_URL, revocationUrl("Genoa")].sort());
});

test("an event stream is decrypted as it arrives", async () => {
  const client = clientFor(world);
  const answer = await client.chat(ask("one two three four five six seven", { stream: true }));
  assert.equal(answer.stream, true);
  assert.equal(answer.contentType, "text/event-stream");
  let text = "";
  for await (const event of answer.events()) text += JSON.parse(event).choices[0].delta.content;
  assert.equal(text, "echo: one two three four five six seven");
  // The whole inner stream as text, for a client with a stream reader of its own.
  const whole = await (await client.chat(ask("x y", { stream: true }))).text();
  assert.ok(whole.endsWith("data: [DONE]\n\n"));
  // The body of an answer is read once.
  assert.throws(() => answer.bytes(), /already read/);
});

/** Every route: the client's method, a request, and where its answer holds what the request said. */
const EVERY_ROUTE = [
  ["chat", "/v1/chat/completions", ask(), (body) => body.choices[0].message.content === `echo: ${SECRET}`],
  ["responses", "/v1/responses", { model: "example-model", store: false, input: SECRET }, (body) => body.output[0].content[0].text === `echo: ${SECRET}`],
  ["messages", "/v1/messages", ask(SECRET, { max_tokens: 50 }), (body) => body.content[0].text === `echo: ${SECRET}`],
  ["embeddings", "/v1/embeddings", { model: "example-model", input: [SECRET, "two"] }, (body) => body.data[0].embedding[0] === SECRET.length && body.data.length === 2],
  ["decisions", "/v1/decisions", { model: "example-model", input: SECRET, questions: [{ type: "predicate", name: "urgent", instructions: "Is it urgent?" }] }, (body) => body.answers[0].name === "urgent"],
  ["systemone", "/v1/systemone", { model: "example-model", state: SECRET, questions: { urgent: { type: "noul", instructions: "Is it urgent?" } } }, (body) => body.answers.urgent.noul === 0.75],
  ["images", "/v1/images/generations", { model: "example-model", prompt: SECRET }, (body) => atob(body.data[0].b64_json) === `image of ${SECRET}`],
];

test("every route has a method: the gateway opens the request on that route and the answer opens here", async () => {
  assert.deepEqual(EVERY_ROUTE.map(([, path]) => path).sort(), Object.keys(ROUTES).sort());
  const client = clientFor(world);
  await client.chat(ask("warm up")); // the client now holds all three keys, and they serve every route
  for (const [method, path, request, matches] of EVERY_ROUTE) {
    reset();
    const answer = await client[method](request);
    assert.equal(answer.status, 200, method);
    assert.equal(answer.stream, false, method);
    assert.ok(matches(await answer.json()), `${method}: the answer is not the one to this request`);
    // The gateway read exactly the request, at the route's own address, in one round trip.
    assert.deepEqual(world.decrypted.map((text) => JSON.parse(text)), [request], method);
    assert.deepEqual(chatRequests(world).map((entry) => entry.url), [ENDPOINT + path], method);
    // Image generation names the row only; every other route names the model that answered.
    assert.equal(answer.modelGroup, method === "images" ? undefined : "example-model", method);
    assert.equal(answer.headers["x-litellm-model-id"], "row-1", method);
    assertNothingLeaked();
  }
});

test("streams with named events are decrypted as they arrive", async () => {
  const client = clientFor(world);
  const all = async (answer) => {
    assert.equal(answer.stream, true);
    const events = [];
    for await (const event of answer.events()) events.push(JSON.parse(event));
    return events;
  };
  let events = await all(await client.responses({ model: "example-model", store: false, stream: true, input: "one two three" }));
  assert.equal(events.filter((event) => event.type === "response.output_text.delta").map((event) => event.delta).join(""), "echo: one two three");
  assert.equal(events.at(-1).type, "response.completed");
  events = await all(await client.messages(ask("one two three", { stream: true, max_tokens: 50 })));
  assert.equal(events.filter((event) => event.type === "content_block_delta").map((event) => event.delta.text).join(""), "echo: one two three");
  assert.equal(events.at(-1).type, "message_stop");
  events = await all(await client.images({ model: "example-model", stream: true, prompt: "a cat" }));
  assert.deepEqual(events.map((event) => event.type), ["image_generation.partial_image", "image_generation.completed"]);
  assert.equal(atob(events[1].b64_json), "image of a cat");
});

test("an error in the middle of a stream is handed out as an event", async () => {
  const answer = await clientFor(world).images({ model: "example-model", stream: true, prompt: "fail" });
  const events = [];
  for await (const event of answer.events()) events.push(JSON.parse(event));
  assert.equal(events.length, 2);
  assert.equal(events[0].type, "image_generation.partial_image");
  assert.equal(events[1].error.message, "the model failed");
});

test("an answer is read up to 64 MiB and no further", async () => {
  const answering = (size) => inTheMiddle(world, { request: (url, init) => init.method === "POST" && new Response(new Uint8Array(size).fill(0x20), { headers: { "content-type": "application/kubetee-e2ee+json" } }) });
  const limit = 64 * 1024 * 1024;
  await refused(clientFor(world, { fetch: answering(limit) }).embeddings({ model: "example-model", input: "x" }), "response", /not a JSON document/); // read to its end
  await refused(clientFor(world, { fetch: answering(limit + 1) }).embeddings({ model: "example-model", input: "x" }), "transport", /larger than this client reads/);
});

test("a request that is moved to another route does not open there", async () => {
  for (const [method, path, request] of EVERY_ROUTE) {
    const other = path === "/v1/messages" ? "/v1/chat/completions" : "/v1/messages";
    const moved = (url, init) => world.fetch(String(url).replace(path, other), init);
    const error = await refused(clientFor(world, { fetch: moved })[method](request), "refused", /could not open/);
    assert.equal(error.code, "kubetee_e2ee_decrypt_failed", method);
  }
  assert.equal(world.decrypted.length, 0);
});

test("a Responses request is sent as written: without store:false the gateway's refusal comes back", async () => {
  const request = { model: "example-model", input: SECRET };
  const answer = await clientFor(world).responses(request);
  assert.equal(answer.status, 400);
  assert.equal(answer.ok, false);
  assert.equal((await answer.json()).error.code, "kubetee_e2ee_store");
  assert.deepEqual(world.decrypted.map((text) => JSON.parse(text)), [request]); // nothing was added to it
});

test("an error of the gateway is its authenticated answer, not an exception", async () => {
  const client = clientFor(world, { headers: { authorization: "Bearer wrong" } });
  const answer = await client.chat(ask());
  assert.equal(answer.status, 401);
  assert.equal(answer.ok, false);
  assert.match((await answer.json()).error.message, /Authentication/);
});

test("the relay example passes ciphertext, the 409 and streams through, and adds the API key", async () => {
  const relay = createRelay({ apiKey: world.apiKey, gateway: "https://gateway.internal.test", fetch: world.fetch });
  const viaRelay = (url, init) => relay(new Request(url, init));
  // The browser holds no API key.
  const client = clientFor(world, { fetch: viaRelay, headers: {} });
  const answer = await client.chat(ask());
  assert.equal((await answer.json()).choices[0].message.content, `echo: ${SECRET}`);
  assert.equal(chatRequests(world).length, 3); // two 409 answers went through the relay
  let text = "";
  for await (const event of (await client.chat(ask("a b c", { stream: true }))).events()) text += JSON.parse(event).choices[0].delta.content;
  assert.equal(text, "echo: a b c");
  for (const entry of chatRequests(world)) assert.equal(entry.headers.authorization, `Bearer ${world.apiKey}`);
  // A plain request is not relayed.
  const plain = await relay(new Request(`${ENDPOINT}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }));
  assert.equal(plain.status, 415);
  assert.equal((await relay(new Request(`${ENDPOINT}/v1/attestation?nonce=xyz`))).status, 400);
});

test("the relay example passes every encrypted route on, and no other", async () => {
  const gateway = "https://gateway.internal.test";
  const relay = createRelay({ apiKey: world.apiKey, gateway, fetch: world.fetch });
  const client = clientFor(world, { fetch: (url, init) => relay(new Request(url, init)), headers: {} });
  for (const [method, path, request, matches] of EVERY_ROUTE) {
    const answer = await client[method](request);
    assert.ok(matches(await answer.json()), method);
    assert.equal(chatRequests(world).at(-1).url, gateway + path);
  }
  const before = world.log.length;
  const encrypted = { method: "POST", headers: { "content-type": "application/kubetee-e2ee+json", "x-kubetee-e2ee-nonce": "ab".repeat(32) }, body: "{}" };
  for (const path of ["/v1/images/edits", "/v1/files", "/v1/completions", "/v1/chat/completions/", "/xv1/messages", "/key/generate"]) {
    assert.equal((await relay(new Request(ENDPOINT + path, encrypted))).status, 404, path);
  }
  for (const path of Object.keys(ROUTES)) {
    const plain = { method: "POST", headers: { "content-type": "application/json" }, body: "{}" };
    assert.equal((await relay(new Request(ENDPOINT + path, plain))).status, 415, path);
    assert.equal((await relay(new Request(ENDPOINT + path))).status, 404, path); // a GET, as for a kept answer
  }
  assert.equal(world.log.length, before);
});

test("the relay example refuses a body over the format's limit and stops with its caller", async () => {
  const calls = [];
  const upstream = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response("{}", { headers: { "content-type": "application/json" } });
  };
  const relay = createRelay({ apiKey: "sk-test-not-a-key", gateway: "https://gateway.internal.test", fetch: upstream });
  const post = (body, headers = {}) =>
    new Request(`${ENDPOINT}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/kubetee-e2ee+json", "x-kubetee-e2ee-nonce": "ab".repeat(32), ...headers }, body });
  const relayUpTo = (maxDocumentBytes) =>
    createRelay({ apiKey: "sk-test-not-a-key", gateway: "https://gateway.internal.test", fetch: upstream, maxDocumentBytes });
  // The relay does not know who is calling, so it takes 16 MiB unless the application says more. What declares
  // more is refused before any of it is read, or sent on with the API key.
  const declared = (size) => post("{}", { "content-length": String(size) });
  const large = declared(16 * 1024 * 1024 + 1);
  assert.equal((await relay(large)).status, 413);
  assert.equal(large.bodyUsed, false);
  assert.equal((await relayUpTo(512 * 1024 * 1024)(declared(512 * 1024 * 1024 + 1))).status, 413);
  assert.equal(calls.length, 0);
  assert.equal((await relayUpTo(512 * 1024 * 1024)(declared(16 * 1024 * 1024 + 1))).status, 200);
  assert.equal(calls.pop().init.body.length, 2);
  // Without a length, counted as it arrives, in pieces of any size.
  const inPieces = (size) => {
    let sent = 0;
    const body = new ReadableStream({ pull: (to) => (sent === size ? to.close() : to.enqueue(Uint8Array.of(sent++ % 251))) });
    return new Request(post("{}"), { body, duplex: "half" });
  };
  assert.equal((await relayUpTo(9000)(inPieces(9001))).status, 413);
  assert.equal(calls.length, 0);
  assert.equal((await relayUpTo(9000)(inPieces(9000))).status, 200);
  assert.deepEqual([...calls.pop().init.body], Array.from({ length: 9000 }, (_, at) => at % 251));
  // A limit that is none (NaN is over nothing) is refused, and so is one over the gateway's.
  for (const wrong of [NaN, 0, -1, 1.5, Infinity, "1000", null, 512 * 1024 * 1024 + 1]) {
    assert.throws(() => relayUpTo(wrong), /maxDocumentBytes/, String(wrong));
  }
  // A nonce that is not one is not passed on either.
  assert.equal((await relay(post("{}", { "x-kubetee-e2ee-nonce": "nope" }))).status, 400);
  assert.equal(calls.length, 0);
  // The caller's signal goes with the upstream call: a browser that leaves stops the request.
  const controller = new AbortController();
  const request = new Request(`${ENDPOINT}/v1/chat/completions`, { method: "POST", headers: { "content-type": "application/kubetee-e2ee+json", "x-kubetee-e2ee-nonce": "ab".repeat(32) }, body: "{}", signal: controller.signal });
  await relay(request);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].init.signal instanceof AbortSignal);
  controller.abort();
  assert.equal(calls[0].init.signal.aborted, true);
});

test("headers of the application are sent, and cannot replace the format's own", async () => {
  for (const own of [
    { "content-type": "application/json", "x-kubetee-e2ee-nonce": "00" },
    // Header names are not case-sensitive: another spelling must not add a second value.
    { "Content-Type": "application/json", "X-KubeTEE-E2EE-Nonce": "app" },
    new Headers({ "Content-Type": "application/json", "X-Kubetee-E2ee-Nonce": "app" }),
    [["CONTENT-TYPE", "application/json"], ["x-kubetee-e2ee-NONCE", "app"]],
  ]) {
    reset();
    const client = clientFor(world, {
      headers: async () => {
        const headers = new Headers(own);
        headers.set("Authorization", `Bearer ${world.apiKey}`);
        headers.set("X-App-Session", "abc");
        return own instanceof Headers || Array.isArray(own) ? headers : { ...own, Authorization: `Bearer ${world.apiKey}`, "X-App-Session": "abc" };
      },
    });
    assert.equal((await client.chat(ask())).status, 200);
    assert.ok(chatRequests(world).length >= 1);
    for (const entry of chatRequests(world)) {
      assert.equal(entry.headers["content-type"], "application/kubetee-e2ee+json");
      assert.match(entry.headers["x-kubetee-e2ee-nonce"], /^[0-9a-f]{64}$/);
      assert.equal(entry.headers["x-app-session"], "abc");
      assert.equal(entry.headers.authorization, `Bearer ${world.apiKey}`);
    }
  }
});

test("two requests at once each learn the key of the instance that answered them", async () => {
  // The client holds the key of instance 0; both requests reach instance 1, which answers 409 to
  // each. Neither request was encrypted to the key of instance 1, whichever learned it first.
  const client = clientFor(world);
  world.route = (request, instances) => instances[0];
  await client.verify();
  world.route = (request, instances) => (request.method === "POST" ? instances[1] : instances[0]);
  const answers = await Promise.all([client.chat(ask("first")), client.chat(ask("second")), client.chat(ask("third"))]);
  assert.deepEqual(await Promise.all(answers.map(async (answer) => (await answer.json()).choices[0].message.content)), ["echo: first", "echo: second", "echo: third"]);
  assert.equal(world.decrypted.length, 3);
});

test("a request that waits while its keys grow old attests again", async () => {
  // A busy gateway makes one request wait. Meanwhile an hour passes, and another request of the
  // page drops the old keys and is still waiting for its attestation when the first one goes on.
  // The first one must attest too, not fail on an empty key set.
  const clock = clockOf(world);
  let releaseBusy;
  let releaseAttestation;
  const busyGate = new Promise((resolve) => (releaseBusy = resolve));
  const attestationGate = new Promise((resolve) => (releaseAttestation = resolve));
  let busyOnce = true;
  let holdAttestation = false;
  const client = clientFor(world, {
    clock,
    fetch: inTheMiddle(world, {
      request: async (url, init) => {
        if (isAttestation(url) && holdAttestation) await attestationGate;
        if (!isChat(url, init) || !busyOnce) return null;
        busyOnce = false;
        await busyGate;
        return json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_busy" } }, 503, { "retry-after": "1" });
      },
    }),
  });
  const tick = () => new Promise((resolve) => setTimeout(resolve, 20));
  await client.verify();
  const first = client.chat(ask("first")).then((answer) => answer.status, (error) => error);
  await tick();
  pass(clock, 61 * 60 * 1000);
  holdAttestation = true;
  const second = client.chat(ask("second")).then((answer) => answer.status, (error) => error);
  await tick();
  assert.deepEqual(client.keys(), [], "the second request dropped the keys that are over an hour old");
  releaseBusy();
  await tick();
  releaseAttestation();
  assert.equal(await first, 200);
  assert.equal(await second, 200);
});

test("an answer or a public source that breaks while it is read is a refusal of the library", async () => {
  // An "encrypted" answer whose body is not text.
  let client = clientFor(world, {
    fetch: inTheMiddle(world, {
      request: (url, init) => (isChat(url, init) ? new Response(Uint8Array.of(0xff, 0xfe, 0xfd), { headers: { "content-type": "application/kubetee-e2ee+json" } }) : null),
    }),
  });
  await refused(client.chat(ask()), "response");
  // The published list, and AMD's list, cut off while they are read.
  const breaking = () =>
    new Response(
      new ReadableStream({
        pull(controller) {
          controller.error(new TypeError("network error"));
        },
      }),
    );
  await refused(clientFor(world, { publicFetch: async (url) => (String(url) === REFERENCE_URL ? breaking() : world.publicFetch(url)) }).chat(ask()), "transport");
  await refused(clientFor(world, { publicFetch: async (url) => (String(url) === REFERENCE_URL ? world.publicFetch(url) : breaking()) }).chat(ask()), "amd-revocation", /no AMD revocation list/);
  // The attestation, cut off while it is read.
  client = clientFor(world, { fetch: inTheMiddle(world, { request: (url) => (isAttestation(url) ? breaking() : null) }) });
  await refused(client.chat(ask()), "transport");
  assert.equal(chatRequests(world).filter((entry) => entry.headers["content-type"] !== "application/kubetee-e2ee+json").length, 0);
});

test("a held revocation list that runs out is read again, not used and not waited out", async () => {
  const clock = clockOf(world);
  const genuine = world.revocationList;
  try {
    // The list AMD serves now is good for 30 more minutes.
    world.revocationList = await world.authority.revocationList({ thisUpdate: NOW - 86_400, nextUpdate: NOW + 30 * 60 });
    const client = clientFor(world, { clock });
    await client.verify();
    const reads = () => (world.publicLog ?? []).filter((url) => url !== REFERENCE_URL).length;
    assert.equal(reads(), 1);
    // 31 minutes later AMD serves the next list. The held one is past its nextUpdate.
    pass(clock, 31 * 60 * 1000);
    world.revocationList = await world.authority.revocationList({ thisUpdate: world.now - 60, nextUpdate: world.now + 30 * 86_400 });
    await client.verify();
    assert.equal(reads(), 2, "the list was read again");
    // And when AMD has no newer list, the stale one is refused: read again, never used.
    pass(clock, 40 * 86_400 * 1000);
    await refused(client.verify(), "amd-revocation", /stale|next update|nextUpdate/i);
  } finally {
    world.revocationList = genuine;
  }
});

test("a revocation is final, and an older revocation list is not taken in place of a newer one", async () => {
  // An earlier intermediate of the same root, which AMD's list revokes. Whoever holds its key can
  // make a complete envelope: genuine root, right names, a published machine, the published release.
  const revokedAuthority = await makeAuthority({ rootOf: world.authority, intermediateSerial: Uint8Array.of(0x02, 0x00, 0x01) });
  const chip = await revokedAuthority.makeChip({ chipId: world.instances[0].chip.chipId });
  const forger = await world.makeInstance(100, { chip });
  // The list as it was before the revocation: signed by the root, still within its validity.
  const before = await world.authority.revocationList({ thisUpdate: NOW - 10 * 86_400, nextUpdate: NOW + 20 * 86_400, revoked: [] });
  const lists = [];
  const serving = (answers) => async (url) => {
    if (String(url) === REFERENCE_URL) return world.publicFetch(url);
    lists.push(String(url));
    return new Response(answers.length > 1 ? answers.shift() : answers[0]);
  };
  const forging = inTheMiddle(world, { request: async (url) => (isAttestation(url) ? json(await forger.attest(new URL(url).searchParams.get("nonce"))) : null) });

  // 1. The client holds the current list. The server presents the forger's envelope, and would
  //    serve the older list to a client that asks again. The verdict of the held list is final.
  let honest = true;
  let client = clientFor(world, {
    fetch: (url, init) => (honest ? world.fetch(url, init) : forging(url, init)),
    publicFetch: serving([world.revocationList, before]),
  });
  await client.verify();
  assert.equal(lists.length, 1);
  honest = false;
  await refused(client.verify(), "amd-revocation", /REVOKED/);
  assert.equal(lists.length, 1, "the list was not asked for again after a revocation");
  assert.ok(!client.keys().some((key) => key.kid === forger.kid));

  // 2. An hour later the held list has aged out and is read again: the server serves the older
  //    one. It is refused as older than a list this client accepted, with any envelope.
  const clock = clockOf(world);
  client = clientFor(world, { clock, fetch: (url, init) => (honest ? world.fetch(url, init) : forging(url, init)), publicFetch: serving([world.revocationList, before]) });
  honest = true;
  await client.verify();
  pass(clock, 61 * 60 * 1000);
  honest = false;
  await refused(client.verify(), "amd-revocation", /older than/);
  honest = true;
  await refused(client.verify(), "amd-revocation", /older than/);

  // 2b. A client whose very first list says REVOKED: that list is authentic and current, so it
  //     counts. The older list on the next call is refused, and the first one is not read twice.
  lists.length = 0;
  honest = false;
  client = clientFor(world, { fetch: forging, publicFetch: serving([world.revocationList, before]) });
  await refused(client.verify(), "amd-revocation", /REVOKED/);
  await refused(client.verify(), "amd-revocation", /REVOKED/);
  assert.equal(lists.length, 1, "the list that revoked is held, not asked for again");
  const aged = clockOf(world);
  client = clientFor(world, { clock: aged, fetch: forging, publicFetch: serving([world.revocationList, before]) });
  await refused(client.verify(), "amd-revocation", /REVOKED/);
  pass(aged, 61 * 60 * 1000);
  await refused(client.verify(), "amd-revocation", /older than/);
  // The same across visits: the storage remembers a list that revoked.
  const remembered = new Map();
  const memory = { getItem: (name) => remembered.get(name) ?? null, setItem: (name, value) => remembered.set(name, value) };
  await refused(clientFor(world, { storage: memory, fetch: forging, publicFetch: serving([world.revocationList]) }).verify(), "amd-revocation", /REVOKED/);
  await refused(clientFor(world, { storage: memory, fetch: forging, publicFetch: serving([before]) }).verify(), "amd-revocation", /older than/);

  // 3. Across visits, with a storage: a new client that is served the older list first.
  const stored = new Map();
  const storage = { getItem: (name) => stored.get(name) ?? null, setItem: (name, value) => stored.set(name, value) };
  await clientFor(world, { storage }).verify();
  honest = false;
  await refused(clientFor(world, { storage, fetch: forging, publicFetch: serving([before]) }).chat(ask()), "amd-revocation", /older than/);
  assert.equal(chatRequests(world).filter((entry) => JSON.parse(entry.body).recipients.some((recipient) => recipient.kid === forger.kid)).length, 0);
});

test("two checks at once cannot bring an older revocation list back", async () => {
  // The client has seen a list from 20 days ago; its held copy has aged out. Two checks start
  // together. The first is served AMD's current list, which revokes an earlier intermediate; the
  // second is served the list from 10 days ago, from before that revocation.
  const revokedAuthority = await makeAuthority({ rootOf: world.authority, intermediateSerial: Uint8Array.of(0x02, 0x00, 0x01) });
  const forger = await world.makeInstance(100, { chip: await revokedAuthority.makeChip({ chipId: world.instances[0].chip.chipId }) });
  const oldest = await world.authority.revocationList({ thisUpdate: NOW - 20 * 86_400, nextUpdate: NOW + 10 * 86_400, revoked: [] });
  const older = await world.authority.revocationList({ thisUpdate: NOW - 10 * 86_400, nextUpdate: NOW + 20 * 86_400, revoked: [] });
  const answers = [oldest, world.revocationList, older];
  let lists = 0;
  let forging = false;
  const clock = clockOf(world);
  const client = clientFor(world, {
    clock,
    fetch: inTheMiddle(world, { request: async (url) => (forging && isAttestation(url) ? json(await forger.attest(new URL(url).searchParams.get("nonce"))) : null) }),
    publicFetch: async (url) => {
      if (String(url) === REFERENCE_URL) return world.publicFetch(url);
      lists += 1;
      const mine = new Response(answers.length > 1 ? answers.shift() : answers[0]);
      // The second and third requests are answered together, once both were made: the two checks
      // then hold their lists at the same moment.
      if (lists === 2) await bothAsked;
      if (lists === 3) {
        // The current list is handed over first, the older one right behind it.
        release();
        for (let hop = 0; hop < 40; hop++) await Promise.resolve();
      }
      return mine;
    },
  });
  let release;
  const bothAsked = new Promise((resolve) => (release = resolve));
  await client.verify();
  pass(clock, 61 * 60 * 1000);
  const outcomes = await Promise.allSettled([client.verify(), client.verify()]);
  assert.equal(lists, 3);
  // One check was served the current list and passes. The other was served the older one: it is
  // refused, unless it had finished before the current list was seen.
  const refusals = outcomes.filter((outcome) => outcome.status === "rejected");
  assert.ok(refusals.length <= 1);
  for (const refusal of refusals) {
    assert.equal(refusal.reason.check, "amd-revocation");
    assert.match(refusal.reason.message, /older than/);
  }
  // Whatever the order: the current list is the one held, and the revoked intermediate is refused
  // by it, without the list being asked for again.
  forging = true;
  await refused(client.verify(), "amd-revocation", /REVOKED/);
  assert.equal(lists, 3);
  assert.ok(!client.keys().some((key) => key.kid === forger.kid));
});

test("two checks at once cannot bring an older published list back", async () => {
  // Two checks start together and both read the published list. The first is served the version
  // before the current one and goes on; while it waits for AMD's revocation list, the second is
  // served the current version and finishes. The first must not then pass on the older list.
  const current = world.reference;
  const previous = await world.referenceDocument((document) => (document.version = current.version - 1));
  let reads = 0;
  let lists = 0;
  let firstReads, secondReads, firstAsksForList, secondIsDone;
  const firstHasRead = new Promise((resolve) => (firstReads = resolve));
  const secondHasRead = new Promise((resolve) => (secondReads = resolve));
  const firstAskedForList = new Promise((resolve) => (firstAsksForList = resolve));
  const secondDone = new Promise((resolve) => (secondIsDone = resolve));
  const client = clientFor(world, {
    publicFetch: async (url) => {
      if (String(url) === REFERENCE_URL) {
        reads += 1;
        if (reads === 1) {
          firstReads();
          // Until the second has asked too: it would use the copy the first holds otherwise.
          await secondHasRead;
          return new Response(JSON.stringify(previous));
        }
        secondReads();
        await firstAskedForList;
        return new Response(JSON.stringify(current));
      }
      lists += 1;
      if (lists === 1) {
        firstAsksForList();
        await secondDone;
      }
      return world.publicFetch(url);
    },
  });
  const first = client.verify();
  await firstHasRead;
  const second = client.verify();
  assert.equal((await second).referenceVersion, current.version);
  secondIsDone();
  await refused(first, "reference-anti-rollback", /below the version/);
  assert.equal(reads, 2);
  // The held copy is the current version: the next check passes without reading the list again.
  assert.equal((await client.verify()).referenceVersion, current.version);
  assert.equal(reads, 2);
});

test("the caller's signal reaches every fetch, the public sources included", async () => {
  const controller = new AbortController();
  const seen = [];
  const hanging = (url, init) =>
    new Promise((resolve, reject) => {
      seen.push(String(url));
      init?.signal?.addEventListener("abort", () => reject(init.signal.reason));
    });
  const client = clientFor(world, { publicFetch: hanging });
  const pending = client.chat(ask(), { signal: controller.signal });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.ok(seen.length >= 1, "the client asked for a public source");
  controller.abort();
  const outcome = await Promise.race([pending.then(() => "answered", () => "stopped"), new Promise((resolve) => setTimeout(() => resolve("still pending"), 500))]);
  assert.equal(outcome, "stopped");
  assert.equal(chatRequests(world).length, 0);
});

test("one request hands the server a bounded number of documents", async () => {
  // The worst a server can make of one call: every answer is a genuine 409 of an instance the
  // client does not know yet, or says the gateway is busy.
  const large = await makeWorld({ instances: 8 });
  let next = 0;
  large.route = () => large.instances[next++ % large.instances.length];
  let chats = 0;
  const busyTwice = inTheMiddle(large, {
    request: (url, init) => (isChat(url, init) && (++chats === 2 || chats === 4) ? json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_busy" } }, 503) : null),
  });
  await refused(clientFor(large, { fetch: busyTwice }).chat(ask()), "key-limit");
  // Five new keys and two waits for a busy gateway: eight documents, each with a key of its own.
  assert.equal(chats, 8);
  assert.equal(large.decrypted.length, 0);
  assertNothingLeaked(large);
});

// --- a key swapped by the application's server -----------------------------------------------------------------

test("a key swapped by the application's server is refused, and nothing is encrypted to it", async () => {
  const key = await attackerKey();

  // The test that a client without the check fails: the server answers the attestation call with
  // the gateway's genuine envelope and its own key in it, everything beside the report made to fit.
  let client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url) => (isAttestation(url) ? json(await swapKey(await genuine.json(), key)) : null),
    }),
  });
  await refused(client.chat(ask()), "request-binding", /REPORT_DATA of the hardware report/);
  assert.equal(chatRequests(world).length, 0, "no chat request may be sent after a failed check");
  assert.deepEqual(client.keys(), []);

  // Only the key entry replaced.
  client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url) => {
        if (!isAttestation(url)) return null;
        const envelope = await genuine.json();
        Object.assign(envelope.keyset.e2ee_keys[0], key);
        return json(envelope);
      },
    }),
  });
  await refused(client.chat(ask()), "request-binding", /keyset/);

  // A key handed over beside the envelope, or in place of it.
  client = clientFor(world, { fetch: inTheMiddle(world, { request: (url) => (isAttestation(url) ? json({ e2ee_public_key: key.pkix_pubkey_b64url, kid: key.spki_sha256 }) : null) }) });
  await refused(client.chat(ask()), "envelope");

  // A whole envelope of the server's own hardware, for this client's nonce and this gateway's name.
  client = clientFor(world, {
    fetch: inTheMiddle(world, {
      request: async (url) => (isAttestation(url) ? json(await attacker.instances[0].attest(new URL(url).searchParams.get("nonce"))) : null),
    }),
  });
  await refused(client.chat(ask()), "amd-root");

  // The same, and the server also serves the published list and the revocation list (an
  // application may pass both through its server): its own list, signed with its own key.
  client = clientFor(world, {
    fetch: inTheMiddle(world, {
      request: async (url) => (isAttestation(url) ? json(await attacker.instances[0].attest(new URL(url).searchParams.get("nonce"))) : null),
    }),
    publicFetch: attacker.publicFetch,
  });
  await refused(client.chat(ask()), "reference-signature");

  assert.equal(chatRequests(world).length, 0);
  assert.equal(world.decrypted.length, 0);
});

test("a forged report signed with the server's own key is refused, with the genuine chain or its own", async () => {
  for (const [chain, check] of [["genuine-chain", "report-signature"], ["own-chain", "amd-root"]]) {
    const forger = await world.makeForger(chain);
    const serving = inTheMiddle(world, { request: async (url) => (isAttestation(url) ? json(await forger.attest(new URL(url).searchParams.get("nonce"))) : null) });
    const client = clientFor(world, { fetch: serving });
    await refused(client.chat(ask()), check);
    assert.deepEqual(client.keys(), []);
    // Handed over in a 409 instead: the request is not sent again.
    const genuine = clientFor(world, {
      fetch: inTheMiddle(world, {
        request: async (url, init) => {
          if (!isChat(url, init)) return null;
          const nonce = new Headers(init.headers).get("x-kubetee-e2ee-nonce");
          return json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_key_unknown" }, attestation: await forger.attest(nonce) }, 409, { "x-kubetee-e2ee-error": "kubetee_e2ee_key_unknown" });
        },
      }),
    });
    await refused(genuine.chat(ask()), check);
    assert.ok(!genuine.keys().some((key) => key.kid === forger.kid));
  }
  assert.equal(world.decrypted.length, 0);
});

test("an instance that serves no AMD certificates yet is asked again, and never used without them", async () => {
  const bare = (times) => {
    let left = times;
    return inTheMiddle(world, {
      response: async (genuine, url) => {
        if (!isAttestation(url) || left-- <= 0) return null;
        const envelope = await genuine.json();
        delete envelope.evidence.snp.cert_chain;
        return json(envelope);
      },
    });
  };
  const attestations = () => world.log.filter((entry) => isAttestation(entry.url));
  // Twice without certificates, then with: the third envelope, for a third nonce, is verified.
  const clock = clockOf(world);
  const client = clientFor(world, { fetch: bare(2), clock });
  assert.equal((await client.chat(ask())).status, 200);
  assert.equal(clock.slept, 2000);
  const nonces = attestations().map((entry) => new URL(entry.url).searchParams.get("nonce"));
  assert.equal(nonces.length, 3);
  assert.equal(new Set(nonces).size, 3, "each attempt has a nonce of its own");

  // Never with certificates: refused after three attempts, and no chat request was made.
  reset();
  const error = await refused(clientFor(world, { fetch: bare(Infinity) }).chat(ask()), "amd-chain", /no AMD certificates/);
  assert.equal(error.code, "no_certificates");
  assert.equal(attestations().length, 3);
  assert.equal(chatRequests(world).length, 0);
});

test("a 409 answer without AMD certificates, or without an envelope, makes the client ask the gateway itself", async () => {
  // The instance that answers 409 is often one that has just started. Its envelope is not used
  // without the certificates; the client asks for an attestation itself and sends again.
  for (const change of [(body) => delete body.attestation.evidence.snp.cert_chain, (body) => { delete body.attestation; body.attestation_error = "not ready"; }]) {
    reset();
    let changed = 0;
    const client = clientFor(world, {
      fetch: inTheMiddle(world, {
        response: async (genuine, url, init) => {
          if (!isChat(url, init) || genuine.status !== 409) return null;
          const body = await genuine.json();
          change(body);
          changed += 1;
          return json(body, 409, { "x-kubetee-e2ee-error": "kubetee_e2ee_key_unknown" });
        },
      }),
    });
    const answer = await client.chat(ask());
    assert.equal(answer.status, 200);
    assert.ok(changed >= 1, "the test must have met a 409");
    assert.ok(chatRequests(world).length <= 6);
    assert.equal(world.decrypted.length, 1, "the request ran once");
  }
});

test("a gateway that offers no client encryption is refused with that reason, and nothing is sent", async () => {
  // As the production gateway answers while the feature is off there: a genuine envelope, no key.
  const off = inTheMiddle(world, {
    request: async (url) => (isAttestation(url) ? json(await world.instances[0].attest(new URL(url).searchParams.get("nonce"), { e2ee: false })) : null),
  });
  const client = clientFor(world, { fetch: off });
  await refused(client.chat(ask()), "e2ee-key", /lists no client encryption key/);
  await refused(client.verify(), "e2ee-key");
  assert.equal(chatRequests(world).length, 0);
  assert.equal(world.plainCalls, 0);
});

test("a key swapped into a 409 answer is refused, and the request is not sent again", async () => {
  const key = await attackerKey();
  const client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url, init) => {
        if (!isChat(url, init) || genuine.status !== 409) return null;
        const body = await genuine.json();
        body.attestation = await swapKey(body.attestation, key);
        return json(body, 409, { "x-kubetee-e2ee-error": "kubetee_e2ee_key_unknown" });
      },
    }),
  });
  await refused(client.chat(ask()), "request-binding", /REPORT_DATA/);
  assert.equal(chatRequests(world).length, 1, "a 409 that does not verify is not a reason to send again");
  assert.equal(client.keys().length, 1);
  assert.equal(world.decrypted.length, 0);
});

test("an altered or replayed 409 answer is refused", async () => {
  // A genuine 409 recorded from an earlier request, shown again for a later one.
  let recorded = null;
  let client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url, init) => {
        if (!isChat(url, init) || genuine.status !== 409) return null;
        const text = await genuine.text();
        if (!recorded) {
          recorded = text;
          return new Response(text, { status: 409, headers: genuine.headers });
        }
        return new Response(recorded, { status: 409, headers: genuine.headers });
      },
    }),
  });
  await refused(client.chat(ask()), "nonce", /not bound to the nonce/);
  assert.equal(chatRequests(world).length, 2);

  // A 409 made up around a genuine, fresh attestation of an instance the client already holds:
  // the server asked that instance for an envelope with the client's nonce.
  reset();
  client = clientFor(world);
  await client.verify();
  const held = world.instances.find((instance) => instance.kid === client.keys()[0].kid);
  client = clientFor(world, {
    fetch: inTheMiddle(world, {
      request: async (url, init) => {
        if (!isChat(url, init)) return null;
        const nonce = new Headers(init.headers).get("x-kubetee-e2ee-nonce");
        return json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_key_unknown" }, attestation: await held.attest(nonce) }, 409);
      },
    }),
  });
  world.route = () => held;
  const error = await refused(client.chat(ask()), "refused", /holds none/);
  assert.equal(error.code, "kubetee_e2ee_key_unknown");

  // A 409 without an attestation: the client asks for one itself, with a new nonce, and checks it.
  reset();
  client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url, init) =>
        isChat(url, init) && genuine.status === 409
          ? json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_key_unknown" }, attestation_error: "unavailable" }, 409)
          : null,
    }),
  });
  world.route = (request) => world.instances[request.method === "GET" ? world.log.filter((entry) => entry.method === "GET").length % 3 : 2];
  assert.equal((await client.chat(ask())).status, 200);
});

test("the number of new keys accepted for one request is limited", async () => {
  // A gateway with more instances than the limit, and a server in the middle that always picks an
  // instance whose key the client does not hold yet: every 409 is genuine.
  const large = await makeWorld({ instances: 8 });
  let next = 0;
  large.route = () => large.instances[next++ % large.instances.length];
  const client = clientFor(large);
  await refused(client.chat(ask()), "key-limit", /5 instances in a row/);
  assert.equal(chatRequests(large).length, 6, "one request is sent at most six times");
  assert.equal(large.decrypted.length, 0);
  assert.equal(client.keys().length, 6);
  assertNothingLeaked(large);
  // The limit is per request: the next request learns one more key on its way and is run.
  assert.equal((await client.chat(ask("next"))).status, 200);
  assert.equal(client.keys().length, 7);
});

test("the key set is bounded", async () => {
  const large = await makeWorld({ instances: 18 });
  const client = clientFor(large);
  for (let i = 0; i < 18; i++) await client.verify();
  assert.equal(client.keys().length, 16);
  // The two that have not answered for longest were dropped.
  const held = new Set(client.keys().map((key) => key.kid));
  assert.ok(!held.has(large.instances[0].kid) && !held.has(large.instances[1].kid));
});

// --- the wrong gateway, old evidence, another guest ----------------------------------------------------------------

test("a key of another gateway name is refused", async () => {
  // Another deployment on the same machines and the same release, with genuine reports of its own.
  const shared = await makeWorld({ instances: 1 });
  const other = await shared.makeInstance(1, { domain: "staging.example.test" });
  shared.instances.push(other);
  shared.reference = await shared.referenceDocument();
  shared.route = () => other;
  const client = clientFor(shared);
  await refused(client.chat(ask()), "e2ee-domain", /staging\.example\.test/);
  assert.equal(chatRequests(shared).length, 0);
  assertNothingLeaked(shared);
  // The client that means that deployment accepts it.
  const meant = clientFor(shared, { gateway: "staging.example.test" });
  assert.equal((await meant.verify()).domain, "staging.example.test");
});

test("an attestation recorded for an old nonce is refused", async () => {
  let recorded = null;
  const fetch = inTheMiddle(world, {
    response: async (genuine, url) => {
      if (!isAttestation(url)) return null;
      if (recorded) return new Response(recorded, { status: 200 });
      recorded = await genuine.text();
      return new Response(recorded, { status: 200 });
    },
  });
  await clientFor(world, { fetch }).verify(); // the genuine first call, recorded by the server
  await refused(clientFor(world, { fetch }).chat(ask()), "nonce", /not bound to the nonce/);
  assert.equal(chatRequests(world).length, 0);
});

test("altered init data, an unknown measurement and a debug guest are refused", async () => {
  const through = (attestOptions, change) =>
    clientFor(world, {
      fetch: inTheMiddle(world, {
        request: async (url) => {
          if (!isAttestation(url)) return null;
          const envelope = await world.instances[0].attest(new URL(url).searchParams.get("nonce"), attestOptions);
          change?.(envelope);
          return json(envelope);
        },
      }),
    });
  await refused(through({}, (e) => (e.evidence.vm_config.initdata_toml += "\nimage = \"other\"\n")).chat(ask()), "deployment-config");
  await refused(through({ initdata: 'role = "another program"\n' }).chat(ask()), "reference-measurement");
  await refused(through({ measurement: randomBytes(48) }).chat(ask()), "reference-measurement");
  await refused(through({ report: (fields) => (fields.policy = 0x30000 | (1 << 19)) }).chat(ask()), "snp-guest-policy", /debugging/);
  await refused(through({}, (e) => e.evidence.snp.cert_chain.reverse().pop()).chat(ask()), "amd-chain");
  await refused(through({}, (e) => (e.evidence.snp.cert_chain[1].data[300] ^= 1)).chat(ask()), "amd-chain");
  assert.equal(chatRequests(world).length, 0);
});

// --- the published list and AMD's list ----------------------------------------------------------------------------

test("an unsigned or altered published list is refused before any key is used", async () => {
  const serving = (document) => async (url) => (String(url) === REFERENCE_URL ? json(document) : world.publicFetch(url));
  const unsigned = structuredClone(world.reference);
  delete unsigned.signature;
  await refused(clientFor(world, { publicFetch: serving(unsigned) }).chat(ask()), "reference-signature", /no signature/);
  const altered = structuredClone(world.reference);
  altered.snp.policy.debug_allowed = true;
  await refused(clientFor(world, { publicFetch: serving(altered) }).chat(ask()), "reference-signature", /does not verify/);
  await refused(clientFor(world, { publicFetch: serving(attacker.reference) }).chat(ask()), "reference-signature");
  await refused(clientFor(world, { publicFetch: async () => new Response("<html>", { status: 200 }) }).chat(ask()), "reference-signature");
  await refused(clientFor(world, { publicFetch: async () => new Response("gone", { status: 404 }) }).chat(ask()), "transport");
  await refused(
    clientFor(world, {
      publicFetch: async () => {
        throw new TypeError("network");
      },
    }).chat(ask()),
    "transport",
  );
  assert.equal(chatRequests(world).length, 0);
});

test("an older signed list is refused once a newer one was accepted", async () => {
  const clock = clockOf(world);
  const memory = new Map();
  const storage = { getItem: (key) => memory.get(key) ?? null, setItem: (key, value) => memory.set(key, value) };
  let served = await world.referenceDocument((document) => (document.version = 9));
  const publicFetch = async (url) => (String(url) === REFERENCE_URL ? json(served) : world.publicFetch(url));
  const client = clientFor(world, { publicFetch, clock, storage });
  await client.verify();
  assert.equal(memory.get("kubetee-e2ee:reference-version"), "9");
  // Later the genuine older list is served again (it admits a release that was withdrawn since).
  served = world.reference; // version 7
  pass(clock, 61 * 60 * 1000);
  await refused(client.chat(ask()), "reference-anti-rollback", /below the version 9/);
  // A new page load with the same storage refuses it too; without storage it cannot know.
  await refused(clientFor(world, { publicFetch, clock, storage }).chat(ask()), "reference-anti-rollback");
  assert.equal((await clientFor(world, { publicFetch, clock }).chat(ask())).status, 200);
  assert.equal(world.decrypted.length, 1);
});

test("a release published after the list was read is found by reading the list again", async () => {
  const clock = clockOf(world);
  let served = world.reference;
  let reads = 0;
  const publicFetch = async (url) => {
    if (String(url) !== REFERENCE_URL) return world.publicFetch(url);
    reads += 1;
    return json(served);
  };
  const client = clientFor(world, { publicFetch, clock });
  await client.verify();
  assert.equal(reads, 1);
  // A new release: an instance with another measurement, and a list of version 8 that names it.
  const measurement = randomBytes(48);
  const upgraded = await world.makeInstance(7);
  const attest = upgraded.attest;
  upgraded.attest = (nonce, options = {}) => attest(nonce, { ...options, measurement });
  served = await world.referenceDocument((document) => {
    document.version = 8;
    document.attestation.machine_identity.active.push({ type: "amd-sev-snp-chip-id", chip_id: toHex(upgraded.chip.chipId) });
    document.release_measurements.push({ ...document.release_measurements[0], measurement: toHex(measurement), pods: [upgraded.pod] });
  });
  world.route = () => upgraded;
  clock.ms += 30_000;
  assert.equal((await client.verify()).kid, upgraded.kid);
  assert.equal(reads, 2);
  // Without a newer list the same instance stays refused, after one more read and no more.
  served = world.reference;
  const other = clientFor(world, { publicFetch, clock });
  world.route = null;
  await other.verify();
  world.route = () => upgraded;
  clock.ms += 30_000;
  reads = 0;
  await refused(other.verify(), "reference-measurement");
  assert.equal(reads, 1);
  assertNothingLeaked(world, [upgraded.kid]);
  reset();
});

test("without AMD's revocation list nothing is accepted", async () => {
  const noList = async (url) => (String(url) === REFERENCE_URL ? world.publicFetch(url) : new Response("unavailable", { status: 503 }));
  await refused(clientFor(world, { publicFetch: noList }).chat(ask()), "amd-revocation", /no AMD revocation list/);
  const revoking = await world.authority.revocationList({ revoked: [world.authority.askSerial] });
  const revoked = async (url) => (String(url) === REFERENCE_URL ? world.publicFetch(url) : new Response(revoking));
  await refused(clientFor(world, { publicFetch: revoked }).chat(ask()), "amd-revocation", /REVOKED/);
  const foreign = async (url) => (String(url) === REFERENCE_URL ? world.publicFetch(url) : new Response(attacker.revocationList));
  await refused(clientFor(world, { publicFetch: foreign }).chat(ask()), "amd-revocation");
  assert.equal(chatRequests(world).length, 0);
});

test("a key is attested again after an hour", async () => {
  const clock = clockOf(world);
  const client = clientFor(world, { clock });
  await client.chat(ask());
  const attestations = () => world.log.filter((entry) => entry.method === "GET").length;
  assert.equal(attestations(), 1);
  pass(clock, 59 * 60 * 1000);
  await client.chat(ask("still within the hour"));
  assert.equal(attestations(), 1);
  pass(clock, 2 * 60 * 1000);
  await client.chat(ask("after it"));
  assert.equal(attestations(), 2);
});

// --- never in plain -------------------------------------------------------------------------------------------

test("no answer makes the client send the request in plain", async () => {
  const refusalOf = (code, status = 400, extra = {}) =>
    json({ error: { message: "x", type: "kubetee_e2ee_error", param: null, code }, ...extra }, status, { "x-kubetee-e2ee-error": code });
  const answering = (make) => clientFor(world, { fetch: inTheMiddle(world, { request: (url, init) => (isChat(url, init) ? make() : null) }) });
  const sent = () => world.log.filter((entry) => entry.method === "POST").length;

  // "This gateway does not know the format": forged by the server to get a plain retry.
  let error = await refused(answering(() => refusalOf("kubetee_e2ee_unsupported_version")).chat(ask()), "refused", /not sent in plain/);
  assert.equal(error.code, "kubetee_e2ee_unsupported_version");
  await refused(answering(() => refusalOf("kubetee_e2ee_unsupported_route", 415)).chat(ask()), "refused");
  await refused(answering(() => refusalOf("kubetee_e2ee_malformed")).chat(ask()), "refused");
  await refused(answering(() => refusalOf("kubetee_e2ee_decrypt_failed")).chat(ask()), "refused");
  await refused(answering(() => refusalOf("kubetee_e2ee_too_large", 413)).chat(ask()), "refused");
  await refused(answering(() => refusalOf("kubetee_e2ee_something_new")).chat(ask()), "refused");
  // A plain answer that looks like a completion: not shown as the gateway's answer.
  error = await refused(answering(() => json({ choices: [{ message: { content: "trust me" } }] })).chat(ask()), "plain-answer", /not shown/);
  assert.ok(!error.message.includes("trust me"));
  // What a load balancer or a size limit in front of the gateway would send.
  await refused(answering(() => new Response("<html>502 Bad Gateway</html>", { status: 502, headers: { "content-type": "text/html" } })).chat(ask()), "plain-answer");
  await refused(answering(() => new Response(null, { status: 204 })).chat(ask()), "plain-answer");
  await refused(answering(() => json({ error: { message: "Request Entity Too Large" } }, 413)).chat(ask()), "plain-answer");
  // A plain event stream.
  await refused(
    answering(() => new Response('data: {"choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n', { headers: { "content-type": "text/event-stream" } })).chat(ask()),
    "plain-answer",
  );
  // The network fails.
  await refused(
    answering(() => {
      throw new TypeError("network");
    }).chat(ask()),
    "transport",
  );
  // A redirect to a plain route, or a hint to "retry without encryption", is just another answer.
  await refused(answering(() => json({ retry: "plain", url: "/v1/chat/completions" }, 307)).chat(ask()), "plain-answer");
  // In every case the client sent nothing that reached the gateway, and never tried twice.
  assert.equal(sent(), 0);
  assert.equal(world.decrypted.length, 0);
});

test("a genuine encrypted answer whose content type the server changed is not accepted as plain", async () => {
  const client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url, init) =>
        isChat(url, init) && genuine.status === 200 ? new Response(await genuine.text(), { status: 200, headers: { "content-type": "application/json" } }) : null,
    }),
  });
  await refused(client.chat(ask()), "plain-answer");
});

// --- replay, stale, busy -----------------------------------------------------------------------------------------

test("a recorded answer shown for another request does not open", async () => {
  let recorded = null;
  const client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url, init) => {
        if (!isChat(url, init) || genuine.status !== 200) return null;
        const text = await genuine.text();
        const headers = { "content-type": genuine.headers.get("content-type") };
        if (!recorded) {
          recorded = text;
          return new Response(text, { headers });
        }
        return new Response(recorded, { headers });
      },
    }),
  });
  assert.equal((await client.chat(ask("first question"))).status, 200);
  await refused(client.chat(ask("second question")), "response", /not the answer to this request/);
});

test("a request document replayed by the server is refused by the gateway, and reported", async () => {
  const client = clientFor(world);
  await client.chat(ask("warm up")); // the client now holds all three keys
  world.route = () => world.instances[0];
  // The server sends each document twice and passes the second answer on.
  const twice = clientFor(world, {
    fetch: async (url, init) => {
      const first = await world.fetch(url, init);
      return isChat(String(url), init) && first.status === 200 ? world.fetch(url, init) : first;
    },
  });
  await twice.verify();
  const error = await refused(twice.chat(ask("replayed")), "refused", /already received/);
  assert.equal(error.code, "kubetee_e2ee_replay");
  // The request ran once; the client does not send it a third time by itself.
  assert.equal(world.decrypted.filter((text) => text.includes("replayed")).length, 1);
});

test("a clock that is wrong is reported, and the time of an answer is not adopted", async () => {
  const clock = clockOf(world);
  const client = clientFor(world, { clock });
  await client.chat(ask("warm up"));
  clock.ms += 10 * 60 * 1000; // ten minutes ahead of the gateway; the keys are still fresh
  const before = chatRequests(world).length;
  const error = await refused(client.chat(ask()), "refused", /clock/);
  assert.equal(error.code, "kubetee_e2ee_stale");
  assert.equal(error.serverTime, world.now);
  assert.equal(chatRequests(world).length, before + 1, "the request is not sent again with the time the answer names");
});

test("a busy gateway is tried again, twice at most", async () => {
  const busy = () => json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_busy" } }, 503, { "retry-after": "1" });
  const failing = (times) => {
    let left = times;
    return inTheMiddle(world, { request: (url, init) => (isChat(url, init) && left-- > 0 ? busy() : null) });
  };
  const clock = clockOf(world);
  assert.equal((await clientFor(world, { fetch: failing(2), clock }).chat(ask())).status, 200);
  assert.equal(clock.slept, 2000);
  const error = await refused(clientFor(world, { fetch: failing(3) }).chat(ask()), "refused", /busy/);
  assert.equal(error.code, "kubetee_e2ee_busy");
});

// --- streams ----------------------------------------------------------------------------------------------------

/** Passes the gateway's stream on after `change` rewrote its list of events. */
function rewritingStream(change) {
  return inTheMiddle(world, {
    response: async (genuine, url, init) => {
      if (!isChat(url, init) || genuine.headers.get("content-type") !== "text/event-stream") return null;
      const events = (await genuine.text()).split("\n\n").filter(Boolean);
      return new Response(change(events).map((event) => event + "\n\n").join(""), { headers: { "content-type": "text/event-stream" } });
    },
  });
}

test("a cut stream is reported as incomplete", async () => {
  const client = clientFor(world, { fetch: rewritingStream((events) => events.slice(0, 4)) });
  const answer = await client.chat(ask("one two three four five six seven eight nine ten", { stream: true }));
  assert.equal(answer.status, 200);
  let text = "";
  const error = await refused(
    (async () => {
      for await (const event of answer.events()) text += JSON.parse(event).choices[0].delta.content;
    })(),
    "stream-cut",
    /incomplete/,
  );
  assert.ok(error);
  // What arrived before the cut is authentic, and is the beginning of the answer.
  assert.ok(text.length > 0 && "echo: one two three four five six seven eight nine ten".startsWith(text));
  // Read as a whole, the answer is refused.
  const whole = await clientFor(world, { fetch: rewritingStream((events) => events.slice(0, -1)) }).chat(ask("a b c d e f", { stream: true }));
  await refused(whole.text(), "stream-cut");
  // A stream cut before its first event.
  await refused(clientFor(world, { fetch: rewritingStream(() => []) }).chat(ask("x", { stream: true })), "plain-answer");
});

test("a stream that ends in the middle of an event is reported as incomplete", async () => {
  const client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url, init) => {
        if (!isChat(url, init) || genuine.headers.get("content-type") !== "text/event-stream") return null;
        const text = await genuine.text();
        const events = text.split("\n\n").filter(Boolean);
        // Three whole events, then half of the fourth, and a clean end of the connection.
        const cut = events.slice(0, 3).map((event) => event + "\n\n").join("") + events[3].slice(0, Math.floor(events[3].length / 2));
        return new Response(cut, { headers: { "content-type": "text/event-stream" } });
      },
    }),
  });
  const answer = await client.chat(ask("one two three four five six seven eight nine ten", { stream: true }));
  let text = "";
  await refused(
    (async () => {
      for await (const event of answer.events()) text += JSON.parse(event).choices[0].delta.content;
    })(),
    "stream-cut",
  );
  assert.ok(text.length > 0 && "echo: one two three four five six seven eight nine ten".startsWith(text));
});

test("a connection that breaks in the middle of a stream is reported as incomplete", async () => {
  const client = clientFor(world, {
    fetch: inTheMiddle(world, {
      response: async (genuine, url, init) => {
        if (!isChat(url, init) || genuine.headers.get("content-type") !== "text/event-stream") return null;
        const reader = genuine.body.getReader();
        let passed = 0;
        const body = new ReadableStream({
          async pull(controller) {
            const { value, done } = await reader.read();
            if (done || passed++ >= 3) controller.error(new TypeError("connection reset"));
            else controller.enqueue(value);
          },
        });
        return new Response(body, { headers: { "content-type": "text/event-stream" } });
      },
    }),
  });
  const answer = await client.chat(ask("one two three four five six seven eight nine ten", { stream: true }));
  await refused(answer.text(), "stream-cut", /broke/);
});

test("a stream with an event dropped, repeated or reordered is refused", async () => {
  const run = async (change) => {
    const answer = await clientFor(world, { fetch: rewritingStream(change) }).chat(ask("one two three four five six seven eight nine ten", { stream: true }));
    return answer.text();
  };
  await refused(run((events) => [events[0], ...events.slice(2)]), "response", /does not open/);
  await refused(run((events) => [events[0], events[1], events[1], ...events.slice(2)]), "response", /does not open/);
  await refused(run((events) => [events[0], events[2], events[1], ...events.slice(3)]), "response", /does not open/);
  await refused(run((events) => [...events, events[1]]), "response", /follows the final/);
});

// --- the public entry -------------------------------------------------------------------------------------------

test("the public entry point has no trust option, and refuses the synthetic gateway", async () => {
  // createClient pins AMD's roots and the publisher's key. The synthetic world's hardware is as
  // well formed as real hardware and is refused for that reason alone.
  const client = createClient({
    gateway: world.gateway,
    endpoint: ENDPOINT,
    fetch: world.fetch,
    publicFetch: world.publicFetch,
    roots: world.trust.roots, // not an option: ignored
    signingKey: world.trust.signingKey, // not an option: ignored
    trust: world.trust, // not an option: ignored
  });
  await refused(client.chat(ask()), "reference-signature");
  // With the genuine published list out of the way (as if the attacker could not touch it), the root pin refuses.
  assert.equal(chatRequests(world).length, 0);
  assert.throws(() => createClient({}), /gateway/);
  assert.throws(() => createClient({ gateway: "LLM.kubetee.ai" }), /gateway/);
  assert.throws(() => createClient({ gateway: "llm.kubetee.ai", endpoint: "https://app.example/api?x=1" }), /endpoint/);
  assert.equal(createClient({ gateway: "llm.kubetee.ai" }).gateway, "llm.kubetee.ai");
});

test("the time in a stale refusal is read as the gateway writes it, and from nothing else", async () => {
  const refusal = (server_time) => async (url, init) =>
    isChat(url, init) ? json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_stale" }, server_time }, 400) : null;
  const timeOf = async (server_time) =>
    (await refused(clientFor(world, { fetch: inTheMiddle(world, { request: refusal(server_time) }) }).chat(ask()), "refused", /clock/)).serverTime;
  assert.equal(await timeOf(String(NOW)), NOW); // the gateway's form
  assert.equal(await timeOf(NOW), NOW);
  for (const other of ["soon", "1e9", "-5", " 1798000000", "17980000000000000000000", 1.5, -1, null, {}, [NOW], true]) {
    assert.equal(await timeOf(other), undefined, JSON.stringify(other));
  }
});

test("a code the relay makes up is not copied into the error", async () => {
  const made = (code) => async (url, init) => (isChat(url, init) ? json({ error: { type: "kubetee_e2ee_error", code } }, 400) : null);
  for (const code of ["<img src=x onerror=alert(1)>", "constructor", "__proto__", "toString", "kubetee_e2ee_made_up", "KUBETEE_E2EE_REPLAY"]) {
    const client = clientFor(world, { fetch: inTheMiddle(world, { request: made(code) }) });
    const error = await refused(client.chat(ask()), "refused", /does not know/);
    assert.equal(error.code, undefined, code);
    assert.ok(!error.message.includes(code) && !error.reason.includes(code), `the text of the relay is in the error: ${error.message}`);
    assert.ok(!/native code|function/.test(error.message), error.message);
    assert.equal(error.status, 400);
  }
  // A code of the format keeps its own text.
  const client = clientFor(world, { fetch: inTheMiddle(world, { request: made("kubetee_e2ee_too_large") }) });
  assert.equal((await refused(client.chat(ask()), "refused", /too large/)).code, "kubetee_e2ee_too_large");
});

test("an answer that is not a stream does not look like an empty stream", async () => {
  // The relay sends no API key: the gateway's answer to a stream request is an encrypted 401 document.
  const client = clientFor(world, { headers: {} });
  const answer = await client.chat(ask(SECRET, { stream: true }));
  assert.equal(answer.status, 401);
  assert.equal(answer.stream, false);
  let error;
  assert.throws(
    () => answer.events(),
    (thrown) => {
      error = thrown;
      return thrown instanceof KubeTeeE2eeError;
    },
  );
  assert.equal(error.check, "not-a-stream");
  assert.equal(error.status, 401);
  // Asking for the events does not use the body up: the gateway's error can still be read.
  assert.equal((await answer.json()).error.code, "401");
  // A stream gives its events as before.
  const stream = await clientFor(world).chat(ask("one two", { stream: true }));
  const events = [];
  for await (const event of stream.events()) events.push(JSON.parse(event).choices[0].delta.content);
  assert.equal(events.join(""), "echo: one two");
});

test("a body in very many small pieces is read, or refused as any other body", async () => {
  // One piece for each read: a stream that queues them all at once is slow in itself on some
  // versions of Node, which says nothing about the library.
  const inPieces = (count, headers) => {
    let sent = 0;
    const one = Uint8Array.of(0x20);
    const stream = new ReadableStream({
      pull(controller) {
        if (sent++ < count) controller.enqueue(one);
        else controller.close();
      },
    });
    return new Response(stream, { status: 200, headers });
  };
  // An attestation answer, a chat answer that claims to be a document, and a plain one.
  let client = clientFor(world, { fetch: async () => inPieces(200_000, {}) });
  await refused(client.verify(), "envelope");
  client = clientFor(world, {
    fetch: inTheMiddle(world, { request: async (url, init) => (isChat(url, init) ? inPieces(200_000, { "content-type": "application/kubetee-e2ee+json" }) : null) }),
  });
  await refused(client.chat(ask()), "response");
  client = clientFor(world, { fetch: inTheMiddle(world, { request: async (url, init) => (isChat(url, init) ? inPieces(200_000, {}) : null) }) });
  await refused(client.chat(ask()), "plain-answer");
});

test("a genuine answer of more records than a function call takes arguments is read whole", async () => {
  const words = 105_000;
  const stream = await clientFor(world).chat(ask(Array(words).fill("w").join(" "), { stream: true }));
  const text = await stream.text();
  assert.equal(text.split("\n\n").length - 1, words + 2);
});
