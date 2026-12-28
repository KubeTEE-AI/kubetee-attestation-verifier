// Runs in the browser (headless Chrome, started by run.mjs): the library on the browser's own
// WebCrypto. It checks real AMD material from the public fixtures, the published test vector, and
// a whole exchange with the synthetic gateway, attacks included, and reports timings.

import { AMD_ROOTS } from "../../src/amd-roots.mjs";
import { checkRevocation, verifyHardwareReport } from "../../src/amd.mjs";
import { verifyAttestation } from "../../src/attestation.mjs";
import { concat, digest, fromBase64Url, fromHex, fromUtf8, randomBytes, toBase64Url, toHex, utf8 } from "../../src/bytes.mjs";
import { PINNED_TRUST, createClientWithTrust } from "../../src/client.mjs";
import { jcs } from "../../src/jcs.mjs";
import { REFERENCE_SIGNING_KEY, authenticateReference } from "../../src/reference.mjs";
import { PATHS, StreamOpener, openDocument, sealRequest } from "../../src/wire.mjs";
import { createClient } from "../../kubetee-e2ee.mjs";
import { NOW, makeWorld } from "../helpers/synthetic.mjs";

const FIXTURE_NOW = 1_796_688_000;
const params = new URLSearchParams(location.search);
const results = [];
const timings = {};

function equal(actual, expected, what) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) throw new Error(`${what}: got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
}
async function refused(promise, check) {
  try {
    await promise;
  } catch (error) {
    if (error?.check !== check) throw new Error(`expected a refusal by ${check}, got ${error?.check ?? error}: ${error?.message}`);
    return;
  }
  throw new Error(`expected a refusal by ${check}, but the call passed`);
}
async function run(name, body) {
  const started = performance.now();
  try {
    await body();
    results.push({ name, ok: true, ms: Math.round(performance.now() - started) });
  } catch (error) {
    results.push({ name, ok: false, error: String(error?.stack ?? error) });
  }
}
const fixture = async (name) => (await fetch(`/fixtures/${name}`)).json();
const median = (values) => values.slice().sort((a, b) => a - b)[Math.floor(values.length / 2)];
async function timed(times, body) {
  const samples = [];
  for (let i = 0; i < times; i++) {
    const started = performance.now();
    await body();
    samples.push(performance.now() - started);
  }
  return Math.round(median(samples) * 10) / 10;
}

await run("the published test vector", async () => {
  const vector = await (await fetch("/js/test/vector.json")).json();
  const publicKey = fromBase64Url(vector.pod_public_key);
  const { document } = await sealRequest(PATHS.chat, utf8(vector.request_plaintext), new Map([[vector.kid, publicKey]]), vector.ts, {
    contentKey: fromHex(vector.content_key),
    ephemeral: { [vector.kid]: fromHex(vector.ephemeral_private_key) },
  });
  equal(document, vector.request_document, "request document");
  const kids = new Set([vector.kid]);
  const opened = await openDocument(JSON.stringify(vector.response_document), fromHex(vector.content_key), kids);
  equal(fromUtf8(opened.body), vector.response_body, "response body");
  const opener = new StreamOpener(fromHex(vector.stream_content_key), kids);
  const pieces = [...(await opener.push(utf8(vector.response_stream))), ...(await opener.end())];
  equal(fromUtf8(concat(...pieces)), vector.stream_body, "stream body");
});

await run("real AMD material: chain to the pinned root, report signature, revocation list, signed reference", async () => {
  const snp = (await fixture("live_evidence_v11.json")).evidence.snp;
  const crl = new Uint8Array(await (await fetch("/fixtures/amd/crl_genoa.der")).arrayBuffer());
  const reference = await fixture("reference_v11.json");
  const hardware = async () => {
    const verified = await verifyHardwareReport(snp.attestation_report, snp.cert_chain, { now: FIXTURE_NOW, roots: AMD_ROOTS });
    await checkRevocation(crl, verified, { now: FIXTURE_NOW });
    await authenticateReference(reference, { signingKey: REFERENCE_SIGNING_KEY, now: FIXTURE_NOW });
    return verified;
  };
  equal((await hardware()).product, "Genoa", "product");
  timings.real_amd_chain_report_crl_reference_ms = await timed(15, hardware);
  const altered = structuredClone(snp);
  altered.attestation_report.measurement[0] ^= 1;
  await refused(verifyHardwareReport(altered.attestation_report, altered.cert_chain, { now: FIXTURE_NOW, roots: AMD_ROOTS }), "report-signature");
  const broken = structuredClone(snp);
  broken.cert_chain.find((entry) => entry.cert_type === "ARK").data[100] ^= 1;
  await refused(verifyHardwareReport(broken.attestation_report, broken.cert_chain, { now: FIXTURE_NOW, roots: AMD_ROOTS }), "amd-root");
});

let world;
let attacker;
const clientFor = (target, overrides = {}) =>
  createClientWithTrust(
    { gateway: target.gateway, endpoint: "https://app.example.test/api", fetch: target.fetch, publicFetch: target.publicFetch, headers: { authorization: `Bearer ${target.apiKey}` }, ...overrides },
    { ...PINNED_TRUST, ...target.trust, now: () => NOW * 1000, sleep: async () => {} },
  );
const ask = (content, extra = {}) => ({ model: "example-model", messages: [{ role: "user", content }], ...extra });
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

await run("a synthetic gateway: attestation, chat, stream and other routes", async () => {
  world = await makeWorld();
  attacker = await makeWorld({ gateway: world.gateway });
  const client = clientFor(world);
  const answer = await client.chat(ask("hello from the browser"));
  equal((await answer.json()).choices[0].message.content, "echo: hello from the browser", "answer");
  equal(client.keys().length, 3, "keys");
  let text = "";
  for await (const event of (await client.chat(ask("one two three", { stream: true }))).events()) text += JSON.parse(event).choices[0].delta.content;
  equal(text, "echo: one two three", "stream");
  // The other routes: a plain answer, a stream with named events, and one that is not text.
  equal((await (await client.embeddings({ model: "example-model", input: ["four"] })).json()).data[0].embedding, [4, 0.5], "embedding");
  text = "";
  for await (const event of (await client.responses({ model: "example-model", store: false, stream: true, input: "one two" })).events()) text += JSON.parse(event).delta ?? "";
  equal(text, "echo: one two", "responses stream");
  equal(atob((await (await client.images({ model: "example-model", prompt: "a cat" })).json()).data[0].b64_json), "image of a cat", "image");

  const options = (nonce) => ({ nonce, gateway: world.gateway, now: NOW, reference: world.reference, revocationList: async () => world.revocationList, ...world.trust });
  // The whole check of one envelope, without the time to make the envelope.
  const samples = [];
  for (let i = 0; i < 25; i++) {
    const nonce = toHex(randomBytes(32));
    const envelope = JSON.parse(JSON.stringify(await world.instances[0].attest(nonce)));
    const started = performance.now();
    await verifyAttestation(envelope, options(nonce));
    samples.push(performance.now() - started);
  }
  timings.full_check_synthetic_ms = Math.round(median(samples) * 10) / 10;
  const client2 = clientFor(world);
  await client2.chat(ask("warm up"));
  timings.chat_round_trip_local_ms = await timed(25, async () => (await client2.chat(ask("x"))).text());
});

await run("attacks are refused in the browser too", async () => {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const mine = { pkix_pubkey_b64url: toBase64Url(spki), spki_sha256: toHex(await digest("SHA-256", spki)) };
  const middle = (hooks) => async (url, init) => {
    const own = await hooks.request?.(String(url), init);
    if (own) return own;
    const genuine = await world.fetch(url, init);
    return (await hooks.response?.(genuine, String(url), init)) ?? genuine;
  };
  const isAttestation = (url) => url.includes("/v1/attestation");
  const isChat = (url, init) => init?.method === "POST";
  world.log.length = 0;

  // The key swapped by the application's server, with everything beside the report made to fit.
  await refused(
    clientFor(world, {
      fetch: middle({
        response: async (genuine, url) => {
          if (!isAttestation(url)) return null;
          const envelope = await genuine.json();
          Object.assign(envelope.keyset.e2ee_keys[0], mine);
          const keysetDigest = "sha256:" + toHex(await digest("SHA-256", utf8(jcs(envelope.keyset))));
          const statement = JSON.parse(envelope.bindings.report_data_statement);
          statement.keyset_digest = keysetDigest;
          statement.context = `llm.kubetee.ai/tls-possession/${keysetDigest}`;
          envelope.bindings = { version: envelope.bindings.version, keyset_digest: keysetDigest, report_data_statement: jcs(statement) };
          return json(envelope);
        },
      }),
    }).chat(ask("secret")),
    "request-binding",
  );
  // An envelope of the server's own hardware.
  await refused(
    clientFor(world, { fetch: middle({ request: async (url) => (isAttestation(url) ? json(await attacker.instances[0].attest(new URL(url).searchParams.get("nonce"))) : null) }) }).chat(ask("secret")),
    "amd-root",
  );
  // A complete forged report (right nonce, keyset, measurement, HOST_DATA, a published machine)
  // signed with the server's own key: beside the genuine chain, and under a chain of its own.
  for (const [chain, check] of [["genuine-chain", "report-signature"], ["own-chain", "amd-root"]]) {
    const forger = await world.makeForger(chain);
    await refused(
      clientFor(world, { fetch: middle({ request: async (url) => (isAttestation(url) ? json(await forger.attest(new URL(url).searchParams.get("nonce"))) : null) }) }).chat(ask("secret")),
      check,
    );
  }
  // An envelope without AMD's certificates: asked again, then refused; never used.
  await refused(
    clientFor(world, {
      fetch: middle({
        response: async (genuine, url) => {
          if (!isAttestation(url)) return null;
          const envelope = await genuine.json();
          delete envelope.evidence.snp.cert_chain;
          return json(envelope);
        },
      }),
    }).chat(ask("secret")),
    "amd-chain",
  );
  // An intermediate, signed by the trusted root, whose RSA key a browser refuses to import.
  await refused(
    clientFor(world, {
      fetch: middle({
        response: async (genuine, url) => {
          if (!isAttestation(url)) return null;
          const envelope = await genuine.json();
          envelope.evidence.snp.cert_chain[1] = await world.authority.unusableIntermediate();
          return json(envelope);
        },
      }),
    }).chat(ask("secret")),
    "amd-chain",
  );
  // Two requests at once, and application headers in another letter case.
  {
    const mixed = clientFor(world, { headers: { Authorization: `Bearer ${world.apiKey}`, "Content-Type": "application/json", "X-KubeTEE-E2EE-Nonce": "app" } });
    const answers = await Promise.all([mixed.chat(ask("one")), mixed.chat(ask("two"))]);
    equal(await Promise.all(answers.map(async (answer) => (await answer.json()).choices[0].message.content)), ["echo: one", "echo: two"], "two requests at once");
  }
  // The published list, altered or signed by another key.
  await refused(clientFor(world, { publicFetch: attacker.publicFetch }).chat(ask("secret")), "reference-signature");
  // A plain answer; a forged "unsupported" answer.
  await refused(clientFor(world, { fetch: middle({ request: (url, init) => (isChat(url, init) ? json({ choices: [] }) : null) }) }).chat(ask("secret")), "plain-answer");
  await refused(
    clientFor(world, { fetch: middle({ request: (url, init) => (isChat(url, init) ? json({ error: { type: "kubetee_e2ee_error", code: "kubetee_e2ee_unsupported_version" } }, 400) : null) }) }).chat(ask("secret")),
    "refused",
  );
  // A cut stream.
  const cut = clientFor(world, {
    fetch: middle({
      response: async (genuine, url, init) => {
        if (!isChat(url, init) || genuine.headers.get("content-type") !== "text/event-stream") return null;
        const events = (await genuine.text()).split("\n\n").filter(Boolean);
        return new Response(events.slice(0, 3).map((event) => event + "\n\n").join(""), { headers: { "content-type": "text/event-stream" } });
      },
    }),
  });
  await refused((await cut.chat(ask("one two three four five six seven eight", { stream: true }))).text(), "stream-cut");
  // The public entry point pins the real roots: the synthetic gateway is refused by it.
  await refused(createClient({ gateway: world.gateway, endpoint: "https://app.example.test/api", fetch: world.fetch, publicFetch: world.publicFetch }).chat(ask("secret")), "reference-signature");
  for (const entry of world.log) {
    if (entry.body.includes("secret")) throw new Error("the prompt left the page in clear");
    if (entry.method === "POST" && JSON.parse(entry.body).recipients.some((recipient) => recipient.kid === mine.spki_sha256)) {
      throw new Error("a request was encrypted to the swapped key");
    }
  }
  if (world.plainCalls) throw new Error("a plain chat request was made");
});

// Asked for on the command line only: the real gateway, straight from the browser, with the pinned
// roots, the live published list and AMD's live revocation list.
const live = params.get("live");
if (live) {
  await run(`live: the attestation of ${live}`, async () => {
    const client = createClient({ gateway: live });
    const started = performance.now();
    const key = await client.verify();
    timings.live_first_check_with_fetches_ms = Math.round(performance.now() - started);
    timings.live_next_check_with_fetch_ms = await timed(5, () => client.verify());
    timings.live = { gateway: key.domain, product: key.product, imageRef: key.imageRef, machineIdentity: key.machineIdentity, referenceVersion: key.referenceVersion, keys: client.keys().length };
  });
}

const report = { ok: results.every((result) => result.ok), results, timings, userAgent: navigator.userAgent };
document.getElementById("out").textContent = JSON.stringify(report, null, 2);
await fetch("/result", { method: "POST", body: JSON.stringify(report) });
