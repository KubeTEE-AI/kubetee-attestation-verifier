// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// The client: it gets the gateway's attestation, checks all of it, keeps the keys that passed, and
// sends chat requests encrypted to them. It never sends a request in plain, whatever answer it gets.

import { AMD_ROOTS } from "./amd-roots.mjs";
import { NO_CERTIFICATES, STALE_LIST } from "./amd.mjs";
import { verifyAttestation } from "./attestation.mjs";
import { concat, fromUtf8, randomBytes, toHex, utf8 } from "./bytes.mjs";
import { KubeTeeE2eeError, fail } from "./errors.mjs";
import { REFERENCE_SIGNING_KEY, REFERENCE_URL, authenticateReference } from "./reference.mjs";
import { CONTENT_TYPE, MAX_RECIPIENTS, PATH, StreamOpener, openDocument, sealRequest } from "./wire.mjs";

/** A request is sent at most this many times: once, and once more for each new key it accepts. */
const MAX_NEW_KEYS_PER_REQUEST = 5;
/** A key is used for at most this long before the instance is attested again. */
const MAX_KEY_AGE_MS = 60 * 60 * 1000;
/** The published list and AMD's list are read again after this long. */
const REFERENCE_MAX_AGE_MS = 10 * 60 * 1000;
const REVOCATION_MAX_AGE_MS = 60 * 60 * 1000;
/** A list read less than this long ago is not read again because a report did not match it. */
const REFERENCE_REREAD_AFTER_MS = 5 * 1000;
/** Answers that are not ciphertext are small; more than this is not read. */
const MAX_CLEAR_ANSWER_BYTES = 2 * 1024 * 1024;
const BUSY_RETRIES = 2;
/** The largest answer that is not a stream this client reads into memory. */
const MAX_ANSWER_BYTES = 64 * 1024 * 1024;
/** Request headers this library sets itself, on every call. The application cannot set them. */
const OWN_HEADERS = ["content-type", "x-kubetee-e2ee-nonce"];
/** An envelope without AMD's certificates (an instance in its first minutes) is asked for again this often. */
const NO_CERTIFICATES_RETRIES = 2;
const STORAGE_KEY = "kubetee-e2ee:reference-version";
const REVOCATION_STORAGE_KEY = "kubetee-e2ee:amd-revocation-list-time:";

/**
 * What the checks are anchored in. The public entry point fixes all of it; only this module's
 * tests pass another value.
 * @typedef {object} Trust
 * @property {ReadonlyArray<{product: string, der: Uint8Array}>} roots  AMD roots
 * @property {string} signingKey                the publisher's key of the reference values
 * @property {string} referenceUrl
 * @property {(product: string) => string} revocationUrl
 * @property {() => number} now                 milliseconds since 1970
 * @property {(ms: number) => Promise<void>} sleep
 */

/** @type {Trust} */
export const PINNED_TRUST = Object.freeze({
  roots: AMD_ROOTS,
  signingKey: REFERENCE_SIGNING_KEY,
  referenceUrl: REFERENCE_URL,
  revocationUrl: (product) => `https://kdsintf.amd.com/vcek/v1/${product}/crl`,
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
});

/**
 * @typedef {object} ClientOptions
 * @property {string} gateway
 *   The name of the gateway this client means to reach, for example `llm.kubetee.ai`. A key is
 *   accepted only when the hardware report attests it for exactly this name.
 * @property {string} [endpoint]
 *   Where requests are sent: the base URL of the application's relay (for example
 *   `https://app.example/api/kubetee`), or of the gateway itself. `/v1/attestation` and
 *   `/v1/chat/completions` are appended. Defaults to `https://<gateway>`.
 * @property {typeof fetch} [fetch]
 *   Used for the calls to `endpoint`. Defaults to the global `fetch`.
 * @property {Record<string, string> | (() => Record<string, string> | Promise<Record<string, string>>)} [headers]
 *   Extra request headers for the calls to `endpoint` (the application's own session, or an API
 *   key when the browser calls the gateway directly). They travel in clear.
 * @property {typeof fetch} [publicFetch]
 *   Used for the two public sources the checks need: the signed list of reference values on
 *   kubetee.ai and AMD's revocation list. Both are signed, so they may also be passed through the
 *   application's server. Defaults to the global `fetch`.
 * @property {{getItem(key: string): string | null, setItem(key: string, value: string): void}} [storage]
 *   Where the highest accepted version of the reference values is kept between visits, for example
 *   `localStorage`. Without it an older signed list is refused only within one page load.
 *
 * @typedef {import("./attestation.mjs").VerifiedKey} VerifiedKey
 *
 * @typedef {object} ChatAnswer
 * @property {number} status         the gateway's HTTP status, from the encrypted answer
 * @property {boolean} ok            status 200 to 299
 * @property {string} contentType    of the decrypted body
 * @property {Record<string, string>} headers  the response headers the gateway encrypted
 * @property {string | undefined} modelGroup   which model answered (`x-litellm-model-group`)
 * @property {string} kid            the key id of the instance that answered
 * @property {boolean} stream        whether the answer is an event stream
 * @property {() => AsyncGenerator<Uint8Array, void, void>} bytes
 *   The decrypted body as it arrives. Use it once. For a stream that was cut it throws
 *   `stream-cut` after the pieces that did arrive.
 * @property {() => Promise<string>} text  the whole decrypted body
 * @property {() => Promise<any>} json     the whole decrypted body, parsed
 * @property {() => AsyncGenerator<string, void, void>} events
 *   For an event stream: the text of each `data:` event of the decrypted stream, up to `[DONE]`.
 */

function validateOptions(options) {
  if (options === null || typeof options !== "object") throw new TypeError("createClient needs an options object");
  const { gateway } = options;
  if (typeof gateway !== "string" || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(gateway)) {
    throw new TypeError("`gateway` is the gateway's host name in lower case, for example llm.kubetee.ai");
  }
  const endpoint = options.endpoint ?? `https://${gateway}`;
  if (typeof endpoint !== "string" || endpoint.includes("?") || endpoint.includes("#")) {
    throw new TypeError("`endpoint` is a base URL without query or fragment");
  }
  const fetcher = options.fetch ?? globalThis.fetch?.bind(globalThis);
  const publicFetch = options.publicFetch ?? globalThis.fetch?.bind(globalThis);
  if (typeof fetcher !== "function" || typeof publicFetch !== "function") throw new TypeError("no fetch is available");
  return { gateway, endpoint: endpoint.replace(/\/+$/, ""), fetcher, publicFetch, headers: options.headers, storage: options.storage };
}

/**
 * Reads at most `limit` bytes of a body. A body that breaks while it is read, or is larger, is a
 * refusal of this library ("transport"), never an error of another kind.
 */
async function readClear(response, limit = MAX_CLEAR_ANSWER_BYTES) {
  const parts = [];
  let total = 0;
  try {
    if (!response.body) {
      const whole = new Uint8Array(await response.arrayBuffer());
      total = whole.length;
      parts.push(whole);
    } else {
      const reader = response.body.getReader();
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > limit) {
          await reader.cancel().catch(() => {});
          break;
        }
        parts.push(value);
      }
    }
  } catch (error) {
    return fail("transport", "an answer could not be read to its end", { cause: error });
  }
  if (total > limit) fail("transport", "an answer is larger than this client reads");
  return concat(...parts);
}

/**
 * @param {ClientOptions} options
 * @param {Trust} trust
 */
export function createClientWithTrust(options, trust) {
  const { gateway, endpoint, fetcher, publicFetch, headers: extraHeaders, storage } = validateOptions(options);

  /** key id -> the verified key, when it was verified, and when it last answered. */
  /** @type {Map<string, {key: VerifiedKey, verifiedAt: number, answeredAt: number}>} */
  const keys = new Map();
  let tick = 0;

  // --- the two public sources ---------------------------------------------------------------------------

  /** @type {{document: any, version: number, fetchedAt: number} | null} */
  let reference = null;
  let referenceFloor = 0;
  try {
    const stored = storage?.getItem(STORAGE_KEY);
    if (typeof stored === "string" && /^(0|[1-9][0-9]{0,15})$/.test(stored)) referenceFloor = Number(stored);
  } catch {
    // Storage that cannot be read gives no floor; the list is still signature-checked.
  }
  /** @type {Map<string, {der: Uint8Array, fetchedAt: number}>} */
  const revocationLists = new Map();
  /**
   * Per product, the `thisUpdate` of the newest authentic revocation list this client has seen. A list from
   * before it is refused: it would hide what AMD revoked since. Kept in `storage` when there is one.
   * @type {Map<string, number>}
   */
  const revocationFloors = new Map();
  for (const { product } of trust.roots) {
    try {
      const stored = storage?.getItem(REVOCATION_STORAGE_KEY + product);
      if (typeof stored === "string" && /^(0|[1-9][0-9]{0,11})$/.test(stored)) revocationFloors.set(product, Number(stored));
    } catch {
      // Storage that cannot be read gives no floor; the list is still signature-checked.
    }
  }
  function raiseRevocationFloor(product, thisUpdate) {
    if (!(thisUpdate > (revocationFloors.get(product) ?? -1))) return;
    revocationFloors.set(product, thisUpdate);
    try {
      storage?.setItem(REVOCATION_STORAGE_KEY + product, String(thisUpdate));
    } catch {
      // The floor then holds for this page load only.
    }
  }

  /** @param {string} url @param {string} what @param {RequestInit} [init] */
  async function publicGet(url, what, init) {
    let response;
    try {
      response = await publicFetch(url, init);
    } catch (error) {
      return fail("transport", `${what} could not be fetched from ${url}`, { cause: error });
    }
    if (!response.ok) fail("transport", `${what} could not be fetched from ${url}: HTTP ${response.status}`, { status: response.status });
    try {
      return await readClear(response);
    } catch (error) {
      if (error instanceof KubeTeeE2eeError) fail("transport", `${what} could not be read from ${url}: ${error.reason}`, { cause: error });
      throw error;
    }
  }

  /** The published list, authenticated. `refresh` reads it again even when a copy is held. */
  async function loadReference(refresh = false, signal = undefined) {
    const now = trust.now();
    if (!refresh && reference && now - reference.fetchedAt < REFERENCE_MAX_AGE_MS) return reference;
    const bytes = await publicGet(trust.referenceUrl, "the published reference values", refresh ? { cache: "no-store", signal } : { signal });
    let document;
    try {
      document = JSON.parse(fromUtf8(bytes));
    } catch {
      return fail("reference-signature", "the published list is not JSON");
    }
    const { version } = await authenticateReference(document, { signingKey: trust.signingKey, now: now / 1000, minVersion: referenceFloor });
    // Another read of the list may have finished while this one was being verified. Checked here
    // with nothing awaited before the copy is held, so an older list never takes the place of a
    // newer one. (A check that already holds the older list is refused in `verifyAttestation`.)
    if (version < referenceFloor) {
      fail("reference-anti-rollback", `the list's version ${version} is below the version ${referenceFloor} this client accepted before`);
    }
    if (version > referenceFloor) {
      referenceFloor = version;
      try {
        storage?.setItem(STORAGE_KEY, String(version));
      } catch {
        // The floor then holds for this page load only.
      }
    }
    reference = { document, version, fetchedAt: now };
    return reference;
  }

  async function loadRevocationList(product, signal) {
    const now = trust.now();
    const held = revocationLists.get(product);
    if (held && now - held.fetchedAt < REVOCATION_MAX_AGE_MS) return held.der;
    let der;
    try {
      der = await publicGet(trust.revocationUrl(product), "AMD's revocation list", { signal });
    } catch (error) {
      if (error instanceof KubeTeeE2eeError) fail("amd-revocation", `no AMD revocation list (there is no unchecked pass): ${error.reason}`, { cause: error });
      throw error;
    }
    // Held once it is authenticated and found current: see `onRevocationList` in `verify`.
    return der;
  }

  // --- attestation ----------------------------------------------------------------------------------------

  /** The checks that depend on the published list: a newer list may admit what an older one did not. */
  const LIST_CHECKS = new Set(["reference-measurement", "snp-machine-identity", "snp-guest-policy", "snp-vmpl", "snp-tcb-minimum"]);

  /** Verify an envelope for `nonce` and add its key to the set. */
  async function verify(envelope, nonce, signal) {
    const run = async (held) => {
      try {
        return await runOnce(held);
      } catch (error) {
        // A held revocation list that ran past its next update, and nothing else: drop it and
        // read AMD's list again, once. A list that says REVOKED is final, and so is every other
        // refusal: asking again would let whoever serves the list answer with an older one.
        const stale = error instanceof KubeTeeE2eeError && error.check === "amd-revocation" && error.code === STALE_LIST;
        const product = stale ? usedHeldList : null;
        if (!product) throw error;
        revocationLists.delete(product);
        return runOnce(held);
      }
    };
    /** The product whose held revocation list the last run used, if it used a held one. */
    let usedHeldList = null;
    const runOnce = async (held) => {
      usedHeldList = null;
      /** @type {Map<string, Uint8Array>} */
      const fetched = new Map();
      const key = await verifyAttestation(envelope, {
        nonce,
        gateway,
        now: trust.now() / 1000,
        reference: held.document,
        // A function: the list is checked late in the verification, and another check of this
        // client may have accepted a newer list by then.
        minReferenceVersion: () => referenceFloor,
        minRevocationListTime: (product) => revocationFloors.get(product),
        // An authentic, current list is remembered and held at once, whatever it says and whatever
        // the later checks say: a list that revokes must not be replaceable by an older one.
        onRevocationList: (product, thisUpdate) => {
          raiseRevocationFloor(product, thisUpdate);
          // Not older than the newest one seen (that was checked a moment ago, with nothing awaited
          // since), so it may take the place of the held copy.
          const der = fetched.get(product);
          if (der && revocationLists.get(product)?.der !== der) revocationLists.set(product, { der, fetchedAt: trust.now() });
        },
        signingKey: trust.signingKey,
        roots: trust.roots,
        revocationList: async (product) => {
          const before = revocationLists.get(product)?.der;
          const der = await loadRevocationList(product, signal);
          if (der === before) usedHeldList = product;
          fetched.set(product, der);
          return der;
        },
      });
      return key;
    };
    let held = await loadReference(false, signal);
    let key;
    try {
      key = await run(held);
    } catch (error) {
      // A release published after this client read the list: read the list once more.
      const stale = error instanceof KubeTeeE2eeError && LIST_CHECKS.has(error.check) && trust.now() - held.fetchedAt > REFERENCE_REREAD_AFTER_MS;
      if (!stale) throw error;
      const again = await loadReference(true, signal);
      if (again.version === held.version) throw error;
      key = await run(again);
    }
    const now = trust.now();
    keys.delete(key.kid);
    keys.set(key.kid, { key, verifiedAt: now, answeredAt: ++tick });
    while (keys.size > MAX_RECIPIENTS) {
      // Drop the key that has not answered for longest.
      let oldest = null;
      for (const [kid, entry] of keys) if (!oldest || entry.answeredAt < keys.get(oldest).answeredAt) oldest = kid;
      keys.delete(oldest);
    }
    return key;
  }

  /**
   * The application's headers, with `ours` set over them. Header names have no case, so they go
   * through `Headers`: whatever spelling the application used, a name of ours has our value alone.
   * @param {Record<string, string>} [ours]
   */
  async function requestHeaders(ours = {}) {
    const extra = typeof extraHeaders === "function" ? await extraHeaders() : extraHeaders;
    const headers = new Headers(extra ?? {});
    for (const name of [...OWN_HEADERS, ...Object.keys(ours)]) headers.delete(name);
    for (const [name, value] of Object.entries(ours)) headers.set(name, value);
    return headers;
  }

  const newNonce = () => toHex(randomBytes(32));

  /**
   * Ask for an attestation and verify it. An envelope that carries no AMD certificates fails the
   * check like any other; it is then asked for again, each time with a new nonce, a bounded
   * number of times. Nothing is ever accepted without the certificates.
   */
  async function attest(signal) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await attestOnce(signal);
      } catch (error) {
        if (!isBare(error) || attempt >= NO_CERTIFICATES_RETRIES) throw error;
        await trust.sleep(1000);
      }
    }
  }

  /** The refusal of an envelope that carried no AMD certificates at all. */
  const isBare = (error) => error instanceof KubeTeeE2eeError && error.check === "amd-chain" && error.code === NO_CERTIFICATES;

  /** One attestation call with a new nonce, verified. */
  async function attestOnce(signal) {
    const nonce = newNonce();
    let response;
    try {
      response = await fetcher(`${endpoint}/v1/attestation?nonce=${nonce}&e2ee=1`, { method: "GET", headers: await requestHeaders(), signal });
    } catch (error) {
      return fail("transport", "the attestation could not be fetched", { cause: error });
    }
    if (!response.ok) fail("transport", `the attestation could not be fetched: HTTP ${response.status}`, { status: response.status });
    let envelope;
    try {
      envelope = JSON.parse(fromUtf8(await readClear(response)));
    } catch (error) {
      if (error instanceof KubeTeeE2eeError) throw error;
      return fail("envelope", "the answer is not an attestation envelope");
    }
    return verify(envelope, nonce, signal);
  }

  function dropOldKeys() {
    const now = trust.now();
    for (const [kid, entry] of keys) if (now - entry.verifiedAt > MAX_KEY_AGE_MS) keys.delete(kid);
  }

  // --- chat -----------------------------------------------------------------------------------------------

  /**
   * An answer that is not an encrypted answer. It is not authenticated: anyone on the path can
   * make it up. It is read for one purpose only, the code of the gateway's encryption layer, and
   * nothing of it is passed on as the gateway's answer.
   */
  async function readRefusal(response) {
    let body;
    try {
      body = JSON.parse(fromUtf8(await readClear(response)));
    } catch {
      body = null;
    }
    const error = body?.error;
    if (error === null || typeof error !== "object" || error.type !== "kubetee_e2ee_error" || typeof error.code !== "string") {
      return fail(
        "plain-answer",
        `the answer (HTTP ${response.status}) is not encrypted; it is not shown and the request is not sent in plain`,
        { status: response.status },
      );
    }
    return { code: error.code, body };
  }

  /**
   * Send one chat request, encrypted to every verified key, and return the gateway's answer.
   *
   * The answer is the gateway's, errors included: a wrong API key gives `status` 401 here, not an
   * exception. An exception means there is no authenticated answer.
   *
   * @param {object} payload  the chat request, as for a plain call (`model`, `messages`, `stream`, ...)
   * @param {{signal?: AbortSignal}} [init]
   * @returns {Promise<ChatAnswer>}
   */
  async function chat(payload, init = {}) {
    if (payload === null || typeof payload !== "object") throw new TypeError("the chat request is an object");
    const plaintext = utf8(JSON.stringify(payload));
    const { signal } = init;
    dropOldKeys();

    let accepted = 0;
    let busy = 0;
    for (;;) {
      // Also on a later turn of this loop: another request of the page may have dropped keys that
      // grew old while this one waited.
      while (keys.size === 0) await attest(signal);
      // A new content key and a new nonce for every document, a second attempt included.
      const nonce = newNonce();
      const recipients = new Map([...keys].map(([kid, entry]) => [kid, entry.key.publicKey]));
      const ts = String(Math.floor(trust.now() / 1000));
      const { document, contentKey } = await sealRequest(plaintext, recipients, ts);
      const kids = new Set(recipients.keys());
      let response;
      try {
        response = await fetcher(endpoint + PATH, {
          method: "POST",
          // Nothing the application adds can change the content type or the nonce.
          headers: await requestHeaders({ "content-type": CONTENT_TYPE, "x-kubetee-e2ee-nonce": nonce }),
          body: document,
          signal,
        });
      } catch (error) {
        return fail("transport", "the request could not be sent", { cause: error });
      }
      const contentType = (response.headers.get("content-type") ?? "").split(";")[0].trim().toLowerCase();
      if (contentType === CONTENT_TYPE) {
        const bytes = await readBody(response);
        let text;
        try {
          text = fromUtf8(bytes);
        } catch {
          return fail("response", "the answer is not an encrypted answer document: it is not text");
        }
        const { meta, body } = await openDocument(text, contentKey, kids);
        return answer(meta, false, single(body));
      }
      if (contentType === "text/event-stream") return openStream(response, contentKey, kids, signal);

      const { code, body } = await readRefusal(response);
      if (code === "kubetee_e2ee_key_unknown") {
        if (accepted >= MAX_NEW_KEYS_PER_REQUEST) {
          fail("key-limit", `${accepted} instances in a row answered that they hold none of this client's keys; the request was not run`);
        }
        const envelope = body.attestation;
        let inAnswer = envelope !== null && typeof envelope === "object";
        if (inAnswer) {
          // The same checks as for a first attestation, all of them, for the nonce of this request.
          let key;
          try {
            key = await verify(envelope, nonce, signal);
          } catch (error) {
            // The instance that answered has no AMD certificates yet (it has just started). Its
            // envelope is not used. The client asks the gateway itself, as for an answer that
            // carries no envelope.
            if (!isBare(error)) throw error;
            inAnswer = false;
            await trust.sleep(1000);
          }
          // `kids` are the keys this very document was wrapped to. Another request of the page may
          // have learned this instance's key in the meantime; that is not this case.
          if (inAnswer && kids.has(key.kid)) {
            fail("refused", "an instance whose key this request was encrypted to answered that it holds none of the keys", {
              code,
              status: response.status,
            });
          }
        }
        // No usable envelope in the answer: an attestation call of the client's own, with a new
        // nonce. It may be answered by another instance, one whose key the client holds already.
        if (!inAnswer) await attest(signal);
        accepted += 1;
        continue;
      }
      if (code === "kubetee_e2ee_busy" && busy < BUSY_RETRIES) {
        busy += 1;
        await trust.sleep(1000);
        continue;
      }
      const serverTime = code === "kubetee_e2ee_stale" && Number.isFinite(body.server_time) ? body.server_time : undefined;
      fail("refused", refusalText(code), { code, status: response.status, serverTime });
    }
  }

  function refusalText(code) {
    const known = {
      kubetee_e2ee_stale: "the gateway's encryption layer refused the request as too old or too new: check this device's clock",
      kubetee_e2ee_replay: "the gateway's encryption layer has already received this request document",
      kubetee_e2ee_too_large: "the request is too large to be sent encrypted",
      kubetee_e2ee_busy: "the gateway is busy with large requests; try again",
      kubetee_e2ee_unsupported_version: "the gateway's encryption layer refused the format version",
      kubetee_e2ee_unsupported_route: "the gateway's encryption layer does not serve this route",
      kubetee_e2ee_malformed: "the gateway's encryption layer refused the request document",
      kubetee_e2ee_decrypt_failed: "the gateway's encryption layer could not open the request",
    };
    return `${known[code] ?? "the gateway's encryption layer refused the request"} (${code}); the request is not sent in plain`;
  }

  /** The whole body of an answer that is not a stream, up to a bound. */
  const readBody = (response) => readClear(response, MAX_ANSWER_BYTES);

  const single = (body) =>
    async function* () {
      yield body;
    };

  /** @returns {ChatAnswer} */
  function answer(meta, stream, source) {
    const entry = keys.get(meta.kid);
    if (entry) entry.answeredAt = ++tick;
    let used = false;
    const bytes = () => {
      if (used) throw new TypeError("the body of this answer was already read");
      used = true;
      return source();
    };
    const text = async () => {
      const parts = [];
      for await (const part of bytes()) parts.push(part);
      return fromUtf8(concat(...parts));
    };
    return {
      status: meta.status,
      ok: meta.status >= 200 && meta.status <= 299,
      contentType: meta.contentType,
      headers: meta.headers,
      modelGroup: meta.headers["x-litellm-model-group"],
      kid: meta.kid,
      stream,
      bytes,
      text,
      json: async () => JSON.parse(await text()),
      events: () => sseEvents(bytes()),
    };
  }

  /** Opens the start event, then hands out the rest of the stream as it arrives. */
  async function openStream(response, contentKey, kids, signal) {
    if (!response.body) fail("plain-answer", "the stream has no body");
    const reader = response.body.getReader();
    const opener = new StreamOpener(contentKey, kids);
    /** @type {Uint8Array[]} */
    const pending = [];
    let ended = false;
    const read = async () => {
      let chunk;
      try {
        chunk = await reader.read();
      } catch (error) {
        if (signal?.aborted) throw error; // the caller stopped it
        // The connection broke: what arrived so far is authentic, the answer is incomplete.
        return fail("stream-cut", "the stream broke before its end event: the answer is incomplete", { cause: error });
      }
      if (chunk.done) {
        ended = true;
        pending.push(...(await opener.end()));
      } else {
        pending.push(...(await opener.push(chunk.value)));
      }
    };
    try {
      while (!opener.meta && !ended) await read();
    } catch (error) {
      await reader.cancel().catch(() => {});
      throw error;
    }
    const meta = /** @type {import("./wire.mjs").Meta} */ (opener.meta);
    return answer(meta, true, async function* () {
      try {
        for (;;) {
          while (pending.length) yield /** @type {Uint8Array} */ (pending.shift());
          if (ended) return;
          await read();
        }
      } finally {
        if (!ended) await reader.cancel().catch(() => {});
      }
    });
  }

  /** The `data:` events of a decrypted event stream. */
  async function* sseEvents(source) {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let buffered = "";
    for await (const part of source) {
      buffered += decoder.decode(part, { stream: true });
      for (;;) {
        const match = /\r?\n\r?\n/.exec(buffered);
        if (!match) break;
        const block = buffered.slice(0, match.index);
        buffered = buffered.slice(match.index + match[0].length);
        const data = block
          .split(/\r?\n/)
          .filter((line) => line.startsWith("data:"))
          .map((line) => line.slice(5).replace(/^ /, ""))
          .join("\n");
        if (data === "[DONE]") continue;
        if (data !== "") yield data;
      }
    }
  }

  return {
    /** The gateway name this client accepts keys for. */
    gateway,
    chat,
    /**
     * Attest the gateway now: get an envelope for a new nonce and run every check. Returns what
     * was verified. `chat` does this by itself when it holds no key.
     * @param {{signal?: AbortSignal}} [init]
     * @returns {Promise<VerifiedKey>}
     */
    verify: (init = {}) => attest(init.signal),
    /** The instances verified so far. @returns {VerifiedKey[]} */
    keys: () => [...keys.values()].map((entry) => ({ ...entry.key })),
  };
}

/**
 * Create a client for one gateway.
 * @param {ClientOptions} options
 */
export function createClient(options) {
  return createClientWithTrust(options, PINNED_TRUST);
}
