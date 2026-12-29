// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// A minimal relay for the application's server: it sits between the browser and the gateway, adds
// the API key, and passes everything else through untouched. It never sees a prompt or an answer:
// both pass through it as ciphertext.
//
// It is written against the standard Request and Response, so it runs as it is where a handler
// gets a Request and returns a Response (Node 18+ with a fetch-style framework, Deno, Bun,
// Cloudflare Workers, a Next.js route handler):
//
//   const relay = createRelay({ apiKey: process.env.KUBETEE_API_KEY });
//   export const GET = relay;     // .../v1/attestation
//   export const POST = relay;    // .../v1/chat/completions, and the other ROUTES your page uses
//
// THIS FILE DOES NOT KNOW WHO IS CALLING. Put the application's own checks in front of it: who is
// signed in, how much they may spend, how often they may call. Without them, anyone who can reach
// a POST route spends the application's API key. The relay cannot see what a request asks for:
// the model's name is inside the ciphertext. To limit which models a browser can reach, limit them
// on the API key itself, at the gateway.

const CONTENT_TYPE = "application/kubetee-e2ee+json";
/** The largest request document the gateway takes (512 MB). */
const GATEWAY_LIMIT = 512 * 1024 * 1024;
/** The largest this relay takes unless the application says more: about 12 MiB of JSON. */
const DEFAULT_LIMIT = 16 * 1024 * 1024;
const NONCE = /^[0-9a-f]{64}$/;
/** The routes on which the gateway takes an encrypted request. Take out what your page does not use. */
const ROUTES = [
  "/v1/chat/completions",
  "/v1/responses",
  "/v1/messages",
  "/v1/embeddings",
  "/v1/decisions",
  "/v1/systemone",
  "/v1/images/generations",
];

/**
 * Reads a request body up to `limit` bytes; `null` when it is larger. The pieces are copied into one
 * buffer as they arrive: kept as they are, a body sent in tiny pieces takes many times its size.
 */
async function readUpTo(request, limit) {
  if (Number(request.headers.get("content-length") ?? 0) > limit) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  let body = new Uint8Array(4096);
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return body.subarray(0, total);
    const needed = total + value.length;
    if (needed > limit) {
      await reader.cancel().catch(() => {});
      return null;
    }
    if (needed > body.length) {
      const grown = new Uint8Array(Math.min(limit, Math.max(needed, body.length * 2)));
      grown.set(body.subarray(0, total));
      body = grown;
    }
    body.set(value, total);
    total = needed;
  }
}

// Passed back to the browser. The client library reads `content-type` only (the rest of what it
// needs is in the body). The others are hints for the application: `retry-after` and the
// `x-kubetee-e2ee*` headers of the encryption layer, which model answered, and what it cost.
const RESPONSE_HEADERS = [
  "content-type",
  "retry-after",
  "x-kubetee-e2ee",
  "x-kubetee-e2ee-error",
  "x-kubetee-e2ee-key-id",
  "x-litellm-model-group",
  "x-litellm-response-cost",
];

/**
 * @param {{apiKey: string, gateway?: string, fetch?: typeof fetch, maxDocumentBytes?: number}} options
 *   `gateway` is the gateway's base URL; `apiKey` is the application's KubeTEE API key, which stays
 *   on the server. `maxDocumentBytes`: the largest request document that is relayed, 16 MiB unless
 *   you say more, and at most the gateway's 512 MB. 180_000_000 carries requests of about 128 MB. The
 *   relay holds a request in memory, up to twice its size, and does not know who is calling: raise it
 *   only behind your own check of the caller.
 * @returns {(request: Request) => Promise<Response>}
 */
export function createRelay({ apiKey, gateway = "https://llm.kubetee.ai", fetch = globalThis.fetch, maxDocumentBytes = DEFAULT_LIMIT }) {
  // A limit that is no number is over nothing, and would let every size through.
  if (!Number.isSafeInteger(maxDocumentBytes) || maxDocumentBytes < 1 || maxDocumentBytes > GATEWAY_LIMIT) {
    throw new TypeError(`maxDocumentBytes is a whole number of bytes from 1 to ${GATEWAY_LIMIT}`);
  }
  const passThrough = (upstream) => {
    const headers = new Headers({ "cache-control": "no-store" });
    for (const name of RESPONSE_HEADERS) {
      const value = upstream.headers.get(name);
      if (value !== null) headers.set(name, value);
    }
    // The body is passed on as it arrives, so a stream stays a stream. A 409 answer of the gateway
    // (an instance that holds none of the client's keys, with its own attestation) goes back as it
    // is: the client checks it and sends the request again.
    return new Response(upstream.body, { status: upstream.status, headers });
  };

  return async function relay(request) {
    const url = new URL(request.url);

    // The attestation: public, no API key. The nonce is the browser's.
    if (request.method === "GET" && url.pathname.endsWith("/v1/attestation")) {
      const nonce = url.searchParams.get("nonce") ?? "";
      if (!NONCE.test(nonce)) return new Response("bad nonce", { status: 400 });
      // `signal`: when the browser goes away, the call to the gateway stops with it.
      return passThrough(await fetch(`${gateway}/v1/attestation?nonce=${nonce}&e2ee=1`, { signal: request.signal }));
    }

    // A request: ciphertext in, ciphertext out. Plain requests are not relayed.
    const route = ROUTES.find((path) => url.pathname.endsWith(path));
    if (request.method === "POST" && route) {
      if ((request.headers.get("content-type") ?? "").split(";")[0].trim() !== CONTENT_TYPE) {
        return new Response("only encrypted requests are relayed", { status: 415 });
      }
      const nonce = request.headers.get("x-kubetee-e2ee-nonce") ?? "";
      if (!NONCE.test(nonce)) return new Response("bad nonce", { status: 400 });
      const body = await readUpTo(request, maxDocumentBytes);
      if (body === null) return new Response("the request is too large", { status: 413 });
      const upstream = await fetch(gateway + route, {
        method: "POST",
        headers: { authorization: `Bearer ${apiKey}`, "content-type": CONTENT_TYPE, "x-kubetee-e2ee-nonce": nonce },
        body,
        // When the browser goes away, the request to the gateway stops with it.
        signal: request.signal,
      });
      return passThrough(upstream);
    }

    return new Response("not found", { status: 404 });
  };
}
