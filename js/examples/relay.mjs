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
//   export const POST = relay;    // .../v1/chat/completions
//
// Add the application's own checks (who is signed in, rate limits, billing) before calling it.

const CONTENT_TYPE = "application/kubetee-e2ee+json";

// Passed back to the browser. The first four are what the client library reads; the others are for
// the application's own use (which model answered, what it cost).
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
 * @param {{apiKey: string, gateway?: string, fetch?: typeof fetch}} options
 *   `gateway` is the gateway's base URL; `apiKey` is the application's KubeTEE API key, which stays
 *   on the server.
 * @returns {(request: Request) => Promise<Response>}
 */
export function createRelay({ apiKey, gateway = "https://llm.kubetee.ai", fetch = globalThis.fetch }) {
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
      if (!/^[0-9a-f]{64}$/.test(nonce)) return new Response("bad nonce", { status: 400 });
      return passThrough(await fetch(`${gateway}/v1/attestation?nonce=${nonce}&e2ee=1`));
    }

    // The chat request: ciphertext in, ciphertext out. Plain requests are not relayed on this route.
    if (request.method === "POST" && url.pathname.endsWith("/v1/chat/completions")) {
      if ((request.headers.get("content-type") ?? "").split(";")[0].trim() !== CONTENT_TYPE) {
        return new Response("only encrypted requests are relayed", { status: 415 });
      }
      const upstream = await fetch(`${gateway}/v1/chat/completions`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiKey}`,
          "content-type": CONTENT_TYPE,
          "x-kubetee-e2ee-nonce": request.headers.get("x-kubetee-e2ee-nonce") ?? "",
        },
        body: await request.arrayBuffer(),
      });
      return passThrough(upstream);
    }

    return new Response("not found", { status: 404 });
  };
}
