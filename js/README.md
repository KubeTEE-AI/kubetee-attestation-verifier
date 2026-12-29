# kubetee-e2ee for browsers

A small library a web application loads in the page. It checks the KubeTEE
gateway's hardware attestation **in the browser**, and then encrypts requests to
the gateway (`kubetee-e2ee/1`), so that the application's own server, which sits
between the browser and the gateway, relays ciphertext only.

- The page makes its own nonce, gets the gateway's attestation, and runs every
  check of it: the AMD SEV-SNP report and its certificate chain up to an AMD root
  that is fixed in this library, AMD's revocation list, the published reference
  values and their signature, the init data, and the key entry. Only a key that
  passed all of them is used.
- The application's server cannot read prompts or answers, and it cannot hand
  the page a key of its own: a key that is not bound by a hardware report that
  verifies is refused, with the name of the check that failed.
- There is no fallback. Whatever answer comes back, the request is never sent in
  plain.

Plain ES modules with JSDoc types, WebCrypto only, no dependency, no build step.
About 3,300 lines in 12 files: 160 KB as source, 47 KB compressed (30 KB
without the comments).

**What this is not.** It is client-to-gateway encryption. The gateway decrypts
the request inside its TEE, and from there the request goes to the model as any
other request does. This library says nothing about the path from the gateway to
the model, and it must not be described as encryption up to the model. It covers
the seven routes [below](#the-routes); image edits, audio, files, video and MCP
have no encrypted form.

## Use it in the page

Copy the `js/` folder (`kubetee-e2ee.mjs` and `src/`) into the application and
serve it with the page.

```js
import { createClient, KubeTeeE2eeError } from "./kubetee-e2ee.mjs";

const kubetee = createClient({
  gateway: "llm.kubetee.ai",   // the gateway you mean to reach: keys attested for another name are refused
  endpoint: "/api/kubetee",    // your server's relay (below); leave out to call the gateway directly
});

try {
  // Not a stream.
  const answer = await kubetee.chat({
    model: "<a model of the gateway>",
    messages: [{ role: "user", content: "Hello" }],
  });
  if (answer.ok) {
    console.log((await answer.json()).choices[0].message.content);
    console.log("answered by", answer.modelGroup);   // the model that answered: compare it with the one you asked for
  } else console.log("the gateway refused:", answer.status, await answer.text());

  // A stream: each event is decrypted as it arrives.
  const stream = await kubetee.chat({ model: "<a model of the gateway>", stream: true, messages: [/* ... */] });
  if (!stream.stream) {
    // The gateway answered with an error and not with a stream (a wrong API key, an unknown model).
    console.log("the gateway refused:", stream.status, await stream.text());
  } else {
    console.log("answered by", stream.modelGroup);
    for await (const event of stream.events()) {
      const part = JSON.parse(event);
      if (part.error) throw new Error(part.error.message);   // the model failed on the way: the answer is incomplete
      render(part.choices[0]?.delta?.content ?? "");
    }
  }
} catch (error) {
  if (error instanceof KubeTeeE2eeError) {
    // error.check names the check that failed, error.reason says why. Nothing was sent in plain.
    showError(`${error.check}: ${error.reason}`);
  } else throw error;
}
```

`chat` verifies the gateway by itself before the first request. `await
kubetee.verify()` does it ahead of time and returns what was verified (key id,
gateway name, launch measurement, release image, version of the reference
values), for an application that wants to show it.

An answer of the gateway is returned, errors included: a wrong API key gives
`answer.status === 401`, decrypted, not an exception. An exception means there is
no authenticated answer. The gateway answers a stream request that it refuses
with a document, not with a stream: `answer.stream` is then `false`, and
`events()` throws `not-a-stream` so that the refusal does not look like an empty
answer; `text()` and `json()` still give the gateway's error. For a stream that
was cut, between two events or in the middle of one, `events()` gives what
arrived and then throws `stream-cut`: what arrived is authentic, the answer is
incomplete.

**A model can also fail in the middle of a stream.** The gateway then sends its
error as an event and ends the stream properly, so `events()` hands the error out
like any other event and does not throw. Look for it, or for the event that ends a
complete answer: see [Errors inside a stream](#errors-inside-a-stream).

`chat(payload, { signal })` takes an `AbortSignal`; it stops every call the
library makes for that request, the two public sources included. Several
requests may run at once on one client: a check that was handed an older
published list or an older AMD revocation list than another check of the same
client has seen in the meantime is refused.

`answer.modelGroup` is the model that answered, from the encrypted part of the
answer. The library does not compare it with the model you asked for, because
some model names are routers that answer with another model by design
(`kubetee/auto-tee`). Compare it yourself where it matters: the API key your
server adds has settings of its own, and a model alias on that key can send a
model name to another model.

`answer.machineIdentity` is `"pinned"` when the published list that admitted the
answering instance names the processors that may serve, and `"unpinned"` when
that list does not; `verify()` returns the same value.

## The routes

Each route has a method. All of them take the body of a plain call of that route
and send it as it is, take the same second argument, and return the same kind of
answer; everything said about `chat` above holds for each.

| Method | Route | Streams |
|---|---|---|
| `chat` | `POST /v1/chat/completions` | yes |
| `responses` | `POST /v1/responses` | yes |
| `messages` | `POST /v1/messages` (Anthropic) | yes |
| `embeddings` | `POST /v1/embeddings` | no |
| `decisions` | `POST /v1/decisions` | no |
| `systemone` | `POST /v1/systemone` | no |
| `images` | `POST /v1/images/generations` | yes |

```js
const answer = await kubetee.responses({ model: "<a model of the gateway>", store: false, input: "Hello" });
const vectors = await kubetee.embeddings({ model: "<an embedding model>", input: ["Hello"] });
```

- **`responses` needs `"store": false`.** A provider keeps the answer otherwise,
  and your server, which holds the API key, could fetch it in clear. The gateway
  answers any other request with status 400 and the code `kubetee_e2ee_store`.
  That includes `"background": true` and the members `extra_body`, `kwargs` and
  `additional_drop_params`. The library adds nothing by itself. An answer that is
  not kept cannot be continued with `previous_response_id`: send the earlier items
  again in `input`.
- **`messages`: add `"store": false` as well if nothing may be kept.** The gateway
  may answer through an API of the model provider that keeps answers, and passes
  the member on where that API has it. Your server cannot read such an answer.
- **Named events.** `events()` gives the JSON of each event. On Responses,
  Messages and images it holds the event's name as `type`; an error on the way may
  have none.
- **`images` does not say which model answered.** `answer.modelGroup` is
  `undefined`; `answer.headers["x-litellm-model-id"]` names the row that
  answered. Ask for `"response_format": "b64_json"`: an image behind a `url` is
  fetched from elsewhere, outside this encryption. With `"stream": true` the image
  comes in an `image_generation.completed` event, also from a model that makes it
  in one piece.
- **Size.** An answer that is not a stream may have up to 64 MiB as it arrives,
  which is about 48 MiB of JSON. A larger one fails with `transport`, after it was
  made and billed. Split a very large request for embeddings, or ask for
  `"encoding_format": "base64"`.
- **A request is for one route.** Its path is part of what is encrypted: your
  server cannot send it to another route.

### Errors inside a stream

| Method | The model failed | The answer ended |
|---|---|---|
| `chat` | an event with the member `error` | a `finish_reason` in the last choices |
| `responses` | `type` is `error` or `response.failed` | `type` is `response.completed`, or `response.incomplete` at a limit |
| `messages` | `type` is `error` | `type` is `message_stop` |
| `images` | an event with the member `error`, without `type` | `type` is `image_generation.completed` |

## Options of `createClient`

| Option | |
|---|---|
| `gateway` | Required. The gateway's host name. |
| `endpoint` | Base URL of the relay or of the gateway. `/v1/attestation` and the path of each route are appended. Default `https://<gateway>`. |
| `headers` | Extra request headers, anything `new Headers()` takes or a function that returns it (your session; or `Authorization` when the page calls the gateway directly with the user's own key). They travel in clear. `Content-Type` and `X-KubeTEE-E2EE-Nonce` are the library's own, in any spelling. |
| `fetch` | Used for the calls to `endpoint`. |
| `publicFetch` | Used for the two public sources: `https://kubetee.ai/.well-known/tee-measurements.json` and AMD's revocation list at `https://kdsintf.amd.com/vcek/v1/<product>/crl`. Browsers may read both directly. Both are signed, so they may also go through your server: a server that withholds them stops the client, and the most it can do otherwise is serve an older copy that is still valid. |
| `storage` | For example `localStorage`: keeps, between visits and between the tabs of the application, the highest accepted version of the reference values and the time of the newest AMD revocation list accepted. It is read again at every use, and a value in it is never lowered. |

There is no option that changes the AMD roots or the key that signs the
reference values.

## The relay on your server

Your server adds the API key and passes the rest through. It needs one route for
the attestation, and one for each kind of request your page makes.
[`examples/relay.mjs`](examples/relay.mjs) is a complete one, written against
the standard `Request` and `Response`:

```js
import { createRelay } from "./relay.mjs";

const relay = createRelay({ apiKey: process.env.KUBETEE_API_KEY });   // the key stays on the server

// GET  /api/kubetee/v1/attestation        -> relay(request)
// POST /api/kubetee/v1/chat/completions   -> relay(request)
// ... and the other routes your page uses
```

What a relay must do, whatever it is written in:

- `GET .../v1/attestation?nonce=<64 hex>&e2ee=1`: pass to the gateway and return
  the body as it is.
- `POST .../v1/chat/completions`, or another of [the routes](#the-routes), with
  `Content-Type: application/kubetee-e2ee+json`: send it to the same path of the
  gateway, add `Authorization: Bearer <API key>`, pass the body and the
  `X-KubeTEE-E2EE-Nonce` header as they are, no query string. The example passes
  no other header on. Add the ones your page needs, for example `anthropic-beta`
  for `messages`; they travel in clear.
- Pass only the routes your page uses. Each one lets a browser spend your API key
  in another way.
- Refuse a body over a limit of your own before sending anything on, and stop the
  call to the gateway when the browser goes away. The example takes 16 MiB (about
  12 MiB of JSON); `maxDocumentBytes` raises it, up to the gateway's 512 MB
  (536,870,912 bytes). It holds a request in memory, up to twice its size, so
  raise it only behind your own check of who is calling (see
  [Large requests](#large-requests)).
- Return the gateway's status, body and `Content-Type` as they are, without
  buffering a stream. **A 409 answer goes back to the page as it is**: it is how
  the page learns the key of another gateway instance, and the page sends the
  request again by itself.

The relay does not know who is calling. Put your own checks in front of it (who
is signed in, how much they may spend, how often they may call): without them,
anyone who can reach the route spends your API key. The relay cannot see which
model a request asks for, because the name is inside the ciphertext; to limit
the models a browser can reach, limit them on the API key at the gateway.

## Large requests

A request may be as large as a plain one: the gateway takes a document of up to
512 MB with a usable API key. The document is a third larger than the JSON in it,
so that is about 384 MB of JSON; the model's provider can have a smaller limit.
The library checks the size before it encrypts, and throws (`request`) when it is
too large, or when the browser has no room for it. A relay in between has a limit
of its own.

- **Memory and time.** The page holds the request several times over while it is
  encrypted. On a laptop, Chrome took 10 seconds for a document of 512 MB and 3
  for one of 171 MB (128 MB of JSON). Node took about as long, with 5 GB and
  2.2 GB of memory.
- **Refusals in front of the encryption layer.** Over 1 MB the gateway checks the
  API key and the free memory before it reads the request. What it refuses there
  is a plain answer, which the library reports as `plain-answer`: a wrong key, an
  upload that took more than 60 seconds, too many large requests at once.
- **A second upload.** An instance whose key the page does not hold yet answers
  409 after it has read the request, and the library sends it again.

## What your server still sees

That a request was made and when, its size to within 256 bytes, the HTTP status,
which route was called, which model answered and what it cost (the gateway sends
both in clear so that you can bill; for an image the cost can also show how many
were made, or in what size), and the number and timing of stream events. It holds the API key,
so it can make requests of its own, refuse or delay a request, cut a stream
(the page notices), or send a request document a second time within five minutes
(the gateway then answers again, and bills the key again; the server cannot read
either answer). It cannot read a request or an answer, and it cannot change one
without the page noticing.

## What the page checks

The same rules as the Rust verifier of this repository, check by check. The
names are the values of `error.check`.

| Check | What must hold |
|---|---|
| `nonce` | The envelope and its binding statement carry the nonce this page made for this call. A 409 answer is checked against the nonce of that very request. An envelope that arrives more than an hour after its nonce was made is not used. |
| `protocol-label`, `request-binding` | `kubetee.attestation.v2` only. The SHA-256 of the canonical (RFC 8785) served keyset is the digest the bindings and the statement name; the statement is the canonical form of exactly its five values; the report data derived from the bound key, the nonce and that digest equals `REPORT_DATA` **inside the signed report**. |
| `amd-signing-key` | The report is signed by a VCEK (no VLEK, no masked key, no reserved bits). |
| `amd-root` | The served ARK is, byte for byte, AMD's Milan or Genoa root fixed in [`src/amd-roots.mjs`](src/amd-roots.mjs). |
| `amd-chain` | ARK, ASK and VCEK, exactly one each; `SEV-<product>` and `SEV-VCEK`; each within its validity; RSA-PSS SHA-384 signatures ARK→ARK, ARK→ASK, ASK→VCEK; the report's processor is the root's. An envelope without the certificates fails here (`error.code === "no_certificates"`); a gateway instance can lack them in its first minutes, so the client asks again twice, with a new nonce each time, and never goes on without them. |
| `vcek-binding` | The VCEK names this chip (`hwID`) and this reported firmware (`blSPL`, `teeSPL`, `snpSPL`, `ucodeSPL`). |
| `report-signature` | ECDSA P-384 over the report's signed bytes, rebuilt from the served fields, under the key read from the `SubjectPublicKeyInfo` of the VCEK that passed the chain check. |
| `amd-revocation` | AMD's revocation list for the product: signed by the pinned root, current at the time it arrived, not older than a list this client accepted before, and not listing the root or the ASK. No list, no pass. A revocation is final: the client does not ask for another list. |
| `reference-signature` | The published list is signed (Ed25519, RFC 8785) by the publisher key fixed in [`src/reference.mjs`](src/reference.mjs). |
| `reference-anti-rollback` | The list is `kubetee.tee-measurements/2`, `active`, not dated in the future, and not older than a version this client accepted before. |
| `reference-measurement` | The launch measurement and `HOST_DATA` of the report are exactly one entry of the signed `release_measurements` list (the whole list must be well formed), with the published report version. |
| `snp-machine-identity` | The report's `chip_id` is one of the published machines and not a revoked one. |
| `snp-guest-policy`, `snp-vmpl` | No debugging, no migration agent, exactly the published guest policy, VMPL 0. |
| `snp-tcb-minimum` | Reported, committed, launch and current firmware versions are at least the published minimum. |
| `deployment-config` | The SHA-384 (first 32 bytes) of the served init data equals `HOST_DATA` inside the signed report, and the digest served beside it. |
| `key-possession` | The guest signed the report data with the private key the report binds (ECDSA P-256). |
| `e2ee-key`, `e2ee-domain` | Exactly one key entry in the bound keyset, for `kubetee-e2ee/1`, X25519, the format's suite, with a key id that is the hash of the key, and **for the gateway name the page was created for**. |

On the exchange itself: every record of an answer must open in order under the
content key of its own request (`response`); the instance that answered must be
one the request was encrypted to; a stream must end with its end event
(`stream-cut`); anything that is not an encrypted answer is not shown as the
gateway's answer (`plain-answer`, `refused`); one request accepts at most five
new keys (`key-limit`) and waits at most twice for a busy gateway, so one call
sends at most eight request documents, each with a content key of its own. A
refusal that is not encrypted is not authenticated: of it, the library takes one
of the format's nine codes (`error.code`) and nothing else, so no text of the
relay reaches an error message.

**How long a key is used.** For one hour, counted from the moment the page made
the nonce of its attestation, and checked before every request document, a
second attempt included. A key is dropped earlier when this client, or another
tab on the same `storage`, accepts a newer published list or a newer AMD
revocation list than the ones the key was verified under: the newer list may
revoke the key's machine, release or certificate chain, so the instance is
attested again under it. The page learns of a newer list when it reads one, at
most every ten minutes for the published list and every hour for AMD's, and
only while it makes attestation checks.

Stricter than the Rust verifier: only Milan and Genoa roots are pinned (a Turin
report could not pass the firmware minimum anyway); report versions 3 to 5 only;
the certificate chain must be labelled; issuer names must chain; key possession
and the published list are always required.

## What a browser cannot check

Stated here so that nobody assumes it:

1. **The page's own code.** The application's server serves the JavaScript. A
   server that serves an altered page, or an altered copy of this library, gets
   the prompt before it is encrypted. This library protects a page that is served
   as published against what happens after it; it cannot protect a page from the
   server that wrote it. A user or auditor can compare the served files with this
   repository; the browser gives the page no way to do that for itself.
2. **The TLS key of the connection.** The Rust verifier, given the TLS leaf,
   checks that the connection ends in the attested guest (`spki-pin`,
   `tls-key-custody`). A page cannot see the certificate of its connection.
   Instead, the request is encrypted to a key that the hardware report binds,
   and the attested key entry names the gateway.
3. **The Trustee appraisal token** (`appraisal.ear_token`) is not verified:
   there is no published, pinned policy for its issuer that a page could hold.
   The token is ignored, present or not.
4. **Rollback of the reference values and of AMD's revocation list between
   visits**, unless `storage` is given. Within one page load an older signed
   list of either kind is refused. On a first visit, nothing can tell an older
   signed list from the newest one:
   - AMD's revocation list is accepted as long as it is within its own validity
     (AMD's lists run about six weeks).
   - **The published list of reference values has no expiry date at all.** Any
     version the publisher ever signed is accepted on a first visit, however old
     (the Rust verifier has the same property). An older version can name a
     release that was withdrawn since, or a machine that was revoked since. A
     signed version that does not name the machines at all is accepted too:
     `verify()` and every answer then say `machineIdentity: "unpinned"`, and an
     application that expects pinned machines should refuse to go on.

   A server that passes the public sources through itself can use that window.
   Let the browser read both sources directly (the default) to close it, and
   give the client a `storage` so that a later visit refuses anything older
   than what an earlier one accepted.
5. **The time.** Validity periods are checked against the device's clock.
6. **The backend that serves the model** (the Intel TDX evidence checked by
   `verify-backend`) is out of scope: this library verifies the gateway.

Also: X25519 is not post-quantum; a gateway key lives as long as one gateway
container, and this library attests an instance again after an hour, or
earlier when it accepts a newer list (see "How long a key is used").

## Tests

No install step: Node's own test runner, and the Chrome that is on the machine.

```bash
cd js && node --test test/*.test.mjs      # about 10 s
node js/test/browser/run.mjs              # the same code in headless Chrome
```

The tests use AMD's real certificates, revocation lists and a frozen report from
`../tests/fixtures`, the gateway's published test vector (`test/vector.json`;
the keys in it are the vector's fixed test values and are used nowhere else),
and a synthetic gateway made of throwaway keys
(`test/helpers/synthetic.mjs`) with the application's server in the middle as an
attacker: a swapped key, another gateway name, an old nonce, altered init data,
an unknown measurement, a debug guest, a broken AMD chain, an altered 409
answer, an unsigned or altered published list, a forced plain fallback, replayed
and stale answers, a cut stream.

Licence: [PolyForm Shield 1.0.0](../LICENSE), as the rest of this repository.
