// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// kubetee-e2ee/1 for browsers: check the gateway's hardware attestation in the page, then encrypt
// requests to the gateway so that nothing between the page and the gateway can read them.
// WebCrypto only, no dependency. See README.md beside this file.
//
//   import { createClient } from "./kubetee-e2ee.mjs";
//   const kubetee = createClient({ gateway: "llm.kubetee.ai", endpoint: "/api/kubetee" });
//   const answer = await kubetee.chat({ model: "...", messages: [{ role: "user", content: "..." }] });
//   console.log((await answer.json()).choices[0].message.content);
//
// The other routes have a method each: responses, messages, embeddings, decisions, systemone, images.
//
// The trust roots (AMD's root certificates and the key that signs the published reference values)
// are fixed in this library. `createClient` has no option that replaces them.

export { createClient } from "./src/client.mjs";
export { KubeTeeE2eeError } from "./src/errors.mjs";
export { VERSION, SUITE } from "./src/wire.mjs";
