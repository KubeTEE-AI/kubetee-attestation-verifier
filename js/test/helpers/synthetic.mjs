// A synthetic gateway for the tests: a certificate authority shaped like AMD's, processors that
// sign reports, a signed list of reference values, and gateway instances that attest, decrypt and
// answer as the format says. EVERY KEY HERE IS A THROWAWAY: made when the tests start, never
// stored, and trusted only because the tests hand its root to the code under test.
//
// The code under test never sees a private key of this world. A test that needs an attacker makes
// a second world: its reports are as well formed as the first one's, and only the trust roots
// tell them apart, which is the point.

import {
  bigEndian,
  concat,
  digest,
  fromBase64Url,
  fromHex,
  fromUtf8,
  randomBytes,
  toBase64Url,
  toHex,
  utf8,
} from "../../src/bytes.mjs";
import { jcs } from "../../src/jcs.mjs";
import { SIGNED_LENGTH, encodeReport, readReport } from "../../src/snp-report.mjs";
import { CONTENT_TYPE, SUITE, VERSION, pad } from "../../src/wire.mjs";
import * as der from "./der-build.mjs";
import { referenceSigner } from "./sign.mjs";

const subtle = globalThis.crypto.subtle;

/** 2027-01-15T08:00:00Z: the time of the synthetic world. */
export const NOW = 1_800_000_000;
export const REFERENCE_URL = "https://kubetee.ai/.well-known/tee-measurements.json";
export const revocationUrl = (product) => `https://kdsintf.amd.com/vcek/v1/${product}/crl`;

const PROTOCOL = "kubetee.attestation.v2";

/** A named event, as Responses, Messages and images stream them. */
const named = (event) => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
const lastOf = (messages) => messages.at(-1).content;
/**
 * The routes on which the gateway takes an encrypted request, written out here a second time: a
 * wrong name in the library must not find the same wrong name in its tests. `answer` and `stream`
 * are what a plain call of the route gives, in small.
 */
export const ROUTES = {
  "/v1/chat/completions": {
    answer: (r) => ({ id: "chatcmpl-synthetic", model: r.model, choices: [{ message: { role: "assistant", content: `echo: ${lastOf(r.messages)}` } }] }),
    stream: (r) => [
      ...`echo: ${lastOf(r.messages)}`.split(" ").map((word, i) => `data: ${JSON.stringify({ choices: [{ delta: { content: (i ? " " : "") + word } }] })}\n\n`),
      "data: [DONE]\n\n",
    ],
  },
  "/v1/responses": {
    answer: (r) => ({ id: "resp-synthetic", object: "response", model: r.model, output: [{ type: "message", content: [{ type: "output_text", text: `echo: ${r.input}` }] }] }),
    stream: (r) => [
      ...`echo: ${r.input}`.split(" ").map((word, i) => named({ type: "response.output_text.delta", delta: (i ? " " : "") + word })),
      named({ type: "response.completed", response: { id: "resp-synthetic" } }),
    ],
  },
  "/v1/messages": {
    answer: (r) => ({ id: "msg-synthetic", type: "message", model: r.model, content: [{ type: "text", text: `echo: ${lastOf(r.messages)}` }] }),
    stream: (r) => [
      named({ type: "message_start", message: { id: "msg-synthetic" } }),
      ...`echo: ${lastOf(r.messages)}`.split(" ").map((word, i) => named({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: (i ? " " : "") + word } })),
      named({ type: "message_stop" }),
    ],
  },
  "/v1/embeddings": { answer: (r) => ({ object: "list", model: r.model, data: [r.input].flat().map((text, index) => ({ index, embedding: [text.length, 0.5] })) }) },
  "/v1/decisions": { answer: (r) => ({ model: r.model, answers: r.questions.map(({ name }) => ({ type: "predicate", name, probability: 0.75 })) }) },
  "/v1/systemone": { answer: (r) => ({ model: r.model, answers: Object.fromEntries(Object.keys(r.questions).map((name) => [name, { type: "noul", noul: 0.75 }])) }) },
  // The one route whose answer does not name the model group.
  "/v1/images/generations": {
    noModelGroup: true,
    answer: (r) => ({ created: NOW, data: [{ b64_json: b64(utf8(`image of ${r.prompt}`)) }] }),
    stream: (r) => [
      named({ type: "image_generation.partial_image", partial_image_index: 0, b64_json: b64(utf8("half an image")) }),
      // The gateway's form for a model that fails on the way: no name, no `type`, and a proper end.
      r.prompt === "fail" ? `data: ${JSON.stringify({ error: { message: "the model failed", code: "500" } })}\n\n` : named({ type: "image_generation.completed", b64_json: b64(utf8(`image of ${r.prompt}`)) }),
    ],
  },
};
/** The route a URL names. The endpoint may have a path of its own in front of it. */
const routeOf = (pathname) => Object.keys(ROUTES).find((route) => pathname.endsWith(route));
const PSS_WITH_TRAILER = fromHex(
  "304606092a864886f70d01010a3039a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648016503040202" +
    "0500a203020130a303020101",
);
const PSS_DEFAULT_TRAILER = fromHex(
  "304106092a864886f70d01010a3034a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d0609608648016503040202" +
    "0500a203020130",
);
const X25519_SPKI_PREFIX = fromHex("302a300506032b656e032100");
const TCB = { bootloader: 12, tee: 0, snp: 30, microcode: 88 };
const YEAR = 365 * 86_400;

// Standard base64, without Node's Buffer: this file also runs in the browser test.
const b64 = (bytes) => {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text);
};
const rsaKey = () =>
  subtle.generateKey({ name: "RSA-PSS", modulusLength: 3072, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-384" }, true, [
    "sign",
    "verify",
  ]);
const spkiOf = async (key) => new Uint8Array(await subtle.exportKey("spki", key));
const pssSign = async (key, bytes) => new Uint8Array(await subtle.sign({ name: "RSA-PSS", saltLength: 48 }, key, bytes));

async function certificate({ serial, subject, issuer, issuerKey, spki, extensions = [], algorithm = PSS_WITH_TRAILER, notBefore, notAfter }) {
  const tbs = der.sequence(
    der.explicit(0, der.integer(2)),
    der.integer(serial),
    algorithm,
    der.name(issuer),
    der.sequence(der.utcTime(notBefore), der.utcTime(notAfter)),
    der.name(subject),
    spki,
    ...(extensions.length ? [der.explicit(3, der.sequence(...extensions))] : []),
  );
  return der.sequence(tbs, algorithm, der.bitString(await pssSign(issuerKey, tbs)));
}

/** A certificate authority shaped like AMD's for one processor generation. */
/**
 * `rootOf`: another authority whose root this one shares, with an intermediate of its own serial
 * (`intermediateSerial`). AMD re-issues an intermediate under the same root in this way; the
 * default revocation list revokes serial 020001, an earlier intermediate.
 */
export async function makeAuthority({ product = "Genoa", now = NOW, intermediateValidity, rootOf, intermediateSerial } = {}) {
  const ark = rootOf?.rootKey ?? (await rsaKey());
  const ask = await rsaKey();
  const validity = { notBefore: now - YEAR, notAfter: now + 10 * YEAR };
  const arkDer =
    rootOf?.root.der ??
    (await certificate({
      serial: Uint8Array.of(0x02, 0x00, 0x00),
      subject: `ARK-${product}`,
      issuer: `ARK-${product}`,
      issuerKey: ark.privateKey,
      spki: await spkiOf(ark.publicKey),
      ...validity,
    }));
  const askSerial = intermediateSerial ?? Uint8Array.of(0x02, 0x00, 0x02);
  const askDer = await certificate({
    serial: askSerial,
    subject: `SEV-${product}`,
    issuer: `ARK-${product}`,
    issuerKey: ark.privateKey,
    spki: await spkiOf(ask.publicKey),
    ...(intermediateValidity ?? validity),
  });

  /** A revocation list of this authority. AMD's lists one earlier intermediate; so does this one. */
  async function revocationList({ thisUpdate = now - 86_400, nextUpdate = now + 30 * 86_400, revoked = [Uint8Array.of(0x02, 0x00, 0x01)] } = {}) {
    const tbs = der.sequence(
      der.integer(1),
      PSS_DEFAULT_TRAILER,
      der.name(`ARK-${product}`),
      der.utcTime(thisUpdate),
      der.utcTime(nextUpdate),
      ...(revoked.length ? [der.sequence(...revoked.map((serial) => der.sequence(der.integer(serial), der.utcTime(thisUpdate))))] : []),
      der.explicit(0, der.sequence(der.extension("2.5.29.20", der.integer(7)))),
    );
    return der.sequence(tbs, PSS_DEFAULT_TRAILER, der.bitString(await pssSign(ark.privateKey, tbs)));
  }

  /** A processor: its id, its signing key, and the VCEK certificate AMD would issue for it. */
  async function makeChip({ tcb = TCB, certifiedTcb = tcb, certificateValidity = validity, chipId = randomBytes(64) } = {}) {
    const key = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);
    const spl = (value) => der.integer(value);
    const vcek = await certificate({
      serial: randomBytes(8),
      subject: "SEV-VCEK",
      issuer: `SEV-${product}`,
      issuerKey: ask.privateKey,
      spki: await spkiOf(key.publicKey),
      algorithm: PSS_DEFAULT_TRAILER,
      extensions: [
        der.extension("1.3.6.1.4.1.3704.1.3.1", spl(certifiedTcb.bootloader)),
        der.extension("1.3.6.1.4.1.3704.1.3.2", spl(certifiedTcb.tee)),
        der.extension("1.3.6.1.4.1.3704.1.3.3", spl(certifiedTcb.snp)),
        der.extension("1.3.6.1.4.1.3704.1.3.8", spl(certifiedTcb.microcode)),
        der.extension("1.3.6.1.4.1.3704.1.4", chipId),
      ],
      ...certificateValidity,
    });
    const chain = [
      { cert_type: "VCEK", data: [...vcek] },
      { cert_type: "ASK", data: [...askDer] },
      { cert_type: "ARK", data: [...arkDer] },
    ];

    /** The report this processor signs for a guest. `change` edits the fields before signing. */
    async function report({ reportData, measurement, hostData, change }) {
      const zeros = (length) => new Array(length).fill(0);
      const fields = {
        version: 5,
        guest_svn: 0,
        policy: 0x30000,
        family_id: zeros(16),
        image_id: zeros(16),
        vmpl: 0,
        sig_algo: 1,
        current_tcb: { ...tcb, fmc: null },
        plat_info: 0x25,
        key_info: 0,
        report_data: [...reportData],
        measurement: [...measurement],
        host_data: [...hostData],
        id_key_digest: zeros(48),
        author_key_digest: zeros(48),
        report_id: [...randomBytes(32)],
        report_id_ma: new Array(32).fill(0xff),
        reported_tcb: { ...tcb, fmc: null },
        cpuid_fam_id: 25,
        cpuid_mod_id: 17,
        cpuid_step: 1,
        chip_id: [...chipId],
        committed_tcb: { ...tcb, fmc: null },
        current: { major: 1, minor: 55, build: 40 },
        committed: { major: 1, minor: 55, build: 40 },
        launch_tcb: { ...tcb, fmc: null },
        launch_mit_vector: 0,
        current_mit_vector: 0,
        signature: { r: zeros(72), s: zeros(72) },
      };
      change?.(fields);
      const body = encodeReport(readReport(fields)).subarray(0, SIGNED_LENGTH);
      const signature = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-384" }, key.privateKey, body));
      const littleEndian = (bytes) => [...bytes].reverse().concat(zeros(24));
      fields.signature = { r: littleEndian(signature.subarray(0, 48)), s: littleEndian(signature.subarray(48)) };
      return fields;
    }
    return { chipId, chain, report };
  }

  /**
   * An intermediate this authority's root did sign, whose RSA key no library should import: an
   * even modulus. Only someone who trusts this root can meet it past the signature check; it is
   * here to show that a key which cannot be imported is a refusal of the library, not a crash.
   */
  async function unusableIntermediate() {
    const modulus = new Uint8Array(385);
    modulus.fill(0xaa, 1);
    modulus[1] = 0xc0;
    modulus[384] = 0x02;
    const rsa = der.sequence(der.tlv(0x02, modulus), der.tlv(0x02, Uint8Array.of(1, 0, 1)));
    const spki = der.sequence(der.sequence(der.oid("1.2.840.113549.1.1.1"), der.tlv(0x05, new Uint8Array(0))), der.bitString(rsa));
    const data = await certificate({ serial: askSerial, subject: `SEV-${product}`, issuer: `ARK-${product}`, issuerKey: ark.privateKey, spki, ...validity });
    return { cert_type: "ASK", data: [...data] };
  }

  return { product, root: { product, der: arkDer }, rootKey: ark, askSerial, revocationList, makeChip, unusableIntermediate };
}

// --- HPKE, receiver side (RFC 9180 base mode), written independently of the code under test ------------

async function hmac(key, data) {
  const imported = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", imported, data));
}
const labeled = (suite, label, ...parts) => concat(utf8("HPKE-v1"), suite, utf8(label), ...parts);
async function expand(prk, info, length) {
  // One block is enough for every length used here (at most 32 bytes).
  return (await hmac(prk, concat(info, Uint8Array.of(1)))).slice(0, length);
}
async function hpkeOpen(privateKey, publicKey, info, wrapped) {
  const kem = concat(utf8("KEM"), bigEndian(0x20, 2));
  const hpke = concat(utf8("HPKE"), bigEndian(0x20, 2), bigEndian(1, 2), bigEndian(2, 2));
  const zero = new Uint8Array(32);
  const empty = new Uint8Array(0);
  const enc = wrapped.subarray(0, 32);
  const peer = await subtle.importKey("raw", enc, { name: "X25519" }, false, []);
  const dh = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: peer }, privateKey, 256));
  const eaePrk = await hmac(zero, labeled(kem, "eae_prk", dh));
  const sharedSecret = await expand(eaePrk, concat(bigEndian(32, 2), labeled(kem, "shared_secret", enc, publicKey)), 32);
  const context = concat(
    Uint8Array.of(0),
    await hmac(zero, labeled(hpke, "psk_id_hash", empty)),
    await hmac(zero, labeled(hpke, "info_hash", info)),
  );
  const secret = await hmac(sharedSecret, labeled(hpke, "secret", empty));
  const key = await expand(secret, concat(bigEndian(32, 2), labeled(hpke, "key", context)), 32);
  const nonce = await expand(secret, concat(bigEndian(12, 2), labeled(hpke, "base_nonce", context)), 12);
  const imported = await subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: empty }, imported, wrapped.subarray(32)));
}
async function hkdf(ikm, salt, info, length) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) }, key, length * 8));
}
async function gcm(direction, key, iv, aad, data) {
  const imported = await subtle.importKey("raw", key, "AES-GCM", false, [direction]);
  return new Uint8Array(await subtle[direction]({ name: "AES-GCM", iv, additionalData: utf8(aad) }, imported, data));
}
function unpad(padded) {
  let end = padded.length;
  while (end > 0 && padded[end - 1] === 0) end--;
  if (end === 0 || padded[end - 1] !== 0x80) throw new Error("not padded");
  return padded.subarray(0, end - 1);
}

/** Seals the records of one answer. */
async function recordSealer(contentKey) {
  const salt = randomBytes(32);
  const key = await hkdf(contentKey, salt, `${VERSION} response key`, 32);
  const iv = await hkdf(contentKey, salt, `${VERSION} response iv`, 12);
  let next = 0;
  return {
    salt,
    async seal(content, final) {
      const nonce = iv.slice();
      const counter = bigEndian(next, 12);
      for (let i = 0; i < 12; i++) nonce[i] ^= counter[i];
      const record = await gcm("encrypt", key, nonce, `${VERSION}\nresponse\n${next}\n${final ? "final" : "more"}`, pad(content));
      next += 1;
      return toBase64Url(record);
    },
  };
}

const refusal = (status, code, extra = {}, headers = {}) =>
  new Response(JSON.stringify({ error: { message: "refused", type: "kubetee_e2ee_error", param: null, code }, ...extra }), {
    status,
    headers: { "content-type": "application/json", "x-kubetee-e2ee-error": code, ...headers },
  });

// --- the world -----------------------------------------------------------------------------------------

/**
 * A gateway of `instances` instances behind one name, with everything a client checks.
 * @param {{gateway?: string, instances?: number, now?: number, authority?: any, signer?: any, release?: any}} [options]
 */
export async function makeWorld({ gateway = "llm.example.test", instances = 3, now = NOW, authority, signer, release } = {}) {
  authority ??= await makeAuthority({ now });
  signer ??= await referenceSigner();
  const initdata = release?.initdata ?? `algorithm = "sha384"\nversion = "0.1.0"\n\n[data]\nrole = "synthetic gateway for ${gateway}"\n`;
  const measurement = release?.measurement ?? randomBytes(48);
  const hostData = (await digest("SHA-384", utf8(initdata))).subarray(0, 32);
  const world = {
    gateway,
    now,
    authority,
    signer,
    initdata,
    measurement,
    hostData,
    /** What the code under test is told to trust. */
    trust: { roots: [authority.root], signingKey: signer.publicKey },
    /** Every request that reached the gateway: {method, url, headers, body}. */
    log: [],
    /** Every chat request the gateway decrypted, as text. */
    decrypted: [],
    /** Chooses the instance that receives a call. The default goes round the instances. */
    route: null,
    /** @type {any[]} */
    instances: [],
    /** The model behind the gateway: gets the decrypted chat request, returns the answer body. */
  };
  let turn = 0;
  const pick = (request) => (world.route ? world.route(request, world.instances) : world.instances[turn++ % world.instances.length]);

  /** The signed list of reference values that admits this world's instances. */
  world.referenceDocument = (change) => {
    const document = {
      schema: "kubetee.tee-measurements/2",
      status: "active",
      version: 7,
      not_before: new Date((now - 86_400) * 1000).toISOString(),
      attestation: {
        machine_identity: {
          schema: "kubetee.snp-instance-identities/1",
          policy: "required",
          active: world.instances.map((instance) => ({ type: "amd-sev-snp-chip-id", chip_id: toHex(instance.chip.chipId) })),
          revoked: [],
          capture: {
            captured_at: new Date((now - 86_400) * 1000).toISOString(),
            source: "authenticated-snp-attestation-report",
            report_sha256: "sha256:" + "ab".repeat(32),
          },
        },
        machine_custody: { custodian: "Synthetic", inventory_ref: "test" },
      },
      snp: {
        report_version: 5,
        launch_measurement: { sha384: toHex(measurement) },
        host_data: { sha384_uncompressed_initdata_toml_prefix32: toHex(hostData) },
        policy: {
          debug_allowed: false,
          migrate_ma_allowed: false,
          smt_allowed: true,
          guest_abi_major: 0,
          guest_abi_minor: 0,
          guest_policy: "0x0000000000030000",
        },
        vmpl: 0,
        tcb: { source: "synthetic", ...TCB },
      },
      release_measurements: [
        {
          image_ref: "ghcr.io/kubetee-ai/litellm-database:0.0.0-synthetic.1@sha256:" + "5a".repeat(32),
          measurement: toHex(measurement),
          host_data: toHex(hostData),
          measured_at: new Date((now - 86_400) * 1000).toISOString(),
          pods: world.instances.map((instance) => instance.pod),
        },
      ],
    };
    change?.(document);
    return signer.sign(document);
  };

  async function makeInstance(index, { domain = gateway, chip } = {}) {
    chip ??= await authority.makeChip();
    const e2ee = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const publicKey = new Uint8Array(await subtle.exportKey("raw", e2ee.publicKey));
    const spki = concat(X25519_SPKI_PREFIX, publicKey);
    const kid = toHex(await digest("SHA-256", spki));
    const tls = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const tlsSpki = await spkiOf(tls.publicKey);
    const seen = new Set();
    const instance = { index, pod: `litellm-${"bcdfghjklm"[index % 10]}${index}-synth`, chip, kid, publicKey, domain, calls: 0 };

    /**
     * This instance's attestation envelope for a nonce.
     * `report` edits the report before the processor signs it (a genuine report of another guest);
     * `keyEntry` edits the key entry before the keyset is bound; `initdata`/`measurement` are those
     * of another guest. All of these give a well-formed, correctly signed envelope.
     */
    instance.attest = async (nonce, { e2ee: withKey = true, report, keyEntry, initdata: served = initdata, measurement: launched = measurement } = {}) => {
      const entry = { domain, key_type: "x25519", pkix_pubkey_b64url: toBase64Url(spki), purpose: VERSION, spki_sha256: kid, suite: SUITE };
      keyEntry?.(entry);
      const keyset = {
        subject: `${PROTOCOL}/${domain}`,
        not_after: new Date((now + 60 * 86_400) * 1000).toISOString(),
        tls_public_keys: [{ domain, spki_sha256: toHex(await digest("SHA-256", tlsSpki)) }],
        signing_keys: [],
        e2ee_keys: withKey ? [entry] : [],
        phase6_key_attestation: [{ domain, key_type: "tls-ephemeral", pkix_pubkey_b64url: toBase64Url(tlsSpki), purpose: PROTOCOL }],
      };
      return bind(nonce, keyset, { report, served, launched });
    };

    /** Binds a keyset to a nonce in a report this instance's processor signs. */
    async function bind(nonce, keyset, { report, served = initdata, launched = measurement } = {}) {
      const keysetDigest = "sha256:" + toHex(await digest("SHA-256", utf8(jcs(keyset))));
      const context = `llm.kubetee.ai/tls-possession/${keysetDigest}`;
      const statement = jcs({ context, keyset_digest: keysetDigest, nonce, pkix_pubkey_b64url: toBase64Url(tlsSpki), purpose: PROTOCOL });
      const frame = (bytes) => concat(bigEndian(bytes.length, 8), bytes);
      const preimage = concat(utf8(`${PROTOCOL}/ReportDataForKeyWithContext`), frame(tlsSpki), frame(fromHex(nonce)), frame(utf8(context)));
      const reportData = concat(await digest("SHA-384", preimage), new Uint8Array(16));
      const servedHostData = (await digest("SHA-384", utf8(served))).subarray(0, 32);
      const fields = await chip.report({ reportData, measurement: launched, hostData: servedHostData, change: report });
      const possession = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, tls.privateKey, reportData));
      return {
        nonce,
        report_data_input: PROTOCOL,
        quote: null,
        tee: "snp",
        runtime_class: "kata-qemu-snp-runtime-rs",
        key_possession: {
          input: "quote_report_data",
          alg: "ecdsa-secp256r1-sha256",
          signature_b64: b64(der.sequence(der.integer(possession.subarray(0, 32)), der.integer(possession.subarray(32)))),
        },
        pod: instance.pod,
        spec_version: PROTOCOL,
        tee_type: "snp",
        keyset,
        bindings: { version: PROTOCOL, report_data_statement: statement, keyset_digest: keysetDigest },
        evidence: {
          quote_report_data: b64(reportData),
          vm_config: { algorithm: "sha384", version: "0.1.0", initdata_toml: served, host_data: toHex(servedHostData) },
          snp: { schema: "kubetee.snp-evidence/1", attestation_report: fields, cert_chain: structuredClone(chip.chain) },
        },
      };
    }
    instance.bind = bind;

    /** Answers one encrypted request, as the gateway's encryption layer does. */
    instance.answer = async (request) => {
      instance.calls += 1;
      const url = new URL(request.url);
      const path = routeOf(url.pathname);
      if (!path) return refusal(415, "kubetee_e2ee_unsupported_route");
      if (url.search) return refusal(400, "kubetee_e2ee_malformed");
      let document;
      try {
        document = JSON.parse(request.body);
      } catch {
        return refusal(400, "kubetee_e2ee_malformed");
      }
      if (document.v !== VERSION) return refusal(400, "kubetee_e2ee_unsupported_version");
      const mine = document.recipients?.find((recipient) => recipient.kid === kid);
      if (!mine) {
        const nonce = request.headers["x-kubetee-e2ee-nonce"];
        if (!/^[0-9a-f]{64}$/.test(nonce ?? "")) return refusal(409, "kubetee_e2ee_key_unknown", { attestation_error: "no nonce" });
        return refusal(409, "kubetee_e2ee_key_unknown", { attestation: await instance.attest(nonce) });
      }
      // As the gateway writes it: the seconds as a string of digits.
      if (Math.abs(Number(document.ts) - world.now) > 300) return refusal(400, "kubetee_e2ee_stale", { server_time: String(Math.trunc(world.now)) });
      let contentKey, plaintext;
      try {
        contentKey = await hpkeOpen(e2ee.privateKey, publicKey, utf8(`${VERSION} key ${kid}`), fromBase64Url(mine.wk));
        const key = await hkdf(contentKey, new Uint8Array(32), `${VERSION} request key`, 32);
        const iv = await hkdf(contentKey, new Uint8Array(32), `${VERSION} request iv`, 12);
        plaintext = unpad(await gcm("decrypt", key, iv, `${VERSION}\nrequest\nPOST\n${path}\n${document.ts}`, fromBase64Url(document.ct)));
      } catch {
        return refusal(400, "kubetee_e2ee_decrypt_failed");
      }
      const id = toHex(await hkdf(contentKey, new Uint8Array(32), `${VERSION} request id`, 16));
      if (seen.has(id)) return refusal(400, "kubetee_e2ee_replay");
      seen.add(id);

      const text = fromUtf8(plaintext);
      world.decrypted.push(text);
      const asked = JSON.parse(text);
      const route = ROUTES[path];
      const group = route.noModelGroup ? {} : { "x-litellm-model-group": String(asked.model) };
      const sealer = await recordSealer(contentKey);
      const authorized = request.headers.authorization === `Bearer ${world.apiKey}`;
      const meta = (status, contentType) =>
        sealer.seal(
          utf8(JSON.stringify({ status, content_type: contentType, headers: { ...group, "x-litellm-model-id": "row-1" }, kid })),
          false,
        );
      const clear = { "x-kubetee-e2ee": VERSION, "x-kubetee-e2ee-key-id": kid, ...group };
      const whole = async (status, content) => {
        const body = { v: VERSION, kid, salt: toBase64Url(sealer.salt), meta: await meta(status, "application/json") };
        body.data = await sealer.seal(utf8(JSON.stringify(content)), true);
        return new Response(JSON.stringify(body), { status, headers: { "content-type": CONTENT_TYPE, ...clear } });
      };
      if (path === "/v1/responses" && (asked.store !== false || asked.background)) {
        return whole(400, { error: { message: 'must be a JSON object with "store": false', type: "invalid_request_error", param: "store", code: "kubetee_e2ee_store" } });
      }
      if (!authorized) return whole(401, { error: { message: "Authentication Error", code: "401" } });
      if (asked.stream && route.stream) {
        const inner = route.stream(asked);
        const events = [`data: ${JSON.stringify({ t: "start", v: VERSION, kid, salt: toBase64Url(sealer.salt), meta: await meta(200, "text/event-stream") })}\n\n`];
        // A record boundary is not an event boundary: split the inner stream at odd places.
        const bytes = utf8(inner.join(""));
        for (let at = 0; at < bytes.length; at += 37) {
          events.push(`data: ${JSON.stringify({ t: "data", d: await sealer.seal(bytes.subarray(at, at + 37), false) })}\n\n`);
        }
        events.push(`data: ${JSON.stringify({ t: "end", d: await sealer.seal(new Uint8Array(0), true) })}\n\n`);
        // One event for each read, as a connection delivers them.
        let next = 0;
        const stream = new ReadableStream({
          pull(controller) {
            if (next < events.length) controller.enqueue(utf8(events[next++]));
            else controller.close();
          },
        });
        return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream", ...clear } });
      }
      return whole(200, route.answer(asked));
    };
    return instance;
  }

  for (let index = 0; index < instances; index++) world.instances.push(await makeInstance(index));
  world.makeInstance = makeInstance;

  /**
   * What a server between the page and the gateway can forge without a genuine processor: an
   * instance whose envelopes are complete and consistent for this gateway (its name, its published
   * launch measurement, its init data and HOST_DATA, the chip id of a published machine, the
   * nonce it is asked for) and bind a key of the forger's own. The one thing wrong is who signed
   * the hardware report: a P-384 key the forger made.
   *
   * - "genuine-chain": the gateway's genuine VCEK, ASK and ARK are served beside the report.
   * - "own-chain": certificates of the forger's own making, shaped like AMD's, whose VCEK holds
   *   the forger's key and names the published machine. `forger.trust` is what one would have to
   *   pin for this envelope to pass.
   * @param {"genuine-chain" | "own-chain"} chain
   */
  world.makeForger = async (chain) => {
    const genuine = world.instances[0].chip;
    const own = await makeAuthority({ product: authority.product, now });
    const made = await own.makeChip({ chipId: genuine.chipId });
    const forger = await makeInstance(100, { chip: chain === "own-chain" ? made : { chipId: genuine.chipId, chain: genuine.chain, report: made.report } });
    forger.trust = { roots: [own.root], signingKey: world.trust.signingKey };
    forger.revocationList = await own.revocationList();
    return forger;
  };
  world.apiKey = "synthetic-api-key";
  world.reference = await world.referenceDocument();
  world.revocationList = await authority.revocationList();

  /** The gateway, as `fetch`. Requests are logged with their bodies as text. */
  world.fetch = async (input, init = {}) => {
    const url = String(input);
    const headers = Object.fromEntries(new Headers(init.headers ?? {}).entries());
    const method = (init.method ?? "GET").toUpperCase();
    const body = init.body === undefined || init.body === null ? "" : typeof init.body === "string" ? init.body : fromUtf8(new Uint8Array(await new Response(init.body).arrayBuffer()));
    const request = { method, url, headers, body };
    world.log.push(request);
    const parsed = new URL(url);
    if (method === "GET" && parsed.pathname.endsWith("/v1/attestation")) {
      const nonce = parsed.searchParams.get("nonce") ?? "";
      const envelope = await pick(request).attest(nonce, { e2ee: parsed.searchParams.get("e2ee") === "1" });
      return new Response(JSON.stringify(envelope), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (method === "POST") {
      if ((headers["content-type"] ?? "").split(";")[0].trim() === CONTENT_TYPE) return pick(request).answer(request);
      // A plain call. No test may ever get here with a prompt: the tests assert it.
      world.plainCalls = (world.plainCalls ?? 0) + 1;
      return new Response(JSON.stringify({ plain: true }), { status: 200, headers: { "content-type": "application/json" } });
    }
    return new Response("not found", { status: 404 });
  };

  /** The two public sources: the published list and AMD's revocation list. */
  world.publicFetch = async (input) => {
    const url = String(input);
    world.publicLog = [...(world.publicLog ?? []), url];
    if (url === REFERENCE_URL) return new Response(JSON.stringify(world.reference), { status: 200, headers: { "content-type": "application/json" } });
    if (url === revocationUrl(authority.product)) return new Response(world.revocationList, { status: 200 });
    return new Response("not found", { status: 404 });
  };

  return world;
}
