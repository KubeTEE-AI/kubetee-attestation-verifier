# kubetee-attestation-verifier

Independent, **fail-closed** verifier for KubeTEE TEE attestation. A third
party — Chutes, SayGM, gm-miner, an auditor — can run this to confirm a KubeTEE
gateway's TEE evidence **without trusting any KubeTEE-owned endpoint**. It has
three commands, for the two things a client can check, the gateway and the
backend:

* `verify` checks the **gateway**: the AMD SEV-SNP attestation envelope served
  at `GET /v1/attestation` (binding label `kubetee.attestation.v2`), against
  AMD's root of trust and the signed reference.
* `verify-backend` checks the **backend that served a request**: the Intel TDX
  evidence the gateway returns in the `X-KubeTEE-Backend-Evidence` response
  header, against Intel's root of trust and the signed registry.
* `verify-headers` checks the **gateway evidence that came back with an
  answer**, in the response headers of a request with `X-KubeTEE-Nonce`. It is
  the same AMD evidence, minted for that request, without the two documents
  that only `/v1/attestation` carries.

Each command prints its own verdict, and none covers another: a full check of a
request runs `verify` and `verify-backend`.

For web applications, [`js/`](js/README.md) holds a browser library that runs
the gateway check in the page and then encrypts chat requests to the gateway.

## What it proves

| # | Check | Evidence it reads | Trust root |
|---|-------|-------------------|-----------|
| 1 | **AMD chain** ARK→ASK→VCEK, or ARK→ASVK→VLEK when the caller accepts VLEK | the report's `KEY_INFO.SIGNING_KEY` names the key; `cert_chain` (or AMD KDS for a VCEK); the CNs match that key type and product, all three certificates are within their validity period, and the leaf's TCB extensions (`blSPL`, `teeSPL`, `snpSPL`, `ucodeSPL`, and `fmcSPL` when present) equal the report's `reported_tcb`; a VCEK's `hwID` must be the report's `chip_id`, a VLEK must carry a `csp_id` and no `hwID` | AMD root key (built into `sev`) |
| 2 | **Report signature** | SNP report ECDSA P-384/SHA-384 over `to_bytes()[..0x2a0]` | the VCEK from (1) |
| 3 | **Request binding** (`kubetee.attestation.v2`) | `report_data == SHA-384(tag ‖ framed(pkix_pubkey) ‖ framed(nonce) ‖ framed(context)) ‖ 16 zeros`, where the tag is `kubetee.attestation.v2/ReportDataForKeyWithContext`, each framed part is preceded by its 8-byte big-endian length, the key is the per-boot key generated in the guest and the context is `llm.kubetee.ai/tls-possession/<keyset digest>`; the served statement must be the JCS form of exactly those values and the keyset digest must be `sha256(jcs(keyset))`. Any other label, the retired v1 form (`sha256(statement) ‖ 32 zeros`) included, fails | the envelope's nonce (the caller compares it with its own, see Usage) + served keyset digest |
| 4 | **Reference measurement** | `measurement` / `host_data` equal exactly one signed `release_measurements` entry of `tee-measurements.json` (SNP; `report_version` too) or registers match ANY active record in `tee-measurements-registry.json` (TDX; `verify-backend` reads `mrtd`, `rtmr0`-`rtmr3` and `mrconfigid` from the quote that passed (14), never from a JSON member) | the signed `.well-known` docs (Ed25519) |
| 5 | **Key possession** | TLS leaf SPKI SHA-256 == `spki_sha256` in the quote-bound keyset, and a `key_possession` ECDSA P-256 signature over the quote-bound `report_data` by the per-boot key the v2 statement commits | the hardware quote |
| 6 | **Machine identity (CHIP_ID)** | SNP report `chip_id` matches an `active` entry in the signed `attestation.machine_identity` allowlist (`kubetee.snp-instance-identities/1`) | the signed `.well-known` docs (Ed25519) |
| 8 | **Guest policy** | the report's `policy` equals the signed `snp.policy.guest_policy`, whose descriptive fields must agree with its bits; the debug (bit 19) and migration-agent (bit 18) bits must be clear even without a reference | the signed `.well-known` docs (Ed25519) + the AMD report signature |
| 9 | **VMPL** | the report's `vmpl` is 0 and equals the signed `snp.vmpl` | the signed `.well-known` docs (Ed25519) + the AMD report signature |
| 10 | **TCB minimum** | each SPL of each AMD-signed TCB version in the report (`reported_tcb`, `committed_tcb`, `launch_tcb`, `current_tcb`) is at least the signed `snp.tcb` minimum, component by component (a report carrying an `fmc` SPL in any of them fails closed: the reference format has no `fmc` minimum) | the signed `.well-known` docs (Ed25519) + the VCEK binding in (1) |
| 11 | **Reference anti-rollback** | the signed reference's `schema` is `kubetee.tee-measurements/2`, `status` is `active`, `not_before` is not after the verification time, and `version` is at least `--min-reference-version` | the signed `.well-known` docs (Ed25519) |
| 12 | **Registry signature + anti-rollback** | every supplied registry revision verifies under the pinned key, on the SNP path too, before its chain and `--min-revision` floor are reported as verified | the signed `.well-known` docs (Ed25519) |
| 14 | **TDX quote (Intel DCAP)** | the backend's raw `quote`, with Intel collateral (`--tdx-collateral` or Intel PCS; `verify-backend` always runs this check and fails without collateral): PCK chain, both CRLs, QE report and attestation-key binding, quote signature, TCB info and QE identity signatures and validity, TCB status, TD attributes (DEBUG fails) | the Intel SGX Root CA built into the verifier (sha256 `44a0196b…74d3`) |
| 15 | **TDX evidence binding** | the quote's `report_data` is `sha256(statement) ‖ nonce` (for `verify-backend`, the nonce the caller sent in `X-KubeTEE-Nonce`), the backend statement's `purpose` is `kubetee.attestation.v1` and it commits the keyset digest, the digests in the event log replay to RTMR0-3, and every member that repeats a signed value (relayed registers, `digest`, and in `verify-backend` also `report_data` and `epoch`) equals the quote's or the statement's | the quote from (14) |
| 16 | **Machine identity (TDX PIID)** | the PIID in the PCK certificate of the quote from (14) matches an `active`, unrevoked entry of the selected registry record's `machine_identity`; a record without one is reported as `UNPINNED` (a FAIL with `verify-backend --require-tdx-machine-identity`) | the signed registry (Ed25519) + the quote from (14) |
| 17 | **Backend deployment config** (`verify-backend`) | when the backend evidence carries `vm_config.initdata_toml`, its SHA-384 is `MRCONFIGID` of the quote from (14), and that is all: the content of the document is not evaluated against a policy; when it carries none, the line is `UNPROVEN backend-deployment-config` and names the `MRCONFIGID` that (4) matched | the quote from (14) |
| 18 | **Deployment config** (`verify`) | the first 32 bytes of the SHA-384 of the served `vm_config.initdata_toml` are `HOST_DATA` of the report from (2), and the served `vm_config.host_data` is the same value; so the document shown is the one the report commits to; its content is not evaluated against a policy | the AMD report signature |
| 7 | **TLS key custody** | the TLS leaf's SPKI is the quote-bound per-boot key itself, so the serving key was generated in the guest and no KBS-released copy exists | the hardware quote |
| 13 | **AMD revocation** | AMD's product CRL (from KDS, or `--amd-crl`) is signed by the pinned ARK, current (`thisUpdate ≤ now < nextUpdate`) and lists neither the ARK nor the intermediate (ASK or ASVK); a missing, stale or unauthenticated CRL is a FAIL | AMD root key (built into `sev`) |

Rows 1 to 13 are `verify` (the gateway envelope). `verify-headers` runs rows 1,
2, 4, 6 to 11 and 13, row 3 against the nonce you pass and without the keyset
document, and the signature of row 5. Rows 14 to 17, with the
registry part of rows 4 and 12, are `verify-backend`; `verify` also runs 14 to
17 on an envelope that relays a backend node (see
[The relayed-node form](#the-relayed-node-form-in-verify)), and row 18 on
every envelope.

Every check **fails closed**: a mismatch, a malformed field, or an absent
expected value is a FAIL, never a pass. TLS key custody is checked whenever
`--tls-leaf` is given: since 2026-12-07 both KubeTEE gateways
(`llm.kubetee.ai`, `staging-llm.kubetee.ai`) generate their TLS key in the
guest and have it certified there, so a connection key that is not the
quote-bound per-boot key is a FAIL. `--allow-kbs-tls-key` reports it as
UNPROVEN instead, for a gateway that still serves a KBS-released key.
`--require-guest-tls-key` also fails when no `--tls-leaf` is given; the two
flags are mutually exclusive (exit code `2`).

## Build

```bash
cargo build --release
```

The examples below call the command by its name. To install it:

```bash
cargo install --locked --path .
```

Pure-Rust crypto (`crypto_nossl`) — **no OpenSSL**, so it builds on macOS-ARM
(this is what the SayGM / Chutes verifiers require).

## Usage

```bash
# 1. Fetch evidence with a fresh caller nonce (64 hex chars), and the TLS leaf
#    of the SAME connection. Each gateway replica generates its own TLS key,
#    so a leaf read over a second connection (for example `openssl s_client`
#    after `curl`) can come from another replica and fails TLS key custody.
#    The verifier checks the statement against the envelope's own `nonce`
#    field; it never sees the nonce you sent, so compare the two here.
python3 - <<'PY'
import http.client, json, secrets, ssl
nonce = secrets.token_hex(32)
ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
conn = http.client.HTTPSConnection("llm.kubetee.ai", context=ctx, timeout=60)
conn.request("GET", "/v1/attestation?nonce=" + nonce)
resp = conn.getresponse()
body = resp.read()
leaf = conn.sock.getpeercert(binary_form=True)  # same connection as the evidence
conn.close()
assert resp.status == 200, resp.status
assert json.loads(body)["nonce"] == nonce, "evidence nonce is not ours"
open("evidence.json", "wb").write(body)
open("tls_leaf.der", "wb").write(leaf)
PY

# 2. Fetch the signed reference + the pinned signing key. The reference's
#    Ed25519 signature — verified against that pinned key — is what makes the
#    reference (including the machine-identity block) tamper-evident. The
#    verifier pins the same key BUILT IN (DEFAULT_SIGNING_KEY_B64URL), so
#    omitting --signing-key verifies fail-closed against that default; the
#    flag below is an explicit pin of the identical key:
curl -sS https://kubetee.ai/.well-known/tee-measurements.json > reference.json
curl -sS https://kubetee.ai/.well-known/tee-measurements-registry.json > registry.json
curl -sS https://kubetee.ai/.well-known/tee-measurements-signing-key-2026.json > signing_key.json

# 3. Verify — self-contained: the evidence's own cert_chain (VCEK→ASK→ARK)
#    is the chain of trust. No AMD KDS needed for the chain.
kubetee-attestation-verifier verify \
  --evidence evidence.json --kds=false \
  --reference reference.json \
  --signing-key "$(jq -r '.public_key.x' signing_key.json)" \
  --tls-leaf tls_leaf.der \
  --tls-domain llm.kubetee.ai
```

`--kds=false` verifies **self-contained**: the chain + report signature come
from the evidence's own `cert_chain` (which the gateway delivers as
`[VCEK, ASK, ARK]`). This is the path a third party should prefer:
it trusts only AMD's root of trust (built into `sev`) and the evidence bytes.
AMD's CRL is still needed (see [AMD revocation](#amd-revocation-crl)): it is
fetched from AMD KDS unless `--amd-crl FILE` supplies it, so a fully offline
or air-gapped run passes `--amd-crl` with a CRL fetched beforehand:

```bash
curl -sS --tlsv1.2 -o genoa.crl https://kdsintf.amd.com/vcek/v1/Genoa/crl
kubetee-attestation-verifier verify --evidence evidence.json --kds=false \
  --amd-crl genoa.crl --reference reference.json ...
```

Exit code `0` = no check failed; `1` = at least one FAIL; `2` = usage / IO
error. `verify-backend` separates a complete pass from a partial one: `0` =
no check failed and nothing was left open, `3` = no check failed and the
verdict line names what was not proven (see
[its exit codes](#exit-codes-of-verify-backend)). Each line starts with one of
these words:

| Prefix | Meaning | Verdict |
|---|---|---|
| `PASS` | the check ran and holds | |
| `FAIL` | the check ran and does not hold, or a required input is missing | fails |
| `SKIP` | the check did not run, and the line says why: its optional input is absent, the caller gave no policy for it (`trustee-ear` without `--ear-jwks`, `--ear-issuer` and `--ear-profile`), or a check it depends on failed (that check has its own FAIL line) | unchanged |
| `UNPINNED` | measurements matched, and the signed document pins no machine | unchanged; in `verify-backend` listed as not proven, exit code `3` |
| `UNPROVEN` | the evidence does not carry what the check needs, so the property is not shown | unchanged; in `verify-backend` listed as not proven, exit code `3` |
| `UNVERIFIED` | data is present that this verifier does not verify | unchanged; in `verify-backend` listed as not proven, exit code `3` |
| `UNAVAILABLE` | the platform has no value to compare (a Processor CA PCK has no PIID) | unchanged; in `verify-backend` listed as not proven, exit code `3` |

Only `PASS` says that something was verified. The last line is `VERDICT PASS`
or `VERDICT FAIL`; `verify-backend` adds `backend-evidence` and, on a pass,
lists what the run did not prove and any weaker Intel TCB status the caller
accepts.

Reference signature policy: **omitting `--signing-key` fails closed** — the
reference's Ed25519 signature is verified against the built-in pinned key
(`registry::DEFAULT_SIGNING_KEY_B64URL`). Only the explicit
`--no-reference-signature` opt-out skips the check (legacy debugging), and the
two flags are mutually exclusive (exit code `2`).

Cross-check with AMD KDS (optional — fetches the VCEK + ARK/ASK and re-verifies;
omit `--kds=false`):

```bash
kubetee-attestation-verifier verify \
  --evidence evidence.json \
  --reference reference.json \
  --tls-leaf tls_leaf.der --tls-domain llm.kubetee.ai
```

Fully offline with PEMs you already trust (skips both the evidence chain and KDS):

```bash
kubetee-attestation-verifier verify \
  --evidence evidence.json --kds=false \
  --ark ark.pem --ask ask.pem --vcek vcek.pem \
  --reference reference.json
```

### The relayed-node form in `verify`

The gateway's `/v1/attestation` envelope is a pure SNP envelope: it carries no
backend node, and the backend's evidence comes back with each request instead
(see [Verify the backend that served a request](#verify-the-backend-that-served-a-request)).
`verify` still accepts an envelope that relays a TDX backend node at
`evidence.tdx` or `evidence.backend`:

`--registry registry.json` matches that node's registers against
`tee-measurements-registry.json`. On a pure SNP gateway envelope (no TDX
relay) that check is **skipped** — the SNP `reference-measurement` check is
the applicable one there. In this form the registers are the node's JSON
members; they are compared with the quote only when Intel collateral is
present (check 15), which is the case whenever the selected record carries
`machine_identity` or `--tdx-collateral` is given. For a backend check that
always verifies the quote first, use `verify-backend`.

The same holds for the node's InitData (check 17), which this form requires.
`PASS backend-deployment-config` means that `vm_config.initdata_toml` hashes to
`MRCONFIGID` of a quote that passed checks 14 and 15. Without Intel collateral
the document can only be compared with the `mr_config_id` the node states about
itself: a difference fails, and a match is
`UNVERIFIED backend-deployment-config`, which leaves the verdict unchanged.

When the selected registry record carries `machine_identity`, the verifier
needs Intel collateral for the relayed quote and gets it in one of two ways.
Both go through the same checks; no flag skips one.

```bash
# Default: fetch the collateral from Intel PCS (TLS 1.3, two Intel hosts).
kubetee-attestation-verifier verify \
  --evidence evidence.json --kds=false \
  --registry registry.json

# Offline: read it from a file. --save-tdx-collateral on an online run writes
# that file; it is good until Intel's `nextUpdate` (about 30 days).
kubetee-attestation-verifier verify \
  --evidence evidence.json --kds=false \
  --registry registry.json \
  --tdx-collateral intel_collateral.json
```

* `--intel-pcs=false` without `--tdx-collateral` makes no request. An identity
  record then fails closed (`FAIL registry rejected: tdx-machine-identity: verified
  Intel PCK collateral is required (fail-closed)`). A failed fetch does the
  same, after a `note: Intel collateral fetch failed` line.
* No request is made when the selected record has no `machine_identity`, or
  when the envelope has no TDX relay. Such a run prints what it printed before
  (`UNPINNED tdx-machine-identity legacy registry record`).
* `--tdx-collateral` always runs checks 14 and 15, with or without an identity
  record.
* `--tdx-nonce HEX` names the nonce the backend quote was minted for, when it
  is not the envelope's own `nonce`. The default is the envelope's nonce, so a
  quote copied from another request fails check 15.
* `--tdx-accept-tcb-status STATUS` (repeatable) accepts one more Intel TCB
  status, for example `SWHardeningNeeded`. The default accepts `UpToDate`
  only. `Revoked` cannot be accepted.

Whenever a registry is supplied, its Ed25519 signature (and that of every
`--registry-revision`) is verified against the pinned key **first**, on the
SNP path as well as the TDX path. The chain hashes are unkeyed, so anyone can
recompute them over an edited document; only after the signature verifies does
`PASS registry-anti-rollback ... revision N` name a revision a caller may
persist as its `--min-revision` floor. A registry that does not verify gives
`FAIL registry-signature` and `SKIP registry-anti-rollback
registry-unauthenticated`; with `--no-reference-signature` there is no key, so
a supplied registry fails closed.

`--min-reference-version N` is the same floor for `tee-measurements.json`:
persist the `version` from the `PASS reference-anti-rollback version N ...`
line and pass it back next time, so an older, validly signed reference served
again fails. It needs the reference signature check (it fails closed with
`--no-reference-signature`).

The guest-policy, VMPL and TCB lines, and the release-entry form of
`PASS reference-measurement`, say `signed` only when the reference's
signature verified against the pinned key. With a reference whose signature
failed, or `--no-reference-signature`, they name it `unauthenticated
reference` instead (`PASS reference-measurement unauthenticated reference
release entry <image_ref> ...`); such a run still fails on the reference
signature or floor checks.

The reference checks are strict on purpose:

* `snp.policy` must have exactly its six published keys and `snp.tcb` exactly
  its five. If the signed document gains a key, every client at this version
  fails `snp-guest-policy` or `snp-tcb-minimum` until it is updated.
* `--min-reference-version` is a floor, so a CDN edge that still serves
  version N-1 after a client accepted version N gives a `FAIL
  reference-anti-rollback`. That FAIL is transient: collect again once the
  edge has the current document.

Not checked: the guest's `family_id`/`image_id`/`guest_svn`, `platform_info`
(SMT, TSME and the other platform flags), and any TCB component the reference
does not publish a minimum for. No revocation of an individual VCEK or VLEK
is checked: by AMD's key usage and the CRLs it serves, its CRLs cover only
the certificates the ARK issues (see [AMD revocation](#amd-revocation-crl)).
An older CRL that is still before its `nextUpdate` passes: there is no
CRL-number floor. A chip-secret VCEK (`SIGNING_KEY` 2) and a VLEK on Turin or
later are refused, not verified. With VLEK accepted, any cloud provider's VLEK
passes: the verdict prints its `csp_id`, and nothing compares it with an
expected provider. VLEK is tested against sample evidence only and has not
been exercised against live KubeTEE hardware. No VLEK-signed report has passed
the full `verify()` or CLI path.

Diagnostics — see the KDS query + the 672-byte signed body:

```bash
kubetee-attestation-verifier inspect evidence.json
```

## Verify the backend that served a request

This section is for a model that runs on a KubeTEE TDX backend. The models of
`llm.kubetee.ai` run at outside providers today, so its answers carry no such
evidence, and step 1 below stops at `the response carries no backend evidence`.
The command reads the schema `kubetee.tdx-evidence/1` only.

When a TDX backend serves a request that carries the header
`X-KubeTEE-Nonce: <64 hex characters>`, its fresh evidence comes back in the
response header `X-KubeTEE-Backend-Evidence`: base64url of a JSON object (schema
`kubetee.tdx-evidence/1`) with the raw TDX quote, the event log, the statement
the quote commits and the keyset. The backend mints the quote for that nonce:
its report data is `SHA-256(statement)` followed by the 32 nonce bytes.

```bash
# 1. On ONE connection: fetch the gateway's attestation, send your request
#    with a fresh nonce, and keep that connection's TLS leaf. The leaf is what
#    ties the two: step 3 shows that its key is the one in the gateway's
#    hardware quote, so the response and its backend evidence header came
#    over a connection that ends inside the attested gateway.
#    Any inference request works; this one is a short chat completion.
#    KUBETEE_API_KEY is your key, MODEL a model a KubeTEE TDX backend serves.
python3 - <<'PY'
import http.client, json, os, secrets, ssl
gateway_nonce = secrets.token_hex(32)
backend_nonce = secrets.token_hex(32)
ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
conn = http.client.HTTPSConnection("llm.kubetee.ai", context=ctx, timeout=120)

conn.request("GET", "/v1/attestation?nonce=" + gateway_nonce)
resp = conn.getresponse()
envelope = resp.read()
assert resp.status == 200, resp.status
assert json.loads(envelope)["nonce"] == gateway_nonce, "evidence nonce is not ours"
sock = conn.sock
assert sock is not None, "the gateway closed the connection; run again"
leaf = sock.getpeercert(binary_form=True)

conn.request(
    "POST", "/v1/chat/completions",
    body=json.dumps({"model": os.environ["MODEL"], "max_tokens": 8,
                     "messages": [{"role": "user", "content": "Reply with: ok"}]}),
    headers={"authorization": "Bearer " + os.environ["KUBETEE_API_KEY"],
             "content-type": "application/json", "x-kubetee-nonce": backend_nonce})
# http.client reconnects silently when the connection was closed. A request on
# a second connection can reach another gateway replica, with another TLS key.
assert conn.sock is sock, "the request left on another connection; run again"
resp = conn.getresponse()
resp.read()
evidence = resp.getheader("x-kubetee-backend-evidence")
conn.close()
assert resp.status == 200, resp.status
assert evidence, "the response carries no backend evidence"
open("evidence.json", "wb").write(envelope)
open("tls_leaf.der", "wb").write(leaf)
open("backend_evidence.txt", "w").write(evidence)
open("backend_nonce.txt", "w").write(backend_nonce)  # the nonce YOU sent
PY

# 2. Fetch the signed reference (gateway) and the signed registry (backend).
#    Both signatures are checked against the key built into the verifier, or
#    the one you pass with --signing-key.
curl -sS https://kubetee.ai/.well-known/tee-measurements.json > reference.json
curl -sS https://kubetee.ai/.well-known/tee-measurements-registry.json > registry.json

# 3. Verify the gateway, with the leaf of the connection your request used.
#    `PASS key-possession` and `PASS tls-key-custody` are the lines that bind
#    that leaf to the gateway's quote; without --tls-leaf they do not run.
kubetee-attestation-verifier verify \
  --evidence evidence.json --kds=false \
  --reference reference.json \
  --tls-leaf tls_leaf.der \
  --tls-domain llm.kubetee.ai

# 4. Verify the backend evidence that came back on that connection. Intel
#    collateral is fetched from Intel PCS (TLS 1.3).
kubetee-attestation-verifier verify-backend \
  --backend-evidence backend_evidence.txt \
  --nonce "$(cat backend_nonce.txt)" \
  --registry registry.json
```

Run both. Step 3 must end in `VERDICT PASS` (exit code `0`); step 4 in
`VERDICT PASS backend-evidence …` (exit code `0` or `3`, see below). Step 4
alone says that *some* genuine TDX backend with registered measurements minted
a quote for your nonce. It does not say who handed you the header. Step 3 on
the same connection adds that the party you sent the request to, and that
returned the header, holds the TLS key of an attested KubeTEE gateway. What
neither run checks is the link between the two: that the gateway relays the
evidence of the backend it sent *this* request to is behaviour of the measured
gateway code.

`--backend-evidence` takes a file with the header value as served; the decoded
JSON object, the whole header line (`X-KubeTEE-Backend-Evidence: …`) and the
saved response headers (`curl -D FILE`) are read the same way. In the headers
the value may come [in parts](#the-two-forms-of-the-header-evidence). `--nonce`
must come from your own request. The response
echoes a nonce in several places; a verifier that took it from there would
accept a quote minted for anyone.

What the command does, in this order, each step fail-closed:

1. **Format.** The object's `schema` is `kubetee.tdx-evidence/1` and its `tee`
   is `tdx`.
2. **Registry signature and anti-rollback** (check 12), before any record is
   read. There is no unsigned mode.
3. **The quote** (check 14) against Intel collateral. This always runs. With
   no collateral (`--intel-pcs=false` and no file, or a failed fetch) the line
   is `FAIL tdx-quote: no Intel collateral: …` and nothing after it reads the
   quote.
4. **The binding** (check 15) to the nonce you passed.
5. **The registry match** (check 4) on `mrtd`, `rtmr0`-`rtmr3` and
   `mrconfigid` as they stand in the verified quote. The evidence as served
   carries no register as JSON; if a relay added some, they must equal the
   quote's (check 15) and they are still not what is matched.
6. **Machine identity** (check 16), when the matched record pins one.
7. **Deployment config** (check 17) and one line for the `gpu` block.

A run on 2026-12-17 against `llm.kubetee.ai` (the capture is the test vector
`tests/fixtures/backend_evidence/kimi_20261217T104414Z.header.txt`, the
registry is revision 7), exit code `3`:

```text
PASS backend-evidence-format schema kubetee.tdx-evidence/1 tee tdx
PASS registry-signature ed25519
PASS registry-anti-rollback chain-links revision 7 transition f5ef9e61f43b42c9fffcdfbeb7a09e0470678162d3d65bc94e43359186745840 floor None
PASS tdx-quote intel-dcap pinned-root+crls+pck-chain+qe-report+quote-signature+tcb-info+qe-identity tcb_status=UpToDate advisories=- fmspc=00a06d080000 td_attributes=0000001000000000 (no DEBUG) trailing_zero_bytes=307
PASS tdx-evidence-binding report_data = SHA-256(statement)||nonce for the caller's nonce; statement purpose; keyset_digest; event log digests replay to RTMR0-3; the digest, report_data and epoch members equal the quote and its statement; statement issued_at=2026-12-17T10:44:14Z
PASS registry-match record kimi-k3.1-pro-mtls-evidence-freshgpu-3117f580-20261127-initdata-ed5d68f2 (mrtd, rtmr0-3 and mrconfigid read from the verified quote)
UNPINNED tdx-machine-identity the machine is not pinned: the matched record lists no machine_identity, so any genuine Intel TDX platform that launches these measurements passes (platform_instance_id of this quote, not checked: a41586c446ffbdf5b41e1b8781292405)
UNPROVEN backend-deployment-config the evidence carries no vm_config.initdata_toml: MRCONFIGID of the verified quote is ed5d68f2999a99e0df9a1537c756feab06bd6ba613e771668d6bc6f88f5c963354979cee3acd0616c8d7540a58cc5399 (it equals the mrconfigid of the matched signed record), but the InitData document it is the SHA-384 of was not presented, so its content was not checked
UNVERIFIED gpu-evidence present and not verified: count=8 arch=BLACKWELL evidence_digest=sha256:0cb00cf346aeac13044385de551e3f063e2c3d233ea53442aff2437973985eb2; the per-GPU reports are not in the evidence and the TDX quote does not cover this block
VERDICT PASS backend-evidence (not proven: machine identity, deployment config, GPU evidence)
```

How to read the lines that are not `PASS`:

* **`UNPINNED tdx-machine-identity`.** The quote was verified to Intel's root
  and its registers match a signed record, but that record lists no
  `machine_identity`. The run therefore shows *what* was launched, on a
  genuine Intel TDX platform at an accepted TCB level, and not *which*
  machine: any such platform that launches the same measurements passes. The
  line prints the PIID Intel certified for this quote so that you can compare
  it yourself. `--require-tdx-machine-identity` turns this line into a FAIL;
  with the registry published today (no record carries `machine_identity`)
  that flag fails every run. When a record does pin machines
  the line is `PASS tdx-machine-identity platform_instance_id allowlisted …`,
  or a FAIL for an unlisted or revoked PIID.
* **`UNPROVEN backend-deployment-config`.** `MRCONFIGID` is the SHA-384 of the
  InitData document the guest was launched with (its policy and its
  attestation-agent configuration). The registry match has compared that
  digest with the signed record. The document itself is not in the evidence,
  so this run cannot hash it and nothing here has read its content. When the
  evidence carries `vm_config.initdata_toml`, the check runs:
  `PASS backend-deployment-config sha384(vm_config.initdata_toml) is
  MRCONFIGID of the verified quote; the content of the document is not
  evaluated against a policy`, or a FAIL when it is not, and a FAIL for a
  `vm_config` without the document. That PASS says the document you were
  shown is the one the guest was launched with. It does not say the document
  is a good one: this verifier reads none of its settings, so "deployment
  config" then leaves the not-proven list while the judgement of the content
  stays with you.
* **`UNVERIFIED gpu-evidence`.** The `gpu` block is a summary (count,
  architecture, a digest of the GPU evidence, the nonce it echoes). The
  per-GPU attestation reports are not in the header, and the statement the TDX
  quote commits does not name the block, so there is nothing here to verify it
  against. It is reported and never counted as a pass. A `nonce_echoed` that
  is not your nonce is a FAIL.
* **`UNPROVEN gpu-evidence`.** The evidence carries no `gpu` block. Because
  the block is not signed, anyone who relays the header can drop it, so its
  absence does not show that the backend has no GPUs. The line reads
  `UNPROVEN gpu-evidence the evidence carries no gpu block: …`, and "GPU
  evidence" stays on the verdict line exactly as it does with the block
  present: removing the block never makes the verdict read better.
* **`VERDICT PASS backend-evidence (not proven: …)`.** No check failed. The
  parenthesis repeats what the run left open, so that the verdict line cannot
  be read as more than it is. "GPU evidence" is always in it: this verifier
  has no GPU verification path, so the bare line `VERDICT PASS
  backend-evidence` is not reachable today, whatever the evidence carries.
* **`VERDICT PASS backend-evidence (Intel TCB status … accepted by the
  caller; …)`.** You passed `--tdx-accept-tcb-status`, and the platform's
  status is the weaker one named: it passed only because of your flag. When
  the platform is `UpToDate` anyway, the parenthesis says `the caller also
  accepts Intel TCB status …, this quote is UpToDate`, so a report always
  shows that it was produced under a widened policy.

### Exit codes of `verify-backend`

| Code | Meaning |
|---|---|
| `0` | no check failed, nothing was left open, and the platform's Intel TCB status is `UpToDate`: the verdict line has no "not proven" list. Not reachable today, because GPU evidence is always open |
| `3` | no check failed, and the verdict line names what was not proven, or the weaker Intel TCB status the platform passed on |
| `1` | at least one FAIL |
| `2` | usage or input error; no verdict is printed |

A partial pass is its own exit code and not `0`, so a script that tests only
for success (`verify-backend … && deploy`) does not take a run with open items
for a complete one. A caller that accepts the open items tests for `3` and
reads the verdict line to see which they are:

```bash
kubetee-attestation-verifier verify-backend … > report.txt; code=$?
[ "$code" -eq 0 ] || { [ "$code" -eq 3 ] && tail -n 1 report.txt | grep -qxF \
  'VERDICT PASS backend-evidence (not proven: machine identity, deployment config, GPU evidence)'; }
```

There is no flag that turns a partial pass into exit code `0`.
`--require-tdx-machine-identity` goes the other way for one item: it turns the
unpinned machine into a FAIL. Library callers read the same from
`BackendVerdict`: `pass`, `not_proven`, `accepted_tcb_status`, `complete()`
and `exit_code()`.

Flags:

* `--tdx-collateral FILE` reads the Intel collateral from a file instead of
  Intel PCS; `--save-tdx-collateral FILE` on an online run writes that file,
  good until Intel's `nextUpdate` (about 30 days). `--intel-pcs=false` makes
  no request, so it needs the file.
* `--tdx-accept-tcb-status STATUS` (repeatable) accepts one more Intel TCB
  status. The default accepts `UpToDate` only; `Revoked` cannot be accepted.
  The verdict line names every status accepted this way, and a platform that
  passes on one of them exits `3`.
* `--require-tdx-machine-identity` fails unless the matched record pins the
  machine.
* `--registry-revision FILE` (repeatable) and `--min-revision N` are the
  registry history and floor, as for `verify`. Persist the revision from
  `PASS registry-anti-rollback … revision N` and pass it back: an older signed
  registry served again then fails.
* `--signing-key KEY` pins another measurements key than the built-in one.
* `--now-iso TIME` fixes the verification time (collateral validity, record
  expiry).

A registry or evidence file that cannot be read or parsed is a usage error
(exit code `2`, no verdict), never a run without it.

What the verdict does **not** cover:

* **The gateway.** `verify-backend` reads backend evidence only. The header
  reaches you through the gateway, and nothing in the backend evidence commits
  your request or the response body: that the backend which minted this quote
  is the one that produced your response rests on the gateway. Verify the
  gateway with `verify --tls-leaf`, on the connection you send the request on,
  as steps 1 and 3 above do.
* **Which model the record is for.** Any active record passes; the registry's
  policy is "any active record". `PASS registry-match` names the record, and
  nothing compares it with the model your request named.
* **The machine, the InitData content and the GPUs**, as the lines above say.
  The InitData content is not evaluated even when the document is presented
  and hashes to `MRCONFIGID`.
* **The labels** `role`, `subject` and `runtime_class`. They are not signed,
  and this verifier does not read them.
* **The keyset's keys in use.** The keyset is bound to the quote (check 15).
  A client has no connection to the backend to compare its TLS key with the
  keyset's `tls_public_keys`, and this evidence carries no signature made with
  its `signing_keys`.
* Everything [the built-in Intel DCAP path](#built-in-intel-dcap-path-what-is-and-is-not-checked)
  lists as not checked (event log payloads, `XFAM`, the TCB evaluation
  number, and the rest).

Library callers use `decode_backend_evidence` and `verify_backend_evidence`
(`BackendEvidenceInput`), which returns a `BackendVerdict`. The library makes
no network call: the caller passes
`IntelCollateralInput::Collateral`, or `IntelCollateralInput::Unavailable`
with a reason, which fails the quote check.

## Verify the gateway evidence in the response headers

The gateway also returns its own fresh SEV-SNP evidence with every answer to a
request that carries `X-KubeTEE-Nonce`. `verify-headers` checks it:

```bash
nonce=$(openssl rand -hex 32)
curl -sS -D headers.txt -o answer.json https://llm.kubetee.ai/v1/chat/completions \
  -H "Authorization: Bearer $KUBETEE_API_KEY" -H "Content-Type: application/json" \
  -H "X-KubeTEE-Nonce: $nonce" -H "X-KubeTEE-Evidence-Format: compact" \
  -d '{"model": "'"$MODEL"'", "max_tokens": 8, "messages": [{"role": "user", "content": "Reply with: ok"}]}'
kubetee-attestation-verifier verify-headers \
  --headers headers.txt --nonce "$nonce" --reference reference.json
```

`--headers` takes the header text of one answer. Text after the headers, as
`curl -i` writes it, is refused, because a line of an answer must not be read as
a header. Pass `--tls-leaf` with the leaf of the connection the answer came over
to check that its key is the one the report binds; without it the verdict names
`TLS key custody` as not proven. The exit codes are
[those of `verify-backend`](#exit-codes-of-verify-backend).

The headers carry the digest of the keyset and `HOST_DATA`, and not the keyset
or the InitData document, so `keyset` and `deployment config` are always named
as not proven and the exit code of a run without a FAIL is `3`. `verify` checks
both, on the envelope of `/v1/attestation`.

### The two forms of the header evidence

`X-KubeTEE-Attestation-SNP-Encoding` names the form. Both carry the same signed
report and the same certificates, and get the same checks:

| Encoding | Headers | Longest value |
|---|---|---|
| `base64url-json` (the default) | `X-KubeTEE-Attestation-SNP`: base64url of the JSON object `evidence.snp`, with bytes written as lists of numbers | about 26,000 characters |
| `base64url-parts` (for a request with `X-KubeTEE-Evidence-Format: compact`) | `…-SNP-Report`: base64url of the 1,184 report bytes; `…-SNP-Certs`: the certificate types in order, `VCEK,ASK,ARK`, or `none`; `…-SNP-Cert-1` and so on: base64url of each DER certificate | about 2,200 characters |

Some HTTP clients refuse a long header value and drop the whole answer: aiohttp
with its default settings stops at 8,190 bytes. The compact form is for them. A
gateway that does not know the request header ignores it and serves the default.

In the compact form any other value above 6,000 characters comes in parts:
`X-KubeTEE-Backend-Evidence-Part-1` to `-Part-N`, with
`X-KubeTEE-Backend-Evidence-Parts: N;sha256=<hex>`. The parts joined in order
are the value the default form would send, and the digest is over that value.
The digest is not signed. It shows a cut or mixed answer early; what is trusted
is still the signature inside the evidence.

A missing, repeated, left-over or malformed header, or headers of both forms in
one answer, is an input error (exit code `2`), never a check on less evidence.

## AMD revocation (CRL)

AMD's documents, read 2026-12-08 (checksums of the PDFs in the pull request
that added this check):

* AMD 57230 rev 1.05 (VCEK Certificate and KDS Interface Specification,
  September 2026), Table 6 and §4.3, and AMD 58369 rev 0.10 (VLEK Certificate
  Definition), §2.2: the CRL is served at
  `https://kdsintf.amd.com/{vcek,vlek}/v1/{product}/crl`, DER, "as per RFC
  5280". On 2026-12-08 the `vcek` and `vlek` paths served byte-identical CRLs
  for each product: one CRL per ARK.
* The ARK's key usage is "Certificate Signing, Off-line CRL Signing, CRL
  Signing"; the ASK's and the ASVK's is "Certificate Signing" only (57230
  Tables 7 and 8, 58369 Tables 6 and 7). So the CRL is signed by the ARK and,
  under RFC 5280, covers what the ARK issues: the ASK and ASVK intermediates.
  The served CRLs bear this out: issuer `CN=ARK-{product}`, and the only
  revoked entry in any of them is Genoa serial `0x020001`, the Genoa ASK
  replaced in 2022 by the current `0x020002`.
* Inferred from that key usage and from the CRLs served, not stated by AMD
  in these words: no AMD CRL covers an individual VCEK or VLEK, since the
  certificates that issue them (ASK, ASVK) cannot sign CRLs and AMD documents
  no other CRL.
  (57230 Table 9 also gives a VCEK's serial number as zero; the VCEKs KDS
  serves today carry random 20-byte serials, the VLEK sample's is zero.) A
  vulnerable VCEK or VLEK is retired through the TCB instead: check 10.

What the verifier does (`src/revocation.rs`), every step fail-closed:

1. The CRL decodes as a v2 `CertificateList` with no trailing bytes.
2. Both signature algorithm identifiers are exactly RSASSA-PSS with SHA-384,
   MGF1-SHA-384 and a 48-byte salt, the one algorithm AMD uses.
3. Its issuer is the subject of the ARK the chain was pinned to, and its
   signature verifies under that built-in ARK. A CRL for another product
   fails here.
4. `thisUpdate ≤ now < nextUpdate`, at the same verification time as every
   other check (`--now-iso`, default wall clock). A CRL without `nextUpdate`
   fails. AMD's CRLs are valid for about six weeks. An older CRL still
   before its `nextUpdate` passes even after AMD has published a newer one:
   there is no CRL-number floor, so an `--amd-crl` file can be up to that
   old.
5. Any critical CRL or entry extension fails (none is processed).
6. Neither the ARK's nor the intermediate's serial is listed, whatever the
   reason code.

A revocation failure marks the AMD report unverified, like a chain failure:
the checks that read the report (machine identity, the EAR) do not run on it.

**When the CRL cannot be fetched**, `amd-revocation` FAILS
(`FAIL amd-revocation: no AMD CRL: AMD KDS CRL fetch failed (...); supply
--amd-crl FILE for offline use (fail-closed)`) and the verdict fails. There is
no flag that skips the check: an unreachable KDS during an attack would
otherwise turn revocation off. For offline and air-gapped use, fetch the CRL
beforehand and pass `--amd-crl FILE` (DER, or PEM `X509 CRL`); it is checked
exactly like a fetched one, so it must be current. Library callers pass
`VerifyInput::amd_crl` (`AmdCrlInput::Der` or `AmdCrlInput::Unavailable`); the
library never makes a network call. The lower-level `verify_snp*` and
`verify_chain` functions do **not** check revocation: pass the result of
`verify_snp_endorsed` or `verify_snp_from_envelope` to
`revocation::check_endorsement`, or call `verify()`, which runs both.

**TLS:** AMD documents the KDS interface as "using TLS 1.2" (57230 Chapter 4),
and on 2026-12-08 `kdsintf.amd.com` refused a TLS 1.3-only handshake with a
`protocol_version` alert. The verifier's one network client (`src/kds.rs`)
therefore allows TLS 1.2, for that host only: it refuses any other host, plain
HTTP and redirects. The CRL and the certificates carry their own signatures,
so the transport is not what authenticates them. A response body over 1 MiB
is refused. A `429 Too Many Requests` is retried once after its `Retry-After`
(57230 Chapter 4 asks clients to honor it), 10 seconds when the header is
absent; a `Retry-After` over 30 seconds, or one that is a date, fails the
fetch instead of stalling.

## VLEK-signed reports

A VLEK (Versioned Loaded Endorsement Key) is AMD's alternative to the VCEK: it
is derived from a seed AMD holds for a cloud provider, not from the chip, and
the provider loads it into the firmware (SNP ABI 56860 rev 1.60, §3.7). The
report's `KEY_INFO` (56860 Table 27, offset 48h) bits 4:2 `SIGNING_KEY` say
which key signed: 0 VCEK, 1 VLEK, 2 chip-secret VCEK, 3 to 6 reserved, 7 none.

* **Opt-in.** A caller accepts VLEK-signed evidence only by asking for it:
  `--accept-signing-key vcek,vlek` (or `vlek` alone), or
  `VerifyInput::accepted_signing_keys`. The default is VCEK only, so a
  VLEK-signed report fails for existing callers. The verdict names the key:
  `PASS amd-signing-key VLEK csp_id "..." (accepted: VCEK, VLEK)`.
* `KEY_INFO` must name a VCEK or a VLEK: a chip-secret VCEK (its chain comes
  from the SNP ABI, not KDS), `SIGNING_KEY` 7 or a reserved value, a set
  `MASK_CHIP_KEY` (the report is then unsigned) and set reserved bits all
  fail.
* The chain is ARK → ASVK → VLEK for the product (58369 Table 5). The ARK is
  pinned to `sev`'s built-in AMD roots as for a VCEK; the ASVK's CN must be
  `SEV-VLEK-{product}` and the leaf's `SEV-VLEK`, so an ASVK cannot stand in
  for an ASK, nor a VLEK for a VCEK (the same ARK signs both intermediates).
  In the evidence's `cert_chain` the leaf is labelled `VLEK` and the
  intermediate `ASVK` or `ASK` (the GHCB certificate table carries the ASVK
  under the ASK entry); any other or repeated label fails.
* The VLEK must certify the report (58369 Table 9): `structVersion` 0,
  `productName` the product, `blSPL`/`teeSPL`/`snpSPL`/`ucodeSPL` equal to
  the report's `reported_tcb`, no FMC SPL, a `csp_id`, and no `hwID` (a VLEK
  is not chip-bound). AMD defines that layout for Milan and Genoa only, so a
  VLEK on Turin or later fails until AMD publishes one.
* Every later check is the same as for a VCEK: report signature, guest
  policy, VMPL, TCB minimum, measurement, CHIP_ID identity and revocation
  (the ASVK's serial against the product CRL).
* AMD KDS does not serve VLEK certificates to verifiers, so a VLEK report is
  always verified from the evidence's `cert_chain` (or `--ark/--asvk/--vlek`).

VLEK is tested against sample evidence only and has not been exercised against
live KubeTEE hardware. The sample is the VLEK-signed Milan report and VLEK
certificate published by the Confidential Containers Trustee project, with
AMD's Milan ASVK from KDS (`tests/fixtures/amd/SOURCES.md`). KubeTEE's own SNP
hosts sign with the VCEK.

No VLEK-signed report has passed the full `verify()` or CLI path. The sample
VLEK expired on 2025-12-10, and the oldest AMD CRL on file starts on
2026-11-24 (no archived Milan CRL from the VLEK's validity period was found).
So `tests/vlek.rs` runs the sample through `verify()` at 2025-06-01: the chain
passes and names the VLEK, and the verdict then fails on `amd-revocation`
because the CRL is not yet valid. The ASVK's CRL lookup is tested on the
sample's real endorsement against AMD's real Milan CRL
(`tests/amd_revocation.rs`), not inside a passing verdict. The CLI has not
been run on a VLEK-signed report.

## SNP release membership

`tee-measurements.json` describes one current production release, but more
than one signed release serves at the same time: staging runs its own
InitData (so its HOST_DATA differs), and a production rollout briefly serves
both generations. The document therefore carries a signed allowlist:

```json
"release_measurements": [
  {"image_ref": "ghcr.io/kubetee-ai/litellm-database:<tag>@sha256:<64 hex>",
   "measurement": "<96 lowercase hex>", "host_data": "<64 lowercase hex>",
   "measured_at": "<RFC 3339>", "pods": ["<pod>", "..."],
   "derivation": {"kind": "production-initdata-from-staging-measurement", "...": "..."}}
]
```

When the list is present it is the whole admission contract: the report's
launch measurement and HOST_DATA must equal **exactly one** entry, and the
PASS line names that entry's image. The document's current `snp` tuple does
not admit a report by itself. The whole list is validated before any
selection, with the publisher's rules (`scripts/release_measurements.py` in
`kubetee-website`): a malformed or repeated entry rejects the document
instead of being skipped, and two entries for one measured tuple are
ambiguous and rejected. `report_version` is still enforced. A document
without the list keeps the original single-tuple match.

Staging serves its own TLS name, so verify it with
`--tls-domain staging-llm.kubetee.ai`.

## Machine identity (AMD `CHIP_ID`) pinning

The signed SNP reference (`tee-measurements.json`) may carry a versioned,
optional machine-identity expectation:

```json
"attestation": {
  "machine_identity": {
    "schema": "kubetee.snp-instance-identities/1",
    "policy": "required",
    "active":  [{"type": "amd-sev-snp-chip-id", "chip_id": "<128 lowercase hex>"}],
    "revoked": [{"type": "amd-sev-snp-chip-id", "chip_id": "…",
                 "revoked_at": "…", "reason": "…"}],
    "capture": {"captured_at": "…", "source": "authenticated-snp-attestation-report",
                "report_sha256": "sha256:<64 hex>"}
  },
  "machine_custody": {"custodian": "…", "inventory_ref": "…"}
}
```

* `chip_id` is the AMD SEV-SNP `CHIP_ID`: **64 bytes / 128 lowercase hex**.
* `active[]` must be nonempty; `revoked[]` may be empty (an active-only initial
  record is valid). Every entry in both collections is fully validated,
  including revocation metadata (`revoked_at`, `reason`).
* **Fail-closed** when the policy is present: missing, empty, malformed,
  wrong-length, revoked/inactive, non-matching, or post-signature-tampered
  `CHIP_ID` values all FAIL. The identity decision is only made after BOTH the
  AMD report verification and the reference Ed25519 signature verification
  pass — an unauthenticated expectation is a FAIL, never an unchecked PASS.
* **Tamper-evidence comes from the reference signature check.** The
  `attestation.machine_identity` block is only tamper-evident when the
  reference's Ed25519 signature is verified against a pinned key
  (`--signing-key`, defaulting to the built-in `DEFAULT_SIGNING_KEY_B64URL` =
  the `public_key.x` of `tee-measurements-signing-key-2026.json`) — that
  signature is what a post-signature edit of the allowlist breaks. A tampered
  block FAILs `reference-signature` and the identity decision is withheld
  (`SKIP snp-machine-identity reference-unauthenticated`) — never an identity
  PASS.
* **Omitting `--signing-key` fails closed against the built-in pinned key.**
  The CLI verifies the reference signature against
  `registry::DEFAULT_SIGNING_KEY_B64URL` by default — an unsigned or tampered
  reference FAILs `reference-signature` and the verdict is FAIL. It is never
  silently unpinned.
* **Only the explicit `--no-reference-signature` opt-out is unpinned** (legacy
  debugging): no reference signature check runs at all. The contract then has
  three clauses:
  1. a reference with **neither** `attestation.machine_identity` nor
     `attestation.machine_custody` verifies as before
     (`UNPINNED legacy reference (chip_id not checked)`);
  2. a reference that DOES carry a **non-null `machine_identity` object** still
     fails closed (`snp-machine-identity: policy=required identity expectation is
     unauthenticated without a pinned signing key (fail-closed)`) instead of
     being trusted;
  3. a reference carrying **`machine_custody` without a non-null
     `machine_identity`** also fails closed — the FAIL reason describes the
     document shape: `snp-machine-custody: machine_custody and machine_identity
     must either both be present or both be absent (fail-closed)`, and
     `snp-machine-identity: malformed: machine_identity must be a non-null
     object (fail-closed)` for a present-but-null identity block.
* **`--signing-key` and `--no-reference-signature` conflict** and are rejected
  together as a usage error (exit code `2`).
* **Legacy behavior is preserved only when the policy is absent**: a reference
  with neither `attestation.machine_identity` nor `attestation.machine_custody`
  verifies (its signature is still checked by default; only
  `--no-reference-signature` leaves it unchecked) and reports
  `UNPINNED legacy reference (chip_id not checked)`.

Status for TDX PIID: the verifier checks a TDX quote against Intel collateral
and matches its PIID (see the next section). The published registry (revision
7, read 2026-12-17) carries no TDX `machine_identity` in any record, so today
every TDX record reports `UNPINNED`. Vendor machine custody remains a TCB
caveat.

## Machine identity (Intel TDX PIID) pinning

A TDX registry record may carry `machine_identity` and separate
`machine_custody` as **direct record fields** (not nested under `attestation`):

```json
"machine_identity": {
  "schema": "kubetee.tdx-instance-identities/1",
  "policy": "required",
  "active": [{"type": "intel-tdx-platform-instance-id",
              "platform_instance_id": "<32 lowercase hex>"}],
  "revoked": [{"type": "intel-tdx-platform-instance-id",
               "platform_instance_id": "…", "revoked_at": "…", "reason": "…"}],
  "capture": {
    "captured_at": "…",
    "source": "verified-intel-pck-collateral",
    "pck_ca": "platform-ca",
    "quote_sha256": "sha256:<64 lowercase hex>",
    "verifier": "intel-dcap"
  }
},
"machine_custody": {"custodian": "…", "inventory_ref": "https://…"}
```

The identity is Intel's raw 16-byte `platform_instance` value from the SGX
extensions (OID `1.2.840.113741.1.13.1`), encoded as exactly 32 lowercase hex
characters without GUID reformatting. This matches CoCo Trustee's Intel DCAP
PCK parser and its optional `platform_instance_id` claim. Platform CA collateral
must have a PIID; Processor CA collateral must not have one.

* `required` always needs an active, unrevoked matching PIID. A verified
  Processor CA without a PIID still fails this policy.
* `optional` permits only genuine no-PIID Processor CA collateral with
  `active: []` and reports `UNAVAILABLE`, never `PASS tdx-machine-identity`.
  Optional Platform CA metadata still requires nonempty `active`. Missing
  collateral does NOT unlock absence: the Processor CA premise must be verified.
* A present PIID requires a nonempty `active` allowlist and a match. Revocation
  wins over active membership. Every active/revoked entry, all revocation
  metadata, capture fields and both custody strings are strictly validated;
  timestamps must be RFC3339 and `inventory_ref` an absolute URI. Unknown fields
  are rejected rather than ignored.
* Capture `pck_ca` and `verifier` must match the typed collateral. Capture
  `quote_sha256` is provenance: it records which quote the registry publisher
  read the PIID from. Its format is checked, but it does **not** have to equal
  the observed quote, so a fresh quote from a listed machine passes. What ties
  the identity to the request is the collateral: the selected TDX node's raw
  base64 `quote` is decoded and its SHA-256 must equal the collateral's
  `quote_sha256`; missing or malformed raw quote bytes, or collateral verified
  for another quote, fails. Parsed register claims cannot substitute for the
  raw quote. Valid verifier values are `intel-dcap` and
  `intel-trust-authority`.
* `VerifiedTdxCollateral::from_verified_intel_pck` is a typed boundary for
  metadata returned by an **already-successful external Intel TDX/PCK
  verification path**. Its constructor validates representation only; it does
  not verify a certificate chain or quote. Relay JSON, host labels and a
  `verified: true` flag cannot be used as this input.
* `verify()` evaluates identity only after registry transition history, Ed25519
  signature and active measurement selection all verify. Every matching active
  record is considered: differing identity/custody metadata is an ambiguous
  rejection independent of order, while exact duplicates are accepted.
  Signature/measurement failures skip identity; an identity-bearing record
  without a pinned key fails closed. The collateral comes from the built-in
  Intel DCAP path (`VerifyInput.tdx_dcap`, which the CLI fills) or from the
  caller's own verifier (`VerifyInput.tdx_collateral`, which wins when both are
  given). With neither, or when the DCAP path failed, an identity policy fails
  closed (`FAIL registry rejected: tdx-machine-identity: …`, or `SKIP
  tdx-machine-identity tdx-quote-unverified` next to the `FAIL tdx-quote` or
  `FAIL tdx-evidence-binding` line).
* A selected legacy record with neither direct identity nor direct custody is
  explicitly `UNPINNED`; it is not an identity PASS.
* `verify_backend_evidence` (`verify-backend`) applies the same matcher to the
  header evidence. It differs in two ways: the quote is verified whether or
  not the record carries an identity, and no identity decision is made for
  evidence that is not bound to the caller's nonce (`SKIP tdx-machine-identity
  tdx-evidence-unbound`).

`match_any_active_record` retains its id-only result for compatibility.
`match_any_active_record_with_identity` returns the selected `Record`, including
its direct signature-covered metadata. Direct callers of
`match_tdx_machine_identity` must perform those registry authentication and
measurement steps first; that matcher does not authenticate them itself.

### Built-in Intel DCAP path: what is and is not checked

`tdx_dcap::verify_tdx_quote` does the cryptography with the `dcap-qvl` crate
(see Provenance) and adds its own acceptance rules. `intel_pcs` fetches
collateral. Checked, each one a FAIL when it does not hold:

* The trust anchor is the Intel SGX Root CA compiled into the verifier, and its
  SHA-256 is compared with a constant on every call. A root inside collateral or
  inside the quote is never an anchor.
* The PCK chain is the one in the quote, built to that root. Collateral that
  brings its own PCK chain is refused.
* The Intel root CRL and the PCK CRL: signature, validity window, and no
  revoked certificate on any path (PCK chain, TCB signing chain).
* The QE report signature by the PCK key, the QE report's hash binding of the
  attestation key, and the quote signature by the attestation key over the
  header and the TD report.
* TCB info and QE identity: signature, issuer chain, `issueDate`/`nextUpdate`
  against the verification time (`--now-iso`, default the system clock), the QE
  report against the QE identity, the TDX module's signer and SEAM attributes
  against the TCB info, and the TCB level for the PCK certificate's FMSPC and
  the quote's TEE TCB SVN.
* TCB status: `UpToDate` only, unless more are named. `Revoked` never.
* TD attributes: DEBUG set fails (our check, before anything else). `dcap-qvl`
  also refuses a TD with a profiling bit, a reserved bit, `MIGRATABLE` or
  `SERVTD_EXT` set, or with `SEPT_VE_DISABLE` clear.
* The PCK issuer is Intel's Platform CA or Processor CA, and the PIID is the
  16 bytes of the PCK extension. A Platform CA certificate must have one; a
  Processor CA certificate has none.
* Evidence binding: `report_data[..32]` is the SHA-256 of
  `report_data_statement`, `report_data[32..]` is the nonce, the statement's
  `purpose` is `kubetee.attestation.v1` and its `nonce` is the same nonce, the
  statement's `keyset_digest` is the digest of the relayed keyset, the digests
  in the event log replay to the quote's RTMR0-3, and every relayed register
  and the `digest` member equal the quote's.
* Quote format: version 4, ECDSA P-256, TEE type TDX, a TD 1.0 report, PCK
  chain in the quote (certification data type 5). Anything else fails.

Not checked, or checked less than you might assume:

* **Bytes after the signature data.** Attestation agents return the quote in a
  larger zero-filled buffer (the captured quotes carry 307 such bytes). Those
  bytes are not signed. The verifier requires them to be zero and accepts any
  number of them, so two byte strings with different SHA-256 digests can be the
  same quote. The collateral digest is over the bytes as presented.
* **Advisories.** The Intel advisory IDs of the matched TCB level are printed
  (`advisories=`), not gated. Gate on the TCB status.
* **`XFAM`, `MRSEAM` and the TD attribute bits not named above** are not
  compared with a policy of ours. The TDX module is judged through Intel's TCB
  info (module signer, SEAM attributes, TCB status).
* **No minimum TCB evaluation number.** `dcap-qvl` is called with its own
  policy turned off (`claims_only`), and this verifier does not set a floor on
  `tcbEvaluationDataNumber`. Any TCB info and QE identity that Intel signed
  and that are inside their validity window (about 30 days) are accepted,
  whichever evaluation they belong to. With a file, or a network position
  between you and Intel, someone can therefore choose the older of two
  still-valid Intel evaluations. The TCB status reported is the status under
  the evaluation that was presented.
* **Two TCB evaluations (2026-12-08).** Intel serves two TCB evaluations for
  this platform family (FMSPC `00a06d080000`): the default `update=standard`
  is evaluation 20, `update=early` is evaluation 22. The verifier fetches the
  default. On 2026-12-17 the default was still evaluation 20, and it rated the
  backend `UpToDate` (the `verify-backend` run above). Evaluation 22 rates the
  captured machines `OutOfDate`. By default the verifier accepts `UpToDate`
  only, so a quote that Intel rates `OutOfDate` fails with
  `TCB status OutOfDate is not accepted`. A caller who accepts that risk
  knowingly can pass `--tdx-accept-tcb-status OutOfDate`.
* **PCE ID.** The `pceId` of the TCB info is not compared with the PCE ID of
  the PCK certificate. Intel's own verification library compares them.
* **TCB signing certificate.** The certificate that signed the TCB info and QE
  identity is accepted because it chains to the pinned root and is not
  revoked. Its subject name (`Intel SGX TCB Signing`) is not checked.
* **Event log payloads.** Only the digests in the event log are replayed. An
  event's payload is not hashed against its digest, and the verifier reads no
  payload. Replay stops at the log's terminator record (register
  `0xFFFFFFFF`, or register 0 with type 0) and ignores bytes after it. A
  shortened or padded log passes only if its digests still replay to the
  signed RTMRs. `PASS tdx-evidence-binding` therefore says nothing about what
  the measured events were.
* **PCK extension flags** (dynamic platform, cached keys, SMT enabled) are not
  compared with a policy.
* **Which collateral to fetch** is read from the quote's PCK certificate before
  anything is verified. This only selects public Intel documents; the quote and
  the documents are then both verified. A wrong selection fails, it does not
  pass.
* **Freshness of a collateral file.** A file is accepted while Intel's validity
  window holds (about 30 days). A revocation Intel publishes inside that window
  is not seen offline. Fetch from Intel PCS when that matters.
* **Intel PCS transport.** TLS 1.3 minimum, HTTPS only, no redirects, at most
  1 MiB per response, the operating system's trust store, no certificate pin.
  `HTTPS_PROXY` and `ALL_PROXY` are honoured, as for AMD KDS; unset them to
  connect directly. The documents are verified against the Intel SGX Root CA
  whatever the transport returned.
* **The relayed-node form of `verify`.** The gateway returns backend evidence
  with each request, in the `X-KubeTEE-Backend-Evidence` header; its
  `/v1/attestation` envelope relays no backend node. `verify`'s handling of an
  envelope with a node at `evidence.tdx` or `evidence.backend` is therefore
  tested only on backend captures placed there with `--tdx-nonce`, never
  against a live envelope, and in that form the registry match reads the
  node's JSON registers (compared with the quote only when collateral is
  present), as does the InitData check. `verify-backend` is the path tested
  against the live gateway.
* **End-to-end verdicts.** `verify-backend` has an end-to-end
  `VERDICT PASS backend-evidence` test on a live capture with the published
  registry, whose record pins no machine; the identity PASS is tested with
  registries signed in the test by a throwaway key. `verify` has no
  end-to-end `VERDICT PASS` test with a TDX node: the SNP gateway fixture the
  TDX captures are placed in has a known `FAIL request-binding`, so those
  tests read the TDX lines of a run whose verdict is FAIL.
* **GPU evidence** (`gpu`) is not verified. `verify-backend` reports it in one
  `UNVERIFIED gpu-evidence` line (`UNPROVEN gpu-evidence` when the block is
  absent) and always lists it as not proven; `verify` does not read it.
* **The InitData content.** `verify` checks that the served document hashes to
  `HOST_DATA` of the report, and `verify-backend` at most that a presented one
  hashes to `MRCONFIGID` of the quote; neither evaluates its settings.
* **Quote version 5, TD 1.5 reports, and quotes without an embedded PCK chain**
  are refused, not verified. There is no test vector for them.
* **TCB statuses other than `UpToDate`** and **Processor CA** platforms have no
  real test vector: both captured machines are `UpToDate` Platform CA
  platforms, on 2026-12-08 and on 2026-12-17. The `verify-backend` verdict
  wording for a platform that passes on an accepted weaker status is tested
  on the function that builds the line, not on a quote.
* The PIID says which platform signed the quote. It does not say who operates
  that platform; that is what `machine_custody` records, as a claim.

## Provenance

This crate is `sev = "=9.0.0"` with `default-features = false,
features = ["snp", "crypto_nossl"]` — pure-Rust, no OpenSSL. The upstream tag
`v9.0.0` (2026-12-07) points to the source commit below. The source↔publish
binding is content + checksum, reproducible by anyone:

* **Source commit:** `feaf142ec916c23e7658f088802921177ee290f9`
  ("Bump SEV to version 9.0.0", `virtee/sev` `main`).
* **crates.io `9.0.0` tarball sha256:**
  `4d16d4e670d6cc97c9c5c3a7c7c33595a0dd1f1ef4a5b7bd71f04244d4f2a8fb`.

Verify it yourself:

```bash
curl -sS https://raw.githubusercontent.com/virtee/sev/feaf142/Cargo.toml | grep '^version'
curl -sSL https://crates.io/api/v1/crates/sev/9.0.0/download | sha256sum
# cargo stamps the source commit into the package; want sha1 == feaf142…:
curl -sSL https://crates.io/api/v1/crates/sev/9.0.0/download | tar xzO \
  sev-9.0.0/.cargo_vcs_info.json
```

**Audit record (2026-11-26).** Verified the crates.io artifact binds to the
public commit and is clean:

* `sev-9.0.0.crate` sha256 == the `Cargo.lock` checksum above.
* `diff -r sev-9.0.0/src <feaf142>/src` → **byte-identical** (the
  security-bearing code); `Cargo.toml.orig` identical to the tree's `Cargo.toml`.
* `.cargo_vcs_info.json` → `"sha1": "feaf142…"`, `dirty` absent (packaged from
  the committed tree, not a modified one).
* **Crate owners:** `tylerfanelli`, `larrydewey` (AMD/virtee maintainers) +
  `github:virtee:owners`. **Published 9.0.0** on 2026-11-13 by
  `DGonzalezVillal` — the author of commit `feaf142` itself.
* **`v.8.0.0` → `9.0.0` code audit:** the only changed `src/` files are
  `firmware/**` + `lib.rs` (Venice/V6 extended-TCB parsing + CPUID
  model-range fix). `src/certs/**` (where ECDSA P-384 + ARK→ASK→VCEK chain
  verification live) is **unchanged**. Malicious-pattern scan of the whole
  delta (`unsafe`, `transmute`, `from_raw`, `Command`/`exec`, `asm!`,
  `TcpStream`/`connect`/`socket`, `include_bytes!`, `set_var`, `/etc/`,
  `passwd`) → **0 hits**. The only network call (AMD KDS `cek/id` fetch in
  `util/cached_chain.rs`, reqwest) is `sev`-optional and **compiled out of
  this crate** — `sev` pulls zero network deps here (verified in `Cargo.lock`).

Dependency policy: `Cargo.lock` is committed and CI builds with `--locked`, so
every build uses the exact versions in it. `sev`, `dcap-qvl` and the
dev-dependencies are also pinned exactly in `Cargo.toml`. When we touch a
dependency, we take its newest stable release.

### `dcap-qvl` (Intel TDX quote verification)

`dcap-qvl = "=0.7.1"` with `default-features = false, features = ["std",
"rustcrypto", "default-x509"]`: pure Rust, no `ring`, no OpenSSL, none of the
crate's HTTP clients and none of its default collateral servers. This verifier
writes its own Intel PCS client (`src/intel_pcs.rs`) and passes its own copy of
the Intel SGX Root CA.

Why this crate and not our own code: quote verification is a chain of
signature and hash checks plus Intel's TCB matching rules, where a home-made
version is more likely to be wrong than a maintained one. This crate is pure
Rust, had its latest release on 2026-11-03, and lets the caller pass the root
certificate and the collateral. Alternatives looked at on 2026-12-08:
`intel-tee-quote-verification-rs` binds to Intel's C library (not pure Rust,
needs the system QVL), `dcap-rs` has had no release since 2024, `tdx-quote`
parses but does not verify collateral.

* **Source:** `Phala-Network/dcap-qvl`, tag `v0.7.1`, commit
  `05c200b752ecb824b73e5b1ae63cc047f1702ab2` (2026-11-03).
* **crates.io `0.7.1` tarball sha256:**
  `c5f6e38c49510fd608390d02882bb1872d309c31325a120de1eed6c7160ba7e2`. Its
  `.cargo_vcs_info.json` names the commit above.
* **It pins `dcap-qvl-webpki = "=0.103.15"`** (crates.io `0.103.15+dcap.1`,
  sha256 `0e8f2341b6a0f80654c55d0753d420aa306c97b5234c3a47f7e4ccfb6a695b2e`,
  source `kvinwang/dcap-qvl-webpki`), a fork of `rustls-webpki` that does the
  X.509 path building and CRL checks.
* **Intel SGX Root CA:** `src/intel_sgx_root_ca.der`, sha256
  `44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3`, from
  `https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer`.

```bash
curl -sSL https://crates.io/api/v1/crates/dcap-qvl/0.7.1/download | sha256sum
curl -sSL https://crates.io/api/v1/crates/dcap-qvl/0.7.1/download | tar xzO \
  dcap-qvl-0.7.1/.cargo_vcs_info.json
sha256sum src/intel_sgx_root_ca.der
```

Not done: a line-by-line audit of `dcap-qvl` or `dcap-qvl-webpki`, and a diff
of the crates.io tarball against the tagged tree. The tests in
`tests/tdx_dcap_captures.rs` show that each tampered input fails for its own
reason through this crate.

## Test vectors

`tests/` freezes the live-gateway capture (a real SNP report + its VCEK from
AMD KDS) plus corrupted variants (tampered nonce, tampered keyset, tampered
registers) proving each check **fails closed**. `cargo test` runs them
offline against frozen fixtures — no network needed at test time.

`tests/fixtures/tdx/` holds three real TDX backend captures from two machines,
the Intel collateral fetched for them, and genuine Intel documents that belong
to something else (another FMSPC, SGX instead of TDX, the Processor CA's CRL,
documents issued after the verification time); `SOURCES.md` there records every
source and checksum. `tests/tdx_dcap_captures.rs`, `tests/tdx_dcap_verdict.rs`
and `tests/cli_tdx_identity.rs` verify them and show that a flipped quote byte,
a wrong nonce, altered InitData, an altered event log, a PCK chain spliced in
from the other machine, tampered TCB info, QE identity, CRLs and root, a DEBUG
attribute and a missing keyset each fail for their own reason.

`tests/fixtures/backend_evidence/` holds two `X-KubeTEE-Backend-Evidence`
header values as `llm.kubetee.ai` served them on 2026-12-17 (two requests to
one guest), the Intel collateral fetched for them and the registry published
then (revision 7); `SOURCES.md` there records sources and checksums.
`tests/backend_evidence.rs` and `tests/cli_backend_evidence.rs` verify them
end to end against the built-in signing key and show that a wrong nonce, an
edited statement, the quote of the other request, registers that match no
record (the registry published on 2026-12-08), a flipped quote byte, missing
collateral, an unsigned or edited registry, an unlisted or revoked PIID,
InitData that does not hash to `MRCONFIGID`, and JSON registers of a listed
machine added to another machine's evidence each fail for their own reason.

`tests/fixtures/evidence_headers/` holds response headers in both forms, written
by the gateway's own code from two captures that are already in this repository;
`SOURCES.md` there names them. `tests/evidence_headers.rs` checks that both forms
give the same report, certificates and verdict, and that a cut, repeated,
left-over or mixed header, another nonce, a changed report or certificate and
another TLS leaf are refused.

`tests/fixtures/amd/` holds AMD's Milan, Genoa and Turin CRLs and ASVKs from
KDS and the Trustee project's VLEK-signed sample report, with their sources
and sha256 in `tests/fixtures/amd/SOURCES.md`. `tests/amd_revocation.rs`,
`tests/vlek.rs` and `tests/cli_amd_revocation.rs` cover every reject path the
real vectors can reach; `src/revocation.rs` unit-tests the two a validly
signed AMD CRL cannot carry (no `nextUpdate`, a critical extension) over the
real Genoa CRL with one decoded field changed. No AMD-signed certificate with
a revoked serial is available, so the revoked-intermediate path is tested
with AMD's real Genoa entry (`0x020001`) at the CRL lookup, and the chain
wiring with the current serials.

## Related

* `kubetee-subnet/docs/CLIENT-FACING-ATTESTATION.md` — the client-facing
  contract this verifier implements.
* `kubetee-subnet/docs/ATTESTATION-SPEC-v2.md` — the binding spec. The
  gateway serves `kubetee.attestation.v2` (check 3); the `sha256(statement) ‖
  32 zeros` form of `kubetee.attestation.v1` is retired and this verifier
  refuses it.
* `gm-miner/attestd/src/kubetee_verify` — the deployed gm-miner verifier.

## Licence

Copyright (c) 2026 KubeTEE AI LTD. This repository is source-available under the [PolyForm Shield License 1.0.0](LICENSE) from 2026-12-19: any purpose is permitted except providing a product that competes with it, as the licence defines. Versions published before 2026-12-19 remain under Apache-2.0. It is not an open-source licence. The KubeTEE name and logo are not licensed.
