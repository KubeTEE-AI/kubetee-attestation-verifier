# kubetee-attestation-verifier

Independent, **fail-closed** AMD SEV-SNP verifier for the KubeTEE TEE
attestation envelope (`kubetee.attestation.v1`). A third party — Chutes, SayGM,
gm-miner, an auditor — can run this to confirm a KubeTEE gateway's TEE evidence
**without trusting any KubeTEE-owned endpoint**.

## What it proves

| # | Check | Evidence it reads | Trust root |
|---|-------|-------------------|-----------|
| 1 | **AMD chain** ARK→ASK→VCEK | `cert_chain` (or AMD KDS); the VCEK's TCB extensions (`blSPL`, `teeSPL`, `snpSPL`, `ucodeSPL`, and `fmcSPL` when present) must equal the report's `reported_tcb` and its `hwID` the report's `chip_id` | AMD root key (built into `sev`) |
| 2 | **Report signature** | SNP report ECDSA P-384/SHA-384 over `to_bytes()[..0x2a0]` | the VCEK from (1) |
| 3 | **Request binding** | `report_data == sha256(jcs(statement)) ‖ 32 zeros` | the envelope's nonce (the caller compares it with its own, see Usage) + served keyset digest |
| 4 | **Reference measurement** | `measurement` / `host_data` equal exactly one signed `release_measurements` entry of `tee-measurements.json` (SNP; `report_version` too) or registers match ANY active record in `tee-measurements-registry.json` (TDX) | the signed `.well-known` docs (Ed25519) |
| 5 | **Key possession** | TLS leaf SPKI SHA-256 == `spki_sha256` in the quote-bound keyset, and a `key_possession` ECDSA P-256 signature over the quote-bound `report_data` by the per-boot key the v2 statement commits | the hardware quote |
| 6 | **Machine identity (CHIP_ID)** | SNP report `chip_id` matches an `active` entry in the signed `attestation.machine_identity` allowlist (`kubetee.snp-instance-identities/1`) | the signed `.well-known` docs (Ed25519) |
| 8 | **Guest policy** | the report's `policy` equals the signed `snp.policy.guest_policy`, whose descriptive fields must agree with its bits; the debug (bit 19) and migration-agent (bit 18) bits must be clear even without a reference | the signed `.well-known` docs (Ed25519) + the AMD report signature |
| 9 | **VMPL** | the report's `vmpl` is 0 and equals the signed `snp.vmpl` | the signed `.well-known` docs (Ed25519) + the AMD report signature |
| 10 | **TCB minimum** | each SPL of each AMD-signed TCB version in the report (`reported_tcb`, `committed_tcb`, `launch_tcb`, `current_tcb`) is at least the signed `snp.tcb` minimum, component by component (a report carrying an `fmc` SPL in any of them fails closed: the reference format has no `fmc` minimum) | the signed `.well-known` docs (Ed25519) + the VCEK binding in (1) |
| 11 | **Reference anti-rollback** | the signed reference's `schema` is `kubetee.tee-measurements/2`, `status` is `active`, `not_before` is not after the verification time, and `version` is at least `--min-reference-version` | the signed `.well-known` docs (Ed25519) |
| 12 | **Registry signature + anti-rollback** | every supplied registry revision verifies under the pinned key, on the SNP path too, before its chain and `--min-revision` floor are reported as verified | the signed `.well-known` docs (Ed25519) |
| 13 | **TDX quote (Intel DCAP)** | the relayed backend's raw `quote`, with Intel collateral (`--tdx-collateral` or Intel PCS): PCK chain, both CRLs, QE report and attestation-key binding, quote signature, TCB info and QE identity signatures and validity, TCB status, TD attributes (DEBUG fails) | the Intel SGX Root CA built into the verifier (sha256 `44a0196b…74d3`) |
| 14 | **TDX evidence binding** | the quote's `report_data` is `sha256(statement) ‖ nonce`, the statement commits the keyset digest, the event log replays to RTMR0-3, and the relayed register and digest fields equal the quote's | the quote from (13) |
| 15 | **Machine identity (TDX PIID)** | the PIID in the PCK certificate of the quote from (13) matches an `active`, unrevoked entry of the selected registry record's `machine_identity` | the signed registry (Ed25519) + the quote from (13) |
| 7 | **TLS key custody** | the TLS leaf's SPKI is the quote-bound per-boot key itself, so the serving key was generated in the guest and no KBS-released copy exists | the hardware quote |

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
#    is the chain of trust. No AMD KDS needed (gateway 1.110.2-kubetee.6+).
kubetee-attestation-verifier verify \
  --evidence evidence.json --kds=false \
  --reference reference.json \
  --signing-key "$(jq -r '.public_key.x' signing_key.json)" \
  --tls-leaf tls_leaf.der \
  --tls-domain llm.kubetee.ai
```

`--kds=false` verifies **self-contained**: the chain + report signature come
from the evidence's own `cert_chain` (which the gateway `1.110.2-kubetee.6`
delivers as `[VCEK, ASK, ARK]`). This is the offline / air-gapped path and the
one a third party should prefer — it trusts only AMD's root of trust (built
into `sev`) and the evidence bytes.

Exit code `0` = all checks PASS; `1` = at least one FAIL (each line prefixed
`PASS ` / `FAIL ` / `SKIP `); `2` = usage / IO error.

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

`--registry registry.json` matches a **relayed TDX backend**'s registers
(`evidence.tdx`) against `tee-measurements-registry.json`. On a pure SNP
gateway envelope (no TDX relay) that check is **skipped** — the SNP
`reference-measurement` check is the applicable one there.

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
* `--tdx-collateral` always runs checks 13 and 14, with or without an identity
  record.
* `--tdx-nonce HEX` names the nonce the backend quote was minted for, when it
  is not the envelope's own `nonce`. The default is the envelope's nonce, so a
  quote copied from another request fails check 14.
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

Not checked: VCEK revocation (AMD's CRL), VLEK-signed reports, the guest's
`family_id`/`image_id`/`guest_svn`, `platform_info` (SMT, TSME and the other
platform flags), and any TCB component the reference does not publish a
minimum for.

Diagnostics — see the KDS query + the 672-byte signed body:

```bash
kubetee-attestation-verifier inspect evidence.json
```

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

Status for TDX PIID: the verifier checks a relayed TDX quote against Intel
collateral and matches its PIID (see the next section). The published registry
(revision 3) carries no TDX `machine_identity` yet, so today every TDX record
reports `UNPINNED`. Vendor machine custody remains a TCB caveat.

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
* TD attributes: DEBUG set fails.
* The PCK issuer is Intel's Platform CA or Processor CA, and the PIID is the
  16 bytes of the PCK extension. A Platform CA certificate must have one; a
  Processor CA certificate has none.
* Evidence binding: `report_data[..32]` is the SHA-256 of
  `report_data_statement`, `report_data[32..]` is the nonce, the statement's
  `keyset_digest` is the digest of the relayed keyset, the event log replays to
  the quote's RTMR0-3, and every relayed register and the `digest` member
  equal the quote's.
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
* **TD attributes other than DEBUG**, `XFAM` and `MRSEAM` are not compared
  with a policy of ours. The TDX module is judged through Intel's TCB info
  (module signer, SEAM attributes, TCB status).
* **PCK extension flags** (dynamic platform, cached keys, SMT enabled) are not
  compared with a policy.
* **Which collateral to fetch** is read from the quote's PCK certificate before
  anything is verified. This only selects public Intel documents; the quote and
  the documents are then both verified. A wrong selection fails, it does not
  pass.
* **Freshness of a collateral file.** A file is accepted while Intel's validity
  window holds (about 30 days). A revocation Intel publishes inside that window
  is not seen offline. Fetch from Intel PCS when that matters.
* **Intel PCS transport.** TLS 1.3 minimum, HTTPS only, no redirects, the
  operating system's trust store; no certificate pin. The documents are verified against the Intel SGX Root CA
  whatever the transport returned.
* **The nonce of a relayed quote.** By default it must be the envelope's
  `nonce`. No gateway envelope that relays a backend quote was available when
  this was written, so the default is untested against a live relay; the test
  vectors are backend envelopes placed at `evidence.tdx` with `--tdx-nonce`.
* **GPU evidence** in the backend envelope (`gpu`) is not verified.
* **Quote version 5, TD 1.5 reports, and quotes without an embedded PCK chain**
  are refused, not verified. There is no test vector for them.
* **TCB statuses other than `UpToDate`** and **Processor CA** platforms have no
  real test vector: both captured machines are `UpToDate` Platform CA
  platforms.
* The PIID says which platform signed the quote. It does not say who operates
  that platform; that is what `machine_custody` records, as a claim.

## Provenance

This crate is `sev = "=9.0.0"` with `default-features = false,
features = ["snp", "crypto_nossl"]` — pure-Rust, no OpenSSL. The
`virtee/sev` `9.0.0` release has no git tag yet (the repo's release list
still shows `v.8.0.0`), so the source↔publish binding is content + checksum,
reproducible by anyone:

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
* The missing git tag is tracked upstream as
  [virtee/sev#423](https://github.com/virtee/sev/issues/423).

Dependency policy: `use-latest-library-versions.mdc` — every dep is pinned
exactly to the latest stable upstream release, re-checked on every manifest
touch.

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

`tests/fixtures/tdx/` holds three real TDX backend captures from two machines
and the Intel collateral fetched for them; `SOURCES.md` there records every
source and checksum. `tests/tdx_dcap_captures.rs`, `tests/tdx_dcap_verdict.rs`
and `tests/cli_tdx_identity.rs` verify them and show that a flipped quote byte,
a wrong nonce, altered InitData, an altered event log, a PCK chain spliced in
from the other machine, tampered TCB info, QE identity, CRLs and root, a DEBUG
attribute and a missing keyset each fail for their own reason.

## Related

* `kubetee-subnet/docs/CLIENT-FACING-ATTESTATION.md` — the client-facing
  contract this verifier implements.
* `kubetee-subnet/docs/ATTESTATION-SPEC-v2.md` — the `kubetee.attestation.v1`
  binding spec (report_data = `sha256(jcs(statement)) ‖ 32 zeros`).
* `gm-miner/attestd/src/kubetee_verify` — the deployed gm-miner verifier.
