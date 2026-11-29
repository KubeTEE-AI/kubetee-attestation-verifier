# kubetee-attestation-verifier

Independent, **fail-closed** AMD SEV-SNP verifier for the KubeTEE TEE
attestation envelope (`kubetee.attestation.v1`). A third party — Chutes, SayGM,
gm-miner, an auditor — can run this to confirm a KubeTEE gateway's TEE evidence
**without trusting any KubeTEE-owned endpoint**.

## What it proves

| # | Check | Evidence it reads | Trust root |
|---|-------|-------------------|-----------|
| 1 | **AMD chain** ARK→ASK→VCEK | `cert_chain` (or AMD KDS) | AMD root key (built into `sev`) |
| 2 | **Report signature** | SNP report ECDSA P-384/SHA-384 over `to_bytes()[..0x2a0]` | the VCEK from (1) |
| 3 | **Request binding** | `report_data == sha256(jcs(statement)) ‖ 32 zeros` | the caller's nonce + served keyset digest |
| 4 | **Reference measurement** | `measurement` / `host_data` / `report_version` match `tee-measurements.json` (SNP) or registers match ANY active record in `tee-measurements-registry.json` (TDX) | the signed `.well-known` docs (Ed25519) |
| 5 | **TLS key possession** | TLS leaf SPKI SHA-256 == `spki_sha256` in the quote-bound keyset + a signature over the nonce | the TEE-attested keyset |
| 6 | **Machine identity (CHIP_ID)** | SNP report `chip_id` matches an `active` entry in the signed `attestation.machine_identity` allowlist (`kubetee.snp-instance-identities/1`) | the signed `.well-known` docs (Ed25519) |

Every check **fails closed**: a mismatch, a malformed field, or an absent
expected value is a FAIL, never a pass.

## Build

```bash
cargo build --release
```

Pure-Rust crypto (`crypto_nossl`) — **no OpenSSL**, so it builds on macOS-ARM
(this is what the SayGM / Chutes verifiers require).

## Usage

```bash
# 1. Fetch evidence with a caller nonce (64 hex chars):
NONCE=$(python3 -c 'import secrets;print(secrets.token_hex(32))')
curl -sS "https://llm.kubetee.ai/v1/attestation?nonce=$NONCE" > evidence.json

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
openssl s_client -connect llm.kubetee.ai:443 -servername llm.kubetee.ai \
  </dev/null 2>/dev/null | openssl x509 -outform DER > tls_leaf.der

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

Diagnostics — see the KDS query + the 672-byte signed body:

```bash
kubetee-attestation-verifier inspect evidence.json
```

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

Status — **not production-live**: this is a local, tested implementation with
test-only fixtures and keys. There is **no signed `CHIP_ID` publication,
deployment, or live pin read-back** yet, and vendor machine custody remains a
TCB caveat. TDX PIID is deliberately **not** implemented (blocked on verified
PCK collateral and an absent-identity policy).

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

## Test vectors

`tests/` freezes the live-gateway capture (a real SNP report + its VCEK from
AMD KDS) plus corrupted variants (tampered nonce, tampered keyset, tampered
registers) proving each check **fails closed**. `cargo test` runs them
offline against frozen fixtures — no network needed at test time.

## Related

* `kubetee-subnet/docs/CLIENT-FACING-ATTESTATION.md` — the client-facing
  contract this verifier implements.
* `kubetee-subnet/docs/ATTESTATION-SPEC-v1.md` — the `kubetee.attestation.v1`
  binding spec (report_data = `sha256(jcs(statement)) ‖ 32 zeros`).
* `gm-miner/attestd/src/kubetee_verify` — the deployed gm-miner verifier.
