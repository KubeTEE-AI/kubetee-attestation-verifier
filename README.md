# kubetee-attestation-verifier

Independent, **fail-closed** AMD SEV-SNP verifier for the KubeTEE TEE
attestation envelope (`kubetee.attestation.v2`). A third party — Chutes, SayGM,
gm-miner, an auditor — can run this to confirm a KubeTEE gateway's TEE evidence
**without trusting any KubeTEE-owned endpoint**.

## What it proves

| # | Check | Evidence it reads | Trust root |
|---|-------|-------------------|-----------|
| 1 | **AMD chain** ARK→ASK→VCEK | `cert_chain` (or AMD KDS) | AMD root key (built into `sev`) |
| 2 | **Report signature** | SNP report ECDSA P-384/SHA-384 over `to_bytes()[..0x2a0]` | the VCEK from (1) |
| 3 | **Request binding** | `report_data == SHA-384(tag ‖ framed(pkix,nonce,context)) ‖ 16 zeros` | the caller's nonce + served keyset digest |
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
  --registry registry.json \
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

TDX backend evidence REQUIRES `--registry registry.json`. Its signed active
checks match the relayed registers and validate every active record's required
PIID identity/custody. On a pure SNP gateway envelope (no TDX relay) the TDX
check is skipped; the signed SNP reference identity check applies instead.

Diagnostics — see the KDS query + the 672-byte signed body:

```bash
kubetee-attestation-verifier inspect evidence.json
```

## Machine identity (AMD `CHIP_ID`) pinning

A supplied SNP reference (`tee-measurements.json`) MUST carry signed,
versioned machine identity and custody in full production verification:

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
  `active[]` must be nonempty; every active/revoked entry and revocation field
  is validated, and revocation wins.
* Missing identity or custody, Optional policy, malformed metadata and an
  active-list mismatch all FAIL. The identity decision runs only after AMD
  report verification and Ed25519 reference-signature verification. The former
  `PASS snp-machine-identity UNPINNED legacy reference` behavior is disabled;
  there is no flag that re-enables it.
* The CLI verifies the signature against `DEFAULT_SIGNING_KEY_B64URL` when
  `--signing-key` is omitted. `--no-reference-signature` remains only a
  diagnostic for independent hardware findings: a present identity expectation
  is unauthenticated, an identity-less reference fails its mandatory identity
  check, and neither case can produce a production PASS. The two flags still
  conflict (exit code `2`). Omitting the reference altogether makes no
  machine-identity claim and does not manufacture one from unsigned fields.

## Machine identity (Intel TDX PIID) pinning

Every current active TDX registry record MUST carry `machine_identity` and
`machine_custody` as direct record fields (not under `attestation`):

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

The PIID is Intel's raw 16-byte `platform_instance` value from the SGX
extensions (OID `1.2.840.113741.1.13.1`), encoded as exactly 32 lowercase hex
characters without GUID reformatting.

* Production requires `policy: "required"`, a nonempty active PIID list and
  `capture.pck_ca: "platform-ca"`. Optional is only a negative test class.
  Processor CA no-PIID collateral is diagnostic, not a waiver: `Unavailable`
  reaching `verify()` is a FAIL. The old TDX UNPINNED outcome is likewise a
  FAIL, never an identity-neutral success.
* **Producer capture metadata is not current collateral.** The signed capture's
  `quote_sha256` and `verifier` describe the verified quote and Intel path the
  operator used to discover the stable PIID. Their signed presence, format and
  provenance are checked, but neither must equal this connection's collateral:
  fresh caller nonces change quote bytes/hash, and a different Intel service may
  perform current verification. Capture PCK CA and current PCK CA must match.
* `VerifiedTdxCollateral::from_verified_intel_pck` is the typed boundary for an
  **already-successful current Intel verification result**. Its current
  `quote_sha256` MUST equal `SHA256(exact presented raw quote bytes)`: the
  verifier base64-decodes only `evidence.quote`, recomputes SHA-256 and compares
  that exact digest. Parsed claims cannot replace raw bytes. A different raw
  quote, wrong current CA, wrong/nonallowlisted/revoked PIID or missing verified
  collateral rejects. The stable PIID, not the historical capture-quote hash,
  links fresh quotes to the signed instance.
* `verify()` requires a signed registry whenever TDX backend evidence exists,
  verifies anti-rollback history plus Ed25519 signature, then validates EVERY
  current active record's complete identity/custody metadata before measurement
  selection—not merely the selected match. A malformed or legacy active sibling
  therefore cannot hide behind a valid matching record. Retired/revoked/
  deprecated audit records may omit identity and are never selected.
* `match_any_active_record` returns only the selected id;
  `match_any_active_record_with_identity` returns its signature-covered record.
  Direct low-level callers must authenticate history/signature before identity
  matching. The CLI supplies no Intel collateral, so TDX full verification fails
  closed rather than fabricating a current PCK result.

Status — this repository change updates the reference-verifier production
contract and synthetic conformance tests only. It adds no live PCK integration,
publication, deployment, service restart or live pin read-back; vendor machine
custody remains a TCB caveat.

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
* `kubetee-subnet/docs/ATTESTATION-SPEC-v2.md` — the `kubetee.attestation.v2`
  binding spec (`report_data = SHA-384(tag ‖ framed(pkix,nonce,context)) ‖ 16 zeros`).
* `gm-miner/attestd/src/kubetee_verify` — the deployed gm-miner verifier.
