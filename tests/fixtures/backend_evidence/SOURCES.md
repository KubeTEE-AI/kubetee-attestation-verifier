# Backend evidence test vectors: sources and checksums

Everything here is real and public: two `X-KubeTEE-Backend-Evidence` header
values returned by `llm.kubetee.ai` on 2026-12-17, the Intel collateral fetched
for them a few minutes later, and the registry published at that time. Nothing
is synthetic and nothing is re-signed. The tests that use these files never
touch the network.

## Header values

Each file is the value of the `X-KubeTEE-Backend-Evidence` response header,
byte for byte as served (base64url of a `kubetee.tdx-evidence/1` JSON object),
followed by one newline. Each came back on an ordinary
`POST /v1/chat/completions` that carried a fresh `X-KubeTEE-Nonce`. The nonce
is the caller's: the tests pass it in.

| File | sha256 of the file | Caller nonce | SHA-256 of the raw quote | Statement `issued_at` |
|---|---|---|---|---|
| `kimi_20261217T104414Z.header.txt` | `13a34484f4041187f8cc1d779ff79f309d8e2418061ca67816fdf8d8cdfc22ca` | `cd74fb40faba95e84caef4901d16450355947afed78a1131e3385b3bb4b9cf57` | `0e708ae3f25af3944390081763a75887151e11ac5eb8f1467ddee38e181bb358` | 2026-12-17T10:44:14Z |
| `kimi_20261217T104540Z.header.txt` | `687189087e7ba84f429ef1a2b52b1856209e7f43e7bb679e0420ff618464b19c` | `273b72165fc70ea15b942faf400b35466cea45742de5e4a2af1abc822c824997` | `02c3e78d7adc7f23c74b05266d43347e43b0bf9d85258ebb26d1c69df26627dc` | 2026-12-17T10:45:40Z |

Both are requests to the same guest, 86 seconds apart: one is "a quote for
another request" for the other. The PCK certificate of both quotes carries the
PIID `a41586c446ffbdf5b41e1b8781292405` (Platform CA, FMSPC `00a06d080000`),
the machine called A in `../tdx/SOURCES.md`.

What the objects hold: the raw quote (with its PCK certificate chain), the
event log, the statement the quote commits, the keyset (public keys and an
SPKI digest), a `gpu` summary and descriptive labels. No private key, token or
account data: the request's key and every other response header were left out.

The captures in `../tdx/` (2026-12-08) are the same kind of object, decoded.
The tests use them too, for a second machine and for the InitData document.

## Intel collateral

`intel_collateral_20261217.json` (sha256
`fabed3a056795296207d06ad0a5bd7e3b39304b312857d62d763e01a9ae43732`) was written
by `kubetee-attestation-verifier verify-backend --save-tdx-collateral` at
2026-12-17T10:50:05Z, from Intel PCS (`src/intel_pcs.rs` names the URLs). The
TCB info (issued 2026-12-17T09:56:20Z) and the QE identity (issued
2026-12-17T09:38:40Z) are the exact byte ranges Intel signed; both belong to
TCB evaluation 20 and carry `nextUpdate` 2027-01-16, so the tests pin the
verification time to `2026-12-17T11:00:00Z`. Under this collateral both quotes
have TCB status `UpToDate`.

## Registry

`registry_v7.json` (sha256
`34298ffa3f83c62ad724559f1b5a5dbd69f444e73e4bec82b3dba69d66591e79`) is the
registry served at
`https://kubetee.ai/.well-known/tee-measurements-registry.json` on 2026-12-17
(revision 7; `KubeTEE-AI/kubetee-website` commit `19aef5a`), with its
publisher's signature. Its active Kimi record matches both quotes and carries
no `machine_identity`.

`../tdx/registry_v3.json`, the revision published on 2026-12-08, has no active
record for these registers: it is the genuine "registers that match no record"
vector, and the one a `--min-revision 7` floor refuses.
