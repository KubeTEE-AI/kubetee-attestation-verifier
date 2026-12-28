# CLAUDE.md: kubetee-attestation-verifier

Guidance for Claude Code (and any contributor) in this public repository.

## What this is

An independent, **fail-closed** Rust verifier for KubeTEE TEE attestation. A third party (Chutes, SayGM, gm-miner, an auditor) runs it to check a KubeTEE gateway's evidence (`verify`, or `verify-headers` for the evidence in the headers of an answer) and the evidence of the backend that served a request (`verify-backend`) without trusting any KubeTEE-owned endpoint. `README.md`, "What it proves", lists the checks and their trust roots.

- `src/`: the library and the CLI (`main.rs`); `snp.rs` (report, AMD chain, VCEK/VLEK), `revocation.rs` (AMD product CRL), `kds.rs` (AMD KDS fetch; TLS 1.2 allowed for `kdsintf.amd.com` only), `registry.rs` (signed `.well-known` references, anti-rollback), `binding.rs`, `envelope.rs`, `ear.rs`, `tdx_identity.rs`, `tdx_dcap.rs` (Intel DCAP quote verification through `dcap-qvl`, evidence binding), `backend_evidence.rs` (the `X-KubeTEE-Backend-Evidence` header: `verify-backend`), `evidence_headers.rs` (response headers in both evidence forms, joined parts: `verify-headers`), `intel_pcs.rs` (Intel PCS collateral fetch, TLS 1.3 minimum); `kds.rs` and `intel_pcs.rs` are the only network clients; `src/bin/snp-report-bytes.rs` is a diagnostic.
- `kubetee-ea/`: workspace member, RFC 9261 exported authenticators.
- `tests/`: offline suites over frozen live captures and corrupted variants. No network at test time: CLI tests pass `--amd-crl` and a fixed `--now-iso` (the frozen CRLs go stale on 2027-01-09). Vector sources: `tests/fixtures/amd/SOURCES.md`, `tests/fixtures/backend_evidence/SOURCES.md`, `tests/fixtures/evidence_headers/SOURCES.md`.
- Downstream: the `kubetee-attestation-verification` skill in `KubeTEE-AI/kubetee-skills` builds this repo **at a pinned commit**. A change here reaches clients only when that pin moves.

## Build and test

Stable Rust (`rust-version = 1.88.0`, edition 2024). CI (`.github/workflows/ci.yml`) runs these three on every push and pull request:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Build the binary with `cargo build --release` (not a CI step).

`Cargo.lock` is committed and CI builds with `--locked`. A dependency change is a change to `Cargo.toml` and `Cargo.lock` in the same commit (`cargo update -p <crate>`); dev-dependencies are pinned exactly. Pure-Rust crypto (`sev` with `crypto_nossl`): no OpenSSL, builds on macOS ARM.

## Hard rules

- **Fail closed.** A mismatch, a malformed field or an absent expected value is a FAIL, never a pass or a warning. SKIP is only for a check whose input is optional and absent (for example `trustee-ear` with no EAR, or with an EAR that `verify` got no policy for), and it says so. An EAR with a policy is never skipped. A check that cannot run on the evidence as served gets its own named line (`UNPINNED`, `UNPROVEN`, `UNVERIFIED`) with the reason, and the verdict line of `verify-backend` repeats it; it is never printed as a PASS, and such a run exits `3`, never `0`. Data the quote does not cover (the `gpu` block) proves nothing by being absent either: dropping it must not improve the verdict. Every new check gets a negative test that goes red without the fix.
- **AMD is SEV-SNP only.** Never accept legacy SEV or SEV-ES evidence, and never reuse Intel DCAP report-data rules for SNP. VLEK is opt-in (`--accept-signing-key`, default VCEK only) and tested against sample evidence only; never claim it was exercised on live KubeTEE hardware until it has been. The AMD CRL check has no skip: a CRL that cannot be obtained is a FAIL.
- An HTTP 200, a dependency declaration or an unsigned summary is not verification. Report signature, nonce binding, TLS key possession and the measured policy are checked together.
- **Trust roots stay pinned.** The built-in reference signing key (`DEFAULT_SIGNING_KEY_B64URL`) and the AMD roots in `sev` change only in a reviewed PR that says why. No default-allow, no fallback to an unsigned reference.
- **Fixtures carry no secrets.** Frozen captures are public evidence. Keys made for tests are throwaway and marked as such; never commit a real private key, token or admin credential.
- Security-bearing dependencies (crypto, parsing, attestation): pin exactly, record the upstream commit and the artifact checksum (see `README.md`, "Provenance", for `sev`). When you touch a dependency, take the newest stable release.
- Keep the README's check table and flag descriptions in step with the code in the same PR.

## Contributing

Open a pull request against `main` from a named branch, one topic per pull request, with the tests that cover it. Commit messages: `<type>(<scope>): <description>`.

## Pointers

- `README.md`: checks, usage (capture the TLS leaf on the same connection as the evidence), backend evidence (`verify-backend`), SNP release membership, CHIP_ID and TDX PIID pinning, provenance, test vectors.
- `.github/workflows/ci.yml`: the CI gate.
