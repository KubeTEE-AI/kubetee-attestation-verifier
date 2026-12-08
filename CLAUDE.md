# CLAUDE.md: kubetee-attestation-verifier

Guidance for Claude Code in this repository. Public. The KubeTEE root workspace (`pamanseau/kubetee-ai`, submodule `kubetee-attestation-verifier/`) has the platform-wide rules, including `.claude/rules/attestation.md`; this file covers what is specific here.

## What this is

An independent, **fail-closed** Rust verifier for the KubeTEE TEE attestation envelope. A third party (Chutes, SayGM, gm-miner, an auditor) runs it to check a KubeTEE gateway's evidence without trusting any KubeTEE-owned endpoint. `README.md`, "What it proves", lists the checks and their trust roots.

- `src/`: the library and the CLI (`main.rs`); `snp.rs` (report, AMD chain), `kds.rs` (optional AMD KDS fetch), `registry.rs` (signed `.well-known` references, anti-rollback), `binding.rs`, `envelope.rs`, `ear.rs`, `tdx_identity.rs`; `src/bin/snp-report-bytes.rs` is a diagnostic.
- `kubetee-ea/`: workspace member, RFC 9261 exported authenticators.
- `tests/`: offline suites over frozen live captures and corrupted variants. No network at test time.
- Downstream: the `kubetee-attestation-verification` skill in `KubeTEE-AI/kubetee-skills` builds this repo **at a pinned commit**. A change here reaches clients only when that pin moves.

## Build and test

Stable Rust (`rust-version = 1.88.0`, edition 2024). CI (`.github/workflows/ci.yml`) runs exactly:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

`Cargo.lock` is gitignored, so `--locked` fails on a fresh clone; consumers (the skill) ship their own lock. Pure-Rust crypto (`sev` with `crypto_nossl`): no OpenSSL, builds on macOS ARM.

## Hard rules

- **Fail closed.** A mismatch, a malformed field or an absent expected value is a FAIL, never a pass or a warning. SKIP is only for a check whose input is optional and absent (for example `trustee-ear` with no EAR), and it says so. Every new check gets a negative test that goes red without the fix.
- **AMD is SEV-SNP only.** Never accept legacy SEV or SEV-ES evidence, and never reuse Intel DCAP report-data rules for SNP. Do not claim VLEK support until it is implemented and tested.
- An HTTP 200, a dependency declaration or an unsigned summary is not verification. Report signature, nonce binding, TLS key possession and the measured policy are checked together.
- **Trust roots stay pinned.** The built-in reference signing key (`DEFAULT_SIGNING_KEY_B64URL`) and the AMD roots in `sev` change only in a reviewed PR that says why. No default-allow, no fallback to an unsigned reference.
- **Fixtures carry no secrets.** Frozen captures are public evidence. Keys made for tests are throwaway and marked as such; never commit a real private key, token or admin credential.
- Security-bearing dependencies (crypto, parsing, attestation): pin exactly, record the upstream commit and the artifact checksum (see `README.md`, "Provenance", for `sev`). When you touch a dependency, take the newest stable release.
- Keep the README's check table and flag descriptions in step with the code in the same PR.

## Workflow

Work in a worktree `~/VisualStudioCode/kubetee/worktrees/kubetee-attestation-verifier_<topic>` on a named branch and open a PR against `main`. Several lanes are often open at once; keep each PR to one lane. Workers do not merge; the orchestrator session does (root `.claude/rules/orchestration.md`). Commits: `<type>(<scope>): <description>`.

## Pointers

- `README.md`: checks, usage (capture the TLS leaf on the same connection as the evidence), SNP release membership, CHIP_ID and TDX PIID pinning, provenance, test vectors.
- Root workspace `docs/claude/COCO-TRUSTEE.md`: what the Trustee appraisal does and does not prove.
- Root workspace `docs/plans/INDEX.md`: the attestation lane and its open PRs.
