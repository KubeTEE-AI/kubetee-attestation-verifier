# TDX test vectors: sources and checksums

Everything here is real: three evidence envelopes served by two TDX GPU
backends on 2026-12-08, and the Intel collateral fetched for them a few minutes
later. Nothing is synthetic and nothing is re-signed. The tests that use these
files never touch the network.

The captures were taken for the registry v4 work in `KubeTEE-AI/kubetee-website`
pull request 42 (head commit `662abfb`, directory `captures/registry-v4/`). The
two machines are called **machine A** and **machine B** here.

## Evidence envelopes

Each file is the backend's `kubetee.tdx-evidence/1` envelope, byte for byte as
captured. The nonce is the caller's, sent with the request; the envelope does
not carry it, so the tests pass it in.

| File | sha256 | Machine | Caller nonce | SHA-256 of the raw quote | PIID (PCK extension) |
|---|---|---|---|---|---|
| `kimi_20261208T170016Z.envelope.json` | `3e4d0d37e4de14481bcb583d5b3d2567577df9cd3359c7a3d662eecc396fa39b` | A | `f9ea823d68c56acc7c0e6eff44e920c86ce44bd7ad701a560d61fb3c5980cb94` | `1440468eabb1359a2aa00af0d8a695843676deecec626cacad00a1b1a4caa5a0` | `a41586c446ffbdf5b41e1b8781292405` |
| `kimi_20261208T170649Z.envelope.json` | `94a41db7dd21bcfb124b7145f1a07f74ce08d996ea4d437d8a66555df85ab443` | A | `a535d92a69f8daf89d20b52319705d568f86429b86d730bdb50b36228043f1d2` | the envelope's `digest` member | `a41586c446ffbdf5b41e1b8781292405` |
| `mimo_20261208T170855Z.envelope.json` | `a784ff1f2e4137afbebaf716097f73e4f1f0d50bfde6032feb4fee52bf460c35` | B | `3d768357f7ae7cda6d94aadad62f41d793d82f333b18c3f9f4cfcdd649b47370` | the envelope's `digest` member | `c726a6afbdb596aa189a1bad948b2d33` |

The two machine A captures are two requests to the same guest, 6.5 minutes
apart: the second is the "fresh quote from a listed machine" case.

`initdata.toml` (sha256
`40ebe4e7e4facedd0e9fe834347aa320ad03586826391fd9e28e1fc8a8afcc50`) is the
InitData document whose SHA-384 the three quotes carry in `MRCONFIGID`. It is
evidence: one changed byte changes the digest, so its comments are kept as the
guests were launched with them, including a line that names two machines of a
cluster that no longer exists.

## Intel collateral

`intel_collateral_20261208.json` (sha256
`f2d3222cb138db3a2a40553b56efc9998ad160dccb321fce27035382bf198073`) is built by
`make_collateral.py` from the raw Intel responses cached with the captures. The
script copies bytes; `tcb_info` and `qe_identity` are the exact byte ranges
Intel signed.

| Member | Source URL | Fetched (UTC) | sha256 of the response body |
|---|---|---|---|
| `root_ca_crl` | `https://certificates.trustedservices.intel.com/IntelSGXRootCA.der` | 2026-12-08T17:15:27Z | `c114be5d5ca7aab2d37817eca55aa8a2353853809904ff3695b31c26bcb7465b` |
| `pck_crl`, `pck_crl_issuer_chain` | `https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der` | 2026-12-08T17:15:28Z | `b06cf39bf996c932dd842e2f975b6ed71bc2c57cdcd0bcfec5191d7e3ec5daa5` |
| `tcb_info`, `tcb_info_signature`, `tcb_info_issuer_chain` | `https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00a06d080000` | 2026-12-08T17:15:29Z | `e4003696707a406d95648f814fd6ed4bff73df7f86fbfd62b472b018ce501355` |
| `qe_identity`, `qe_identity_signature`, `qe_identity_issuer_chain` | `https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity` | 2026-12-08T17:15:28Z | `3e960de6327d4b0820b67fd6cbdfa393bb2eeb6ffd2e54e539fcaacc60c58c52` |

The TCB info and QE identity both carry
`nextUpdate` 2027-01-07, so the tests pin the verification time to
`2026-12-08T17:30:00Z`. Both machines have FMSPC `00a06d080000` and a Platform
CA PCK certificate, so one collateral file serves all three quotes.

## Genuine Intel documents that belong to something else

`intel_foreign_20261208.json` (sha256
`ff36353040efc57dcca4934be07ca3167b6bf46b3d0b70213bba1519f2571883`, fetched
2026-12-08T19:08:29-32Z; written by `fetch_foreign.py`, which records
each URL, fetch time and response sha256 inside the file) holds validly signed
Intel documents for the negative tests. Nothing in it is edited.

| Entry | What it is | Why it must be refused |
|---|---|---|
| `tdx_tcb_info_other_fmspc` | TDX TCB info for FMSPC `90c06f000000` | another platform family |
| `sgx_tcb_info_same_fmspc` | SGX TCB info for FMSPC `00a06d080000` | SGX, not TDX |
| `sgx_qe_identity` | the SGX QE identity | not the TD QE identity |
| `pck_crl_processor_ca` | the Processor CA's PCK CRL | the captured PCK certificates come from the Platform CA |
| `td_qe_identity_later` | the TD QE identity issued 2026-12-08T18:29:04Z | not yet valid at 17:30:00Z; accepted at 19:30:00Z |
| `pck_crl_platform_ca_later` | the Platform CA PCK CRL with thisUpdate 18:26:35Z | not yet valid at 17:30:00Z; accepted at 19:30:00Z |

The trust anchor is not in this directory: `src/intel_sgx_root_ca.der`
(sha256 `44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3`),
from
`https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer`.

## Registry

`registry_v3.json` (sha256
`74cc3066ebfe0dab31368dcc69b825e81994fbee42355c5ad3585d8244b19055`) is the
registry published at
`https://kubetee.ai/.well-known/tee-measurements-registry.json` on 2026-12-08,
revision 3. It verifies under the key built into the verifier. Its records
carry no `machine_identity`.

The v4 registry of website pull request 42 is signed with a throwaway test key
and is not copied here. The tests that need an identity-bearing record build
one from `registry_v3.json`'s matching record and sign it with a key generated
in the test.

## What these vectors do not cover

- Both machines report TCB status `UpToDate`. There is no real quote with
  `OutOfDate`, `SWHardeningNeeded` or another status; the status gate is tested
  with a policy that does not accept `UpToDate`, and the status parser alone.
- Both PCK certificates come from the Platform CA. There is no real Processor
  CA quote (no PIID).
- All three quotes are version 4 with a TD 1.0 report. There is no version 5
  quote.
- The envelopes are backend envelopes. No capture of a gateway envelope that
  relays one of them is included.
