# AMD test vectors: sources and checksums

Every file here is public AMD or open-source evidence, used unmodified. No key
material: these are certificates, CRLs and a signed report.

## AMD KDS (fetched 2026-12-08, TLS 1.2, `kdsintf.amd.com`)

| File | Source | sha256 |
|---|---|---|
| `crl_milan.der` | `https://kdsintf.amd.com/vcek/v1/Milan/crl` (byte-identical to `/vlek/v1/Milan/crl`) | `ed25d4bf564f383b5d26475f59bf4f111d419b3f03cf19c16598146426ba6584` |
| `crl_genoa.der` | `https://kdsintf.amd.com/vcek/v1/Genoa/crl` (byte-identical to `/vlek/v1/Genoa/crl`) | `a7177c27d88c5288dbfe5a81951e4a3b6210fa8b8c4d1ea1cf49c11884623022` |
| `crl_turin.der` | `https://kdsintf.amd.com/vcek/v1/Turin/crl` (byte-identical to `/vlek/v1/Turin/crl`) | `736c359524bab68e257380ff2174f1aa7792aadb561b5959eafbcce9d86356d5` |
| `asvk_milan.pem` | first certificate of `https://kdsintf.amd.com/vlek/v1/Milan/cert_chain` | `6c0c38ecb76c9f2b2d054f7d806fd5ccfec970599149ce0ed37b1f77fa409ab7` |
| `asvk_genoa.pem` | first certificate of `https://kdsintf.amd.com/vlek/v1/Genoa/cert_chain` | `9aca5d858c6a4e310e8f91251c6dcdad848e596684b73559ff2fb84cdcc18f1d` |
| `asvk_turin.pem` | first certificate of `https://kdsintf.amd.com/vlek/v1/Turin/cert_chain` | `e743d7ea6e61cc38c4fb9cdcdcbb6d93fc8675d0b5f9dece46a9634d9739c519` |

What they contain (`openssl crl -inform DER -text`):

* Each CRL is v2, issued and signed by `CN=ARK-{product}` with RSASSA-PSS
  (SHA-384, MGF1-SHA-384, salt 48); thisUpdate 2026-11-24, nextUpdate
  2027-01-09T01:00:00Z; CRL Number Milan 14, Genoa 13, Turin 10.
* Milan and Turin list no revoked certificate. Genoa lists one: serial
  `0x020001`, revoked 2022-10-31T17:00:00Z, the Genoa ASK replaced by the
  current `0x020002` (issued 2022-10-31T13:33:48Z).
* The second certificate of each KDS `cert_chain` (the ARK) is byte-identical
  to the built-in ARK in `sev` 9.0.0 (`src/certs/snp/builtin/{milan,genoa,turin}/ark.pem`).
* The ASVKs: `CN=SEV-VLEK-Milan` serial `0x010101`, `CN=SEV-VLEK-Genoa`
  serial `0x020101`, `CN=SEV-VLEK-Turin` serial `0x030101`, each issued by its
  product's ARK. (AMD 58369 rev 0.10 Table 7 gives the CN as `SEV-VLEK`; the
  served certificates carry the product suffix, and the verifier follows the
  served certificates.)

The frozen CRLs go stale at 2027-01-09T01:00:00Z, so every test that uses
them passes a fixed verification time before that.

## Confidential Containers Trustee (Apache-2.0)

`https://github.com/confidential-containers/trustee`, commit
`564a3ba51eaedd4734e88e1883a905dd780ee45b` (2026-11-13), directory
`deps/verifier/test_data/snp/`. Same bytes on `main` on 2026-12-08.

| File | Upstream file | git blob | sha256 |
|---|---|---|---|
| `vlek_report_milan.bin` | `test-vlek-report.bin` | `af31e3e6b31329cf4ae41688c574a01c8e1d9aa8` | `decdab949afc590668e45869b20f23e4afc7ac03c61201ab20208c6668a58a2d` |
| `vlek_milan.der` | `test-vlek.der` | `2774721b824711b4ed94a29d5a28033392cb8e99` | `296a7c99053efe4b1e480bb76d421fd24633d245f3e34708399a18a7713b7a7c` |

* The report: 1184-byte `ATTESTATION_REPORT` version 3, `KEY_INFO` 0x4
  (`SIGNING_KEY` 1 = VLEK), VMPL 1, CPUID family 19h model 01h (Milan),
  `CHIP_ID` masked to zero, `reported_tcb` bl 4 / tee 0 / snp 24 / ucode 217.
* The VLEK: `CN=SEV-VLEK`, serial 0, issued by `CN=SEV-VLEK-Milan`, valid
  2024-12-10T22:14:21Z to 2025-12-10T22:14:21Z (one year, where AMD 58369
  Table 8 says seven), `structVersion` 0, `productName` `Milan`,
  `csp_id` `CN=cc-us-east-2.amazonaws.com`, no `hwID`. It verifies under the
  KDS Milan ASVK above, which equals Trustee's own `milan_ask_ark_asvk.pem` copy.

This is sample evidence from a cloud provider's VLEK, not KubeTEE hardware:
KubeTEE's own SNP hosts sign with the VCEK, so VLEK is tested against sample
evidence only and has not been exercised against live KubeTEE hardware.
