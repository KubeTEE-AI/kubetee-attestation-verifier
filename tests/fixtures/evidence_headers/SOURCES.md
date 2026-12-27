# Header evidence test vectors: sources and checksums

No new evidence is in this directory. Each file is a header text, as `curl -D`
writes it, made from a capture this repository already publishes. The gateway's
own code wrote the header names and values (`_attestation_headers` in
`kubetee_attestation.py`, then `shorten` in `kubetee_evidence_format.py`, both in
`tools/kubetee-litellm-overlay/` of `KubeTEE-AI/litellm`), so the reader here is
tested against what the gateway sends and not against a second description of it.

| File | Made from | sha256 of the file |
|---|---|---|
| `gateway_v11.default.headers.txt` | `../live_evidence_v11.json`, no format asked | `e94784f709999f7fb879b8af223b721747894112c43e917bf8ce46fe1e8fb00e` |
| `gateway_v11.compact.headers.txt` | `../live_evidence_v11.json`, `X-KubeTEE-Evidence-Format: compact` | `42cf742c7e1f248d4ccc2e454a67e39e2f9d471024b388442027658ca102cbf7` |
| `kimi_20261217T104414Z.compact.headers.txt` | `../backend_evidence/kimi_20261217T104414Z.header.txt`, `X-KubeTEE-Evidence-Format: compact` | `e2ce77a5be5fdc1c603bad4a464822e4ec3edffdbbb9fc96f8c4629c8c943692` |

The status line and `content-type` are added so that the files look like an
answer. The gateway capture predates the keyset-bound context, so its request
binding fails by design (see `tests/live_v11.rs`).
