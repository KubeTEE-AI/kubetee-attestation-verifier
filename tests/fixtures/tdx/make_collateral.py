#!/usr/bin/env python3
"""Build the offline Intel collateral file from a cache of raw Intel PCS responses.

Input: a directory of `<name>.bin` (response body) + `<name>.json`
(`{"url", "fetched_at", "headers", "sha256"}`) pairs, as written by
kubetee-website `captures/registry-v4/tools/verify_tdx_capture.py`.
Output: the JSON this verifier reads with `--tdx-collateral` (the field layout
of dcap-qvl's `QuoteCollateralV3`; binary members are lowercase hex).

Nothing is re-signed or edited: `tcb_info` and `qe_identity` are the exact
byte ranges Intel signed, and the signatures are Intel's.

Usage: make_collateral.py <cache-dir> <out.json>
"""
import hashlib
import json
import sys
import urllib.parse
from pathlib import Path


def entry(cache: Path, url_part: str):
    for meta_path in sorted(cache.glob("*.json")):
        meta = json.loads(meta_path.read_text())
        if url_part in meta["url"]:
            body = meta_path.with_suffix(".bin").read_bytes()
            assert hashlib.sha256(body).hexdigest() == meta["sha256"], meta["url"]
            return body, meta
    raise SystemExit(f"no cached response for {url_part}")


def signed(raw: bytes, member: str):
    text = raw.decode()
    start = text.index(f'"{member}":') + len(member) + 3
    end = text.rindex(',"signature":')
    return text[start:end], json.loads(text)["signature"]


def chain(meta: dict, *names: str) -> str:
    for name in names:
        if name in meta["headers"]:
            return urllib.parse.unquote(meta["headers"][name])
    raise SystemExit(f"no issuer chain header among {names}")


def main() -> None:
    cache, out = Path(sys.argv[1]), Path(sys.argv[2])
    root_crl, _ = entry(cache, "IntelSGXRootCA.der")
    pck_crl, pck_crl_meta = entry(cache, "/sgx/certification/v4/pckcrl")
    tcb_raw, tcb_meta = entry(cache, "/tdx/certification/v4/tcb")
    qe_raw, qe_meta = entry(cache, "/tdx/certification/v4/qe/identity")
    tcb_info, tcb_sig = signed(tcb_raw, "tcbInfo")
    qe_identity, qe_sig = signed(qe_raw, "enclaveIdentity")
    out.write_text(json.dumps({
        "pck_crl_issuer_chain": chain(pck_crl_meta, "sgx-pck-crl-issuer-chain"),
        "root_ca_crl": root_crl.hex(),
        "pck_crl": pck_crl.hex(),
        "tcb_info_issuer_chain": chain(tcb_meta, "tcb-info-issuer-chain", "sgx-tcb-info-issuer-chain"),
        "tcb_info": tcb_info,
        "tcb_info_signature": tcb_sig,
        "qe_identity_issuer_chain": chain(qe_meta, "sgx-enclave-identity-issuer-chain", "tcb-info-issuer-chain"),
        "qe_identity": qe_identity,
        "qe_identity_signature": qe_sig,
    }, indent=1) + "\n")


if __name__ == "__main__":
    main()
