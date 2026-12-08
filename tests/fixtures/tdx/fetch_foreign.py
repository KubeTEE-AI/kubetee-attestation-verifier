#!/usr/bin/env python3
"""Fetch genuine Intel PCS documents that belong to something other than the
captured quotes, for negative tests. Usage: fetch_foreign.py <out.json>"""
import datetime, hashlib, json, sys, urllib.parse, urllib.request

PCS = "https://api.trustedservices.intel.com"

def get(url, chain_headers=()):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "collateral-fetch"}), timeout=30) as r:
        body = r.read()
        chain = next((urllib.parse.unquote(r.headers[h]) for h in chain_headers if r.headers.get(h)), None)
    meta = {"url": url, "fetched_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": hashlib.sha256(body).hexdigest()}
    return body, chain, meta

def signed(raw, member):
    text = raw.decode()
    start = text.index(f'"{member}":') + len(member) + 3
    end = text.rindex(',"signature":')
    return text[start:end], json.loads(text)["signature"]

def document(url, member, headers):
    raw, chain, meta = get(url, headers)
    body, signature = signed(raw, member)
    return {"source": meta, "document": body, "signature": signature, "issuer_chain": chain}

def main():
    out = {}
    out["tdx_tcb_info_other_fmspc"] = document(f"{PCS}/tdx/certification/v4/tcb?fmspc=90c06f000000", "tcbInfo", ("tcb-info-issuer-chain",))
    out["sgx_tcb_info_same_fmspc"] = document(f"{PCS}/sgx/certification/v4/tcb?fmspc=00a06d080000", "tcbInfo", ("tcb-info-issuer-chain", "sgx-tcb-info-issuer-chain"))
    out["sgx_qe_identity"] = document(f"{PCS}/sgx/certification/v4/qe/identity", "enclaveIdentity", ("sgx-enclave-identity-issuer-chain",))
    raw, chain, meta = get(f"{PCS}/sgx/certification/v4/pckcrl?ca=processor&encoding=der", ("sgx-pck-crl-issuer-chain",))
    out["pck_crl_processor_ca"] = {"source": meta, "crl": raw.hex(), "issuer_chain": chain}
    # Genuine documents for the captured platform, issued after the test's
    # verification time: "not yet valid" vectors.
    out["td_qe_identity_later"] = document(f"{PCS}/tdx/certification/v4/qe/identity", "enclaveIdentity", ("sgx-enclave-identity-issuer-chain",))
    raw, chain, meta = get(f"{PCS}/sgx/certification/v4/pckcrl?ca=platform&encoding=der", ("sgx-pck-crl-issuer-chain",))
    out["pck_crl_platform_ca_later"] = {"source": meta, "crl": raw.hex(), "issuer_chain": chain}
    json.dump(out, open(sys.argv[1], "w"), indent=1)
    for name, entry in out.items():
        print(name, entry["source"])

main()
