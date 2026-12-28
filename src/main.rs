use clap::{Parser, Subcommand};
use kubetee_attestation_verifier as kv;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "kubetee-attestation-verifier",
    about = "Independent, fail-closed verifier for KubeTEE TEE attestation: the gateway's AMD SEV-SNP envelope and a backend's Intel TDX evidence",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // CLI arg enum: the `Verify` command carries
// many optional path/flag args; boxing them adds indirection with no benefit
// (this enum is constructed once and never lives on a hot path). The size
// difference between `Verify` and the tiny `Inspect` variant is expected.
enum Cmd {
    /// Verify an evidence envelope file against AMD KDS + the .well-known references.
    Verify {
        /// Path to the evidence JSON (from `GET /v1/attestation?nonce=...`).
        #[arg(long)]
        evidence: PathBuf,
        /// The TLS leaf (DER or PEM) served on the connection. Omit to skip TLS-possession.
        /// When given, the connection's key must be the quote-bound per-boot
        /// key generated in the guest (TLS-key custody), unless
        /// --allow-kbs-tls-key is passed.
        #[arg(long)]
        tls_leaf: Option<PathBuf>,
        /// TLS domain for the SPKI-pin check (default llm.kubetee.ai).
        #[arg(long, default_value = "llm.kubetee.ai")]
        tls_domain: String,
        /// Fail unless the connection's TLS key is the quote-bound per-boot
        /// key generated in the guest, and also when no --tls-leaf is given.
        #[arg(long)]
        require_guest_tls_key: bool,
        /// Report TLS-key custody as UNPROVEN instead of failing when the
        /// connection's key is not the quote-bound per-boot key (a gateway
        /// that still serves a KBS-released key).
        #[arg(long, conflicts_with = "require_guest_tls_key")]
        allow_kbs_tls_key: bool,
        /// Path to the signed SNP reference (`tee-measurements.json`).
        #[arg(long)]
        reference: Option<PathBuf>,
        /// Path to the signed TDX registry (`tee-measurements-registry.json`).
        #[arg(long)]
        registry: Option<PathBuf>,
        /// Additional served registry revisions for anti-rollback history
        /// verification (repeatable). Together with `--registry` they form the
        /// chain-linked run; a chain-less registry is rejected.
        #[arg(long = "registry-revision")]
        registry_revision: Vec<PathBuf>,
        /// Monotonic floor: the highest `version` this verifier has ever
        /// accepted (persist it across checks). Rejects any served revision
        /// below it — closes the stale-pre-revocation-registry hole.
        #[arg(long)]
        min_revision: Option<u64>,
        /// Monotonic floor for the SNP reference: the highest
        /// `tee-measurements.json` `version` this verifier has ever accepted
        /// (persist it across checks). Rejects an older, validly signed
        /// reference served again. Needs the reference signature check.
        #[arg(long, requires = "reference")]
        min_reference_version: Option<u64>,
        /// Pinned measurements signing key (base64url, 32 bytes:
        /// `tee-measurements-signing-key-2026.json` `public_key.x`). Verifying
        /// the reference's Ed25519 signature against this pinned key is what
        /// makes the `attestation.machine_identity` block
        /// tamper-evident. Omitting the flag FAILS CLOSED: the reference
        /// signature is verified against the built-in pinned key
        /// (`registry::DEFAULT_SIGNING_KEY_B64URL`, the `public_key.x` of
        /// `tee-measurements-signing-key-2026.json`) — never skipped. Only the
        /// explicit `--no-reference-signature` opt-out runs unpinned (legacy
        /// debugging), and even there a reference carrying
        /// `attestation.machine_identity` / `attestation.machine_custody`
        /// still fails closed (unauthenticated identity expectation — never an
        /// identity PASS). Conflicts with `--no-reference-signature`.
        #[arg(long, conflicts_with = "no_reference_signature")]
        signing_key: Option<String>,
        /// Legacy debugging only: skip reference signature verification
        /// entirely (the unpinned mode). The default verifies the reference
        /// signature against the built-in pinned key, so this flag is the ONLY
        /// unpinned path; it cannot be combined with `--signing-key`. A
        /// reference carrying a machine-identity expectation still fails
        /// closed here (`snp-machine-identity: policy=required identity
        /// expectation is unauthenticated without a pinned signing key
        /// (fail-closed)`, or the `machine_custody` both-or-neither FAIL) —
        /// never an identity PASS from an unauthenticated reference.
        #[arg(long, conflicts_with = "signing_key")]
        no_reference_signature: bool,
        /// Local externally pinned Trustee Attestation Service JWKS JSON.
        /// Given together with --ear-issuer and --ear-profile: an EAR in the
        /// evidence must then satisfy all three. Without them an EAR is not
        /// checked and `trustee-ear` is a SKIP line.
        #[arg(long, requires_all = ["ear_issuer", "ear_profile"])]
        ear_jwks: Option<PathBuf>,
        /// Exact expected EAR issuer. Never inferred from the token.
        #[arg(long, requires_all = ["ear_jwks", "ear_profile"])]
        ear_issuer: Option<String>,
        /// Exact expected EAT profile. Never inferred from the token.
        #[arg(long, requires_all = ["ear_jwks", "ear_issuer"])]
        ear_profile: Option<String>,
        /// Deterministic RFC 3339 verification time. Defaults to wall-clock UTC.
        #[arg(long)]
        now_iso: Option<String>,
        /// Fetch ARK/ASK/VCEK from AMD KDS (default). `--kds=false` skips it and
        /// uses the envelope's own cert_chain (or --ark/--ask/--vcek). AMD KDS
        /// does not serve VLEK certificates to verifiers, so a VLEK-signed
        /// report always uses the envelope's chain (or --ark/--asvk/--vlek).
        /// This flag does not cover the CRL: see --amd-crl.
        #[arg(long, action = clap::ArgAction::Set, default_value_t = true, num_args = 0..=1, default_missing_value = "true")]
        kds: bool,
        /// Offline leaf PEM file: the VCEK, or the VLEK (alias --vlek). Skips KDS.
        #[arg(long, alias = "vlek")]
        vcek: Option<PathBuf>,
        #[arg(long)]
        ark: Option<PathBuf>,
        /// Offline intermediate PEM file: the ASK, or the ASVK (alias --asvk).
        #[arg(long, alias = "asvk")]
        ask: Option<PathBuf>,
        /// Intel collateral for the relayed TDX backend quote, as a JSON file
        /// (root CRL, PCK CRL, TCB info, QE identity, issuer chains). Skips
        /// the Intel PCS fetch. The file goes through the same checks as
        /// fetched collateral: every document must verify against the
        /// built-in Intel SGX Root CA and be inside its validity window.
        #[arg(long)]
        tdx_collateral: Option<PathBuf>,
        /// Fetch that collateral from Intel PCS (default) when the selected
        /// registry record carries `machine_identity` and no
        /// --tdx-collateral file is given. `--intel-pcs=false` makes no
        /// request; an identity-bearing record then fails closed.
        #[arg(long, action = clap::ArgAction::Set, default_value_t = true, num_args = 0..=1, default_missing_value = "true")]
        intel_pcs: bool,
        /// Write the collateral fetched from Intel PCS to this file, for a
        /// later offline run with --tdx-collateral.
        #[arg(long, conflicts_with = "tdx_collateral")]
        save_tdx_collateral: Option<PathBuf>,
        /// The nonce the TDX backend evidence was minted for (64 hex
        /// characters). Default: the envelope's own nonce. Needed only when
        /// the backend evidence was taken from another request.
        #[arg(long)]
        tdx_nonce: Option<String>,
        /// Also accept this Intel TCB status for the TDX platform
        /// (repeatable; e.g. SWHardeningNeeded, OutOfDate). Default: only
        /// UpToDate. Revoked is never accepted.
        #[arg(long = "tdx-accept-tcb-status")]
        tdx_accept_tcb_status: Vec<String>,
        /// AMD signing keys to accept (repeatable or comma-separated): vcek,
        /// vlek. Default: vcek only, so a VLEK-signed report FAILS unless
        /// you opt in with `--accept-signing-key vcek,vlek`.
        #[arg(long = "accept-signing-key", value_enum, value_delimiter = ',', default_values_t = [SigningKeyArg::Vcek])]
        accept_signing_key: Vec<SigningKeyArg>,
        /// AMD product CRL file (DER, or PEM `X509 CRL`) for offline use, as
        /// served at https://kdsintf.amd.com/{vcek,vlek}/v1/{product}/crl.
        /// Without it the CRL is fetched from AMD KDS; if that fails the
        /// `amd-revocation` check FAILS. It is never skipped.
        #[arg(long)]
        amd_crl: Option<PathBuf>,
    },
    /// Verify the TDX backend evidence a request returned in the
    /// `X-KubeTEE-Backend-Evidence` response header: the Intel DCAP quote
    /// checks, the binding to the nonce you sent, the signed registry match
    /// on the registers of the verified quote, and the machine identity.
    /// The verdict covers the backend evidence only; verify the gateway that
    /// relayed it with `verify`.
    ///
    /// Exit codes: 0 = every check passed and nothing was left open; 3 = no
    /// check failed, but the verdict line names what was not proven or which
    /// weaker Intel TCB status the caller accepted; 1 = a check failed; 2 =
    /// usage or input error.
    VerifyBackend {
        /// File holding the `X-KubeTEE-Backend-Evidence` header value
        /// (base64url JSON, as served). The decoded JSON object, the whole
        /// header line and the saved response headers (`curl -D FILE`) are
        /// accepted too; in the headers the value may come in parts.
        #[arg(long)]
        backend_evidence: PathBuf,
        /// The nonce you sent in `X-KubeTEE-Nonce` with that request (64 hex
        /// characters). Take it from your own request, not from the response.
        #[arg(long)]
        nonce: String,
        /// Path to the signed TDX registry (`tee-measurements-registry.json`).
        #[arg(long)]
        registry: PathBuf,
        /// Additional served registry revisions for anti-rollback history
        /// verification (repeatable), as for `verify`.
        #[arg(long = "registry-revision")]
        registry_revision: Vec<PathBuf>,
        /// Monotonic floor: the highest registry `version` this verifier has
        /// ever accepted (persist it across checks).
        #[arg(long)]
        min_revision: Option<u64>,
        /// Pinned measurements signing key (base64url, 32 bytes). Default:
        /// the built-in pinned key. This command has no unsigned mode.
        #[arg(long)]
        signing_key: Option<String>,
        /// Intel collateral for the quote, as a JSON file. Skips the Intel
        /// PCS fetch; the file goes through the same checks.
        #[arg(long)]
        tdx_collateral: Option<PathBuf>,
        /// Fetch the collateral from Intel PCS (default) when no
        /// --tdx-collateral file is given. `--intel-pcs=false` makes no
        /// request; without a file the quote check then FAILS. The quote is
        /// always verified: this command has no run without collateral.
        #[arg(long, action = clap::ArgAction::Set, default_value_t = true, num_args = 0..=1, default_missing_value = "true")]
        intel_pcs: bool,
        /// Write the collateral fetched from Intel PCS to this file, for a
        /// later offline run with --tdx-collateral.
        #[arg(long, conflicts_with = "tdx_collateral")]
        save_tdx_collateral: Option<PathBuf>,
        /// Also accept this Intel TCB status for the TDX platform
        /// (repeatable; e.g. SWHardeningNeeded, OutOfDate). Default: only
        /// UpToDate. Revoked is never accepted. The verdict line names the
        /// statuses accepted this way, and a platform that passes on one of
        /// them exits 3, not 0.
        #[arg(long = "tdx-accept-tcb-status")]
        tdx_accept_tcb_status: Vec<String>,
        /// Fail unless the matched registry record pins the machine (a
        /// `machine_identity` whose allowlist holds the quote's PIID).
        /// Without this flag a record that pins no machine is reported as
        /// UNPINNED: no check fails, the verdict lists "machine identity" as
        /// not proven and the exit code is 3.
        #[arg(long)]
        require_tdx_machine_identity: bool,
        /// Deterministic RFC 3339 verification time. Defaults to wall-clock UTC.
        #[arg(long)]
        now_iso: Option<String>,
    },
    /// Verify the gateway's own evidence as it came back in the headers of an
    /// answer to a request with `X-KubeTEE-Nonce`: in one
    /// `X-KubeTEE-Attestation-SNP` value (the default), or in the short values
    /// of `X-KubeTEE-Evidence-Format: compact`. Both get the same checks.
    ///
    /// The headers carry neither the keyset nor the deployment configuration,
    /// so the verdict names both as not proven; for a complete check of the
    /// gateway use `verify`. The exit codes are those of `verify-backend`.
    VerifyHeaders {
        /// File with the response headers, as `curl -D FILE` writes them.
        /// Text after the headers (`curl -i`) is refused.
        #[arg(long)]
        headers: PathBuf,
        /// The nonce you sent in `X-KubeTEE-Nonce` with that request (64 hex
        /// characters). Take it from your own request, not from the response.
        #[arg(long)]
        nonce: String,
        /// Path to the signed SNP reference (`tee-measurements.json`).
        #[arg(long)]
        reference: PathBuf,
        /// Monotonic floor: the highest reference `version` this verifier has
        /// ever accepted (persist it across checks).
        #[arg(long)]
        min_reference_version: Option<u64>,
        /// Pinned measurements signing key (base64url, 32 bytes). Default:
        /// the built-in pinned key. This command has no unsigned mode.
        #[arg(long)]
        signing_key: Option<String>,
        /// The TLS leaf (DER or PEM) of the connection the answer came over.
        /// Its key must be the per-boot key the report binds. Without it the
        /// verdict names "TLS key custody" as not proven.
        #[arg(long)]
        tls_leaf: Option<PathBuf>,
        /// AMD signing keys to accept, as for `verify`.
        #[arg(long = "accept-signing-key", value_enum, value_delimiter = ',', default_values_t = [SigningKeyArg::Vcek])]
        accept_signing_key: Vec<SigningKeyArg>,
        /// AMD product CRL file for offline use, as for `verify`.
        #[arg(long)]
        amd_crl: Option<PathBuf>,
        /// Deterministic RFC 3339 verification time. Defaults to wall-clock UTC.
        #[arg(long)]
        now_iso: Option<String>,
    },
    /// Print the report's KDS query + the 672-byte signed body (diagnostics).
    Inspect { evidence: PathBuf },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum SigningKeyArg {
    Vcek,
    Vlek,
}

impl std::fmt::Display for SigningKeyArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SigningKeyArg::Vcek => "vcek",
            SigningKeyArg::Vlek => "vlek",
        })
    }
}

fn read(path: &PathBuf) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read {}: {e}", path.display());
        std::process::exit(2);
    })
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Inspect { evidence } => {
            let env = parse_or_exit(&read(&evidence));
            let r = &env.snp;
            let product = kv::kds_product(r.cpuid_fam_id.unwrap_or(0), r.cpuid_mod_id.unwrap_or(0))
                .unwrap_or("UNKNOWN");
            println!("tee:                {}", env.tee);
            println!("runtime_class:      {}", env.runtime_class);
            println!("pod:                {}", env.pod);
            println!("report version:     {}", r.version);
            println!("vmpl:               {}", r.vmpl);
            println!("sig_algo:           {}", r.sig_algo);
            println!("policy:             0x{:08x}", r.policy);
            println!(
                "cpuid family/model: {} / {}",
                r.cpuid_fam_id.unwrap_or(0),
                r.cpuid_mod_id.unwrap_or(0)
            );
            println!("AMD KDS product:    {product}");
            match kv::report_signing_key(r) {
                Ok(key) => println!("signing key:        {key}"),
                Err(e) => println!("signing key:        <{e}>"),
            }
            println!("chip_id:            {}", hex::encode(r.chip_id));
            println!(
                "reported_tcb:       bl={} tee={} snp={} ucode={:?}",
                r.reported_tcb.bootloader.unwrap_or(0),
                r.reported_tcb.tee,
                r.reported_tcb.snp,
                r.reported_tcb.microcode
            );
            println!("measurement:        {}", hex::encode(r.measurement));
            println!("host_data:          {}", hex::encode(r.host_data));
            println!("report_data:        {}", hex::encode(r.report_data));
            println!("keyset_digest:      {}", env.bindings.keyset_digest);
            println!("statement:          {}", env.bindings.report_data_statement);
            match kv::snp::signed_body_hex(r) {
                Ok(body) => println!("signed body (672B): {body}"),
                Err(e) => println!("signed body:        <recompute failed: {e}>"),
            }
        }
        Cmd::Verify {
            evidence,
            tls_leaf,
            tls_domain,
            require_guest_tls_key,
            allow_kbs_tls_key,
            reference,
            registry,
            registry_revision,
            min_revision,
            min_reference_version,
            signing_key,
            no_reference_signature,
            ear_jwks,
            ear_issuer,
            ear_profile,
            now_iso,
            kds: use_kds,
            vcek,
            ark,
            ask,
            tdx_collateral,
            intel_pcs,
            save_tdx_collateral,
            tdx_nonce,
            tdx_accept_tcb_status,
            accept_signing_key,
            amd_crl,
        } => {
            let raw: serde_json::Value =
                serde_json::from_str(&read(&evidence)).unwrap_or_else(|e| {
                    eprintln!("cannot parse evidence: {e}");
                    std::process::exit(2);
                });
            let env = parse_or_exit(&raw.to_string());
            let accepted = accepted_signing_keys(&accept_signing_key);
            let report_key = kv::report_signing_key(&env.snp).ok();

            // (1) Chain: explicit PEMs > AMD KDS > the envelope's own cert_chain
            // (self-contained, gateway 1.110.2-kubetee.6). An empty/partial
            // chain then fails closed inside `verify_snp_from_chain`.
            let kds_or_explicit: Option<(String, String, String)> = if let Some(vk) = vcek {
                let ark_p = ark.expect("--ark required with --vcek");
                let ask_p = ask.expect("--ask required with --vcek");
                Some((read(&ark_p), read(&ask_p), read(&vk)))
            } else if use_kds && report_key == Some(kv::AmdSigningKey::Vlek) {
                eprintln!(
                    "note: AMD KDS does not serve VLEK certificates to verifiers; using the envelope's own cert_chain"
                );
                None
            } else if use_kds {
                let product = kv::kds_product(
                    env.snp.cpuid_fam_id.unwrap_or(0),
                    env.snp.cpuid_mod_id.unwrap_or(0),
                );
                match product {
                    Ok(p) => {
                        match kv::kds::fetch_chain(p, &env.snp.chip_id, env.snp.reported_tcb) {
                            Ok(c) => Some((c.ark_pem, c.ask_pem, c.vcek_pem)),
                            Err(e) => {
                                eprintln!(
                                    "note: KDS fetch failed ({e}); using the envelope's own cert_chain"
                                );
                                None
                            }
                        }
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            let (ark_pem, ask_pem, vcek_pem) = match &kds_or_explicit {
                Some((a, s, v)) => (Some(a.as_str()), Some(s.as_str()), Some(v.as_str())),
                None => (None, None, None),
            };

            let reference_doc = reference
                .map(|p| read(&p))
                .and_then(|s| serde_json::from_str(&s).ok());
            let registry_doc = registry
                .map(|p| read(&p))
                .and_then(|s| serde_json::from_str(&s).ok());
            let revision_docs: Vec<serde_json::Value> = registry_revision
                .iter()
                .filter_map(|p| serde_json::from_str(&read(p)).ok())
                .collect();
            let hist: Vec<&serde_json::Value> =
                registry_doc.iter().chain(revision_docs.iter()).collect();
            let tls_leaf_der = tls_leaf.as_ref().map(read_leaf_or_exit);
            let ear_jwks_doc = ear_jwks.map(|path| {
                let text = read(&path);
                serde_json::from_str(&text).unwrap_or_else(|e| {
                    eprintln!("cannot parse EAR JWKS {}: {e}", path.display());
                    std::process::exit(2);
                })
            });
            let ear_policy = match (&ear_jwks_doc, ear_issuer.as_deref(), ear_profile.as_deref()) {
                (Some(jwks), Some(expected_issuer), Some(expected_profile)) => {
                    Some(kv::ear::EarVerificationPolicy {
                        jwks,
                        expected_issuer,
                        expected_profile,
                    })
                }
                (None, None, None) => None,
                _ => unreachable!("clap requires a complete EAR policy"),
            };

            // Intel collateral for a relayed TDX quote: a file, else Intel PCS
            // when the record the registry selects carries an identity. A
            // record without one needs no collateral and makes no request.
            let tdx_policy = tdx_quote_policy(&tdx_accept_tcb_status);
            let tdx_node = kv::tdx_evidence_node(&raw);
            let intel_collateral: Option<kv::tdx_dcap::IntelQuoteCollateral> = if let Some(path) =
                &tdx_collateral
            {
                Some(serde_json::from_str(&read(path)).unwrap_or_else(|e| {
                    eprintln!("cannot parse TDX collateral {}: {e}", path.display());
                    std::process::exit(2);
                }))
            } else if intel_pcs
                && tdx_identity_record_selected(
                    tdx_node.as_ref(),
                    registry_doc.as_ref(),
                    now_iso.as_deref(),
                )
            {
                let quote = tdx_node
                    .as_ref()
                    .ok_or_else(|| "no TDX relay".to_string())
                    .and_then(|node| kv::tdx_dcap::relayed_quote(node).map_err(|e| e.to_string()));
                match fetch_intel_collateral(quote, save_tdx_collateral.as_ref()) {
                    Ok(collateral) => Some(collateral),
                    Err(e) => {
                        eprintln!(
                            "note: Intel collateral fetch failed ({e}); the TDX machine identity cannot be verified"
                        );
                        None
                    }
                }
            } else {
                None
            };
            let tdx_dcap = intel_collateral
                .as_ref()
                .map(|collateral| kv::TdxDcapInput {
                    collateral,
                    policy: &tdx_policy,
                    nonce_hex: tdx_nonce.as_deref(),
                });

            // Fail closed: an omitted --signing-key verifies the reference
            // signature against the built-in pinned key — never skipped. Only
            // the explicit --no-reference-signature opt-out runs unpinned
            // (legacy debugging), and identity-carrying references still fail
            // closed there inside `kv::verify`.
            let signing_key_b64url = if no_reference_signature {
                None
            } else {
                Some(
                    signing_key
                        .as_deref()
                        .unwrap_or(kv::registry::DEFAULT_SIGNING_KEY_B64URL),
                )
            };

            // AMD revocation: an operator-supplied CRL file, else AMD KDS. A
            // CRL that cannot be obtained makes amd-revocation FAIL (never a
            // skip). The CRL is the product's, for the report's key type; the
            // verifier then requires its issuer to be the pinned ARK.
            let crl_bytes = amd_crl_bytes(amd_crl.as_ref(), &env.snp, accepted);
            let amd_crl_input = match &crl_bytes {
                Ok(der) => kv::AmdCrlInput::Der(der),
                Err(reason) => kv::AmdCrlInput::Unavailable(reason),
            };

            let input = kv::VerifyInput {
                ear_policy: ear_policy.as_ref(),
                raw: &raw,
                envelope: &env,
                ark_pem,
                ask_pem,
                vcek_pem,
                accepted_signing_keys: accepted,
                amd_crl: amd_crl_input,
                snp_reference: reference_doc.as_ref(),
                registry: registry_doc.as_ref(),
                tdx_collateral: None,
                tdx_dcap: tdx_dcap.as_ref(),
                registry_history: if hist.is_empty() {
                    None
                } else {
                    Some(hist.as_slice())
                },
                min_revision,
                min_reference_version,
                tls_leaf_der: tls_leaf_der.as_deref(),
                tls_domain: &tls_domain,
                require_guest_tls_key: require_guest_tls_key
                    || (tls_leaf.is_some() && !allow_kbs_tls_key),
                signing_key_b64url,
                now_iso: now_iso.as_deref(),
            };
            let verdict = kv::verify(&input);
            println!("{}", verdict.report());
            std::process::exit(if verdict.pass { 0 } else { 1 });
        }
        Cmd::VerifyHeaders {
            headers,
            nonce,
            reference,
            min_reference_version,
            signing_key,
            tls_leaf,
            accept_signing_key,
            amd_crl,
            now_iso,
        } => {
            let evidence = kv::read_gateway_evidence(&read(&headers)).unwrap_or_else(|e| {
                eprintln!("{}: {e}", headers.display());
                std::process::exit(2);
            });
            let reference_doc: serde_json::Value = serde_json::from_str(&read(&reference))
                .unwrap_or_else(|e| {
                    eprintln!("cannot parse reference {}: {e}", reference.display());
                    std::process::exit(2);
                });
            let leaf_der = tls_leaf.as_ref().map(read_leaf_or_exit);
            let accepted = accepted_signing_keys(&accept_signing_key);
            let crl_bytes = amd_crl_bytes(amd_crl.as_ref(), &evidence.snp, accepted);
            let verdict = kv::verify_gateway_evidence(&kv::GatewayEvidenceInput {
                evidence: &evidence,
                nonce_hex: &nonce,
                accepted_signing_keys: accepted,
                amd_crl: match &crl_bytes {
                    Ok(der) => kv::AmdCrlInput::Der(der),
                    Err(reason) => kv::AmdCrlInput::Unavailable(reason),
                },
                reference: &reference_doc,
                signing_key_b64url: signing_key
                    .as_deref()
                    .unwrap_or(kv::registry::DEFAULT_SIGNING_KEY_B64URL),
                min_reference_version,
                tls_leaf_der: leaf_der.as_deref(),
                now_iso: now_iso.as_deref(),
            });
            println!("{}", verdict.report());
            std::process::exit(verdict.exit_code());
        }
        Cmd::VerifyBackend {
            backend_evidence,
            nonce,
            registry,
            registry_revision,
            min_revision,
            signing_key,
            tdx_collateral,
            intel_pcs,
            save_tdx_collateral,
            tdx_accept_tcb_status,
            require_tdx_machine_identity,
            now_iso,
        } => {
            let evidence =
                kv::decode_backend_evidence(&read(&backend_evidence)).unwrap_or_else(|e| {
                    eprintln!("{}: {e}", backend_evidence.display());
                    std::process::exit(2);
                });
            // A registry file that does not parse is a usage error, never a
            // run without the registry.
            let parse = |path: &PathBuf| -> serde_json::Value {
                serde_json::from_str(&read(path)).unwrap_or_else(|e| {
                    eprintln!("cannot parse registry {}: {e}", path.display());
                    std::process::exit(2);
                })
            };
            let registry_doc = parse(&registry);
            let revision_docs: Vec<serde_json::Value> =
                registry_revision.iter().map(parse).collect();
            let hist: Vec<&serde_json::Value> = std::iter::once(&registry_doc)
                .chain(revision_docs.iter())
                .collect();
            let tdx_policy = tdx_quote_policy(&tdx_accept_tcb_status);

            // Intel collateral: a file, else Intel PCS. Without either the
            // quote check fails; nothing below runs on an unverified quote.
            let collateral: Result<kv::tdx_dcap::IntelQuoteCollateral, String> =
                if let Some(path) = &tdx_collateral {
                    Ok(serde_json::from_str(&read(path)).unwrap_or_else(|e| {
                        eprintln!("cannot parse TDX collateral {}: {e}", path.display());
                        std::process::exit(2);
                    }))
                } else if intel_pcs {
                    fetch_intel_collateral(
                    kv::tdx_dcap::relayed_quote(&evidence).map_err(|e| e.to_string()),
                    save_tdx_collateral.as_ref(),
                )
                .map_err(|e| {
                    format!(
                        "Intel PCS fetch failed ({e}); supply --tdx-collateral FILE for offline use"
                    )
                })
                } else {
                    Err("--intel-pcs=false and no --tdx-collateral FILE".to_string())
                };
            let collateral_input = match &collateral {
                Ok(collateral) => kv::IntelCollateralInput::Collateral(collateral),
                Err(reason) => kv::IntelCollateralInput::Unavailable(reason),
            };

            let input = kv::BackendEvidenceInput {
                evidence: &evidence,
                nonce_hex: &nonce,
                collateral: collateral_input,
                policy: &tdx_policy,
                registry: &registry_doc,
                registry_history: Some(hist.as_slice()),
                min_revision,
                signing_key_b64url: signing_key
                    .as_deref()
                    .unwrap_or(kv::registry::DEFAULT_SIGNING_KEY_B64URL),
                require_machine_identity: require_tdx_machine_identity,
                now_iso: now_iso.as_deref(),
            };
            let verdict = kv::verify_backend_evidence(&input);
            println!("{}", verdict.report());
            std::process::exit(verdict.exit_code());
        }
    }
}

/// The AMD product CRL for the report's key type: the operator's file, else
/// AMD KDS. The error is the reason `amd-revocation` then fails with.
fn amd_crl_bytes(
    path: Option<&PathBuf>,
    report: &kv::SnpReport,
    accepted: kv::AcceptedSigningKeys,
) -> Result<Vec<u8>, String> {
    match path {
        Some(path) => std::fs::read(path)
            .map_err(|e| format!("cannot read --amd-crl {}: {e}", path.display()))
            .and_then(|bytes| {
                kv::revocation::crl_der_from_file_bytes(&bytes)
                    .map_err(|e| format!("--amd-crl {}: {e}", path.display()))
            }),
        None => match kv::report_signing_key(report).ok() {
            Some(key) if accepted.accepts(key) => kv::kds_product(
                report.cpuid_fam_id.unwrap_or(0),
                report.cpuid_mod_id.unwrap_or(0),
            )
            .map_err(|e| e.to_string())
            .and_then(|product| {
                kv::kds::fetch_crl(key, product).map_err(|e| {
                    format!("AMD KDS CRL fetch failed ({e}); supply --amd-crl FILE for offline use")
                })
            }),
            _ => Err("not fetched: the report's signing key is not accepted".to_string()),
        },
    }
}

/// The accepted Intel TCB statuses: `UpToDate`, plus each status the caller
/// named. An unknown status, or `Revoked`, is a usage error.
fn tdx_quote_policy(extra: &[String]) -> kv::tdx_dcap::TdxQuotePolicy {
    let mut policy = kv::tdx_dcap::TdxQuotePolicy::default();
    for status in extra {
        match kv::tdx_dcap::parse_tcb_status(status) {
            Ok(status) => policy.accepted_tcb_statuses.push(status),
            Err(e) => {
                eprintln!("--tdx-accept-tcb-status {status}: {e}");
                std::process::exit(2);
            }
        }
    }
    policy
}

/// Fetch the Intel collateral for a raw quote from Intel PCS, and write it to
/// `save` when given. What to ask for is read from the quote before anything
/// is verified; the quote and the documents are both verified afterwards.
fn fetch_intel_collateral(
    quote: Result<Vec<u8>, String>,
    save: Option<&PathBuf>,
) -> Result<kv::tdx_dcap::IntelQuoteCollateral, String> {
    let collateral = quote
        .and_then(|quote| kv::tdx_dcap::collateral_request(&quote).map_err(|e| e.to_string()))
        .and_then(|request| kv::intel_pcs::fetch_collateral(&request).map_err(|e| e.to_string()))?;
    if let Some(path) = save {
        let text = serde_json::to_string_pretty(&collateral).expect("collateral serializes");
        if let Err(e) = std::fs::write(path, text + "\n") {
            eprintln!("cannot write {}: {e}", path.display());
            std::process::exit(2);
        }
    }
    Ok(collateral)
}

/// Whether the record the registry selects for the relayed TDX registers
/// carries a machine identity. Unauthenticated: it only decides whether to
/// ask Intel PCS for collateral; `verify()` authenticates the registry and
/// makes the identity decision.
fn tdx_identity_record_selected(
    tdx_node: Option<&serde_json::Value>,
    registry: Option<&serde_json::Value>,
    now_iso: Option<&str>,
) -> bool {
    let (Some(node), Some(registry)) = (tdx_node, registry) else {
        return false;
    };
    let now = now_iso
        .map(str::to_string)
        .unwrap_or_else(kv::registry::now_iso_utc);
    kv::registry_records(registry)
        .and_then(|records| {
            kv::match_any_active_record_with_identity(&kv::tdx_regs(node), &records, &now).cloned()
        })
        .is_ok_and(|record| record.machine_identity.is_some() || record.machine_custody.is_some())
}

fn parse_or_exit(doc: &str) -> kv::Envelope {
    match kv::parse_envelope(doc) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("envelope parse error: {e}");
            std::process::exit(2);
        }
    }
}

fn accepted_signing_keys(accept: &[SigningKeyArg]) -> kv::AcceptedSigningKeys {
    kv::AcceptedSigningKeys {
        vcek: accept.contains(&SigningKeyArg::Vcek),
        vlek: accept.contains(&SigningKeyArg::Vlek),
    }
}

fn read_leaf_or_exit(path: &PathBuf) -> Vec<u8> {
    read_leaf(path).unwrap_or_else(|| {
        eprintln!("cannot read TLS leaf {}", path.display());
        std::process::exit(2);
    })
}

fn read_leaf(path: &PathBuf) -> Option<Vec<u8>> {
    let raw = std::fs::read(path).ok()?;
    if raw.starts_with(b"-----BEGIN") {
        // PEM: decode the first cert to DER via the x509-cert PEM reader.
        let text = String::from_utf8_lossy(&raw).to_string();
        let der = pem_first_cert_der(&text)?;
        Some(der)
    } else {
        Some(raw)
    }
}

fn pem_first_cert_der(pem: &str) -> Option<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let body = pem
        .split("-----BEGIN CERTIFICATE-----")
        .nth(1)?
        .split("-----END CERTIFICATE-----")
        .next()?;
    let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(b64).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(args: &[&str]) -> (bool, bool) {
        let cli = Cli::try_parse_from(
            [
                "kubetee-attestation-verifier",
                "verify",
                "--evidence",
                "e.json",
            ]
            .iter()
            .chain(args),
        )
        .unwrap_or_else(|error| panic!("{args:?}: {error}"));
        match cli.cmd {
            Cmd::Verify { kds, intel_pcs, .. } => (kds, intel_pcs),
            _ => unreachable!("verify was parsed"),
        }
    }

    /// The help shows `[KDS]` and `[INTEL_PCS]` as optional values, so the
    /// bare flag has to parse, and to mean true.
    #[test]
    fn boolean_fetch_flags_parse_bare_and_with_a_value() {
        assert_eq!(flags(&[]), (true, true));
        assert_eq!(flags(&["--kds", "--intel-pcs"]), (true, true));
        assert_eq!(flags(&["--kds=false", "--intel-pcs=false"]), (false, false));
        assert_eq!(flags(&["--kds=true", "--intel-pcs=true"]), (true, true));
    }
}
