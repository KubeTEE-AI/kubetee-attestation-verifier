// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0

/**
 * Every refusal of this library is one of these. `check` names the check that failed, with the
 * names the Rust verifier prints where it has the same check:
 *
 * the attestation
 *   "envelope"                the answer is not an attestation envelope
 *   "protocol-label"          not kubetee.attestation.v2
 *   "nonce"                   the envelope is not bound to the nonce this client made
 *   "request-binding"         keyset digest, binding statement or report data do not match
 *   "amd-signing-key"         the report is not signed by a VCEK
 *   "amd-root"                the chain does not end in a pinned AMD root
 *   "amd-chain"               a certificate of the chain is wrong (name, validity, signature)
 *   "vcek-binding"            the VCEK was not issued for this chip and this firmware
 *   "report-signature"        the hardware report is not signed by the VCEK
 *   "amd-revocation"          AMD's revocation list is missing, stale, altered, or lists the chain
 *   "reference-signature"     the published list is unsigned or altered
 *   "reference-anti-rollback" the published list is not active, not yet valid, or older than one seen
 *   "reference-measurement"   launch measurement and HOST_DATA are not a published release
 *   "snp-machine-identity"    the chip is not one of the published machines
 *   "snp-guest-policy"        debug or migration allowed, or not the published guest policy
 *   "snp-vmpl"                the report is not from VMPL 0
 *   "snp-tcb-minimum"         firmware below the published minimum
 *   "deployment-config"       the served init data is not what HOST_DATA commits
 *   "key-possession"          the guest did not prove it holds the key the report binds
 *   "e2ee-key"                the key entry is missing, doubled, or for another format
 *   "e2ee-domain"             the key belongs to another gateway name
 *
 * the exchange
 *   "request"                 the chat request cannot be sent in this format
 *   "transport"               the attestation, the published list or AMD's list could not be fetched
 *   "refused"                 the gateway's encryption layer refused the request (`code` says why)
 *   "key-limit"               too many instances answered that they hold none of the keys
 *   "plain-answer"            the answer is not encrypted: it is not shown, and nothing is sent again in plain
 *   "response"                an encrypted answer does not open, or was altered
 *   "stream-cut"              a stream ended before its last record
 *   "not-a-stream"            `events()` was called on an answer that is not an event stream
 */
export class KubeTeeE2eeError extends Error {
  /**
   * @param {string} check
   * @param {string} message
   * @param {{code?: string, status?: number, serverTime?: number, cause?: unknown}} [details]
   */
  constructor(check, message, details = {}) {
    super(`${check}: ${message}`, details.cause === undefined ? undefined : { cause: details.cause });
    this.name = "KubeTeeE2eeError";
    /** The check that failed. */
    this.check = check;
    /** The reason, without the check's name. */
    this.reason = message;
    /**
     * For "refused": the code of the gateway's encryption layer, one of the format's own codes
     * (any other text in its place is not taken over). It is not authenticated.
     * For "amd-chain": "no_certificates" when the envelope carried no AMD certificates at all.
     */
    this.code = details.code;
    /** The HTTP status of an answer that was not accepted. It is not authenticated. */
    this.status = details.status;
    /** For a "kubetee_e2ee_stale" refusal: the time the answer claims. It is not authenticated. */
    this.serverTime = details.serverTime;
  }
}

/** @param {string} check @param {string} message @param {object} [details] @returns {never} */
export function fail(check, message, details) {
  throw new KubeTeeE2eeError(check, message, details);
}
