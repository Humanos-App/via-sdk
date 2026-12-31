import { verifyDataIntegrityProof } from "../crypto/proof.js";
import { didFromUrl, verifierDomainOf, VIA_PLATFORM_DID } from "../did/web.js";
import type { RuleEvaluation } from "../cel/evaluate.js";
import { domainMatches } from "../presentation/vp.js";
import { isSupportedSpecVersion, type DetectedSpecVersion } from "../version.js";
import { carriesRemovedBox, consentIssues, consentUnknownFields } from "../limits/consent.js";
import { agentRefsOf, authorizedDidsOf } from "../limits/mandate.js";
import { MAX_CALLS_REACHED } from "../mandate/max-calls.js";
import type { CredentialStatus, VerifiablePresentation } from "../types.js";

/** §7.6 — why a bound presentation's challenge is refused. */
export type ChallengeReason = "vp_challenge_missing" | "vp_challenge_malformed" | "challenge_expired" | "vp_challenge_replayed";

export interface VerifyDeps {
  /** The calling verifier's identity (from its API key). */
  verifier: { did: string; domain?: string };
  resolvePublicKey: (vmId: string) => Uint8Array | Promise<Uint8Array>;
  /** Trusted record (DB/status list) — status + validity come from here, not the presented VC. */
  loadCredentialRecord: (urn: string) => CredentialRecord | Promise<CredentialRecord>;
  /** Challenge freshness/replay check (platform state). Return 'ok' or one of {@link ChallengeReason}. */
  validateChallenge?: (challenge: string | undefined, mandate: string) => string | Promise<string>;
  now?: Date;
  platformDid?: string;
}

export interface CredentialRecord {
  status: CredentialStatus;
  /**
   * §19.5 — the issuer's record says the grant is SPENT: its `maxCalls` bound was used up. An
   * inactive record with this set denies `max_calls_reached`, not `credential_revoked` — used
   * exactly as agreed is not withdrawn. Only the issuer knows; a status bit alone cannot say why.
   */
  exhausted?: boolean;
  validFrom?: string;
  validUntil?: string;
  /**
   * The credential's authoritative `authorizedDids` as currently stored (e.g. in the
   * issuer's DB), used for the access check. The VP embeds a snapshot taken at VP-creation
   * time, but `authorizedDids` is mutable — a credential can be re-scoped after a VP is
   * minted (de-authorizing a verifier). When provided, this DB-current list is authoritative
   * and overrides the VP's embedded copy (matching the platform, which always re-loads it).
   * Omit it when there's no backing store and the embedded snapshot is the only source.
   */
  authorizedDids?: string[];
}

export interface VerifyResult {
  decision: "allow" | "deny";
  credentialId?: string;
  reason?: string;
  /** Always empty: a consent carries no rules (v0.4 §15). */
  evaluations: RuleEvaluation[];
  /** The credential's spec version: one this SDK reads, or `"unknown"`. */
  specVersion?: DetectedSpecVersion;
}

const denied = (reason: string, credentialId?: string): VerifyResult => ({
  decision: "deny",
  reason,
  credentialId,
  evaluations: [],
});

/**
 * Verify the outer VP proof: real `eddsa-jcs-2022` (proofConfig + doc hashes).
 * Returns `"ok"` or a deny reason.
 */
async function verifyVpSignature(vp: VerifiablePresentation, deps: VerifyDeps): Promise<string> {
  if (!vp.proof) return "vp_signature_invalid";
  const platformDid = deps.platformDid ?? VIA_PLATFORM_DID;
  if (didFromUrl(vp.proof.verificationMethod) !== platformDid) return "vp_holder_unknown";
  try {
    const key = await deps.resolvePublicKey(vp.proof.verificationMethod);
    const ok = verifyDataIntegrityProof(vp as unknown as Record<string, unknown>, vp.proof, key);
    return ok ? "ok" : "vp_signature_invalid";
  } catch {
    return "vp_holder_unknown";
  }
}

/**
 * v0.4 §15 — a presented consent of v0.4's shape. §0.8's steps that read no action: the issuer's record (status,
 * the window), who may read it, the audience. It carries no rules, so there is nothing to evaluate. A mandate that
 * binds an agent is refused `pop_invalid`, as §16.10 has it; a consent that carries a field beside its own (`tools`,
 * `action`, one this verifier does not know) is refused `consent_invalid` (v0.4 §15.8, §15.7.3); any other document
 * marked 0.4 is not a consent, and is refused as a version this path does not read.
 */
async function consentChecks(vp: VerifiablePresentation, deps: VerifyDeps): Promise<VerifyResult> {
  const credential = vp.verifiableCredential;
  const urn = credential.id;
  const mandate = credential.credentialSubject?.mandate;
  // 7.4 — `consent_invalid` is the code for a mandate that still carries `scope` or a `context` box (3.3, decided
  // 2026-12-21), and for a consent carrying a field beside its own (below); the others keep theirs.
  if (carriesRemovedBox(mandate)) return denied("consent_invalid", urn);
  if (agentRefsOf(credential).length) return denied("pop_invalid", urn);
  // §15.8, §15.7.3 (decided 2026-12-31) — a consent that carries another document's field (`tools`, `rules`, `action`…)
  // or one this verifier does not know is `consent_invalid`: a limit no verifier reads is never skipped. So is a field
  // around its body this specification does not write (§15.2, 2026-12-31): the presented credential's, never the VP's own.
  if (consentUnknownFields(credential).length) return denied("consent_invalid", urn);
  if (consentIssues(credential).length) return denied("spec_version_unsupported", urn);
  const refused = await standingChecks(vp, deps);
  if (refused) return denied(refused, urn);
  return { decision: "allow", credentialId: urn, evaluations: [] };
}

/** §0.8 steps 2–4b: the issuer's record, the window, the access check, the audience. A deny reason, or null. */
async function standingChecks(vp: VerifiablePresentation, deps: VerifyDeps): Promise<string | null> {
  const credential = vp.verifiableCredential;
  const urn = credential.id;
  const mandate = credential.credentialSubject.mandate;
  const record = await deps.loadCredentialRecord(urn);
  if (record.status !== "ACTIVE") return record.exhausted ? MAX_CALLS_REACHED : `credential_${record.status.toLowerCase()}`;
  const now = deps.now ?? new Date();
  if (record.validFrom && new Date(record.validFrom) > now) return "credential_not_yet_valid";
  // v0.4 §15.11 — a mandate past `validUntil` is `credential_expired`.
  if (record.validUntil && new Date(record.validUntil) < now) return "credential_expired";
  const authorizedDids = record.authorizedDids ?? authorizedDidsOf(credential);
  if (!authorizedDids.includes(deps.verifier.did)) return "verifier_not_authorized";
  if (vp.proof?.domain) {
    const verifierDomain = deps.verifier.domain ?? verifierDomainOf(deps.verifier.did);
    if (!verifierDomain || !domainMatches(vp.proof.domain, verifierDomain)) return "vp_domain_mismatch";
    // §7.6 — a presentation bound to a verifier answers its challenge.
    if (!vp.proof.challenge) return "vp_challenge_missing";
    if (deps.validateChallenge) {
      const res = await deps.validateChallenge(vp.proof.challenge, urn);
      if (res !== "ok") return res;
    }
  }
  return null;
}

export interface VerifyInput {
  presentation: VerifiablePresentation;
}

/**
 * After a signature matches: read the credential's spec version and fail closed if it is one this SDK does not
 * read, an absent marker included (chapter 11.2); otherwise run the consent's checks and tag the result.
 */
async function finish(vp: VerifiablePresentation, deps: VerifyDeps): Promise<VerifyResult> {
  const marker = vp.verifiableCredential?.specVersion;
  if (!isSupportedSpecVersion(marker)) {
    return { ...denied("spec_version_unsupported", vp.verifiableCredential?.id), specVersion: "unknown" };
  }
  return { ...(await consentChecks(vp, deps)), specVersion: marker };
}

/** Verify a presentation (spec §0.8): a consent of v0.4's shape (§15). */
export async function verify(input: VerifyInput, deps: VerifyDeps): Promise<VerifyResult> {
  const vp = input.presentation;
  const sig = await verifyVpSignature(vp, deps);
  if (sig !== "ok") return denied(sig, vp.verifiableCredential?.id);
  return finish(vp, deps);
}
