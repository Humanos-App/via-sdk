import { randomUUID } from "node:crypto";
import { computeSRI } from "../crypto/digest.js";
import { createDataIntegrityProof, verifyDataIntegrityProof } from "../crypto/proof.js";
import { type EvidenceEntry, type ViaMandateCredential } from "../types.js";

/**
 * §19.2 — the first critical extension a verifier does not implement, or null. A verifier that meets
 * one denies (`extension_unsupported`) before any rule or reviewer runs: ignoring it is exactly the
 * failure a critical extension exists to prevent.
 */
export function unsupportedCriticalExtension(
  mandate: { criticalExtensions?: string[] },
  implemented: ReadonlySet<string>,
): string | null {
  return (mandate.criticalExtensions ?? []).find((name) => !implemented.has(name)) ?? null;
}

/** The registered name of the Bounded-Use extension (§19.5), as it appears in `mandate.extensions`. */
export const EXT_MAX_EXECUTIONS = "maxExecutions";

/**
 * Machine-readable exhaustion reason string (mirrors the platform's InactiveReason). The terminal
 * event *type* is `EXHAUST` (§19.5), which is self-describing; this may accompany it as optional
 * detail and is the string the platform records for a spent Bounded-Use grant.
 */
export const MAX_EXECUTIONS_REACHED = "max_executions_reached";

/**
 * Validate a `maxExecutions` bound at issuance (§19.5). Absent is valid (⇒ unbounded); otherwise it
 * MUST be a safe integer ≥ 1 — `0`/negative/fractional are rejected rather than reinterpreted, since
 * a grant exhausted before the grantor consents is a configuration error, not a runtime state.
 * Throws on an invalid value.
 */
export function validateMaxExecutions(value: number | undefined): void {
  if (value === undefined) return;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new Error(`maxExecutions must be a safe integer ≥ 1 (got ${value})`);
  }
}

export interface BuildEvidenceInput {
  id?: string;
  type?: string[];
  mediaType?: string;
  location: string;
  /** Artifact bytes/text to hash; supply this OR a precomputed `digestSRI`. */
  content?: string | Uint8Array;
  digestSRI?: string;
}

/**
 * An evidence `mediaType`: a bare lowercase `type/subtype` in RFC 6838 restricted-name syntax.
 *
 * It is signed, so a bad value cannot be corrected later. Parameters are rejected:
 * `application/json` and `application/json;charset=utf-8` would be two byte-different spellings
 * of one type inside a signature, and equivalent credentials would stop comparing equal. Which
 * media types are acceptable is platform policy; this is only the grammar.
 */
export const MEDIA_TYPE_PATTERN = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/;

/** Build a by-reference `evidence` entry, computing the SRI digest from `content` if needed. */
export function buildEvidence(input: BuildEvidenceInput): EvidenceEntry {
  const digestSRI = input.digestSRI ?? (input.content !== undefined ? computeSRI(input.content) : undefined);
  if (!digestSRI) throw new Error("buildEvidence requires `content` or `digestSRI`");
  if (input.mediaType !== undefined && !MEDIA_TYPE_PATTERN.test(input.mediaType)) {
    throw new Error(
      `buildEvidence: invalid mediaType '${input.mediaType}': expected a lowercase type/subtype with no parameters`,
    );
  }
  return {
    id: input.id ?? `urn:via:evidence:${randomUUID()}`,
    type: input.type ?? ["VIAEvidence"],
    ...(input.mediaType !== undefined ? { mediaType: input.mediaType } : {}),
    digestSRI,
    location: input.location,
  };
}

export interface StampSigner {
  privateKey: Uint8Array;
  verificationMethod: string;
  created?: string;
}

/**
 * Secure the mandate with the single content-bound Humanos `STAMP` (spec §0.5) — a
 * Data Integrity proof whose `event` is `"STAMP"`. Returns the credential with its
 * `proof` set (a single object, not an array).
 */
export function stampMandate(credential: ViaMandateCredential, signer: StampSigner): ViaMandateCredential {
  const proof = createDataIntegrityProof({
    document: credential as unknown as Record<string, unknown>,
    privateKey: signer.privateKey,
    verificationMethod: signer.verificationMethod,
    proofPurpose: "assertionMethod",
    event: "STAMP",
    ...(signer.created ? { created: signer.created } : {}),
  });
  return { ...credential, proof };
}

export type ResolvePublicKey = (verificationMethod: string) => Uint8Array | Promise<Uint8Array>;

/** Verify the mandate's single securing `STAMP` proof (spec §0.5). */
export async function verifyStamp(
  credential: ViaMandateCredential,
  resolvePublicKey: ResolvePublicKey,
): Promise<{ valid: boolean; reason?: string }> {
  if (!credential.proof) return { valid: false, reason: "mandate has no STAMP proof" };
  try {
    const key = await resolvePublicKey(credential.proof.verificationMethod);
    return { valid: verifyDataIntegrityProof(credential as unknown as Record<string, unknown>, credential.proof, key) };
  } catch (e) {
    return { valid: false, reason: (e as Error).message };
  }
}
