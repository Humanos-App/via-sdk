/**
 * v0.4 §15 (2026-12-11) — a person's consent under v0.4: §15.2's mandate with no agent, no tool and no rule. It
 * carries no `action`, `userParams`, `enforcement` or `stepUp`, and no `grantorBinding`: that is in its `ACCEPT`,
 * with the passkey's result kept. Nothing in it is evaluated: what a verifier checks is who signed it, that it
 * stands, who may read it, and how many times. One signed before keeps its shape and is read as its version says.
 *
 * 2026-12-18 (§15.2): it carries no `scope` and no `context` box — `authorizedDids` sits directly in the mandate —
 * and, for a document or a form, no generated `description`: `evidence` pins what was signed.
 */
import { randomUUID } from "node:crypto";
import { validateDescription } from "../mandate/description.js";
import { mandateBodyTermsDigest, type GrantorBinding } from "../grantor/binding.js";
import { eventFieldsIssue } from "../event/build.js";
import { VIA_PLATFORM_DID } from "../did/web.js";
import { TYPE_VC, TYPE_VIA_MANDATE, VIA_CONTEXTS, type BitstringStatusListEntry, type EvidenceEntry, type Mandate, type MandateDescription, type ViaEvent, type ViaMandateCredential } from "../types.js";
import { authorizedDidsOf, v04DescriptionIssues } from "./mandate.js";
import { mandateEnvelopeUnknownFields } from "./policy.js";
import { viaTime } from "./format.js";
import { LIMITS_SPEC_VERSION } from "./types.js";

export interface BuildConsentMandateInput {
  credentialId?: string;
  /** Always the platform; defaults to `did:web:humanos.tech`. */
  issuer?: string;
  /** The requesting organization's DID — `credentialSubject.id`. */
  subjectOrg: string;
  /** The person who consents; a list, of two or more, when several people sign the one consent (v0.3 §0.4, kept). */
  grantor: string | string[];
  /** Who may present and verify. The subject organization is added when the list does not name it (v0.3 §12). */
  authorizedDids: string[];
  /**
   * An authorization's terms, in the person's or the requester's words. Never a sentence Humanos generated about a
   * document or a form (§15.2): `evidence` pins what was signed, so `author: "issuer"` is refused here.
   */
  description?: MandateDescription;
  maxCalls?: number;
  /** What the person signed: the documents. The only place a consent says what it covers. */
  evidence?: EvidenceEntry[];
  /** A consent keeps v0.3's optional entry (§15.2). */
  credentialStatus?: BitstringStatusListEntry;
  /** Written as RFC 3339 in UTC with milliseconds, whatever form it is given in (§15.11). */
  validFrom: string;
  validUntil?: string;
}

/** §15 — build the **unsigned** consent (no `proof`); secure it with `stampMandate`. */
export function buildConsentMandate(input: BuildConsentMandateInput): ViaMandateCredential {
  if (input.authorizedDids.length === 0) throw new Error("mandate requires at least one authorizedDID");
  if (!consentGrantors(input.grantor)) throw new Error("a consent names its grantor, or two or more of them, each once (v0.4 §15)");
  if ((input as { scope?: unknown }).scope !== undefined) throw new Error("a v0.4 consent carries no `scope` (v0.4 §15.2)");
  if (input.description) {
    const shape = validateDescription(input.description);
    if (!shape.ok) throw new Error(`mandate description invalid: ${shape.reason}`);
    if (input.description.author === "issuer") throw new Error("a v0.4 consent carries no generated description: `evidence` pins what was signed (v0.4 §15.2)");
    const issues = v04DescriptionIssues(input.description);
    if (issues.length) throw new Error(`mandate description invalid: ${issues.join("; ")}`);
  }
  if (input.maxCalls !== undefined && (!Number.isSafeInteger(input.maxCalls) || input.maxCalls < 1)) {
    throw new Error("maxCalls is a whole number of at least 1 (v0.3 §19.5)");
  }
  const authorizedDids = input.authorizedDids.includes(input.subjectOrg) ? input.authorizedDids : [...input.authorizedDids, input.subjectOrg];
  const mandate: Mandate = {
    grantor: input.grantor,
    authorizedDids,
    ...(input.description ? { description: input.description } : {}),
    ...(input.maxCalls !== undefined ? { maxCalls: input.maxCalls } : {}),
  };
  return {
    "@context": [...VIA_CONTEXTS],
    id: input.credentialId ?? `urn:via:credential:${randomUUID()}`,
    type: [TYPE_VC, TYPE_VIA_MANDATE],
    specVersion: LIMITS_SPEC_VERSION,
    issuer: input.issuer ?? VIA_PLATFORM_DID,
    validFrom: viaTime(input.validFrom),
    ...(input.validUntil ? { validUntil: viaTime(input.validUntil) } : {}),
    credentialSubject: { id: input.subjectOrg, mandate },
    ...(input.evidence ? { evidence: input.evidence } : {}),
    ...(input.credentialStatus ? { credentialStatus: input.credentialStatus } : {}),
  };
}

/**
 * §15 — a consent's grantors as a list: the one person, or the several who sign the one consent (decided
 * 2026-12-11: as v0.3 has it). Null when it names none, an empty or repeated DID, or a list of fewer than two.
 */
export function consentGrantors(grantor: unknown): string[] | null {
  if (typeof grantor === "string") return grantor ? [grantor] : null;
  if (!Array.isArray(grantor) || grantor.length < 2) return null;
  if (grantor.some((g) => typeof g !== "string" || !g) || new Set(grantor).size !== grantor.length) return null;
  return grantor as string[];
}

/**
 * 3.3 (decided 2026-12-21, Q18.3) — a mandate, a consent or one for an agent, that still carries `scope` or a
 * `context` box: refused `consent_invalid`, as a policy refuses a field it does not know. A limit written where no
 * verifier reads it would be skipped in silence.
 */
export function carriesRemovedBox(mandate: unknown): boolean {
  return !!mandate && typeof mandate === "object" && ("scope" in mandate || "context" in mandate);
}

/** §15 — the fields of a v0.4 consent: who consents, who may read it, an authorization's words, how many times. */
const CONSENT_FIELDS: readonly string[] = ["grantor", "authorizedDids", "description", "maxCalls"];

/**
 * §15.7.3, §15.8 (decided 2026-12-31) — every field of a consent's `mandate` beside its own, and beside
 * `authorizedAgents` (a mandate for an agent, never a consent): another document's (`action`, `userParams`,
 * `enforcement`, `stepUp`, `grantorBinding`, `rules`, `tools`, `review`), one v0.4 removed (`scope`, the `context`
 * box, `extensions`, `criticalExtensions`), or one this verifier does not know. Each is refused `consent_invalid`: a
 * limit no verifier reads would be skipped in silence. Before them, every field around the body this specification
 * does not write (§15.2, decided 2026-12-31; {@link mandateEnvelopeUnknownFields}): `termsOfUse`, a stranger in
 * `credentialSubject`. A consent keeps `credentialStatus`.
 */
export function consentUnknownFields(credential: ViaMandateCredential): string[] {
  const around = mandateEnvelopeUnknownFields(credential);
  const m = credential.credentialSubject?.mandate as (Mandate & Record<string, unknown>) | undefined;
  if (!m || typeof m !== "object") return around;
  return [...around, ...Object.keys(m).filter((k) => m[k] !== undefined && k !== "authorizedAgents" && !CONSENT_FIELDS.includes(k))];
}

/**
 * §15 — why a credential marked `0.4` is not a consent a verifier may accept as one; empty when it is. A mandate
 * that binds an agent is not a consent: it is decided call by call (`verifyLimitsCall`), never presented.
 */
export function consentIssues(credential: ViaMandateCredential): string[] {
  const issues: string[] = [];
  if (credential.specVersion !== LIMITS_SPEC_VERSION) return ["not marked 0.4"];
  const m = credential.credentialSubject?.mandate as (Mandate & Record<string, unknown>) | undefined;
  if (!m || typeof m !== "object") return ["no mandate"];
  if (!consentGrantors(m.grantor)) issues.push("no grantor");
  if (authorizedDidsOf(credential).length === 0) issues.push("no authorizedDids");
  if (m.authorizedAgents !== undefined) issues.push("it binds an agent");
  for (const field of consentUnknownFields(credential)) issues.push(`it carries \`${field}\``);
  return issues;
}

/** Is this credential a person's consent of v0.4's shape? */
export function isConsentMandate(credential: ViaMandateCredential): boolean {
  return consentIssues(credential).length === 0;
}

/**
 * §15.2 — a grantor's binding of a v0.4 mandate, read from its `ACCEPT`: the event must be that credential's
 * `ACCEPT`, name its grantor (one of them, where several sign the one consent), and bind the terms as they were signed (`termsDigest`, over the whole body). Null
 * otherwise. The event's own signature and its place in the chain are the caller's to check (`verifyEvent`), and
 * the passkey's result, where one was kept, is checked with `verifyKeptAssertion`.
 */
export function acceptedBinding(accept: ViaEvent, credential: ViaMandateCredential): GrantorBinding | null {
  const cs = accept?.credentialSubject as unknown as { id?: string; event?: string; grantorBinding?: GrantorBinding & { grantor?: string } } | undefined;
  if (!cs || cs.event !== "ACCEPT" || cs.id !== credential.id) return null;
  // Every `ACCEPT` carries a binding with its `method` and `verifiedAt` (3.9; decided 2026-12-21, Q21).
  if (eventFieldsIssue(cs, accept.validFrom)) return null;
  const binding = cs.grantorBinding!;
  // One grantor: a binding that names one must name that one. Several: each `ACCEPT` binds one of them, and says which.
  const grantors = consentGrantors(credential.credentialSubject.mandate.grantor) ?? [];
  if (binding.grantor === undefined ? grantors.length !== 1 : !grantors.includes(binding.grantor)) return null;
  // A passkey's binding names the terms it signed; a code's does not (v0.3 §17.3).
  if ("termsDigest" in binding && binding.termsDigest !== mandateBodyTermsDigest(credential as never)) return null;
  return binding;
}
