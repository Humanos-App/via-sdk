/**
 * v0.4 §15.2 — the mandate that binds an agent: built with its tools and their rules in place of an action, and
 * marked `specVersion: "0.4"`. It carries no `grantorBinding` (that is its `ACCEPT` entry's), no copy of a key's
 * facts and no `credentialStatus`. One stored before 2026-12-10 that carries them is read as it was written.
 */
import { randomUUID } from "node:crypto";
import { EXT_MAX_EXECUTIONS } from "../mandate/build.js";
import { AGENT_TOOLS_SCOPE, TYPE_VC, TYPE_VIA_MANDATE, VIA_CONTEXTS, type AgentRef, type EvidenceEntry, type Mandate, type MandateInitiator, type ViaMandateCredential } from "../types.js";
import type { BoundKey } from "../agent/types.js";
import { VIA_PLATFORM_DID } from "../did/web.js";
import { mandateLimitsIssues, type MandateLimitsContext } from "./policy.js";
import { LIMITS_SPEC_VERSION, type MandateLimits, type ReviewerPart } from "./types.js";

export interface BuildLimitsMandateInput {
  credentialId?: string;
  /** Always the platform; defaults to `did:web:humanos.tech`. */
  issuer?: string;
  /** The requesting organization's DID — `credentialSubject.id`. */
  subjectOrg: string;
  /** One person: who may grant is read against the tool's `consent` or `approvers` (§15.5.3). */
  grantor: string;
  /** Who may present and verify. The subject organization is added when the list does not name it (v0.3 §12). */
  authorizedDIDs: string[];
  /**
   * §15.2 — the agents it binds, each by its DID and the key of it the mandate pins. At least one. A resolved key
   * (`BoundKey`) is accepted and only its `did`, `keyId` and window are written: the mandate copies no fact of a key.
   */
  authorizedAgents: Array<AgentRef | BoundKey>;
  /** §16.4 — the re-attest window, in seconds, written onto every bound entry. */
  maxAttestationStaleness?: number;
  /** §15.2 — its words, its number of calls, and its tools with their rules. */
  limits: MandateLimits;
  /**
   * §15.2 — what the reviewer did before issue: the `reviewed` of {@link reviewMandateRequest}, which the issuer
   * runs first. A request it refused is never built.
   */
  reviewed: ReviewerPart;
  /** v0.3 §20.4 — who asked for it, when that was not the grantor. */
  initiator?: MandateInitiator;
  evidence?: EvidenceEntry[];
  validFrom: string;
  validUntil?: string;
}

/**
 * §15.2 — build the **unsigned** mandate for an agent (no `proof`); secure it with `stampMandate`. Refused, with
 * every reason, when its limits could not be signed (`mandateLimitsIssues`): the moment to refuse a defective
 * consent is before a person is asked for it.
 */
export function buildLimitsMandate(input: BuildLimitsMandateInput, ctx: MandateLimitsContext): ViaMandateCredential {
  if (input.authorizedDIDs.length === 0) throw new Error("mandate requires at least one authorizedDID");
  if (!input.authorizedAgents?.length) throw new Error("this builds a mandate that binds an agent; a consent that binds none is `buildConsentMandate` (v0.4 §15)");
  if (typeof input.grantor !== "string" || !input.grantor) throw new Error("a v0.4 mandate has one grantor (v0.4 §15.5)");
  const issues = mandateLimitsIssues(input.limits, ctx);
  if (issues.length) throw new Error(`mandate limits invalid: ${issues.join("; ")}`);
  const authorizedDIDs = input.authorizedDIDs.includes(input.subjectOrg) ? input.authorizedDIDs : [...input.authorizedDIDs, input.subjectOrg];
  const mandate: Mandate = {
    grantor: input.grantor,
    // §15.2 — a label, set here whatever the request said: an agent writes its own request.
    scope: AGENT_TOOLS_SCOPE,
    context: {
      authorizedDIDs,
      // Typed as v0.3's entries, which a v0.4 entry is not: it names the key and copies nothing of it (`AgentRef`).
      authorizedAgents: input.authorizedAgents.map((a, i) => agentRef(a, i, input.maxAttestationStaleness)) as unknown as BoundKey[],
    },
    description: input.limits.description,
    maxExecutions: input.limits.maxExecutions,
    ...(input.limits.rules?.length ? { rules: input.limits.rules } : {}),
    tools: input.limits.tools,
    reviewed: input.reviewed,
    ...(input.initiator ? { initiator: input.initiator } : {}),
    extensions: [EXT_MAX_EXECUTIONS],
  };
  return {
    "@context": [...VIA_CONTEXTS],
    id: input.credentialId ?? `urn:via:credential:${randomUUID()}`,
    type: [TYPE_VC, TYPE_VIA_MANDATE],
    specVersion: LIMITS_SPEC_VERSION,
    issuer: input.issuer ?? VIA_PLATFORM_DID,
    validFrom: input.validFrom,
    ...(input.validUntil ? { validUntil: input.validUntil } : {}),
    credentialSubject: { id: input.subjectOrg, mandate },
    ...(input.evidence ? { evidence: input.evidence } : {}),
  };
}

/** §15.2 — an agent's entry as the mandate signs it: who, which key, and the mandate's own re-attest window. */
function agentRef(a: AgentRef | BoundKey, i: number, window?: number): AgentRef {
  if (!a.did) throw new Error(`authorizedAgents[${i}] requires did (§16.4)`);
  if (a.keyId && !a.keyId.startsWith(`${a.did}#`)) throw new Error(`authorizedAgents[${i}]: keyId (${a.keyId}) is not a key of did (${a.did})`);
  const windows = [a.maxAttestationStaleness, window].filter((w): w is number => w !== undefined);
  for (const w of windows) {
    if (!Number.isSafeInteger(w) || w <= 0) throw new Error(`authorizedAgents[${i}]: maxAttestationStaleness must be a positive whole number of seconds`);
  }
  return { did: a.did, ...(a.keyId ? { keyId: a.keyId } : {}), ...(windows.length ? { maxAttestationStaleness: Math.min(...windows) } : {}) };
}

/** §15.2 — the agents a mandate of limits binds, as it names them. */
export function agentRefsOf(credential: ViaMandateCredential): AgentRef[] {
  return (credential.credentialSubject.mandate.context.authorizedAgents ?? []).map((a) => ({
    did: a.did as string,
    ...(a.keyId ? { keyId: a.keyId } : {}),
    ...(a.maxAttestationStaleness !== undefined ? { maxAttestationStaleness: a.maxAttestationStaleness } : {}),
  }));
}

/** Is this credential a mandate of §15.2's shape? Read from its signed marker, never from its fields (§15.7). */
export function isLimitsMandate(credential: Pick<ViaMandateCredential, "specVersion">): boolean {
  return credential.specVersion === LIMITS_SPEC_VERSION;
}

/**
 * §15.2 — a §15.2 mandate's limits, as `decideLimits` reads them; null when the credential is marked 0.4 and does
 * not carry them, which no issuer should have signed.
 */
export function limitsOf(credential: ViaMandateCredential): MandateLimits | null {
  const m = credential.credentialSubject.mandate;
  if (!isLimitsMandate(credential) || !m.description || !Number.isInteger(m.maxExecutions) || !m.tools || typeof m.tools !== "object") return null;
  const removed = m as unknown as Record<string, unknown>;
  if (removed.action !== undefined || removed.enforcement !== undefined || removed.userParams !== undefined || removed.stepUp !== undefined) return null;
  return { description: m.description, maxExecutions: m.maxExecutions!, ...(m.rules ? { rules: m.rules } : {}), tools: m.tools };
}
