/**
 * v0.4 §15.2 — the mandate that binds an agent: built with its tools and their rules in place of an action, and
 * marked `specVersion: "0.4"`. It carries no `scope` and no `context` box (2026-12-18): `authorizedDids` and
 * `authorizedAgents` sit directly in the mandate. It carries no `grantorBinding` (that is its `ACCEPT` entry's), no
 * copy of a key's facts and no `credentialStatus`. One a pre-release build signed is read as it was written.
 */
import { randomUUID } from "node:crypto";
import { TYPE_VC, TYPE_VIA_MANDATE, VIA_CONTEXTS, type AgentRef, type EvidenceEntry, type Mandate, type MandateDescription, type ViaMandateCredential } from "../types.js";
import type { BoundKey } from "../agent/types.js";
import { VIA_PLATFORM_DID } from "../did/web.js";
import { limitsMandateUnknownFields, mandateEnvelopeUnknownFields, mandateLimitsIssues, type MandateLimitsContext } from "./policy.js";
import { toolKeysTwice } from "./tool.js";
import { viaTime } from "./format.js";
import { LIMITS_SPEC_VERSION, REVIEW_VERDICTS, type MandateLimits, type Review } from "./types.js";

export interface BuildLimitsMandateInput {
  credentialId?: string;
  /** Always the platform; defaults to `did:web:humanos.tech`. */
  issuer?: string;
  /** The requesting organization's DID — `credentialSubject.id`. */
  subjectOrg: string;
  /** One person: who may grant is read against the tool's `consent` or `approvers` (§15.5.3). */
  grantor: string;
  /** Who may present and verify. The subject organization is added when the list does not name it (v0.3 §12). */
  authorizedDids: string[];
  /**
   * §15.2 — the agents it binds, each by its DID and the key of it the mandate pins. At least one. A resolved key
   * (`BoundKey`) is accepted and only its `did` and `keyId` are written: the mandate copies no fact of a key.
   */
  authorizedAgents: Array<AgentRef | BoundKey>;
  /** §15.2 — its words, its number of calls, and its tools with their rules. */
  limits: MandateLimits;
  /**
   * §15.2, §15.8 — what the reviewer did before issue: the `review` of {@link reviewMandateRequest}, which the
   * issuer runs first. A request it refused is never built.
   */
  review: Review;
  evidence?: EvidenceEntry[];
  /** Written as RFC 3339 in UTC with milliseconds, whatever form it is given in (§15.11). */
  validFrom: string;
  validUntil?: string;
}

/**
 * §15.2 — build the **unsigned** mandate for an agent (no `proof`); secure it with `stampMandate`. Refused, with
 * every reason, when its limits could not be signed (`mandateLimitsIssues`): the moment to refuse a defective
 * consent is before a person is asked for it.
 */
export function buildLimitsMandate(input: BuildLimitsMandateInput, ctx: MandateLimitsContext): ViaMandateCredential {
  if (input.authorizedDids.length === 0) throw new Error("mandate requires at least one authorizedDID");
  if (!input.authorizedAgents?.length) throw new Error("this builds a mandate that binds an agent; a consent that binds none is `buildConsentMandate` (v0.4 §15)");
  if (typeof input.grantor !== "string" || !input.grantor) throw new Error("a v0.4 mandate has one grantor (v0.4 §15.5)");
  if (!input.review || !REVIEW_VERDICTS.includes(input.review.verdict)) throw new Error("a v0.4 mandate says what the reviewer did: `review { id, version, verdict }` (v0.4 §15.8)");
  if (input.review.verdict === "denied" || input.review.verdict === "unsettled") throw new Error("a request the reviewer refused is never built (v0.4 §15.2)");
  // §15.3 (decided 2026-12-31) — refused where the mandate is made: a person is never shown two lines for one tool.
  const twice = toolKeysTwice(input.limits.tools)[0];
  if (twice) throw new Error(`consent_invalid: ${twice.map((k) => `\`${k}\``).join(" and ")} are one tool, listed twice (v0.4 §15.3)`);
  const issues = [...mandateLimitsIssues(input.limits, ctx), ...v04DescriptionIssues(input.limits.description)];
  if (issues.length) throw new Error(`mandate limits invalid: ${issues.join("; ")}`);
  const authorizedDids = input.authorizedDids.includes(input.subjectOrg) ? input.authorizedDids : [...input.authorizedDids, input.subjectOrg];
  const { id, version, verdict } = input.review;
  const mandate: Mandate = {
    grantor: input.grantor,
    authorizedDids,
    authorizedAgents: input.authorizedAgents.map((a, i) => agentRef(a, i)),
    description: input.limits.description,
    maxCalls: input.limits.maxCalls,
    ...(input.limits.rules?.length ? { rules: input.limits.rules } : {}),
    tools: input.limits.tools,
    review: { ...(id ? { id } : {}), ...(version ? { version } : {}), verdict },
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
  };
}

/**
 * §15.2 — what a v0.4 description may not carry, in words: `author` is `issuer`, `requester` or `grantor` (decided
 * 2026-12-30, replacing `agent`), and `proposedBy` is the proposer's DID alone, with no `adopted` (`author` already
 * says whether the draft was kept). Empty when it holds.
 */
export function v04DescriptionIssues(description: unknown): string[] {
  const d = description as { author?: unknown; proposedBy?: unknown } | undefined;
  const issues: string[] = [];
  if (d?.author !== undefined && !V04_AUTHORS.includes(d.author as never)) issues.push(`\`description.author\` is one of ${V04_AUTHORS.join(", ")}`);
  const proposedBy = d?.proposedBy;
  if (proposedBy !== undefined && !(typeof proposedBy === "string" && proposedBy.startsWith("did:"))) issues.push("`description.proposedBy` is the proposer's DID alone, with no `adopted`");
  return issues;
}
const V04_AUTHORS = ["issuer", "requester", "grantor"] as const;

/**
 * §15.2 — v0.3 §20.2's adoption bar, written as a v0.4 mandate writes it: text the grantor accepted unchanged stays
 * the requester's (`author: "requester"`, decided 2026-12-30, replacing `agent`), and becomes the grantor's only when
 * they edited it; `proposedBy` is the proposer's DID alone. v0.3's `adoptDescription` writes `{ actor, adopted }`.
 */
export function adoptLimitsDescription(input: { draft: { text: string; lang: string }; proposedBy: string; accepted: string }): MandateDescription {
  const edited = input.accepted.trim() !== input.draft.text.trim();
  return { text: input.accepted.trim(), lang: input.draft.lang, author: edited ? "grantor" : "requester", proposedBy: input.proposedBy };
}

/**
 * §15.2 — an agent's entry as the mandate signs it: who, and which key, `{ did, keyId }`. Nothing of the key is
 * copied. An entry that names the agent by its key alone (`cnf`), or names no `keyId`, is refused `consent_invalid`
 * (decided 2026-12-30).
 */
function agentRef(a: AgentRef | BoundKey, i: number): AgentRef {
  if (!a.did) throw new Error(`authorizedAgents[${i}] requires did (§16.4)`);
  if (!a.keyId) throw new Error(`consent_invalid: authorizedAgents[${i}] names the agent's key by its id, \`keyId\`, never by \`cnf\` alone (v0.4 §15.2)`);
  if (!a.keyId.startsWith(`${a.did}#`)) throw new Error(`authorizedAgents[${i}]: keyId (${a.keyId}) is not a key of did (${a.did})`);
  return { did: a.did, keyId: a.keyId };
}

/**
 * §15.2, §15.8 (decided 2026-12-30) — what is wrong with a 0.4 mandate's `authorizedAgents`, or null: every entry is
 * `{ did, keyId }`, the key one of the DID's, and none names the agent by `cnf` or copies a fact of its key. A
 * verifier refuses such a mandate `consent_invalid`.
 */
export function agentEntriesIssue(credential: ViaMandateCredential): string | null {
  const named = credential.credentialSubject?.mandate?.authorizedAgents as unknown;
  if (named === undefined) return null;
  if (!Array.isArray(named)) return "authorizedAgents is a list";
  for (const [i, e] of named.entries()) {
    const entry = e as Record<string, unknown> | null;
    if (!entry || typeof entry !== "object") return `authorizedAgents[${i}] is an object`;
    if (typeof entry.did !== "string" || !entry.did) return `authorizedAgents[${i}] names no did`;
    if (typeof entry.keyId !== "string" || !entry.keyId) return `authorizedAgents[${i}] names no keyId`;
    if (!entry.keyId.startsWith(`${entry.did}#`)) return `authorizedAgents[${i}]'s keyId is not a key of its did`;
    const copied = Object.keys(entry).filter((k) => k !== "did" && k !== "keyId");
    if (copied.length) return `authorizedAgents[${i}] carries ${copied.join(", ")} beside did and keyId`;
  }
  return null;
}

/**
 * §15.2 — the agents a mandate binds, as it names them: `mandate.authorizedAgents`, whatever version the
 * document names, so a path that refuses an agent's mandate still refuses one it cannot read.
 */
export function agentRefsOf(credential: ViaMandateCredential): AgentRef[] {
  const named = credential.credentialSubject?.mandate?.authorizedAgents;
  const entries: ReadonlyArray<Partial<AgentRef>> = Array.isArray(named) ? named : [];
  return entries.map((a) => ({
    did: a.did as string,
    ...(a.keyId ? { keyId: a.keyId } : {}),
  }));
}

/**
 * Who may use a mandate (§15.2): `mandate.authorizedDids`. Empty when it names nobody, and for a document not marked 0.4: no version this SDK does not read
 * authorizes anyone.
 */
export function authorizedDidsOf(credential: Pick<ViaMandateCredential, "credentialSubject" | "specVersion">): string[] {
  if (!isLimitsMandate(credential)) return [];
  const named = credential.credentialSubject?.mandate?.authorizedDids;
  return Array.isArray(named) ? named : [];
}

/** Is this credential a mandate of §15.2's shape? Read from its signed marker, never from its fields (§15.7). */
export function isLimitsMandate(credential: Pick<ViaMandateCredential, "specVersion">): boolean {
  return credential.specVersion === LIMITS_SPEC_VERSION;
}

/**
 * §15.2 — a §15.2 mandate's limits, as `decideLimits` reads them; null when the credential is marked 0.4 and does
 * not carry them, carries a field that limits and that this verifier does not know (§15.7.3), or carries around its
 * body a field this specification does not write (§15.2, 2026-12-31), which no issuer should have signed. A verifier
 * refuses each `consent_invalid`.
 */
export function limitsOf(credential: ViaMandateCredential): MandateLimits | null {
  const m = credential.credentialSubject.mandate;
  if (!isLimitsMandate(credential) || !m.description || !Number.isInteger(m.maxCalls) || !m.tools || typeof m.tools !== "object") return null;
  // §15.2 (decided 2026-12-30) — `author` is `issuer`, `requester` or `grantor`: a 0.4 mandate saying `agent` is refused.
  if (v04DescriptionIssues(m.description).length) return null;
  // §15.7.3 (decided 2026-12-31) — a field that limits and that this verifier does not know, in the mandate, an agent's
  // entry, a tool's entry or a rule: refused, never skipped. v0.3's `action`, `userParams`, `enforcement` and `stepUp`,
  // `scope` and the `context` box (§15.2, 2026-12-21), `extensions` and `criticalExtensions` (§15.9) are among them.
  if (limitsMandateUnknownFields(m).length) return null;
  // §15.2 (decided 2026-12-31) — around the body, only the fields this specification writes: `termsOfUse`, a stranger
  // in `credentialSubject`, and `credentialStatus` on a mandate for an agent are refused.
  if (mandateEnvelopeUnknownFields(credential).length) return null;
  // 3.6 (decided 2026-12-21, Q14): the reviewer's verdict at issue is in the signed body, required on a mandate for
  // an agent (`unavailable` when no reviewer answered). One without it lacks what it must carry.
  const review = (m as unknown as Record<string, unknown>).review as { verdict?: unknown } | undefined;
  if (!review || typeof review !== "object" || !REVIEW_VERDICTS.includes(review.verdict as never)) return null;
  return { description: m.description, maxCalls: m.maxCalls!, ...(m.rules ? { rules: m.rules } : {}), tools: m.tools };
}
