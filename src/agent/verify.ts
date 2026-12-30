// Agent-binding verification (§16.7) and what the v0.4 call verifier (`verifyLimitsCall`, verify-limits.ts) shares
// with it:
//  • verifyAgentBinding — the PoP identity checks A1–A6 (pure; returns the validated rung as an `agent.*` env).
//    The rung floor is a rule over `agent.*`, not a separate check (§16.8 / C1).
import { callDigest, decodePoP, limitsCallDigest, limitsOutcomeCallDigest, limitsUnprovenCallDigest, verifyPoPSignature } from "./pop.js";
import { jwkThumbprint } from "../crypto/p256.js";
import type { AccreditationRevocationReason } from "../operator/types.js";
import { instantText, type AgentReasonCode, type Assurance, type Binding, type BoundKey, type Root } from "./types.js";
import type { CredentialStatus, MandateDescription, ViaMandateCredential } from "../types.js";
import type { ResolvePublicKey } from "../mandate/build.js";

/** The validated rung, surfaced into the CEL context as `agent.*` (§16.8). */
export interface AgentEnv {
  assurance: Assurance;
  binding: Binding;
  root?: Root;
  /** RFC 3339 in UTC with milliseconds (§6.4); absent when the key's evidence carries no readable date. */
  verifiedAt?: string;
  /** The entry's `did` (§16.4) — identity for rules (`agent.did`), never authentication. */
  did?: string;
  /** The selected key's id, as the decision's record names it — present on an id-pinned entry. */
  keyId?: string;
}

export interface PopCheckInput {
  /**
   * Whose key is presenting — `agent` (the default), `person` or `organization`. Selects the permitted
   * PoP algorithms (§16.6): agents ES256-only because §16.2 chose P-256 for keys the ISSUER
   * controls; a person's authenticator chooses for them, so RS256 and EdDSA are permitted there.
   */
  actorType?: string;
  authorizedAgents: BoundKey[];
  pop: string; // the via-pop+jwt JWS
  verifier: string; // aud
  /** The mandate the call is made under — or, with no mandate, `policy` (§21.4). Exactly one. */
  mandate?: string;
  /** §21.4 — the organization's policy, by URN, for a call with no mandate. */
  policy?: string;
  tool: string;
  params: Record<string, unknown>;
  /** v0.4 §15.3 — under a v0.4 policy: the digest of the definition the call was made from, which the proof covers. */
  toolDigest?: string;
  /** v0.4 §15.7.2 — `true` for an agent that proves no definition: the proof is over `limitsUnprovenCallDigest`. */
  toolUnproven?: true;
  /**
   * v0.4 §15.8 — `true` for a signed call that names no tool definition by design, an outcome report: the proof is
   * over `limitsOutcomeCallDigest`. Never together with `toolDigest` or `toolUnproven`.
   */
  noTool?: true;
}
export interface PopCheckDeps {
  /**
   * A5 — single-use/freshness of the PoP nonce; returns 'ok' or a deny reason. REQUIRED (0.3.6): without
   * it a captured PoP replays for as long as its other checks hold, and the verifier would not know.
   */
  validateNonce: (nonce: string, mandate: string) => string | Promise<string>;
  now?: Date;
}

/** The authority a PoP is bound to: the mandate's id, or with no mandate the policy's URN (§21.4). */
function boundAuthority(input: Pick<PopCheckInput, "mandate" | "policy">): string {
  const authority = input.mandate ?? input.policy;
  if (!authority || (input.mandate && input.policy)) {
    throw new TypeError("VIA: a PoP is bound to a mandate or, with no mandate, to a policy — exactly one (v0.3 §21.4)");
  }
  return authority;
}

/** A verifier wired without A5 is misconfigured, not presented a bad call: thrown, never a deny on the agent. */
function requireNonceCheck(deps: { validateNonce?: unknown }): void {
  if (typeof deps.validateNonce !== "function") {
    throw new TypeError("VIA: verifying a PoP requires deps.validateNonce (v0.3 §16.7 A5) — no nonce check is wired");
  }
}
export interface PopCheckResult {
  ok: boolean;
  reason?: AgentReasonCode;
  agent?: AgentEnv;
  boundKey?: BoundKey;
  /** §16.6 — the `callDigest` the PoP bound, checked: the call's fingerprint a decision event records (§2). */
  callDigest?: string;
}

/** Chapter 7.4, checks 6 to 8 — decode, select the bound key, verify the signature, `aud`, the nonce, `callDigest`. */
export async function verifyAgentBinding(input: PopCheckInput, deps: PopCheckDeps): Promise<PopCheckResult> {
  requireNonceCheck(deps ?? {});
  // A call under a policy says what it was made from: only an agent's change to its own keys names neither.
  if (input.policy && input.noTool !== true && input.toolUnproven !== true && input.toolDigest === undefined) {
    throw new TypeError("VIA: a call under a policy carries its tool's digest, or says it is unproven (v0.4 §15.3, chapter 7.2)");
  }
  // One kind of call, one hash: a caller that says two kinds at once is miswired, and guessing one would let a
  // proof made for the other pass. Thrown before the nonce is spent.
  if (input.noTool === true && (input.toolDigest !== undefined || input.toolUnproven === true)) {
    throw new TypeError("VIA: a call that names no tool (an outcome report) carries no toolDigest and no toolUnproven (v0.4 §15.8)");
  }
  const d = decodePoP(input.pop); // A1: typ/alg/structure
  if (!d.ok || !d.payload || !d.jkt) return { ok: false, reason: d.reason ?? "pop_invalid" };

  const bk = input.authorizedAgents.find((k) => jwkThumbprint(k.cnf.jwk) === d.jkt); // A2
  if (!bk) return { ok: false, reason: "agent_not_bound" };

  if (!(await verifyPoPSignature(input.pop, bk.cnf.jwk))) return { ok: false, reason: "pop_invalid" }; // A3
  if (d.payload.aud !== input.verifier) return { ok: false, reason: "aud_mismatch" }; // A4

  const authority = boundAuthority(input);
  const named = input.policy ? { policy: input.policy } : { mandate: authority };
  const nonce = await deps.validateNonce(d.payload.nonce, authority); // A5
  if (nonce !== "ok") return { ok: false, reason: nonce as AgentReasonCode };

  const expected =
    input.noTool === true ? limitsOutcomeCallDigest(named, input.tool, input.params)
    : input.toolUnproven === true ? limitsUnprovenCallDigest(named, input.tool, input.params)
    : input.toolDigest !== undefined ? limitsCallDigest(named, input.tool, input.params, input.toolDigest)
    : callDigest(authority, input.tool, input.params);
  if (d.payload.callDigest !== expected) {
    return { ok: false, reason: "call_digest_mismatch" }; // A6
  }

  return { ok: true, boundKey: bk, agent: agentEnvOf(bk), callDigest: expected };
}

/** §16.8 — the validated rung of the entry whose key signed, as the CEL `agent.*` reads it. */
export function agentEnvOf(bk: BoundKey): AgentEnv {
  const verifiedAt = instantText(bk.verifiedAt);
  return {
    assurance: bk.assurance,
    binding: bk.binding,
    root: bk.root,
    ...(verifiedAt !== undefined ? { verifiedAt } : {}),
    ...(bk.did ? { did: bk.did } : {}),
    ...(bk.keyId ? { keyId: bk.keyId } : {}),
  };
}

export interface CredentialRecordLike {
  status: CredentialStatus;
  /**
   * §19.5 — the issuer's record says the grant is SPENT: its `maxCalls` bound was used up. An
   * inactive record with this set denies `max_calls_reached`, not `credential_revoked` — used
   * exactly as agreed is not withdrawn. Only the issuer knows; a status bit alone cannot say why.
   */
  exhausted?: boolean;
  validFrom?: string;
  validUntil?: string;
  authorizedDids?: string[];
}

/** The dependencies {@link verifyLimitsCall} takes from here. */
export interface AgentDirectDeps {
  /**
   * v0.3 §8 step 1 — resolves the Humanos key the mandate's STAMP names. The mandate is checked
   * against its own STAMP before anything else: a body edited after issuance is
   * `credential_stamp_invalid`, never verified.
   */
  resolvePublicKey: ResolvePublicKey;
  /**
   * §20.6 — the semantic reviewer. WHICH reviewer is the verifier's own: the mandate says one is
   * required, not who. Absence is not silence — a call that needs one, presented to a verifier with
   * no reviewer wired, is `reviewer_unavailable`, a deny.
   */
  review?: (input: SemanticReviewInput) => SemanticReviewVerdict | Promise<SemanticReviewVerdict>;
  now?: Date;
  /**
   * v0.3 §9.3 — EXTENDED `agent.*` fields (bootstrapAnchor, status, …) merged
   * into the CEL env beside the shipped assurance/binding. There is no separate
   * `actor.*` namespace: the artifact is actor-generic, projections are
   * role-specific.
   *
   * The PoP's own fields WIN over these: `assurance`, `binding`, `root`, `verifiedAt` and `did` come
   * from the entry whose key just signed (§9.1bis rule 1), and an extra carrying an actor summary
   * must not replace them.
   */
  agentEnvExtras?: Record<string, unknown>;
  /**
   * v0.3 §18.5 — the presenting actor's OPERATOR's `accreditation` (its own, when it has no
   * operator), projected as `accreditation.*`. A loader, called only when a rule references
   * `accreditation`, so the extra actor resolution costs nothing otherwise. A rule that references
   * it while no loader is supplied errors in CEL and therefore denies (fail closed, §16.8).
   */
  loadAccreditation?: () => AccreditationLoad | Promise<AccreditationLoad>;
}

/** The fields of `accreditation.*` a rule may read — v0.3 §18.6, a closed list. */
export const ACCREDITATION_ENV_FIELDS = ["level", "method", "registrar", "verifiedAt"] as const;

/**
 * What a rule sees of an accreditation (v0.3 §18.6): the four listed fields and nothing a loader
 * happens to return beside them. A field one verifier projects and another does not makes the same
 * mandate allow here and deny there, so the list is closed HERE, where every loader's answer passes.
 *
 * Two that are deliberately absent: when the claim lapses — O4 denies an expired claim before any
 * rule runs, so a rule has nothing to decide — and the operator's organization, which is
 * `agent.operator.organization` (§9.3), a relationship and not a standing.
 */
export function projectAccreditation(loaded: Record<string, unknown>): Record<string, unknown> {
  const env: Record<string, unknown> = {};
  for (const field of ACCREDITATION_ENV_FIELDS) {
    const value = field === "verifiedAt" ? instantText(loaded[field] as string | number | undefined) : loaded[field];
    if (value !== undefined && value !== null) env[field] = value;
  }
  // An accreditation with no level is the bottom of the ladder, never an object a rank cannot read.
  if (env.level === undefined) env.level = "unverified";
  return env;
}

/**
 * What the accreditation loader may answer (v0.3 §18.5): the env to evaluate, nothing at all, or a
 * FAILURE that denies.
 *
 * O1–O4 are ordered and "the first failure denies" — so an expired or revoked operator credential
 * cannot be projected as data and left for a rule to notice. Quietly downgrading it to `unverified`
 * would pass any floor written at `unverified`, which is the opposite of what decay means.
 */
export type AccreditationLoad =
  | Record<string, unknown>
  | undefined
  // `revocationReason` with `accreditation_revoked`: why a registrar withdrew it for cause (v0.3 §18.2).
  | { denied: true; reason: string; revocationReason?: AccreditationRevocationReason };

/** §20.6 — what a reviewer is asked. The words, their author, and the call. */
export interface SemanticReviewInput {
  description: MandateDescription;
  tool: string;
  params: Record<string, unknown>;
  mandate: string;
}

/**
 * §20.6 — what a reviewer answers.
 *
 * `unavailable` is a first-class verdict rather than a thrown error, because it decides something:
 * it is the one answer that must never become `allow`.
 */
export interface SemanticReviewVerdict {
  /**
   * `unreadable` (v0.4 §15.2): the reviewer is in service and cannot read THIS request — its description or its
   * call, or their size. It is never an outage: a caller must not be able to choose when it goes unreviewed.
   */
  verdict: "entailed" | "not_entailed" | "escalate" | "unavailable" | "unreadable";
  reviewer?: { id: string; version?: string };
  reason?: string;
}

export interface HeldMandate {
  /** The body the verifier LOADED by its id, untouched: its STAMP is checked here, so any edit is refused. */
  mandate: ViaMandateCredential;
  /** Its trusted record: status, dates, audience. */
  record: CredentialRecordLike;
  /**
   * §16.7 step 0 — the mandate's `authorizedAgents`, each resolved through its CURRENT actor, as
   * a call's candidates are. Required when the mandate binds agents.
   */
  candidates?: BoundKey[];
  /** A refusal the verifier reached on its own record of the mandate before the SDK reads it (a cancelled request). */
  denied?: string;
  /**
   * v0.4 §15.2 (decided 2026-12-14, placed 2026-12-30) — the `validUntil` on the mandate's `ACCEPT` entry: the end of a
   * mandate for an agent whose body names none. A verifier reads the body's `validUntil`, else this, and refuses a
   * mandate for an agent that has neither (`consent_invalid`).
   */
  acceptValidUntil?: string;
}

/**
 * v0.3 §9.3 — what rules read of the agent: the projection and the presenting key's rung, never its `keyId`. A key's id
 * changes when it rotates and a raw-key pin has none, so a rule over it would start denying; the decision event records
 * it as `agent.keyId`, from the PoP's result (2026-10-26).
 */
export function _celAgent(extras: Record<string, unknown> | undefined, agent: AgentEnv | undefined): Record<string, unknown> {
  const { keyId: _keyId, ...rule } = { ...(extras ?? {}), ...agent } as Record<string, unknown>;
  return rule;
}
