import { viaUrn } from "../urn.js";
import { canonicalizeRFC8785 } from "../crypto/canonicalize.js";
import { computeSRI } from "../crypto/digest.js";
import { createDataIntegrityProof, verifyDataIntegrityProof, type EventType } from "../crypto/proof.js";
import type { Jwk } from "../crypto/p256.js";
import type { Confirmation, GrantorBinding } from "../grantor/binding.js";
import type { RuleEvaluation } from "../cel/evaluate.js";
import type { LimitEvaluation } from "../limits/types.js";
import { didFromUrl } from "../did/web.js";
import { isSupportedSpecVersion } from "../version.js";
import { stampMandate, type ResolvePublicKey } from "../mandate/build.js";
import {
  TYPE_VC,
  TYPE_VIA_EVENT,
  VIA_CONTEXTS,
  VIA_SPEC_VERSION,
  type SpecVersion,
  type ViaEvent,
  type ViaMandateCredential,
} from "../types.js";

/**
 * An event kind's own fields (v0.3 §2.0) — written directly in `credentialSubject`, beside the core,
 * with no wrapper object. A value that is itself a structure (a claim, a pointer, a map) stays one
 * object under its own name. §2.0's tables say which fields each kind carries; a writer writes only
 * those. There is no `actor` (a `"0.2"` field: `issuer` is the signer, §2), no `agent` wrapper (written
 * before 2026-10-11) and no `role` (never written).
 */
export interface EventFields {
  /**
   * Why the event was recorded, for the audit — any kind MAY carry it, as a code of its kind's list and never free
   * text (v0.4 §15.8.1). Required on a `REVOKE`, a `CANCEL`, an `ACTOR_SUSPENDED` and a `KEY_REVOKED`.
   */
  reason?: string;
  // ── about a mandate ──
  /**
   * §2.0 — each rule's result (`pass` | `fail` | `error` | `skip`), as the evaluator returns it. Under a v0.4 policy
   * each entry is `{ in, app?, tool?, expression, passed }`: the rule's own CEL in place of a name (v0.4 §15.8).
   */
  evaluations?: Array<RuleEvaluation | LimitEvaluation>;
  targetVerifier?: string;
  /**
   * §20.6 — `{ id, version, verdict }` of the reviewer that took part. On a `"0.4"` decision (v0.4 §15.8) it is the
   * whole of what the reviewer did: `verdict` is `agreed` | `not_enforcing` | `unavailable` | `denied` | `unsettled`.
   */
  review?: Record<string, unknown>;
  /** §9.9 — what the presenting client declared itself to be: `{ declared: true, name, version }`. */
  client?: Record<string, unknown>;
  /** v0.4 §15.8 — on a `"0.4"` `ACTION_*`: the URN of the event that recorded the decision the outcome closes. */
  viaEvent?: string;
  /** §18.2/§18.5 — with `accreditation_revoked`: why the registrar withdrew it. */
  revocationReason?: string;
  /** §21.3 — the organization's policy version a decision was checked against. */
  policyDigest?: string;
  /** §21.3 — no entry of the policy applied to the call: its `default` decided it. */
  unset?: boolean;
  /**
   * §2, §16.6 — on a `VERIFICATION_*`: the `callDigest` the call's PoP bound, the digest of its authority, tool and
   * params. Whoever holds the params can show they are the ones decided, with no copy of them on the chain.
   */
  callDigest?: string;
  /** §21.5 — on a policy-scoped event: the agent whose chain it is on (not `agent`, a legacy container). */
  agentDid?: string;
  // ── a decision under a v0.4 policy (v0.4 §15.8); it carries no `enforcement` ──
  /**
   * The key the call was decided under, as the policy and the mandate name it: `server/name`, or a capability's name
   * (v0.4 §15.8, decided 2026-12-31).
   */
  tool?: string;
  /**
   * v0.4 §15.8 (decided 2026-12-31) — the tool's name exactly as the call gave it, which the agent's proof covers
   * (`create_refund`, `Stripe/create_refund`), where it is not `tool`; absent when the two are the same.
   */
  toolAsCalled?: string;
  /** §15.3 — the digest of the definition the call was made from, which its proof covers. */
  toolDigest?: string;
  /** §7.5 — the call's inputs, whole; absent on a `params_too_large`, where `callDigest` stands for them. */
  params?: Record<string, unknown>;
  /**
   * §15.8 — `true` on a refusal made before the agent's proof held: no definition named, a proof that is wrong or
   * replayed, an agent that may not act. The event then claims no rung and no key. `true` or absent (§15.11).
   */
  callerUnproven?: true;
  /** §15.8 — with `mandate_required`, `grantor_not_allowed`, `one_call_required`: who may grant a mandate for the tool. */
  consent?: "session" | "person";
  approvers?: string[];
  /** §15.8 — with `param_undeclared`: the input the tool does not declare, as a path. */
  input?: string;
  /** In words, where a code alone would mislead: a `tool_changed` for a call that named no definition. */
  detail?: string;
  /**
   * v0.4 §14.8, §15.8 — the call's context, as Humanos established it: what the rules read (`mode`, `modelProposed`,
   * `filled` — the kinds filled into the call by parameter, never the values — and `route`), and the entry the call
   * came from (`conversation`, `seq`, `entry`). v0.4's earlier `contextEntry` is inside it (decided 2026-12-30).
   */
  context?: Record<string, unknown>;
  /** v0.4 §15.5.1 — whom the call was made for: the session's id, and the person by their DID or their address's digest. */
  madeFor?: { session?: string; person?: string };
  // ── about an organization's policy (`POLICY_PUBLISHED`, §21.2) ──
  policy?: string;
  version?: number;
  publishedBy?: string;
  /** How the member confirmed: `passkey` | `otp` (§21.2). `webauthn` is the earlier name, read as `passkey`. */
  publishedWith?: string;
  // ── a decision under a v0.4 policy, continued (v0.4 §15.7) ──
  /** Accepted so a caller may state it: every event is written `"0.4"`, the only version (11.2). */
  specVersion?: "0.4";
  /** v0.4 §15.8 — on a `"0.4"` decision only: the key that made the call and how it was graded. */
  agent?: { keyId?: string; assurance: string; binding: string; root?: string; verifiedAt?: string };
  /** §15.3, §15.7.2 — `true` when the call named no definition of the tool. `true` or absent. */
  toolUnproven?: true;
  // ── about an actor ──
  actorType?: string;
  keyId?: string;
  publicKeyJwk?: Jwk;
  publicKeyMultibase?: string;
  assurance?: string;
  binding?: string;
  root?: string;
  verifiedAt?: string;
  bootstrapAnchor?: string;
  existedSince?: string;
  attestationKind?: string;
  degradedFrom?: string;
  anchoredBy?: Record<string, unknown>;
  /** v0.3 §16.5 — on a recovery's `KEY_ROTATED`: the organization that authorized it. */
  authorizedBy?: string;
  /** v0.4 §15.8 (decided 2026-12-30) — on a recovery's `KEY_ROTATED`: the admin who acted for the organization, by their person DID. */
  recoveredBy?: string;
  predecessorId?: string;
  runtime?: Record<string, unknown>;
  evidence?: Record<string, unknown>;
  alias?: string;
  /**
   * `ACTOR_AFFILIATED` — `{ organization, validUntil? }` (§2.5): an agent acts only for the organization that operates it.
   * On a decision (`VERIFICATION_*`, v0.4 §15.8): `{ organization, affiliationEventDigest }`, the affiliation relied on.
   */
  operator?: Record<string, unknown>;
  /** `ACTOR_ACCREDITED` — the registrar's claim (§18.2, §18.3bis). */
  accreditation?: Record<string, unknown>;
  /** `ACTOR_MERGED` — `{ absorbed, aliases, keys }` (§3.6c). */
  merge?: Record<string, unknown>;
  /** `ACTOR_RETIRED` on a merge (§3.6c). */
  succeededBy?: string;
  keySuccession?: Record<string, string>;
  // ── v0.4 (2026-12-10) ──
  /** §15.2 — on `ACCEPT`: who approved and how, with a passkey's own assertion kept. Moved here from the mandate. */
  grantorBinding?: GrantorBinding;
  /**
   * v0.4 §15.2 (decided 2026-12-14, placed 2026-12-30) — on `ACCEPT` only: the end of a mandate for an agent whose
   * request named none, 24 hours after the person approves ({@link acceptedMandateEnd}), beside its binding and never
   * written into the body. A `REJECT` carries none.
   */
  validUntil?: string;
  /**
   * §13.2 — on `POLICY_PUBLISHED` and the `APP_` kinds: the member's passkey result. Only with a passkey. v0.4 §15.8
   * (decided 2026-12-30): on a recovery's `KEY_ROTATED` too, the admin's (`recoveredBy`).
   */
  confirmation?: Confirmation;
  /**
   * §15.8 — on a decision: the proof the decision checked, the `via-pop+jwt` as the call carried it, whenever one was
   * received. It shows which key made the call: for an agent whose key Humanos holds (§16.14), the one Humanos made
   * with that key (decided 2026-12-31).
   */
  pop?: string;
  /** §13.3 — on an outcome Humanos recorded: the provider's reference for the transaction. */
  providerRef?: string;
  // ── an app installed, updated, uninstalled; given to an agent, taken from it (§13.2) ──
  app?: string;
  /** The installation's own URN (`urn:via:installation:…`), named by all five. */
  installation?: string;
  publisher?: string;
  digestSRI?: string;
  installedBy?: string;
  installedWith?: string;
  updatedBy?: string;
  updatedWith?: string;
  uninstalledBy?: string;
  uninstalledWith?: string;
  assignedBy?: string;
  assignedWith?: string;
  unassignedBy?: string;
  unassignedWith?: string;
}

export interface BuildEventInput extends EventFields {
  eventId?: string;
  /**
   * What this event is ABOUT — becomes `credentialSubject.id`.
   *
   * A credential URN for a credential-scoped event, an actor DID for an actor-scoped one
   * (v0.3 §3.4). Deliberately not called `credentialId`: the wire field has always been a plain
   * subject identifier, and the old name implied a constraint the format never had.
   */
  subject: string;
  event: EventType;
  /**
   * The DID that signs the event (v0.3 §2: an event's `issuer` is its signer). Required: this builder
   * signs nothing, so it cannot know who will — `buildChainedEvent`, which signs, fills it in.
   */
  issuer: string;
  validFrom?: string;
  /** SRI of the prior event in the chain; `null` at its first event, which a `"0.4"` event then leaves out (v0.4 §15.11). */
  previousEventDigest?: string | null;
  /**
   * Content-bound: the credential to hash (e.g. a {@link ViaMandateCredential}), or a
   * precomputed digest. Any existing `proof` is stripped before hashing (spec §0.5.4).
   */
  credential?: BindableCredential;
  credentialDigest?: string;
}

/** Fields no event carries: its signer is its `issuer` (4.1). A builder refuses them rather than write them. */
const NOT_EVENT_FIELDS = ["actor", "role"] as const;

/** v0.4 §15.8.1 — why a mandate ended early: its signer chose it, the approver left, or was taken off the tool. */
export const REVOKE_REASONS = ["withdrawn", "grantor_removed", "grantor_dropped"] as const;
/**
 * v0.4 §15.8.1 (decided 2026-12-30, R1-4) — the reason of the issuer's `CANCEL`: nobody decided the draft within the
 * time the issuer publishes. Its own code: `credential_expired` keeps its one meaning, past `validUntil`.
 */
export const DRAFT_LAPSED = "draft_lapsed";
/** v0.4 §15.8.1 — a `CANCEL`'s reasons: the issuer's {@link DRAFT_LAPSED}, or the organization's `withdrawn`. */
export const CANCEL_REASONS = [DRAFT_LAPSED, "withdrawn"] as const;
/**
 * v0.4 §15.8.1, chapter 4 (decided 2026-12-30) — why a person, an organization or an agent was suspended: a cause
 * found (`fraud_suspected`), a legal hold, a key compromised, the actor's own request, and the suspension a merge
 * writes on its survivor when the absorbed actor was suspended (`absorbed_suspended`).
 */
export const ACTOR_SUSPENDED_REASONS = ["fraud_suspected", "legal_hold", "key_compromised", "requested", "absorbed_suspended"] as const;
/**
 * v0.4 §15.8.1 (decided 2026-12-31) — why a key was revoked; required. The key, or its private half, is known or
 * feared to be in other hands (`key_compromised`); two keys claim one succession (`fork_detected`, v0.3 §4); the key
 * a rotation replaced, once its overlap closed, an organization's key included (`rotation_ended`); a person turned
 * the passkey off (`passkey_deactivated`); the actor merged into another, a channel into a person included
 * (`actor_merged`, v0.3 §3.6c); its holder or the organization ended it, with no cause above (`withdrawn`). A
 * recovery (v0.3 §16.5) revokes the key it replaces as `key_compromised`. Whether one revokes what the key
 * authorized is {@link keyRevocationCascades}'s.
 */
export const KEY_REVOKED_REASONS = ["key_compromised", "fork_detected", "rotation_ended", "passkey_deactivated", "actor_merged", "withdrawn"] as const;
/**
 * v0.4 §15.8.1 (decided 2026-12-31), §15.12 — why an actor was retired, when it says: its organization changed its
 * domain (`domain_changed`), or the organization asked, from its dashboard or its API (`requested`). Optional: a
 * merge's retirement carries none, its `succeededBy` already saying why.
 */
export const ACTOR_RETIRED_REASONS = ["domain_changed", "requested"] as const;
/**
 * v0.4 §15.8.1 (decided 2026-12-31) — why a registrar wrote an accreditation, when it says: a check made again found
 * the same (`renewed`), the actor moved to a higher level (`graduated`), the organization proved another domain
 * (`domain_replaced`), or the domain's record is gone, on a withdrawal (`domain_record_missing`). Optional: the copy
 * a merge carries onto the survivor carries none.
 */
export const ACTOR_ACCREDITED_REASONS = ["renewed", "graduated", "domain_replaced", "domain_record_missing"] as const;

/** The `KEY_REVOKED` codes that also revoke what the revoked key authorized (v0.4 §15.8.1, v0.3 §16.5). */
const CASCADING_KEY_REVOKED_REASONS: readonly string[] = ["key_compromised", "fork_detected"];

/**
 * v0.4 §15.8.1, v0.3 §16.5 (decided 2026-12-31) — does a `KEY_REVOKED` with this `reason` also revoke, transitively,
 * every live key the revoked key authorized by self-service, each with its own `KEY_REVOKED` carrying
 * `key_compromised`? `true` for `key_compromised` and `fork_detected`; `false` for every other listed code, which
 * revokes that key alone. Read from the code, never from words: a code this SDK does not know, and no reason, give
 * `false` (a reader decides nothing from a code it does not know). Keys the organization authorized are never
 * revoked by it, a recovery's new key included. The actor fold does not walk the cascade: each key it reaches has its
 * own `KEY_REVOKED` on the chain.
 */
export function keyRevocationCascades(reason: unknown): boolean {
  return typeof reason === "string" && CASCADING_KEY_REVOKED_REASONS.includes(reason);
}

const given = (reason: string | undefined): reason is string => reason !== undefined && reason !== null && reason !== "";

/**
 * v0.4 §15.8.1 — a writer writes only a listed code: a `REVOKE`'s from {@link REVOKE_REASONS}, a `CANCEL`'s from
 * {@link CANCEL_REASONS}, an `ACTOR_SUSPENDED`'s from {@link ACTOR_SUSPENDED_REASONS}, a `KEY_REVOKED`'s from
 * {@link KEY_REVOKED_REASONS}; an `ACTOR_RETIRED` or an `ACTOR_ACCREDITED` that names one, from
 * {@link ACTOR_RETIRED_REASONS} or {@link ACTOR_ACCREDITED_REASONS} (decided 2026-12-31). A reader shows a code it does
 * not know and decides nothing from it, so only the writer holds to the list; what a kind requires is
 * {@link eventFieldsIssue}'s, checked first. `draft_lapsed` is the issuer's alone: the only `CANCEL` the mandate's
 * issuer signs, and never an organization's (decided 2026-12-30), checked where the credential is given.
 */
function refuseUnlisted(event: EventType, fields: EventFields, issuer: string, credential?: BindableCredential): void {
  if (event === "REVOKE" && !(REVOKE_REASONS as readonly string[]).includes(fields.reason ?? "")) {
    throw new Error(`a REVOKE says why: \`reason\` is one of ${REVOKE_REASONS.join(", ")} (v0.4 §15.8.1)`);
  }
  if (event === "CANCEL" && !(CANCEL_REASONS as readonly string[]).includes(fields.reason ?? "")) {
    throw new Error(`a CANCEL says why: \`reason\` is one of ${CANCEL_REASONS.join(", ")} (v0.4 §15.8.1)`);
  }
  if (event === "CANCEL" && credential) {
    const by = (credential as { issuer?: unknown }).issuer;
    const credentialIssuer = typeof by === "string" ? by : (by as { id?: unknown } | undefined)?.id;
    if (typeof credentialIssuer === "string" && (fields.reason === DRAFT_LAPSED) !== (issuer === credentialIssuer)) {
      throw new Error(`a CANCEL by the mandate's issuer says \`${DRAFT_LAPSED}\`, and only the issuer's does (v0.4 §15.8.1)`);
    }
  }
  // v0.4 §15.8 (decided 2026-12-30, #588) — a recovery names who made it: the organization, the admin, the admin's passkey.
  // v0.3 §16.5: an agent's own rotation names the key whose proof it was (`…#key-1`); a recovery names the organization.
  if (event === "KEY_ROTATED" && typeof fields.authorizedBy === "string" && !fields.authorizedBy.includes("#") && (typeof fields.recoveredBy !== "string" || !fields.recoveredBy.startsWith("did:") || !fields.confirmation)) {
    throw new Error("a recovery's KEY_ROTATED names the admin who made it, `recoveredBy`, and their passkey's `confirmation` beside `authorizedBy` (v0.4 §15.8)");
  }
  if (event === "ACTOR_SUSPENDED" && !(ACTOR_SUSPENDED_REASONS as readonly string[]).includes(fields.reason ?? "")) {
    throw new Error(`an ACTOR_SUSPENDED says why: \`reason\` is one of ${ACTOR_SUSPENDED_REASONS.join(", ")} (v0.4 §15.8.1)`);
  }
  if (event === "KEY_REVOKED" && !(KEY_REVOKED_REASONS as readonly string[]).includes(fields.reason ?? "")) {
    throw new Error(`a KEY_REVOKED says why: \`reason\` is one of ${KEY_REVOKED_REASONS.join(", ")} (v0.4 §15.8.1)`);
  }
  if (event === "ACTOR_RETIRED" && given(fields.reason)) {
    if (!(ACTOR_RETIRED_REASONS as readonly string[]).includes(fields.reason)) {
      throw new Error(`an ACTOR_RETIRED's \`reason\`, when it names one, is one of ${ACTOR_RETIRED_REASONS.join(", ")} (v0.4 §15.8.1)`);
    }
    // §15.8.1 — a merge's retirement carries no reason: its `succeededBy` says why. A domain change's is the one with both.
    if (fields.reason !== "domain_changed" && fields.succeededBy !== undefined) {
      throw new Error("a merge's ACTOR_RETIRED carries no `reason`: its `succeededBy` says why (v0.4 §15.8.1)");
    }
  }
  if (event === "ACTOR_ACCREDITED" && given(fields.reason) && !(ACTOR_ACCREDITED_REASONS as readonly string[]).includes(fields.reason)) {
    throw new Error(`an ACTOR_ACCREDITED's \`reason\`, when it names one, is one of ${ACTOR_ACCREDITED_REASONS.join(", ")} (v0.4 §15.8.1)`);
  }
}

/**
 * A field a kind requires, missing: the code, or `null`. A writer refuses to build such an event and a reader refuses
 * it (`verifyEvent`).
 *  - `REVOKE` names why the mandate ended early, as a code (4.6; decided 2026-12-21, Q22), and so does a `CANCEL`
 *    (v0.4 §15.8.1, decided 2026-12-30: "a `CANCEL` without a reason is refused"). Either without one is refused
 *    `reason_required` (v0.4 §15.8.1 and §15.8's list of codes, decided 2026-12-31). So is a `KEY_REVOKED` without one
 *    (v0.4 §15.8.1, decided 2026-12-31). A code the reader does not know is still a reason: it is shown, not refused (4.5).
 *  - `ACCEPT` carries the grantor's binding, with how and when the person authenticated (3.9; decided 2026-12-21,
 *    Q21): on a session the person signed in to earlier too, as that sign-in's `method` and `verifiedAt`. A binding
 *    without `verifiedAt` is accepted only with `method: "otp"` on an `ACCEPT` whose `validFrom` is before
 *    {@link RELEASE_1_FROM}, release 1's date (v0.4 §15.2, decided 2026-12-23 and 2026-12-31): one rewritten from
 *    before {@link SIGN_IN_RECORDED_FROM}, or from after it with a sign-in nothing kept. Any other is refused
 *    `grantor_binding_required`, and so is a `verifiedAt` that is not a time's text (a field with no value is absent,
 *    §15.11).
 */
export function eventFieldsIssue(
  cs: { event?: string; reason?: unknown; grantorBinding?: unknown },
  validFrom?: string,
): string | null {
  if ((cs.event === "REVOKE" || cs.event === "CANCEL" || cs.event === "KEY_REVOKED") && (typeof cs.reason !== "string" || cs.reason === "")) return "reason_required";
  if (cs.event === "ACCEPT") {
    const b = cs.grantorBinding as { method?: unknown; verifiedAt?: unknown } | undefined;
    if (!b || typeof b !== "object" || typeof b.method !== "string") return "grantor_binding_required";
    const dated = typeof b.verifiedAt === "string" && b.verifiedAt !== "";
    const undatedCode = b.verifiedAt === undefined && b.method === "otp" && _beforeRelease1(validFrom);
    if (!dated && !undatedCode) return "grantor_binding_required";
  }
  return null;
}

/** v0.4 §15.2 — how long a mandate for an agent whose request named no end lasts after the person approves it. */
export const ACCEPTED_MANDATE_LIFETIME_MS = 24 * 60 * 60 * 1000;

/**
 * v0.4 §15.2 (decided 2026-12-14, placed 2026-12-30) — the `validUntil` an `ACCEPT` carries: 24 hours after the
 * approval, for a mandate that binds an agent and names no end of its own; `undefined` for any other, whose end (or
 * none) is the body's.
 */
export function acceptedMandateEnd(mandate: { validUntil?: unknown; credentialSubject?: { mandate?: { authorizedAgents?: unknown } } }, acceptedAt: string | Date): string | undefined {
  const agents = mandate.credentialSubject?.mandate?.authorizedAgents;
  if (!Array.isArray(agents) || agents.length === 0 || mandate.validUntil !== undefined) return undefined;
  const at = new Date(acceptedAt).getTime();
  if (Number.isNaN(at)) throw new TypeError("VIA: the approval's time is a time (v0.4 §15.2)");
  return new Date(at + ACCEPTED_MANDATE_LIFETIME_MS).toISOString();
}

/**
 * The day the issuer began recording how and when a person signed in (3.9; decided 2026-12-23). An `ACCEPT` from
 * before it, rewritten as v0.4, carries `method: "otp"` and no `verifiedAt`: every decision then rested on a code.
 * It is when the sign-in log began, no longer the bound of the check: a binding without `verifiedAt` is accepted until
 * {@link RELEASE_1_FROM} (v0.4 §15.2, decided 2026-12-31).
 */
export const SIGN_IN_RECORDED_FROM = "2026-09-01T00:00:00.000Z";

/**
 * Release 1's date (v0.4 §15.2, decided 2026-12-31). An `ACCEPT` whose `validFrom` is before it may carry
 * `method: "otp"` with no `verifiedAt`: one from before {@link SIGN_IN_RECORDED_FROM}, or one from since whose sign-in
 * neither the event, the consent's body nor the sign-in log kept. Every `ACCEPT` from it on carries its sign-in's time.
 *
 * **A placeholder until Artur fixes release 1's date**: the specification writes 2027-02-01 until then. Moving it
 * changes which `ACCEPT`s verify, so it moves only with the specification.
 */
export const RELEASE_1_FROM = "2027-02-01T00:00:00.000Z";

/** A credential to content-bind against — a mandate, an event, or any VC-shaped object. */
export type BindableCredential = Record<string, unknown> | object;

/**
 * Compute the content-binding digest of a credential (spec §0.5.4):
 * `SRI(canonicalizeRFC8785(credential-without-proof))`.
 */
export function credentialDigestOf(credential: BindableCredential): string {
  return computeSRI(canonicalizeRFC8785({ ...(credential as Record<string, unknown>), proof: undefined }));
}

/**
 * Build the **unsigned** `VIAEvent` (spec §0.5). When `credential` is given, the event
 * is content-bound: its `credentialDigest` is computed over the proofless credential.
 * Otherwise it is reference-bound (commits only to `credentialSubject.id`).
 */
export function buildEvent(input: BuildEventInput): ViaEvent {
  const { eventId, subject, event, issuer, validFrom, previousEventDigest, credential, credentialDigest: given, specVersion: _stated, ...fields } = input;
  for (const name of NOT_EVENT_FIELDS) {
    if (name in fields) throw new Error(`an event carries no \`${name}\`: its signer is its issuer`);
  }
  // Never defaulted: an event that says Humanos and is signed by someone else is refused by a verifier.
  if (!issuer) throw new Error("an event states its issuer — the DID that signs it");
  const missing = eventFieldsIssue({ event, ...fields }, validFrom);
  if (missing) throw new Error(`${event} refused: ${missing}`);
  if (fields.validUntil !== undefined) {
    if (event !== "ACCEPT") throw new Error(`${event} refused: only an ACCEPT carries a mandate's end, \`validUntil\` (v0.4 §15.2)`);
    if (Number.isNaN(Date.parse(fields.validUntil))) throw new Error("ACCEPT refused: `validUntil` is a time (v0.4 §15.2)");
    // A time is written in UTC with milliseconds, whatever form it was given in.
    fields.validUntil = new Date(fields.validUntil).toISOString();
  }
  refuseUnlisted(event, fields, issuer, credential);
  const credentialDigest = given ?? (credential ? credentialDigestOf(credential) : undefined);
  // The kind's own fields, directly in credentialSubject (§2.0); an absent or empty value is left out.
  const detail = Object.fromEntries(
    Object.entries(fields).filter(([, v]) => v !== undefined && v !== null && v !== ""),
  );
  return {
    "@context": [...VIA_CONTEXTS],
    id: eventId ?? viaUrn("event"),
    type: [TYPE_VC, TYPE_VIA_EVENT],
    specVersion: VIA_SPEC_VERSION as SpecVersion,
    issuer,
    // A time is written in UTC with milliseconds, whatever form it was given in.
    validFrom: (validFrom ? new Date(validFrom) : new Date()).toISOString(),
    credentialSubject: {
      id: subject,
      event,
      ...(credentialDigest ? { credentialDigest } : {}),
      // v0.4 §15.11 — a field with no value is absent, never `null`: the first event of a chain carries no
      // `previousEventDigest`.
      ...(previousEventDigest !== undefined && previousEventDigest !== null ? { previousEventDigest } : {}),
      ...detail,
    },
  };
}

/**
 * Sign a `VIAEvent` with `eddsa-jcs-2022` (spec §0.5.2). The event *kind* lives in the
 * signed body (`credentialSubject.event`), so no `event` tag is added to the proof.
 */
/** The signing material for an event/proof — a raw Ed25519 seed + its verification method. */
export interface EventSigner {
  privateKey: Uint8Array;
  verificationMethod: string;
  created?: string;
}

export function signEvent(event: ViaEvent, signer: EventSigner): ViaEvent {
  const proof = createDataIntegrityProof({
    document: event as unknown as Record<string, unknown>,
    privateKey: signer.privateKey,
    verificationMethod: signer.verificationMethod,
    proofPurpose: "assertionMethod",
    ...(signer.created ? { created: signer.created } : {}),
  });
  return { ...event, proof };
}

/**
 * Verify a `VIAEvent`'s signature. When the event is content-bound and the referenced
 * `credential` is supplied, also recompute and compare `credentialDigest` (spec §0.5.4).
 */
export async function verifyEvent(
  event: ViaEvent,
  resolvePublicKey: (vmId: string) => Uint8Array | Promise<Uint8Array>,
  opts?: { credential?: BindableCredential },
): Promise<{ valid: boolean; reason?: string }> {
  // 1.8 (decided 2026-12-21, E6): `proof` is required; an event without one is refused as one whose signature does not verify.
  if (!event.proof) return { valid: false, reason: "signature_invalid" };
  // 11.2 — an event of another version is refused before its signature is read.
  if (!isSupportedSpecVersion(event.specVersion)) return { valid: false, reason: "spec_version_unsupported" };
  // What was signed, not only who signed it: a correctly signed artifact of another kind is not an event.
  if (!Array.isArray(event.type) || !event.type.includes(TYPE_VIA_EVENT)) return { valid: false, reason: "type_invalid" };
  const missing = eventFieldsIssue(event.credentialSubject as never, event.validFrom);
  if (missing) return { valid: false, reason: missing };
  let sigValid: boolean;
  try {
    const key = await resolvePublicKey(event.proof.verificationMethod);
    sigValid = verifyDataIntegrityProof(event as unknown as Record<string, unknown>, event.proof, key);
  } catch (e) {
    return { valid: false, reason: (e as Error).message };
  }
  if (!sigValid) return { valid: false, reason: "signature_invalid" };
  const digest = event.credentialSubject.credentialDigest;
  if (digest && opts?.credential && credentialDigestOf(opts.credential) !== digest) {
    return { valid: false, reason: "credentialDigest_mismatch" };
  }
  return { valid: true };
}

/**
 * Verify the ordering of a credential's event chain (spec §0.5.4): each event's
 * `previousEventDigest` must equal `SRI(canonicalizeRFC8785(prior-event))` (the full prior
 * event, including its proof). The first event's `previousEventDigest` may be absent (v0.4 §15.11), null or a
 * root; a later event's, absent or null, is a mismatch. Returns the first ordering failure.
 */
export async function walkEventChain(events: ViaEvent[]): Promise<{ ok: boolean; reason?: string }> {
  for (let i = 1; i < events.length; i++) {
    const expected = eventChainLink(events[i - 1]!);
    if (previousEventLink(events[i]!) !== expected) {
      return { ok: false, reason: `previousEvent_mismatch_at_${i}` };
    }
  }
  return { ok: true };
}

/** Who signed an event (v0.3 §2): its `issuer`. */
export function signerOf(e: ViaEvent): string {
  return e.issuer ?? (e.proof ? didFromUrl(e.proof.verificationMethod) : "");
}

/**
 * v0.4 §15.11 — the link an event names to the one before it: its `previousEventDigest`, or the `previousEvent` of an
 * event signed before the renames of 2026-12-18, read as signed until the rewrite renames it (§15.7). `null` when it
 * names none; `undefined`, which no link equals, when it names both.
 */
export function previousEventLink(e: ViaEvent): string | null | undefined {
  const cs = e.credentialSubject as { previousEventDigest?: string | null; previousEvent?: string | null };
  if (cs.previousEventDigest !== undefined && cs.previousEvent !== undefined) return undefined;
  return cs.previousEventDigest ?? cs.previousEvent ?? null;
}

/** The next event's `previousEventDigest` — `SRI(JCS(the whole prior signed event))` (spec §0.5.4). */
export function eventChainLink(prior: ViaEvent): string {
  return computeSRI(canonicalizeRFC8785(prior));
}

export interface EventAudit {
  urn: string;
  event: EventType;
  /** Who asserted the event — its signer, its `issuer` (v0.3 §2). Kept under this name because readers (the platform's API) show it. */
  actor: string;
  issuer: string;
  validFrom: string;
  /** Content-bound (commits to the credential's bytes via credentialDigest) vs reference-bound. */
  contentBound: boolean;
  /** The event's own signature verifies against the resolved signer key. */
  signatureValid: boolean;
  /** previousEventDigest == SRI(JCS(prior event)) — null-at-root; the tamper-evidence link. */
  chainLinkValid: boolean;
}

export interface ChainAudit {
  credentialUrn: string;
  /** The chain is intact AND every event's signature + link verified. */
  ok: boolean;
  /** Present when not ok — the walkEventChain reason, or a signature/link failure marker. */
  reason?: string;
  eventCount: number;
  events: EventAudit[];
}

/**
 * Audit a credential's `VIAEvent` chain (spec §0.5.4) — the audit-side reader, kept OFF the verify
 * critical path. Given the events in chain order (root first), it (1) walks the `previousEventDigest`
 * links (`walkEventChain` — the tamper-evidence: altering any event's bytes changes its SRI and
 * breaks the next link) and (2) re-verifies each event's signature against its resolved signer key.
 * Pure — the caller loads the events and supplies `resolvePublicKey` (do the I/O outside). A resolver
 * failure or a bad signature surfaces as `signatureValid: false`, never a throw.
 */
export async function auditEventChain(
  credentialUrn: string,
  events: ViaEvent[],
  resolvePublicKey: ResolvePublicKey,
): Promise<ChainAudit> {
  const walk = await walkEventChain(events);

  const audited: EventAudit[] = [];
  for (let i = 0; i < events.length; i++) {
    const e = events[i]!;
    const cs = e.credentialSubject;
    const prevLink = previousEventLink(e);
    const chainLinkValid = i === 0 ? prevLink === null : prevLink === eventChainLink(events[i - 1]!);

    let signatureValid = false;
    try {
      signatureValid = (await verifyEvent(e, resolvePublicKey)).valid;
    } catch {
      signatureValid = false;
    }

    audited.push({
      urn: e.id,
      event: cs.event,
      actor: signerOf(e),
      issuer: e.issuer,
      validFrom: e.validFrom,
      contentBound: cs.credentialDigest != null,
      signatureValid,
      chainLinkValid,
    });
  }

  const allValid = audited.every((a) => a.signatureValid && a.chainLinkValid);
  // 11.2 — one event of another version and the chain is refused; verifyEvent already marked it invalid.
  const versionOk = events.every((e) => isSupportedSpecVersion(e.specVersion));
  const ok = walk.ok && allValid && versionOk;
  return {
    credentialUrn,
    ok,
    reason: ok ? undefined : !versionOk ? "spec_version_unsupported" : !walk.ok ? walk.reason : "signature_or_link_invalid",
    eventCount: events.length,
    events: audited,
  };
}

// ============================================================================
// Chained construction — build + sign an event linked to its predecessor, and
// the issuance consent ceremony (spec §0.9). Pure; the caller supplies keys.
// ============================================================================

export interface BuildChainedEventInput extends EventFields {
  /** What this event is about — a credential URN or an actor DID. See {@link BuildEventInput.subject}. */
  subject: string;
  /** The event's own `id` (URN); defaults to a fresh `urn:via:event:<uuid>`. Set to reuse a
   *  pre-generated URN (e.g. the response's receipt URN) so the emitted event stays referable. */
  eventId?: string;
  event: EventType;
  /** The signer's DID (v0.3 §2); defaults to the DID of `signer.verificationMethod` — whoever signs. */
  issuer?: string;
  /** Content-bound (ISSUE/ACCEPT/REJECT): the proofless credential to hash, or a precomputed digest. */
  credential?: Record<string, unknown>;
  credentialDigest?: string;
  /** The prior SIGNED event to chain from; `null` at the chain's first event; omit to leave the link off. */
  previous?: ViaEvent | null;
  /** The event instant (`validFrom`); defaults to now. */
  validFrom?: string;
  signer: EventSigner;
}

/**
 * Build + sign a `VIAEvent`, chained to `previous` (`previousEventDigest = SRI(prior)`; at root `null`, or absent on a
 * `"0.4"` event, v0.4 §15.11).
 * Content-bound when `credential`/`credentialDigest` is given, else reference-bound. Pure.
 */
export function buildChainedEvent(input: BuildChainedEventInput): ViaEvent {
  const previousEventDigest =
    input.previous === undefined
      ? undefined
      : input.previous === null
        ? null
        : eventChainLink(input.previous);
  const { previous: _previous, signer, issuer, eventId, validFrom, credential, credentialDigest, ...rest } = input;
  const unsigned = buildEvent({
    ...rest,
    ...(eventId ? { eventId } : {}),
    // §2: the signer is the issuer — by default whoever's key signs.
    issuer: issuer ?? didFromUrl(signer.verificationMethod),
    ...(validFrom ? { validFrom } : {}),
    ...(credential ? { credential } : {}),
    ...(credentialDigest ? { credentialDigest } : {}),
    ...(previousEventDigest !== undefined ? { previousEventDigest } : {}),
  });
  return signEvent(unsigned, signer);
}

/** One signing party (issuer or grantor) — its DID + Ed25519 key. */
export interface IssuanceParty {
  /** The party's DID: its event's `issuer`, since it signs (v0.3 §2). */
  actor: string;
  verificationMethod: string;
  privateKey: Uint8Array;
  /** Instant this party's event/proof is stamped with (`validFrom` + proof `created`). */
  at?: string;
}

export interface IssuanceInput {
  /** The proofless wire mandate (its `id` is the credential URN). */
  mandate: ViaMandateCredential;
  issuer: IssuanceParty;
  /** Each grantor's decision, in order. An `ACCEPT` carries the grantor's binding (3.9; decided 2026-12-21, Q21). */
  grantors: (IssuanceParty & { accepted: boolean; grantorBinding?: GrantorBinding })[];
  stamp: { verificationMethod: string; privateKey: Uint8Array; at?: string };
}

export interface IssuanceResult {
  /** The content-bound event chain: ISSUE (root) then one ACCEPT/REJECT per grantor. */
  events: ViaEvent[];
  /** The securing STAMP proof for the credential, or `null` when a REJECT terminated the ceremony. */
  stampProof: Record<string, unknown> | null;
  status: "ACTIVE" | "REJECTED";
}

/**
 * Build the v0.2 issuance artifacts (spec §0.5/§0.9): the content-bound event chain
 * ISSUE→ACCEPT/REJECT…, and the securing `STAMP` — emitted only when the policy is satisfied
 * (all grantors ACCEPT, zero REJECT). A REJECT terminates the ceremony: no STAMP, status REJECTED.
 * Pure — the caller persists `events` (as rows) + `stampProof` (the credential's `proof`).
 */
export function buildIssuanceEvents(input: IssuanceInput): IssuanceResult {
  const urn = input.mandate.id;
  const events: ViaEvent[] = [];

  let prev: ViaEvent | null = null;
  const issue = buildChainedEvent({
    subject: urn,
    event: "ISSUE",
    issuer: input.issuer.actor,
    credential: input.mandate as unknown as Record<string, unknown>,
    previous: null,
    validFrom: input.issuer.at,
    signer: {
      privateKey: input.issuer.privateKey,
      verificationMethod: input.issuer.verificationMethod,
      created: input.issuer.at,
    },
  });
  events.push(issue);
  prev = issue;

  let anyReject = false;
  for (const g of input.grantors) {
    // v0.4 §15.2 — a mandate for an agent with no end of its own ends 24 hours after the approval, on the ACCEPT.
    const end = g.accepted ? acceptedMandateEnd(input.mandate as never, g.at ?? new Date()) : undefined;
    const ev = buildChainedEvent({
      subject: urn,
      event: g.accepted ? "ACCEPT" : "REJECT",
      issuer: g.actor,
      ...(g.accepted && g.grantorBinding ? { grantorBinding: g.grantorBinding } : {}),
      ...(end ? { validUntil: end } : {}),
      credential: input.mandate as unknown as Record<string, unknown>,
      previous: prev,
      validFrom: g.at,
      signer: { privateKey: g.privateKey, verificationMethod: g.verificationMethod, created: g.at },
    });
    events.push(ev);
    prev = ev;
    if (!g.accepted) anyReject = true;
  }

  const status = anyReject ? "REJECTED" : "ACTIVE";
  const stampProof = anyReject
    ? null
    : (stampMandate(input.mandate, {
        privateKey: input.stamp.privateKey,
        verificationMethod: input.stamp.verificationMethod,
        created: input.stamp.at,
      }).proof as unknown as Record<string, unknown>);

  return { events, stampProof, status };
}

/** Written to fail closed: an event with no readable time is not from before release 1. */
function _beforeRelease1(validFrom: string | undefined): boolean {
  const at = validFrom === undefined ? NaN : Date.parse(validFrom);
  return at < Date.parse(RELEASE_1_FROM);
}
