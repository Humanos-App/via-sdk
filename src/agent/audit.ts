// Agent audit — the §16.9 signed VIAEvents. Each verification is a reference-bound `VIAEvent`
// carrying the rung evidence, so the audit answers *which rung* acted, not only *what* was
// decided. Its fields sit directly in `credentialSubject` (v0.3 §2.0), and the verifier whose
// decision it is signs it — its `issuer` (§2). A decision under a v0.4 policy is written by
// `buildLimitsVerificationEvent`, in v0.4's names (v0.4 §15.8). Registration is the actor's `ACTOR_REGISTERED`
// (§3.4); v0.2's `AGENT_REGISTERED` is read on v0.2-signed chains and never written.
import { buildEvent, signEvent, type EventFields, type EventSigner } from "../event/build.js";
import type { ViaEvent } from "../types.js";
import type { RuleEvaluation } from "../cel/evaluate.js";
import type { AgentEnv } from "./verify.js";
import type { LimitsCallResult } from "./verify-limits.js";

/**
 * §16.9 — a signed `VERIFICATION_APPROVED` / `VERIFICATION_DENIED` with the rung evidence, or `null`
 * for a `rechallenge`: that decision is pending and records no event (v0.3 §2.2) — the person's
 * `STEP_UP_*` and the decision after it are what the chain records.
 */
export function buildVerificationEvent(
  input: {
    /** The mandate the call was made under — or, with no mandate, `policy` (§21.5). Exactly one. */
    mandateId?: string;
    /** §21.5 — a call with no mandate: the policy and the agent whose chain the event is on. */
    policy?: { id: string; agentDid: string };
    decision: "allow" | "deny" | "rechallenge";
    /** The verifier's DID — the signer, so the event's `issuer` (v0.3 §2). */
    issuer: string;
    agent: AgentEnv;
    popNonceRef: string;
    reason?: string;
    evaluations?: RuleEvaluation[];
    targetVerifier?: string;
    previousEvent?: string | null;
    eventId?: string;
    validFrom?: string;
  } & Pick<
    EventFields,
    | "enforcement"
    | "executionParams"
    | "stepUp"
    | "review"
    | "client"
    | "keyIdEvaluated"
    | "levelEvaluated"
    | "methodEvaluated"
    | "registrarUsed"
    | "affiliationRef"
    | "revocationReason"
    | "unrestricted"
    | "policyDigest"
    | "unset"
    | "actionHash"
  >,
  signer: EventSigner,
): ViaEvent | null {
  if (input.decision === "rechallenge") return null;
  const { mandateId, policy, decision, agent, popNonceRef, previousEvent, ...rest } = input;
  const ev = buildEvent({
    ...rest,
    ...subjectOf(mandateId, policy),
    event: decision === "allow" ? "VERIFICATION_APPROVED" : "VERIFICATION_DENIED",
    previousEvent: previousEvent ?? null,
    assuranceEvaluated: agent.assurance,
    bindingEvaluated: agent.binding,
    ...(agent.root ? { rootUsed: agent.root } : {}),
    popNonceRef,
    attestationFreshnessAt: new Date(agent.verifiedAt).toISOString(),
  });
  return signEvent(ev, signer);
}

/**
 * v0.4 §15.8 — the signed `VERIFICATION_APPROVED` / `VERIFICATION_DENIED` of a call decided under a v0.4 policy,
 * from what {@link verifyLimitsCall} answered. It is marked `specVersion: "0.4"` and written in the names a rule
 * reads: the tool and the digest of the definition the call was made from (`tool`, `toolDigest`), the call's inputs
 * (`params`), each rule that ran with its own CEL (`evaluations`), what the reviewer did (`review`), the key that
 * made the call (`agent { keyId, assurance, binding, root, verifiedAt }`) and the operator's standing
 * (`accreditation { level, method, registrar }`). It carries no `enforcement`: a §15.2 mandate has one kind.
 *
 * A refusal before the agent's proof held (`agent_not_bound`, `pop_invalid`, `pop_replayed`, a call that named no
 * definition, an agent that may not act) is recorded too: its result names no rung, so the event says
 * `callerUnproven: true` and claims none — no `agent`, no `accreditation`, no proof's hash. Only what the call
 * presented is on it: the tool, the digest it named when it named one, its inputs, its nonce when the proof carried
 * one. An approval always names its rung: one without is refused here. Both flags are `true` or absent (§15.11).
 */
export function buildLimitsVerificationEvent(
  input: {
    /** What the verifier answered: its chain (a mandate, or the policy and the agent), its decision, its reasons. */
    result: LimitsCallResult;
    /** The tool and the inputs the call presented, and the digest it named; empty when it named none. */
    tool: string;
    toolDigest: string;
    /** The call's inputs, written by default (§15.8); absent where the organization turned it off, and `actionHash` alone stands for them. */
    params?: Record<string, unknown>;
    /** The verifier's DID — the signer, so the event's `issuer` (v0.3 §2). */
    issuer: string;
    /** v0.4 §14.8 — the entry of the model call that proposed this one, where Humanos matched it. */
    contextEntry?: { conversation: string; seq: number };
    /** The nonce the call's proof carried; absent only where the proof did not hold and carried none that reads. */
    popNonceRef?: string;
    targetVerifier?: string;
    previousEvent?: string | null;
    eventId?: string;
    validFrom?: string;
    /** §15.8 — the agent's `via-pop+jwt` as the call carried it, kept whenever one was received. */
    pop?: string;
    /** §13.2 — on a call Humanos served: the app that served it, and its version's digest. */
    app?: string;
    digestSRI?: string;
    /** The id of the key that made the call, where the result's own `agent.keyId` does not carry it. */
    keyId?: string;
    /** §15.8 — the operator's accreditation as the decision read it. Written only where the proof held. */
    accreditation?: { level: string; method?: string; registrar?: string };
  } & Pick<EventFields, "client" | "affiliationRef">,
  signer: EventSigner,
): ViaEvent {
  const { result, tool, toolDigest, params, popNonceRef, previousEvent, keyId, accreditation, affiliationRef, ...rest } = input;
  const agent = result.agent;
  if (!agent && result.decision !== "deny") {
    throw new TypeError("VIA: an approval's event records the rung that acted; this result names none (v0.3 §16.9)");
  }
  if (agent && !popNonceRef) throw new TypeError("VIA: a decision whose proof held records the proof's nonce (v0.3 §16.9)");
  const policy = result.credentialId ? undefined : { id: result.policy!, agentDid: result.agentDid! };
  const key = keyId ?? agent?.keyId;
  // What was verified, and so only where the proof held: the key and its rung, the operator's standing, the proof's hash.
  const proven = agent
    ? {
        agent: {
          ...(key ? { keyId: key } : {}),
          assurance: agent.assurance,
          binding: agent.binding,
          ...(agent.root ? { root: agent.root } : {}),
          verifiedAt: new Date(agent.verifiedAt).toISOString(),
        },
        ...(accreditation
          ? { accreditation: { level: accreditation.level, ...(accreditation.method ? { method: accreditation.method } : {}), ...(accreditation.registrar ? { registrar: accreditation.registrar } : {}) } }
          : {}),
        ...(affiliationRef ? { affiliationRef } : {}),
        ...(result.actionHash ? { actionHash: result.actionHash } : {}),
      }
    : { callerUnproven: true as const };
  const review = result.review;
  const ev = buildEvent({
    ...rest,
    specVersion: "0.4",
    ...subjectOf(result.credentialId, policy),
    event: result.decision === "allow" ? "VERIFICATION_APPROVED" : "VERIFICATION_DENIED",
    previousEvent: previousEvent ?? null,
    ...(result.reason ? { reason: result.reason } : {}),
    evaluations: result.evaluations,
    tool,
    ...(toolDigest ? { toolDigest } : {}),
    ...(params ? { params } : {}),
    policyDigest: result.policyDigest,
    ...(result.unset ? { unset: true } : {}),
    ...(review ? { review: { ...(review.id ? { id: review.id } : {}), ...(review.version ? { version: review.version } : {}), verdict: review.verdict } } : {}),
    ...(result.consent ? { consent: result.consent } : {}),
    ...(result.approvers !== undefined ? { approvers: result.approvers } : {}),
    ...(result.input ? { input: result.input } : {}),
    ...(result.detail ? { detail: result.detail } : {}),
    ...(result.context ? { context: { ...result.context } } : {}),
    ...(result.madeFor ? { madeFor: { ...result.madeFor } } : {}),
    ...(result.revocationReason ? { revocationReason: result.revocationReason } : {}),
    ...(result.toolUnproven === true ? { toolUnproven: true as const } : {}),
    ...proven,
    ...(popNonceRef ? { popNonceRef } : {}),
  });
  return signEvent(ev, signer);
}

/** §2.1 — what the agent reports: the call `completed`, or `failed`. */
export type AgentOutcomeKind = "completed" | "failed";

/**
 * §2.1 — the params of a `report_outcome`, as the agent's PoP binds them (`action_hash`, §16.6) and the
 * gateway rebuilds them: `{ decisionEventId, outcome, error? }`, `error` only when given. A wire
 * contract: any divergence between the two sides is an `action_hash_mismatch` on every report.
 */
export function outcomeParams(
  decisionEventId: string,
  outcome: AgentOutcomeKind,
  error?: string,
): Record<string, unknown> {
  return { decisionEventId, outcome, ...(error ? { error } : {}) };
}

/**
 * §2.1 — a signed `ACTION_COMPLETED` / `ACTION_FAILED`: the outcome the agent reported, naming the
 * `VERIFICATION_APPROVED` it closes in `decision`, and signed by the verifier that made that decision
 * (the gateway). On a failure `reason` carries the error the agent reported. Never a rung (§2.1).
 */
export function buildOutcomeEvent(
  input: {
    /** The mandate the call was made under — or, with no mandate, `policy` (§21.5). Exactly one. */
    mandateId?: string;
    policy?: { id: string; agentDid: string };
    outcome: AgentOutcomeKind;
    /** The `id` of the `VERIFICATION_APPROVED` this outcome closes. */
    decision: string;
    /** The verifier's DID — the signer, so the event's `issuer` (v0.3 §2). */
    issuer: string;
    reason?: string;
    /** v0.4 §13.3 — on a call Humanos made: the provider's reference for the transaction. */
    providerRef?: string;
    targetVerifier?: string;
    previousEvent?: string | null;
    eventId?: string;
    validFrom?: string;
  },
  signer: EventSigner,
): ViaEvent {
  const { mandateId, policy, outcome, previousEvent, ...rest } = input;
  const ev = buildEvent({
    ...rest,
    ...subjectOf(mandateId, policy),
    event: outcome === "completed" ? "ACTION_COMPLETED" : "ACTION_FAILED",
    previousEvent: previousEvent ?? null,
  });
  return signEvent(ev, signer);
}

/**
 * v0.4 §15.8 — the params of a `report_outcome` for a call decided under a v0.4 policy, as the agent's PoP binds
 * them and the gateway rebuilds them: `{ decisionEvent, outcome, error? }`. `decisionEvent` is the URN of the event
 * that recorded the decision (v0.3: `decisionEventId`). A wire contract, as {@link outcomeParams} is.
 * The proof is over `limitsOutcomeActionHash`, which names the mandate as `mandate` and no definition of a tool.
 */
export function limitsOutcomeParams(decisionEvent: string, outcome: AgentOutcomeKind, error?: string): Record<string, unknown> {
  return { decisionEvent, outcome, ...(error ? { error } : {}) };
}

/** v0.4 §15.8.1 — what an `ACTION_FAILED`'s `reason` may be: a code, never what the tool answered. */
export const ACTION_FAILED_REASONS = ["tool_error", "tool_timeout", "tool_refused"] as const;

/**
 * v0.4 §15.8 — a signed `ACTION_COMPLETED` / `ACTION_FAILED` for a call decided under a v0.4 policy: marked
 * `specVersion: "0.4"`, naming the event that recorded its decision in `decisionEvent` (v0.3: `decision`), under
 * the mandate the call was made under or, with none, the policy and the agent. A failure's `reason` is one of
 * {@link ACTION_FAILED_REASONS} (§15.8.1): what the tool answered stays off the chain.
 */
export function buildLimitsOutcomeEvent(
  input: {
    /** The mandate the call was made under, by its URN — or, with no mandate, `policy`. Exactly one. */
    mandate?: string;
    policy?: { id: string; agentDid: string };
    outcome: AgentOutcomeKind;
    /** The URN of the `VERIFICATION_APPROVED` this outcome closes. */
    decisionEvent: string;
    /** The verifier's DID — the signer, so the event's `issuer` (v0.3 §2). */
    issuer: string;
    reason?: (typeof ACTION_FAILED_REASONS)[number];
    /** v0.4 §13.3 — on a call Humanos made: the provider's reference for the transaction. */
    providerRef?: string;
    targetVerifier?: string;
    previousEvent?: string | null;
    eventId?: string;
    validFrom?: string;
  },
  signer: EventSigner,
): ViaEvent {
  const { mandate, policy, outcome, previousEvent, reason, ...rest } = input;
  if (!input.decisionEvent) throw new TypeError("VIA: an outcome names the event that recorded its decision (v0.4 §15.8)");
  if (reason !== undefined && (outcome !== "failed" || !(ACTION_FAILED_REASONS as readonly string[]).includes(reason))) {
    throw new TypeError(`VIA: an outcome's reason is a code of a failure: ${ACTION_FAILED_REASONS.join(", ")} (v0.4 §15.8.1)`);
  }
  const ev = buildEvent({
    ...rest,
    specVersion: "0.4",
    ...subjectOf(mandate, policy),
    event: outcome === "completed" ? "ACTION_COMPLETED" : "ACTION_FAILED",
    previousEvent: previousEvent ?? null,
    ...(reason ? { reason } : {}),
  });
  return signEvent(ev, signer);
}

/**
 * What a decision or an outcome is about: the mandate it was made under, or with no mandate the policy
 * and the agent, which together name its chain (v0.3 §21.5).
 */
function subjectOf(mandateId: string | undefined, policy: { id: string; agentDid: string } | undefined): { subject: string; agentDid?: string } {
  if (!mandateId === !policy) {
    throw new TypeError("VIA: a decision is about a mandate or, with no mandate, a policy and its agent — exactly one (v0.3 §21.5)");
  }
  return mandateId ? { subject: mandateId } : { subject: policy!.id, agentDid: policy!.agentDid };
}
