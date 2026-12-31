// Agent audit — the §16.9 signed VIAEvents. Each verification is a reference-bound `VIAEvent`
// carrying the rung evidence, so the audit answers *which rung* acted, not only *what* was
// decided. Its fields sit directly in `credentialSubject` (v0.3 §2.0), and the verifier whose
// decision it is signs it — its `issuer` (§2). A decision under a v0.4 policy is written by
// `buildLimitsVerificationEvent`, in v0.4's names (v0.4 §15.8). Registration is the actor's `ACTOR_REGISTERED`
// (§3.4).
import { buildEvent, signEvent, type EventFields, type EventSigner } from "../event/build.js";
import type { ViaEvent } from "../types.js";
import type { LimitsCallResult } from "./verify-limits.js";
import { PARAMS_TOO_LARGE } from "../limits/size.js";
import { viaTime } from "../limits/format.js";

/**
 * v0.4 §15.8 — the signed `VERIFICATION_APPROVED` / `VERIFICATION_DENIED` of a call decided under a v0.4 policy,
 * from what {@link verifyLimitsCall} answered. It is marked `specVersion: "0.4"` and written in the names a rule
 * reads: the tool and the digest of the definition the call was made from (`tool`, `toolDigest`, and `toolAsCalled`
 * where the call named the tool otherwise than its key, decided 2026-12-31), the call's inputs
 * (`params`), each rule that ran with its own CEL (`evaluations`), what the reviewer did (`review`), the key that
 * made the call (`agent { keyId, assurance, binding, root, verifiedAt }`) and the operator's standing
 * (`accreditation { level, method, registrar, verifiedAt }`). It carries no `enforcement`: a §15.2 mandate has one kind.
 *
 * A refusal before the agent's proof held (`agent_not_bound`, `pop_invalid`, `pop_replayed`, an agent that may not
 * act) is recorded too: its result names no rung, so the event says `callerUnproven: true` and claims none — no
 * `agent`, no `accreditation`, no `operator`, no proof's hash. Only what the call presented is on it: the tool, the
 * digest it named when it named one, its inputs, its `pop` when one was received. An approval always names its rung:
 * one without is refused here. Both flags are `true` or absent (§15.11).
 *
 * v0.4 §15.8, §15.9 (decided 2026-12-30): no `popNonceRef` — the `pop`, kept whole, carries its nonce, and a decision
 * whose proof held keeps it; `policyDigest` is required; `review` is written only where the reviewer was asked;
 * `context` holds what the rules read and the entry the call came from (`conversation`, `seq`, `entry`); and on
 * `accreditation_revoked`, the operator's `accreditation.withdrawal`.
 */
export function buildLimitsVerificationEvent(
  input: {
    /** What the verifier answered: its chain (a mandate, or the policy and the agent), its decision, its reasons. */
    result: LimitsCallResult;
    /**
     * The tool as the call presented it (or as `result.tool` names it), and the digest it named; empty when it named
     * none. §15.8 (decided 2026-12-31): the record's `tool` is the key the call was decided under, `result.tool`, and
     * where the call named it otherwise the record also keeps `toolAsCalled`, `result.toolAsCalled`. A result from
     * before the tool was keyed names neither, and the record's `tool` is this one, as the call presented it.
     */
    tool: string;
    toolDigest: string;
    /** The call's inputs, written by default (§15.8); absent where the organization turned it off, and `callDigest` alone stands for them. */
    params?: Record<string, unknown>;
    /** The verifier's DID — the signer, so the event's `issuer` (v0.3 §2). */
    issuer: string;
    /**
     * v0.4 §14.8, §15.8 — the entry of the model call that proposed this one, where Humanos matched it or the guard
     * sent it: written inside the record's `context`, beside what the rules read. `entry` names the entry.
     */
    contextEntry?: { conversation: string; seq: number; entry?: string };
    targetVerifier?: string;
    previousEventDigest?: string | null;
    eventId?: string;
    validFrom?: string;
    /** §15.8, §15.9 — the agent's `via-pop+jwt` as the call carried it, kept whole whenever one was received. Required where the proof held. */
    pop?: string;
    /** §13.2 — on a call Humanos served: the app that served it, and its version's digest. */
    app?: string;
    digestSRI?: string;
    /** The id of the key that made the call, where the result's own `agent.keyId` does not carry it. */
    keyId?: string;
    /**
     * §15.8 — the operator's accreditation as the decision read it. Written only where the proof held. `verifiedAt` is
     * recorded too, as RFC 3339 text, since a rule may read it (7.5; decided 2026-12-21, Q15).
     */
    accreditation?: { level: string; method?: string; registrar?: string; verifiedAt?: string | number };
  } & Pick<EventFields, "client">,
  signer: EventSigner,
): ViaEvent {
  const { result, tool, toolDigest, params, previousEventDigest, keyId, accreditation, contextEntry, pop, ...rest } = input;
  const agent = result.agent;
  if (!agent && result.decision !== "deny") {
    throw new TypeError("VIA: an approval's event records the rung that acted; this result names none (v0.3 §16.9)");
  }
  if (agent && !pop) throw new TypeError("VIA: a decision whose proof held keeps the proof whole, `pop` (v0.4 §15.9)");
  if (typeof result.policyDigest !== "string" || !result.policyDigest) throw new TypeError("VIA: every decision names the policy version that decided it, `policyDigest` (v0.4 §15.8)");
  if (contextEntry && !result.context) throw new TypeError("VIA: a call's entry is recorded inside its `context`, which this result does not carry (v0.4 §15.8)");
  // §15.8 (decided 2026-12-31) — the key the call was decided under, and the name its proof covers where it differs.
  const decided = result.tool ?? tool;
  const asCalled = result.tool ? (result.toolAsCalled ?? result.tool) : tool;
  if (tool !== decided && tool !== asCalled) throw new TypeError(`VIA: the tool given (${tool}) is neither the key the call was decided under nor the name it was called by (v0.4 §15.8)`);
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
          ...(agent.verifiedAt ? { verifiedAt: agent.verifiedAt } : {}),
        },
        ...(accreditation || result.withdrawal
          ? {
              accreditation: {
                // A withdrawal is recorded at `unverified`, the level its claim must carry (§18.2).
                level: result.withdrawal ? "unverified" : accreditation!.level,
                ...(accreditation?.method && !result.withdrawal ? { method: accreditation.method } : {}),
                ...(accreditation?.registrar ? { registrar: accreditation.registrar } : {}),
                ...(accreditation?.verifiedAt !== undefined && !result.withdrawal ? { verifiedAt: viaTime(accreditation.verifiedAt) } : {}),
                // §15.8 (decided 2026-12-30) — on `accreditation_revoked`, the operator's withdrawal as its record holds it.
                ...(result.withdrawal ? { withdrawal: { reason: result.withdrawal.reason } } : {}),
              },
            }
          : {}),
        // §15.8 (decided 2026-12-30) — the affiliation the standing came through, v0.3's `affiliationRef`.
        ...(result.operator ? { operator: { organization: result.operator.organization, affiliationEventDigest: result.operator.affiliationEventDigest } } : {}),
        ...(result.callDigest ? { callDigest: result.callDigest } : {}),
      }
    : { callerUnproven: true as const };
  const review = result.review;
  const ev = buildEvent({
    ...rest,
    specVersion: "0.4",
    ...subjectOf(result.credentialId, policy),
    event: result.decision === "allow" ? "VERIFICATION_APPROVED" : "VERIFICATION_DENIED",
    previousEventDigest: previousEventDigest ?? null,
    ...(result.reason ? { reason: result.reason } : {}),
    evaluations: result.evaluations,
    tool: decided,
    ...(asCalled !== decided ? { toolAsCalled: asCalled } : {}),
    ...(toolDigest ? { toolDigest } : {}),
    // §15.8 — a call refused for its size is recorded without its inputs: no record holds inputs over the limit.
    ...(params && result.reason !== PARAMS_TOO_LARGE ? { params } : {}),
    policyDigest: result.policyDigest,
    ...(result.unset ? { unset: true } : {}),
    ...(review ? { review: { ...(review.id ? { id: review.id } : {}), ...(review.version ? { version: review.version } : {}), verdict: review.verdict } } : {}),
    ...(result.consent ? { consent: result.consent } : {}),
    ...(result.approvers !== undefined ? { approvers: result.approvers } : {}),
    // §15.8 (decided 2026-12-30, R1-3) — an input's name can itself be personal data: left out with `params`.
    ...(result.input && params ? { input: result.input } : {}),
    ...(result.detail ? { detail: result.detail } : {}),
    ...(result.context ? { context: { ...result.context, ...(contextEntry ? { conversation: contextEntry.conversation, seq: contextEntry.seq, ...(contextEntry.entry ? { entry: contextEntry.entry } : {}) } : {}) } } : {}),
    ...(result.madeFor ? { madeFor: { ...result.madeFor } } : {}),
    ...(result.toolUnproven === true ? { toolUnproven: true as const } : {}),
    ...(pop ? { pop } : {}),
    ...proven,
  });
  return signEvent(ev, signer);
}

/** §2.1 — what the agent reports: the call `completed`, or `failed`. */
export type AgentOutcomeKind = "completed" | "failed";

/**
 * v0.4 §15.8 — the params of a `report_outcome` for a call decided under a v0.4 policy, as the agent's PoP binds
 * them and the gateway rebuilds them: `{ viaEvent, outcome, error? }`. `viaEvent` is the URN of the event
 * that recorded the decision. A wire contract.
 * The proof is over `limitsOutcomeCallDigest`, which names the mandate as `mandate`, or the policy, and no definition
 * of a tool.
 */
export function limitsOutcomeParams(viaEvent: string, outcome: AgentOutcomeKind, error?: string): Record<string, unknown> {
  return { viaEvent, outcome, ...(error ? { error } : {}) };
}

/** v0.4 §15.8.1 — what an `CALL_FAILED`'s `reason` may be: a code, never what the tool answered. */
export const CALL_FAILED_REASONS = ["tool_error", "tool_timed_out", "tool_refused"] as const;

/**
 * v0.4 §15.8 — a signed `CALL_COMPLETED` / `CALL_FAILED` for a call decided under a v0.4 policy: marked
 * `specVersion: "0.4"`, naming the event that recorded its decision in `viaEvent`, under
 * the mandate the call was made under or, with none, the policy and the agent. A failure's `reason` is one of
 * {@link CALL_FAILED_REASONS} (§15.8.1): what the tool answered stays off the chain.
 */
export function buildLimitsOutcomeEvent(
  input: {
    /** The mandate the call was made under, by its URN — or, with no mandate, `policy`. Exactly one. */
    mandate?: string;
    policy?: { id: string; agentDid: string };
    outcome: AgentOutcomeKind;
    /** The URN of the decision this outcome follows: the `VERIFICATION_APPROVED` it closes, or the `VERIFICATION_DENIED` of a call that ran anyway (v0.3 §16, v0.4 2026-12-31). */
    viaEvent: string;
    /** The verifier's DID — the signer, so the event's `issuer` (v0.3 §2). */
    issuer: string;
    reason?: (typeof CALL_FAILED_REASONS)[number];
    /** v0.4 §13.3 — on a call Humanos made: the provider's reference for the transaction. */
    providerRef?: string;
    targetVerifier?: string;
    previousEventDigest?: string | null;
    eventId?: string;
    validFrom?: string;
  },
  signer: EventSigner,
): ViaEvent {
  const { mandate, policy, outcome, previousEventDigest, reason, ...rest } = input;
  if (!input.viaEvent) throw new TypeError("VIA: an outcome names the event that recorded its decision (v0.4 §15.8)");
  if (reason !== undefined && (outcome !== "failed" || !(CALL_FAILED_REASONS as readonly string[]).includes(reason))) {
    throw new TypeError(`VIA: an outcome's reason is a code of a failure: ${CALL_FAILED_REASONS.join(", ")} (v0.4 §15.8.1)`);
  }
  const ev = buildEvent({
    ...rest,
    specVersion: "0.4",
    ...subjectOf(mandate, policy),
    event: outcome === "completed" ? "CALL_COMPLETED" : "CALL_FAILED",
    previousEventDigest: previousEventDigest ?? null,
    ...(reason ? { reason } : {}),
  });
  return signEvent(ev, signer);
}

/**
 * What a decision or an outcome is about: the mandate it was made under, or with no mandate the policy
 * and the agent, which together name its chain (v0.3 §21.5).
 */
function subjectOf(mandate: string | undefined, policy: { id: string; agentDid: string } | undefined): { subject: string; agentDid?: string } {
  if (!mandate === !policy) {
    throw new TypeError("VIA: a decision is about a mandate or, with no mandate, a policy and its agent — exactly one (v0.3 §21.5)");
  }
  return mandate ? { subject: mandate } : { subject: policy!.id, agentDid: policy!.agentDid };
}
