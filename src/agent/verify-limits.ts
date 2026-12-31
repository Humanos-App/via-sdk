/**
 * v0.4 §15 — one agent tool call under a policy of v0.4's shape: the proof once, the policy's limits, and a person's
 * mandate only where the policy leaves the call to one.
 */
import { jwkThumbprint } from "../crypto/p256.js";
import { MAX_CALLS_REACHED } from "../mandate/max-calls.js";
import { verifyStamp } from "../mandate/build.js";
import { decideLimits, type LimitsDecision } from "../limits/decide.js";
import { limitsMandateUnknownFields, limitsPolicyAgentRuleIssues, limitsPolicyUnknownFields, mandateEnvelopeUnknownFields } from "../limits/policy.js";
import { agentEntriesIssue, agentRefsOf, authorizedDidsOf, isLimitsMandate, limitsOf } from "../limits/mandate.js";
import { carriesRemovedBox } from "../limits/consent.js";
import { asRuleTime } from "../limits/format.js";
import { PARAMS_MAX_BYTES, PARAMS_TOO_LARGE, paramsTooLarge } from "../limits/size.js";
import { settleReview } from "../limits/review.js";
import type { LimitEvaluation, LimitsPolicy, Review, ToolDefinition } from "../limits/types.js";
import { NO_LAYER_CONTEXT, type CallLayerContext } from "../datalayer/policy.js";
import type { AccreditationRevocationReason } from "../operator/types.js";
import {
  _celAgent,
  agentEnvOf,
  projectAccreditation,
  verifyAgentBinding,
  type AccreditationLoad,
  type AgentDirectDeps,
  type AgentEnv,
  type HeldMandate,
} from "./verify.js";
import { instantText, type Assurance, type Binding, type BoundKey } from "./types.js";
import { capabilityDigest, isCapabilityName, type ViaCapability } from "../apps/capability.js";
import { policyToolFor } from "../limits/policy.js";
import { serverKey, spellToolKey, toolKey } from "../limits/tool.js";

/** One agent tool call under a v0.4 policy (§15). */
export interface LimitsCallRequest {
  /** The agent the caller resolved: its DID names the policy lane (v0.3 §21.5). */
  agentDid: string;
  pop: string;
  /**
   * The tool as the call names it, and as the PoP signs it: its key (`server/name`), a capability's name, or the bare
   * name the agent declared it by. It is decided under the key §15.3 reads from it, which the result names as `tool`.
   */
  tool: string;
  params: Record<string, unknown>;
  /**
   * The mandate the call is made under, by its URN; its PoP then binds the mandate. Read
   * only where the policy leaves the call to one.
   */
  mandate?: string;
  /** With no mandate presented: the policy the PoP binds, as the challenge named it (v0.3 §21.4). */
  policy?: string;
  /**
   * §15.3 — the digest of the definition the call was made from, as the caller reports it. Required, and under the
   * PoP (`limitsCallDigest`): a call that names none is refused `tool_changed`. Not read for an agent that proves
   * no definition (`LimitsCallDeps.namesNoDefinition`).
   */
  toolDigest: string;
}

export interface LimitsCallDeps extends Pick<AgentDirectDeps, "resolvePublicKey" | "review" | "agentEnvExtras" | "loadAccreditation" | "now"> {
  /** The calling verifier's identity (the PoP `aud`). */
  verifier: { did: string };
  /** The agent's usable keys, resolved through its current actor (v0.3 §21.4). */
  candidates: BoundKey[];
  /** The current version of the agent's operator's policy, of v0.4's shape. */
  policy: { content: LimitsPolicy; policyDigest: string };
  /** v0.3 §16.7 A5 — the nonce the challenge issued for the authority the PoP names. */
  validateNonce: (nonce: string, authority: string) => string | Promise<string>;
  /**
   * The tool's definition on record for this agent; null when there is none, and a pinned tool is then
   * `tool_changed`. Not asked for a tool the policy denies or does not name: neither pins a definition (§15.8).
   */
  toolDefinition: (tool: string) => ToolDefinition | null | Promise<ToolDefinition | null>;
  /**
   * §13.1 — every published version of a capability, by its name. Required when a call presents one: the policy
   * names the version a member approved, and the call may be made from any published one.
   */
  capabilityVersions?: (name: string) => ViaCapability[] | Promise<ViaCapability[]>;
  /**
   * §15.3 (decided 2026-12-30) — the servers the agent declared a tool of this name under, as the verifier holds its
   * declarations. Read only for a call whose tool names no server and is no capability (a dotted name is one only when
   * the policy names it or one is published under it): declared under one, the call
   * is that server's tool; under two, it is refused `tool_ambiguous`; under none, it is keyed `own/<name>`. Required for
   * such a call: a verifier that cannot say decides none.
   */
  declaredServers?: (name: string) => string[] | Promise<string[]>;
  /** The mandate presented, by its id; null when the verifier holds none of that id. Called only where one is read. */
  loadMandate?: (mandate: string) => HeldMandate | null | Promise<HeldMandate | null>;
  /**
   * §15.2 — does the reviewer enforce? `false` is v0.3 §20.6's shadow phase: its answer is recorded and refuses
   * nothing, except on a tool the policy marks `reviewerRequired: true`. Default `true`.
   */
  reviewEnforces?: boolean;
  /** §14.8 — the call's context, as Humanos established it: never what the agent reports of itself. Absent, none. */
  context?: CallLayerContext;
  /** §13.2 — each check's answer, by its capability's name. */
  checks?: Record<string, Record<string, unknown>>;
  /** §13.0 — the tool is one Humanos routes, by the verifier's record ({@link LimitsDeps.routed}). */
  routed?: boolean;
  /**
   * §15.5 — is this person a member of the organization now ({@link LimitsDeps.isMember})? Required once a mandate
   * is read: a verifier that cannot say decides no call under one.
   */
  isMember?: (did: string) => boolean | Promise<boolean>;
  /**
   * §15.5 — is this person suspended now, by their chain ({@link LimitsDeps.isSuspended})? Required once a mandate is
   * read: a call under a mandate a suspended person granted is refused `grantor_suspended` (decided 2026-12-30).
   */
  isSuspended?: (did: string) => boolean | Promise<boolean>;
  /**
   * §15.5.1 — the person the call is made for, as the verifier established it ({@link LimitsDeps.madeFor}).
   * `digest` is the keyed digest of their address, which the record names while Humanos knows no DID for it.
   */
  madeFor?: { session?: string; person?: string; digest?: string };
  /**
   * §15.7.2 — the agent is one that proves no definition: a host that only speaks MCP, its key Humanos's to hold. Set
   * by the verifier from how the agent was registered, never from the call. Its call needs no `toolDigest`, its proof
   * is over {@link limitsUnprovenCallDigest}, it is decided against the definition on record, and the result says
   * `toolUnproven: true`.
   */
  namesNoDefinition?: boolean;
  /**
   * §15.11 — the issuer's window for a key's evidence, in milliseconds: a key whose `verifiedAt` is older is read as
   * `pop` / `self` ({@link effectiveRung}) until the agent attests again, in the rules and on the record. The
   * window's value is the platform's, not the protocol's (30 days was the example; none is decided). Absent, no
   * key is downgraded.
   */
  attestationWindowMs?: number;
  /**
   * §15.11, chapter 7.4 check 5 — the agent's affiliation as its record folds it (the actor record's `operator`), or
   * `null` when it has none. Required: an agent with no affiliation, or one whose `validUntil` has passed, is refused
   * `affiliation_invalid` on every call, whatever the rules read. The decision's record names it
   * (`operator { organization, affiliationEventDigest }`, §15.8).
   */
  operator: AgentAffiliation | null;
}

/** §15.8, §15.11 — the affiliation an agent acts under, as its record folds it: the operator, its lapse, and the event. */
export interface AgentAffiliation {
  organization: string;
  validUntil?: string;
  affiliationEventDigest: string;
}

/**
 * §15.11 — the rung a key is read at: its own while its evidence is fresh, `pop` / `self` once `verifiedAt` is older
 * than the issuer's window, or cannot be read. Pure. `verifiedAt` is epoch milliseconds or an RFC 3339 time.
 */
export function effectiveRung(
  key: { assurance: Assurance; binding: Binding; verifiedAt?: number | string },
  now: Date,
  windowMs: number,
): { assurance: Assurance; binding: Binding } {
  const at = Date.parse(instantText(key.verifiedAt) ?? "");
  // Written to fail closed: `now - NaN <= x` is false, so evidence with no readable date is not fresh.
  const fresh = now.getTime() - at <= windowMs;
  return fresh ? { assurance: key.assurance, binding: key.binding } : { assurance: "pop", binding: "self" };
}

/**
 * §15.11 — `agent.*` as a v0.4 rule reads it: a key's runtime as the record writes it, `agent.runtime.class` and
 * `agent.runtime.at`. The flat pair a v0.3 projection gives (`runtime` a class, `runtimeAt` beside it) is rewritten.
 */
export function limitsAgentEnv(agent: Record<string, unknown>): Record<string, unknown> {
  const { runtime, runtimeAt, ...given } = agent;
  // 6.4 (decided 2026-12-21, Q19): every time a rule reads is RFC 3339 text in UTC with milliseconds, never a number.
  const rest = given.verifiedAt !== undefined ? { ...given, verifiedAt: asRuleTime(given.verifiedAt) } : given;
  if (typeof runtime === "string") return { ...rest, runtime: { class: runtime, ...(runtimeAt !== undefined ? { at: asRuleTime(runtimeAt) } : {}) } };
  if (runtime && typeof runtime === "object" && (runtime as { at?: unknown }).at !== undefined) {
    return { ...rest, runtime: { ...(runtime as object), at: asRuleTime((runtime as { at: unknown }).at) } };
  }
  return runtime !== undefined ? { ...rest, runtime } : rest;
}

/**
 * What {@link verifyLimitsCall} answers. It carries no `enforcement`: a §15.2 mandate has one kind (§15.8). Every
 * result names its chain: `credentialId` for a decision taken on a mandate, else the policy lane.
 */
export interface LimitsCallResult {
  decision: "allow" | "deny";
  /** On `deny`: §15.8's code, or one of v0.3's. */
  reason?: string;
  evaluations: LimitEvaluation[];
  credentialId?: string;
  agent?: AgentEnv;
  policy?: string;
  agentDid?: string;
  policyDigest: string;
  /** The `callDigest` the call's PoP bound, once checked. */
  callDigest?: string;
  /** No entry named the tool: the policy's `default` decided it. */
  unset?: true;
  /**
   * §15.8 (decided 2026-12-31) — the key the call was decided under (`stripe/create_refund`), on every result from
   * the moment the call's tool was keyed (§15.3): absent on a refusal before (`params_too_large`, `policy_invalid`,
   * `affiliation_invalid`, a proof that failed, `tool_changed` for a call naming no definition, `tool_ambiguous`).
   * With `mandate_required`, `grantor_not_allowed`, `one_call_required` it is the tool whose `consent` or `approvers`
   * the result names.
   */
  tool?: string;
  /**
   * §15.8 (decided 2026-12-31) — the name exactly as the call gave it, which its proof (`callDigest`) covers, where it
   * is not `tool`: a name with no server (`create_refund`), or a server spelled otherwise (`Stripe/create_refund`).
   * Absent when the two are the same. The record keeps both, so the proof is re-checked from the record alone.
   */
  toolAsCalled?: string;
  consent?: "session" | "person";
  approvers?: string[];
  /** With `param_undeclared`: the input, as a path. */
  input?: string;
  /** In words, where the code alone would mislead; with `token_unfilled`, the reason the model reads (§14.5). */
  detail?: string;
  /** §14.8 — the call's context its rules read, as Humanos established it. On every result that reached the policy. */
  context?: CallLayerContext;
  /** §15.5.1 — whom the call was made for: the session, and the person by their DID or their address's digest. */
  madeFor?: { session?: string; person?: string };
  /** §15.8 — on a decision under a mandate: what the reviewer did, `{ id, version, verdict }`. */
  review?: Review;
  /** §15.8 — with `accreditation_revoked`: the operator's `accreditation.withdrawal` as its record holds it (v0.3's `revocationReason`). */
  withdrawal?: { reason: AccreditationRevocationReason };
  /** §15.7.2 — `true` when the agent proved no definition of the tool: decided against the one on record. */
  toolUnproven?: true;
  /** §15.8 — the affiliation the agent's standing came through, on every result whose proof held. */
  operator?: { organization: string; affiliationEventDigest: string };
}

/**
 * §15.4–§15.8 — one agent tool call, decided policy first. The agent's PoP is checked once, against its own usable
 * keys, over the authority it names. Then the policy: its root rules, the tool's entry, the tool's definition and
 * inputs, the tool's rules. A mandate is loaded only when the policy leaves the call to a person and one was
 * presented; it must be of §15.2's shape, hold its own authority, bind the key that proved, list the tool, come
 * from a grantor the policy allows, and pass its own rules.
 *
 * The reviewer (§15.2) reads a call that passed under a mandate. Its finding, and a call it could not settle, refuse
 * `semantic_denied` where it enforces; `review.verdict` tells them apart. With no
 * reviewer, or one out of service or not enforcing, the call is decided without it and the result says so — unless
 * the policy marks the tool `reviewerRequired: true`. A reviewer that cannot read this request refuses it: only an
 * outage passes.
 */
export async function verifyLimitsCall(req: LimitsCallRequest, deps: LimitsCallDeps): Promise<LimitsCallResult> {
  if (typeof deps.validateNonce !== "function") {
    throw new TypeError("VIA: verifying a PoP requires deps.validateNonce (v0.3 §16.7 A5) — no nonce check is wired");
  }
  if (!req.mandate === !req.policy) {
    throw new TypeError("VIA: a call names the mandate its PoP binds or, with none, the policy — exactly one (v0.3 §21.4)");
  }
  const now = deps.now ?? new Date();
  const policy = deps.policy.content;
  const policyDigest = deps.policy.policyDigest;
  const onLane = (decision: LimitsCallResult["decision"], extra: Partial<LimitsCallResult> = {}): LimitsCallResult => ({
    decision,
    evaluations: [],
    policy: policy.$id,
    agentDid: req.agentDid,
    policyDigest,
    ...extra,
  });
  // §15.8, check 0 (decided 2026-12-30, R1-5) — a call over 100,000 bytes of JCS is refused before any other check, the
  // proof included: no record, of an allowed call or a refused one, holds inputs over the limit, and the refusal's
  // record carries no `params`. Nothing was proven, so it claims no rung.
  if (paramsTooLarge(req.params)) return onLane("deny", { reason: PARAMS_TOO_LARGE, detail: `the call's inputs are over ${PARAMS_MAX_BYTES} bytes` });
  // §15.7.3 — a version carrying a field this verifier does not know decides no call: a limit it cannot read is not skipped.
  const unknown = limitsPolicyUnknownFields(policy)[0];
  if (unknown) return onLane("deny", { reason: "policy_invalid", detail: `the policy carries a field this verifier does not know: ${unknown}` });
  // §15.4 — nor does one whose exception reaches agents it does not name: such a rule was never publishable.
  const reaching = limitsPolicyAgentRuleIssues(policy)[0];
  if (reaching) return onLane("deny", { reason: "policy_invalid", detail: `the policy carries a rule no version may: ${reaching}` });
  if (!deps.candidates?.length) return onLane("deny", { reason: "agent_not_bound" });
  // §15.11, chapter 7.4 check 5 (decided 2026-12-30) — a lapsed affiliation is no affiliation, and an agent with none
  // at all is refused the same way: on every call, whatever the rules read, before its proof is read.
  if (deps.operator === undefined) throw new TypeError("VIA: every call reads the agent's affiliation — deps.operator is required, null when it has none (v0.4 §15.11)");
  if (deps.operator === null) return onLane("deny", { reason: "affiliation_invalid", detail: "the agent has no affiliation" });
  const lapse = deps.operator.validUntil ? Date.parse(deps.operator.validUntil) : undefined;
  if (lapse !== undefined && !(now.getTime() <= lapse)) return onLane("deny", { reason: "affiliation_invalid", detail: "the agent's affiliation has lapsed" });
  const standing = { operator: { organization: deps.operator.organization, affiliationEventDigest: deps.operator.affiliationEventDigest } };
  // §15.3 (decided 2026-12-30) — a call that names no definition is over the call's form without `toolDigest`. It is
  // decided only for an agent whose key Humanos holds (§15.7.2, by how it was registered, never by the call), and
  // refused `tool_changed` after its proof for one that holds its own. Either way its record says `toolUnproven`; it
  // is `callerUnproven` only when the proof failed.
  const unproven = deps.namesNoDefinition === true;
  const namesNone = !unproven && (typeof req.toolDigest !== "string" || !req.toolDigest);
  const notProven = unproven || namesNone ? ({ toolUnproven: true } as const) : {};

  // v0.3 §16.7 A1–A6 — once, against the agent's own keys, over the authority the PoP names. The tool's own
  // inputs are the params: a tool may name one `action` or `tool`.
  const authority = req.mandate ? { mandate: req.mandate } : { policy: req.policy };
  const pop = await verifyAgentBinding(
    { authorizedAgents: deps.candidates, pop: req.pop, verifier: deps.verifier.did, ...authority, tool: req.tool, params: req.params, ...(unproven || namesNone ? { toolUnproven: true as const } : { toolDigest: req.toolDigest }) },
    { validateNonce: deps.validateNonce, now },
  );
  if (!pop.ok || !pop.agent || !pop.boundKey) return onLane("deny", { reason: pop.reason ?? "pop_invalid", ...notProven });
  const proof = pop.callDigest ? { callDigest: pop.callDigest } : {};
  // A proof over another policy than the organization's proves nothing here. §15.8 answers no `policy_denied`; the
  // proof does not hold for this policy, so the answer claims no rung.
  // §15.11 — a rung above `pop` counts only while its evidence is fresh, by the issuer's window where one is given.
  const graded = (agent: AgentEnv): AgentEnv => (deps.attestationWindowMs === undefined ? agent : { ...agent, ...effectiveRung(agent, now, deps.attestationWindowMs) });
  if (!req.mandate && req.policy !== policy.$id) return onLane("deny", { reason: "pop_invalid", detail: "the proof names another policy than the organization's", ...notProven });
  // §15.3, §15.7.1 — the proof held, and the call named no definition: an SDK that names none is told to upgrade.
  if (namesNone) return onLane("deny", { reason: "tool_changed", detail: "the call names no definition of the tool", agent: graded(pop.agent), ...standing, ...notProven, ...proof });
  const proved = graded(pop.agent);
  // §15.3 (decided 2026-12-30) — the tool's key, spelled the decided way, before the policy or a mandate is read. The
  // proof stays over the tool as the call named it.
  // A name with no `/` is a capability's when one has that name: the policy names it, or one is published under it.
  // Any other is the agent's declared tool of that name, a dotted one included.
  let tool = spellToolKey(req.tool);
  const capability = isCapabilityName(req.tool) && (!!policyToolFor(policy, req.tool) || !!(await deps.capabilityVersions?.(req.tool))?.length);
  if (!req.tool.includes("/") && !capability) {
    if (typeof deps.declaredServers !== "function") throw new TypeError("VIA: a call names a tool with no server — deps.declaredServers is required to key it (v0.4 §15.3)");
    const servers = [...new Set((await deps.declaredServers(req.tool)).map(serverKey).filter(Boolean))];
    if (servers.length > 1) return onLane("deny", { reason: "tool_ambiguous", detail: `the agent declared \`${req.tool}\` under ${servers.length} servers`, agent: proved, ...standing, ...notProven, ...proof });
    tool = toolKey(servers[0] ?? null, req.tool) ?? req.tool;
  }
  // §15.8 (decided 2026-12-31) — every result from here names the key it was decided under and, where the call named
  // the tool otherwise, the name its proof covers.
  const keyed = { tool, ...(tool !== req.tool ? { toolAsCalled: req.tool } : {}) };

  // With no definition on record, a stand-in that carries nothing: a tool the policy pins is then `tool_changed`.
  // A capability is read at the version the policy's entry approved; with none approved or published, the same.
  // §15.8 — a tool the policy denies or does not name pins no definition: none is looked up for it.
  const entry = policyToolFor(policy, tool)?.entry;
  const pinned = !!entry && entry.effect !== "deny";
  // 5.2, 3.4 (decided 2026-12-21, Q24) — a tool no entry names, under `default: "mandate"`: the mandate that opens it
  // pins the definition the person was shown, so the one on record is read. A capability's version is not: it is
  // named in a policy's entry, so an unnamed one meets a stand-in and is refused `tool_changed`.
  const byDefault = !entry && policy.default === "mandate";
  const versions = pinned && isCapabilityName(tool) ? ((await deps.capabilityVersions?.(tool)) ?? []) : [];
  const approved = versions.find((v) => v.version === entry?.version);
  const subject = approved
    ? { capability: { approved, published: versions.map(capabilityDigest) } }
    : { definition: (!(pinned || byDefault) || isCapabilityName(tool) ? null : await deps.toolDefinition(tool)) ?? { name: tool } };
  let revocationReason: AccreditationRevocationReason | undefined;
  const loadAccreditation = deps.loadAccreditation
    ? async () => {
        const loaded = (await deps.loadAccreditation!()) as AccreditationLoad;
        if (loaded && "denied" in loaded) {
          const failure = loaded as Extract<AccreditationLoad, { denied: true }>;
          revocationReason = failure.revocationReason;
          return { denied: true as const, reason: failure.reason };
        }
        return loaded ? projectAccreditation(loaded as Record<string, unknown>) : undefined;
      }
    : undefined;
  const decide = (agent: AgentEnv, mandate?: Parameters<typeof decideLimits>[2]) =>
    decideLimits(
      policy,
      { tool, params: req.params, ...subject, agent: limitsAgentEnv({ ..._celAgent(deps.agentEnvExtras, agent), did: req.agentDid }), madeFrom: req.toolDigest, ...(unproven ? { unproven: true as const } : {}) },
      mandate,
      { ...(loadAccreditation ? { loadAccreditation } : {}), ...(deps.context ? { context: deps.context } : {}), ...(deps.checks ? { checks: deps.checks } : {}), ...(deps.routed ? { routed: true } : {}), ...(deps.isMember ? { isMember: deps.isMember } : {}), ...(deps.isSuspended ? { isSuspended: deps.isSuspended } : {}), ...(deps.madeFor ? { madeFor: { ...(deps.madeFor.session ? { session: deps.madeFor.session } : {}), ...(deps.madeFor.person ? { person: deps.madeFor.person } : {}) } } : {}) },
    );
  // §15.5.1 — what the record names: the session, and the person by their DID or, until one exists, their address's digest.
  const named = deps.madeFor?.person ?? deps.madeFor?.digest;
  const madeFor = deps.madeFor ? { ...(deps.madeFor.session ? { session: deps.madeFor.session } : {}), ...(named ? { person: named } : {}) } : undefined;
  const told = (d: LimitsDecision): Partial<LimitsCallResult> => ({
    ...(d.reason ? { reason: d.reason } : {}),
    evaluations: d.evaluations,
    ...(d.unset ? { unset: true as const } : {}),
    ...keyed,
    ...(d.consent ? { consent: d.consent } : {}),
    ...(d.approvers !== undefined ? { approvers: d.approvers } : {}),
    ...(d.input ? { input: d.input } : {}),
    ...(d.detail ? { detail: d.detail } : {}),
    context: deps.context ?? NO_LAYER_CONTEXT,
    ...(madeFor ? { madeFor } : {}),
    ...(revocationReason ? { withdrawal: { reason: revocationReason } } : {}),
    ...notProven,
    ...standing,
  });

  // The policy decides first, with no mandate: one presented for a call the policy settles itself is never loaded.
  const first = await decide(proved);
  if (first.outcome === "allow") return onLane("allow", { ...told(first), agent: proved, ...proof });
  const leftToAPerson = first.reason === "mandate_required" && !(Array.isArray(first.approvers) && first.approvers.length === 0);
  if (!leftToAPerson || !req.mandate) return onLane("deny", { ...told(first), agent: proved, ...proof });

  if (!deps.loadMandate) throw new TypeError("VIA: the policy left a call to a mandate, and no loadMandate is wired (v0.4 §15)");
  if (typeof deps.isMember !== "function") throw new TypeError("VIA: a mandate's grantor is checked against the organization's members — deps.isMember is required (v0.4 §15.5)");
  if (typeof deps.isSuspended !== "function") throw new TypeError("VIA: a mandate's grantor is checked for a suspension — deps.isSuspended is required (v0.4 §15.5)");
  const held = await deps.loadMandate(req.mandate);
  if (!held) return onLane("deny", { ...told(first), reason: "mandate_not_found", agent: proved, ...proof });
  const mandate = held.mandate;
  const urn = mandate.id;
  const m = mandate.credentialSubject.mandate;
  const onMandate = (decision: LimitsCallResult["decision"], extra: Partial<LimitsCallResult> = {}): LimitsCallResult => ({
    decision,
    evaluations: first.evaluations,
    credentialId: urn,
    policyDigest,
    ...keyed,
    // The proof held: a refusal on the mandate's own record claims the key that proved, never `callerUnproven`.
    agent: proved,
    ...standing,
    ...notProven,
    ...proof,
    ...extra,
  });
  const refuse = (reason: string, extra: Partial<LimitsCallResult> = {}) => onMandate("deny", { reason, ...extra });
  if (held.denied) return refuse(held.denied);

  // The mandate's own authority (v0.3 §16.11 steps 1–4): its stamp first — a copy edited after issue verifies nothing.
  if (!(await verifyStamp(mandate, deps.resolvePublicKey)).valid) return refuse("credential_stamp_invalid");
  // §15.7 — only a mandate of §15.2's shape opens a tool; one of any other version is refused (chapter 11.2).
  if (!isLimitsMandate(mandate)) return refuse("spec_version_unsupported");
  // 3.3 (decided 2026-12-21, Q18.3): a mandate that still carries `scope` or a `context` box.
  if (carriesRemovedBox(m)) return refuse("consent_invalid");
  // §15.2, §15.8 (decided 2026-12-31) — around the body only the fields this specification writes, and on a mandate for
  // an agent no `credentialStatus`: `termsOfUse` or a stranger in `credentialSubject` is refused, never skipped.
  const around = mandateEnvelopeUnknownFields(mandate)[0];
  if (around) return refuse("consent_invalid", { detail: `the mandate carries a field around its body this specification does not write: ${around}` });
  // §15.7.3, §15.8 (decided 2026-12-31) — a field that limits and that this verifier does not know: refused, never skipped.
  const stranger = limitsMandateUnknownFields(m)[0];
  if (stranger) return refuse("consent_invalid", { detail: `the mandate carries a field this verifier does not know: ${stranger}` });
  const limits = limitsOf(mandate);
  // §15.8 — a mandate for an agent that lacks what §15.2 requires.
  if (!limits || typeof m.grantor !== "string") return refuse("consent_invalid");
  // §15.2 (decided 2026-12-30) — an agent is named by `did` and `keyId`: an entry by `cnf`, or with no `keyId`, is refused.
  const entries = agentEntriesIssue(mandate);
  if (entries) return refuse("consent_invalid", { detail: entries });
  const record = held.record;
  if (record.status !== "ACTIVE") return refuse(record.exhausted ? MAX_CALLS_REACHED : `credential_${record.status.toLowerCase()}`);
  if (record.validFrom && new Date(record.validFrom) > now) return refuse("credential_not_yet_valid");
  // §15.11 — one code for a mandate past its signed `validUntil`: no event records it.
  if (record.validUntil && new Date(record.validUntil) < now) return refuse("credential_expired");
  // §15.2 (decided 2026-12-14, placed 2026-12-30) — a mandate for an agent ends: the body's `validUntil`, else the
  // `ACCEPT`'s, 24 hours after the approval. One with neither is refused; one past either end has expired.
  const end = typeof mandate.validUntil === "string" ? mandate.validUntil : held.acceptValidUntil;
  if (typeof end !== "string" || Number.isNaN(Date.parse(end))) return refuse("consent_invalid", { detail: "a mandate for an agent names no end, in its body or on its ACCEPT (v0.4 §15.2)" });
  if (new Date(end) < now) return refuse("credential_expired");
  if (!(record.authorizedDids ?? authorizedDidsOf(mandate)).includes(deps.verifier.did)) return refuse("verifier_not_authorized");

  // v0.3 §16.7 A2 — the key that proved is one the mandate binds.
  if (agentRefsOf(mandate).length === 0) return refuse("agent_not_bound");
  if (!held.candidates) return refuse("actor_unresolvable");
  const thumbprint = jwkThumbprint(pop.boundKey.cnf.jwk);
  const bound = held.candidates.find((k) => jwkThumbprint(k.cnf.jwk) === thumbprint);
  if (!bound) return refuse("agent_not_bound");
  const agent = graded(agentEnvOf(bound));

  const decided = await decide(agent, { id: urn, grantor: m.grantor, limits });
  if (decided.outcome === "deny") {
    const answer = { ...told(decided), agent, ...proof };
    return decided.on === "mandate" ? onMandate("deny", answer) : onLane("deny", answer);
  }

  // §15.2 — the reviewer reads the call against the words. Where it gives no answer, the call is decided without it.
  const answer = deps.review ? await deps.review({ description: limits.description, tool, params: req.params, mandate: urn }) : undefined;
  const settled = settleReview(answer, { enforces: deps.reviewEnforces !== false, required: decided.reviewerRequired === true });
  // §15.8 (decided 2026-12-30) — `review` is written whenever the reviewer was asked, and left out when it was not:
  // with no reviewer wired nobody was asked; one asked that gave no answer is `unavailable`.
  const part = { ...told(decided), agent, ...(deps.review ? { review: settled.review } : {}) };
  return settled.ok ? onMandate("allow", part) : refuse(settled.reason, part);
}
