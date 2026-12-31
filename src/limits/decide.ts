/**
 * v0.4 §15.4–§15.8 — one tool call, decided by the policy's limits and, where the policy leaves it to a person, a
 * mandate's. Pure: the caller has already proved who calls (the PoP), resolved the tool's definition, and checked
 * the mandate's own authority (its stamp, status, dates, bound key). The reviewer (§15.2) is the caller's too.
 */
import { NO_LAYER_CONTEXT, unfilledTokens, type CallLayerContext } from "../datalayer/policy.js";
import { capabilityDigest, capabilityInputSchema, type ViaCapability } from "../apps/capability.js";
import { leavesToAPerson, policyToolFor } from "./policy.js";
import { unpinnedInput } from "./exact.js";
import { PARAMS_MAX_BYTES, PARAMS_TOO_LARGE, paramsTooLarge } from "./size.js";
import { evaluateLimitRule, ruleAppliesTo, ruleDigest, ruleFailureCode, type RuleEnv } from "./rule.js";
import { inputsWithDefaults, nameOnlyDigest, toolDefinitionDigest, toolEntryFor, undeclaredInput } from "./tool.js";
import { asRuleTime } from "./format.js";
import type { LimitEvaluation, LimitRule, LimitsPolicy, MandateLimits, ToolDefinition } from "./types.js";

/** One call, as its limits read it. */
export interface LimitsCall {
  /** The tool's key, as the policy and a mandate name it: `server/name`, or a capability's name. */
  tool: string;
  params: Record<string, unknown>;
  /**
   * A server's tool: its definition as it stands now — what its `digest` is checked against, and what declares its
   * inputs. Not read for a capability, a tool known by name only, a denied tool, or one the policy does not name.
   */
  definition?: ToolDefinition;
  /**
   * §13.1, §15.3 — a capability: the version a member approved, and the digest of every version published. The
   * call runs on the current version, so it may be made from any of them; the inputs it may carry are the approved
   * version's, and a parameter added after it is `param_undeclared`.
   */
  capability?: { approved: ViaCapability; published: readonly string[] };
  /** `agent.*` (v0.3 §9.3); its `did` is what an exception names. */
  agent: Record<string, unknown>;
  /**
   * §15.3 — the digest of the definition the caller made the call from (`toolDigest`), as it reports it. Required: a record of the
   * tool is only as fresh as its last declaration, so a call from another definition, or one that names none, is
   * refused `tool_changed` at once. Where the agent makes the call itself this is its word, as its inputs are.
   */
  madeFrom: string;
  /**
   * §15.7.2 — the agent is one that proves no definition (a host that only speaks MCP, its key Humanos's to hold):
   * `madeFrom` is not read, the call is decided against the definition on record, and a tool that requires proof is
   * refused. Set by the verifier from how the agent was registered, never from the call.
   */
  unproven?: true;
}

/** A mandate presented with the call, already held to its own authority by the caller. */
export interface PresentedLimits {
  /** The mandate's URN. */
  id: string;
  grantor: string;
  limits: MandateLimits;
}

export interface LimitsDeps {
  /** §18.5–§18.6 — the operator's accreditation, asked for only when a rule reads it. A failure denies with its reason. */
  loadAccreditation?: () =>
    | Record<string, unknown>
    | undefined
    | { denied: true; reason: string }
    | Promise<Record<string, unknown> | undefined | { denied: true; reason: string }>;
  /** §14.8 — the call's context, as Humanos established it. Absent, a call with no layer: a rule always has one to read. */
  context?: CallLayerContext;
  /** §13.2 — each check's answer, by its capability's name. */
  checks?: Record<string, Record<string, unknown>>;
  /**
   * §13.0 — the tool is one Humanos routes: an installed app's, or a connected server's. By the verifier's own
   * record, never by what the call says. Such a tool is refused when the agent makes the call itself
   * (`context.route` is not `gateway`), unless the policy says `selfCall` for it.
   */
  routed?: boolean;
  /**
   * §15.5 — is this person a member of the organization now, by Humanos's record? Asked for a mandate's grantor
   * where the policy names its `approvers`: a person who left grants nothing from the next call. Not asked under
   * `consent`. Absent, nobody is asked: the caller that reads mandates wires it (`verifyLimitsCall` requires it).
   */
  isMember?: (did: string) => boolean | Promise<boolean>;
  /**
   * §15.5 (decided 2026-12-30) — is this person suspended now, by their chain (`ACTOR_SUSPENDED` with no later
   * `ACTOR_RESUMED`)? Asked for a mandate's grantor, under `approvers` and `consent` alike: a call under a mandate a
   * suspended person granted is refused `grantor_suspended`, and decided as any other once they are resumed. Absent,
   * nobody is asked: the caller that reads mandates wires it (`verifyLimitsCall` requires it).
   */
  isSuspended?: (did: string) => boolean | Promise<boolean>;
  /**
   * §15.5.1 — the person the call is made for, as the verifier established it and never as the call says: a
   * session's person (`session` is its id), or the member signed in with the host. `person` is their DID, absent
   * while Humanos knows none for their address. Absent altogether: the agent works for nobody.
   */
  madeFor?: { session?: string; person?: string };
}

export interface LimitsDecision {
  outcome: "allow" | "deny";
  /** On `deny`: §15.8's code. */
  reason?: string;
  evaluations: LimitEvaluation[];
  /** Whose decision it is: the policy's alone, or the mandate's, read because the policy left the call to a person. */
  on: "policy" | "mandate";
  /** §15.1, §15.8 — no entry named the tool: the policy's `default` decided it. On an allow, no definition was pinned and no rule of a tool ran. */
  unset?: true;
  /** With `mandate_required`: the tool, and who may grant a mandate for it (§15.5, §15.8). The tool alone, with a `tool_not_covered` on the policy. */
  tool?: string;
  consent?: "session" | "person";
  approvers?: string[];
  /** With `param_undeclared`: the input, as a path. */
  input?: string;
  /** In words, where the code alone would mislead: a `tool_changed` for a call that named no definition. */
  detail?: string;
  /** On an allow under a mandate, and on a refusal that needs it: the policy asks for the reviewer on this tool (§15.2). */
  reviewerRequired?: true;
}

const reads = (rules: LimitRule[] | undefined, word: string) => !!rules?.some((r) => r.expression.includes(word));

/**
 * §15.4 — every rule runs: the policy's root rules, its rules for the tool, then the mandate's root rules and its
 * rules for the tool. Any failure denies, with the code of its cause whichever document held the rule
 * (`ruleFailureCode`, §15.8); `evaluations[].in` says which document that was. `policy_denied` is never answered.
 *
 * The order of refusals: a call over the size limit (`params_too_large`, §15.8), before anything else; a tool the
 * policy names twice with no `deny` among them (`policy_invalid`, §15.3); the root rules; a tool the policy denies, by its own entry or its server's (`tool_denied`);
 * a tool no entry names under `default: deny` (`tool_not_covered`, on the policy) — both read before any
 * definition is compared, since neither pins one; a routed tool the agent asked for directly (`route_required`);
 * a definition that changed, on record or in the caller's hands (`tool_changed`); an input the tool does not declare
 * (`param_undeclared`); a token left in the arguments (`token_unfilled`, §14.5); the tool's rules (by cause, or, for
 * a rule that leaves its failure to a person, on to the mandate); a tool that requires proof, for an agent that
 * proves no definition (`tool_proof_required`); then the mandate — none (`mandate_required`), one that does not list
 * the tool (`tool_not_covered`), another definition (`tool_changed`), one whose `lifts` does not name a rule written
 * `otherwise: "mandate"` that failed (`mandate_required`, naming the rule's digest in `detail`, §15.6, 2026-12-31), a
 * grantor the policy does not allow (`grantor_not_allowed`), more than one call where one is required
 * (`one_call_required`), one read to settle a failed rule that does not pin each input of the call
 * (`exact_call_required`, §15.6), its rules (by cause).
 *
 * §15.1 — a tool no entry names under `default: allow` is allowed once the root rules pass, and says so
 * (`unset: true`): it has no pinned definition and no rule of its own, and its inputs are read against none. A
 * routed one is still not asked for directly, and a token is still never left in its arguments.
 *
 * 5.2 (decided 2026-12-21, Q24) — one no entry names under `default: mandate` needs a person's mandate that lists it,
 * granted as the policy's `defaultConsent` or `defaultApprovers` say: `mandate_required` without one. No definition
 * is pinned in the policy and no rule of the policy's for a tool runs; the mandate pins the definition the person was
 * shown (3.4), so the call is read against the one on record, and its rules run. The decision carries `unset: true`.
 */
export async function decideLimits(policy: LimitsPolicy, call: LimitsCall, mandate: PresentedLimits | undefined, deps: LimitsDeps = {}): Promise<LimitsDecision> {
  const evaluations: LimitEvaluation[] = [];
  // §15.8 (decided 2026-12-30, R1-5) — a call over the size limit is refused before any other check, its tool's
  // entry and the default included: no record holds inputs over the limit. The caller checks it before the proof too.
  if (paramsTooLarge(call.params)) {
    return { outcome: "deny", reason: PARAMS_TOO_LARGE, evaluations, on: "policy", detail: `the call's inputs are over ${PARAMS_MAX_BYTES} bytes` };
  }
  const found = policyToolFor(policy, call.tool);
  const entry = found?.entry;
  const unset = found ? {} : ({ unset: true } as const);
  const deny = (reason: string, on: LimitsDecision["on"] = "policy", extra: Partial<LimitsDecision> = {}): LimitsDecision => ({ outcome: "deny", reason, evaluations, on, ...unset, ...extra });
  // §15.3 (decided 2026-12-31) — a stored version that names the tool twice with no `deny` among them decides none of
  // its calls: the order of its keys never decides. Its other tools decide as before.
  if (found?.twice) return deny("policy_invalid", "policy", { detail: `the policy names this tool twice, ${found.twice.map((k) => `\`${k}\``).join(" and ")}, with no \`deny\` among them` });

  // §15.3 (decided 2026-12-30) — the mandate's keys are compared with their server spelled the decided way too; one that
  // names the tool twice names neither (decided 2026-12-31), and the call is decided as under one that does not name it.
  const mandateTool = toolEntryFor(mandate?.limits.tools, call.tool)?.entry;
  const every = [...(policy.rules ?? []), ...(entry?.rules ?? []), ...(mandate?.limits.rules ?? []), ...(mandateTool?.rules ?? [])];
  let accreditation: Record<string, unknown> | undefined;
  if (reads(every, "accreditation")) {
    const loaded = deps.loadAccreditation ? await deps.loadAccreditation() : undefined;
    if (loaded && "denied" in loaded) return deny(String(loaded.reason));
    // An operator with no accreditation is the unverified tier (v0.3 §18.6); with no loader at all, the rule errors.
    accreditation = loaded ?? (deps.loadAccreditation ? { level: "unverified" } : undefined);
    // 6.4 (decided 2026-12-21, Q19): `accreditation.verifiedAt` is read as RFC 3339 text, never a number.
    if (accreditation?.verifiedAt !== undefined) accreditation = { ...accreditation, verifiedAt: asRuleTime(accreditation.verifiedAt) };
  }
  // §13.0 — a tool the policy knows by name only has no definition to read: its digest is its name's, its inputs unchecked.
  const nameOnly = entry?.nameOnly === true;
  // §15.1, §15.8 — neither a denied tool nor one no entry names pins a definition in the policy: none is read for it.
  const pinned = !!entry && entry.effect !== "deny" && !nameOnly;
  // 5.2, 3.4 (decided 2026-12-21, Q24) — a tool no entry names, under `default: "mandate"`, is opened by a person's
  // mandate, which pins the definition the person was shown: the call is read against the one on record.
  const byDefault = !entry && policy.default === "mandate";
  if ((pinned || byDefault) && !call.capability && !call.definition) throw new TypeError("VIA: a call is decided against its tool's definition, or its capability's approved version (v0.4 §15.3)");
  const inputs = !(pinned || byDefault) ? undefined : call.capability ? capabilityInputSchema(call.capability.approved) : call.definition!.inputSchema;
  const env: RuleEnv = {
    params: inputsWithDefaults(inputs, call.params),
    agent: call.agent,
    ...(accreditation ? { accreditation } : {}),
    context: { ...(deps.context ?? NO_LAYER_CONTEXT) },
    ...(deps.checks ? { checks: deps.checks } : {}),
  };
  // §15.4 — a policy's rule that names its agents (`onlyFor`) runs for a call by one of them, by the DID the call
  // resolved to, which is `agent.did` in a rule. For any other it is skipped: it neither passes nor fails the call,
  // leaves nothing to a person, and is not listed (§15.8). A mandate's rule names no agents: one that does is not
  // run as if it applied.
  const run = (rules: LimitRule[] | undefined, at: Pick<LimitEvaluation, "in" | "tool">) =>
    (rules ?? []).flatMap((rule) => {
      if (rule.onlyFor !== undefined && at.in !== "mandate" && !ruleAppliesTo(rule, call.agent.did)) return [];
      const result: LimitEvaluation =
        rule.onlyFor !== undefined && at.in === "mandate"
          ? { ...at, expression: String(rule.expression ?? ""), passed: false, reason: "a mandate's rule names no agents (`onlyFor`)" }
          : evaluateLimitRule(rule, env, at);
      evaluations.push(result);
      return [{ rule, passed: result.passed }];
    });
  /** §15.8 — the code of the first rule that did not pass, among those that deny. */
  const causeOf = (ran: { rule: LimitRule; passed: boolean }[]) => ruleFailureCode(ran.find((r) => !r.passed)!.rule);

  // 1. The policy's root rules: the agent and its accreditation, whatever the tool.
  const root = run(policy.rules, { in: "policy" });
  if (root.some((r) => !r.passed)) return deny(causeOf(root));

  // 2. The tool's entry, its server's, or the default — read before any definition is compared (§15.8): a denied
  // tool and an unnamed one pin none, and `tool_changed` would send the agent to declare its tools again for nothing.
  if (entry?.effect === "deny") return deny("tool_denied", "policy", { tool: call.tool });
  // 5.2 (decided 2026-12-21, Q24) — `tool_not_covered` is for `default: "deny"` only: a member must first name the
  // tool. Under `mandate` the call goes on to a person's mandate, granted as the policy's defaults say.
  if (!entry && policy.default !== "allow" && !byDefault) return deny("tool_not_covered", "policy", { tool: call.tool, detail: "the policy does not name this tool" });
  // §13.0 — a tool Humanos routes is not asked for first: the agent's own code would make the call, and nothing
  // would hold it to what it asked. Unless a member said so for this tool, in a published version.
  if (deps.routed && (deps.context?.route ?? "agent") !== "gateway" && entry?.selfCall !== true) {
    return deny("route_required", "policy", { tool: call.tool, detail: "this tool is reached through Humanos: the agent may not call it itself" });
  }
  if (!entry && !byDefault) {
    // §15.1 — `default: allow`: no definition is pinned and no rule of a tool runs. A token is still never an argument (§14.5).
    const left = unfilledTokens(call.tool, call.params, policy.context)[0];
    if (left) return deny("token_unfilled", "policy", { input: left.at, detail: left.reason });
    return { outcome: "allow", evaluations, on: "policy", unset: true };
  }

  // 3. The definition the call was made from, the one the policy pins, and the inputs the tool declares.
  const digest = nameOnly ? nameOnlyDigest(call.tool)! : call.capability ? capabilityDigest(call.capability.approved) : toolDefinitionDigest(call.definition!);
  if (call.unproven) {
    // §15.7.2 — nothing names the definition: a tool that asks for proof is refused until Humanos makes the call.
    if (entry?.proofRequired === true) return deny("tool_proof_required", "policy", { tool: call.tool });
  } else {
    if (typeof call.madeFrom !== "string" || !call.madeFrom) return deny("tool_changed", "policy", { detail: "the call names no definition of the tool" });
    const known = !nameOnly && call.capability ? call.capability.published.includes(call.madeFrom) : call.madeFrom === digest;
    if (!known) return deny("tool_changed", "policy", { detail: "the call was made from another definition than the one on record" });
  }
  // §15.7.2 — a policy's tool pins one definition: a call made from another is refused, and its caller fetches its tools again.
  if (entry && entry.digest !== digest) return deny("tool_changed");
  const undeclared = nameOnly ? null : undeclaredInput(inputs, call.params);
  if (undeclared) return deny("param_undeclared", "policy", { input: undeclared });
  // §14.5 — a token left in the arguments was refused, never issued, or marks a removed value: the tool never runs
  // with one. The reason is written for the model that made the call.
  const token = unfilledTokens(call.tool, call.params, policy.context)[0];
  if (token) return deny("token_unfilled", "policy", { input: token.at, detail: token.reason });

  // 4. The policy's rules for the tool. One that leaves its failure to a person sends the call to a mandate.
  const ran = run(entry?.rules, { in: "policy", tool: call.tool });
  const refusing = ran.filter((r) => !r.passed && r.rule.otherwise !== "mandate");
  if (refusing.length) return deny(causeOf(refusing));
  const settledByAPerson = ran.some((r) => !r.passed);
  if (entry?.effect === "allow" && !settledByAPerson) return { outcome: "allow", evaluations, on: "policy" };

  // 5. A person's mandate. Under a v0.4 policy only one of §15.2's shape that lists the tool counts (§15.7).
  // Who approves: the tool's entry, or for a tool it does not name, the policy's `defaultConsent` or `defaultApprovers`.
  const who = entry ? (leavesToAPerson(entry) ? entry : {}) : { consent: policy.defaultConsent, approvers: policy.defaultApprovers };
  const consent = who.consent;
  const approvers = !consent ? who.approvers : undefined;
  const asks = entry?.reviewerRequired === true ? ({ reviewerRequired: true } as const) : {};
  const named = { tool: call.tool, ...(consent ? { consent } : {}), ...(approvers !== undefined ? { approvers } : {}) };
  // §15.5.1 — a tool only the session's person may grant is not reached outside a session.
  if (consent === "session" && !deps.madeFor?.session) return deny("session_required", "policy", { tool: call.tool });
  // §15.5.1 — a tool the person served may grant is not reached by an agent working for nobody: it would choose who is asked.
  if (consent === "person" && !deps.madeFor) return deny("person_required", "policy", { tool: call.tool });
  if (!mandate) return deny("mandate_required", "policy", named);
  if (!mandateTool) return deny("tool_not_covered", "mandate");
  if (mandateTool.digest !== digest) return deny("tool_changed", "mandate");
  // §15.6 (decided 2026-12-31) — a mandate lifts only the rules it names: each of the policy's rules on the tool written
  // `otherwise: "mandate"` that failed is named in the entry's `lifts`, by its digest as the policy wrote it. One that is
  // not refuses the call `mandate_required`, naming it, so the person is asked about it; a rule that passed needs none.
  // Read before the grantor and the mandate's shape: a mandate that lifts no such rule is none for this call.
  const lifted: readonly unknown[] = Array.isArray(mandateTool.lifts) ? mandateTool.lifts : [];
  const unlifted = ran.filter((r) => !r.passed && r.rule.otherwise === "mandate").map((r) => ruleDigest(r.rule)).filter((d) => !lifted.includes(d));
  if (unlifted.length) {
    return deny("mandate_required", "mandate", { ...named, detail: `the mandate does not lift the policy's rule${unlifted.length > 1 ? "s" : ""} ${unlifted.join(", ")}, which the call fails` });
  }
  const byPerson = consent !== undefined;
  if (!byPerson && !approvers?.includes(mandate.grantor)) return deny("grantor_not_allowed", "mandate", named);
  // §15.5 — a named grantor's approval rests on their role: one who left the organization grants nothing.
  if (!byPerson && deps.isMember && !(await deps.isMember(mandate.grantor))) {
    return deny("grantor_not_allowed", "mandate", { ...named, detail: "the person who granted it is no longer a member of the organization" });
  }
  // §15.5.1 — where the approval rests on who the person is, and not on a role the organization named, it opens a
  // call only when made for that person. A person Humanos knows no DID for has granted nothing.
  if (byPerson && deps.madeFor && deps.madeFor.person !== mandate.grantor) {
    return deny("grantor_not_allowed", "mandate", { ...named, detail: "the mandate was granted by another person than the one this call is made for" });
  }
  // §15.5 (decided 2026-12-30) — a suspended person's mandates pause: none is revoked, and each is decided again once
  // `ACTOR_RESUMED` is on their chain.
  if (deps.isSuspended && (await deps.isSuspended(mandate.grantor))) return deny("grantor_suspended", "mandate", named);
  if ((entry?.oneCall === true || settledByAPerson) && mandate.limits.maxCalls !== 1) return deny("one_call_required", "mandate", named);
  // §15.6, §15.8 — an approval asked because a rule failed is for that call: the mandate pins each input it carries.
  // One that does not is refused `exact_call_required`, a code of §15.8's table (decided 2026-12-31), naming the input.
  const unpinned = settledByAPerson ? unpinnedInput(mandateTool.rules, call.params) : null;
  if (unpinned) return deny("exact_call_required", "mandate", { ...named, input: unpinned });

  // 6. The mandate's rules, frozen when it was signed.
  const own = [...run(mandate.limits.rules, { in: "mandate" }), ...run(mandateTool.rules, { in: "mandate", tool: call.tool })];
  if (own.some((r) => !r.passed)) return deny(causeOf(own), "mandate", asks);
  return { outcome: "allow", evaluations, on: "mandate", ...unset, ...asks };
}
