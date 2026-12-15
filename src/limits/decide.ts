/**
 * v0.4 §15.4–§15.8 — one tool call, decided by the policy's limits and, where the policy leaves it to a person, a
 * mandate's. Pure: the caller has already proved who calls (the PoP), resolved the tool's definition, and checked
 * the mandate's own authority (its stamp, status, dates, bound key). The reviewer (§15.2) is the caller's too.
 */
import { NO_LAYER_CONTEXT, unfilledTokens, type CallLayerContext } from "../datalayer/policy.js";
import { capabilityDigest, capabilityInputSchema, type ViaCapability } from "../apps/capability.js";
import { leavesToAPerson, policyToolFor } from "./policy.js";
import { unpinnedInput } from "./exact.js";
import { ONLY_FOR_SKIPPED, evaluateLimitRule, ruleAppliesTo, type RuleEnv } from "./rule.js";
import { inputsWithDefaults, nameOnlyHash, toolDefinitionHash, undeclaredInput } from "./tool.js";
import type { LimitEvaluation, LimitRule, LimitsPolicy, MandateLimits, ToolDefinition } from "./types.js";

/** One call, as its limits read it. */
export interface LimitsCall {
  /** The tool's key, as the policy and a mandate name it: `server/name`, or a capability's name. */
  tool: string;
  params: Record<string, unknown>;
  /**
   * A server's tool: its definition as it stands now — what its `hash` is checked against, and what declares its
   * inputs. Not read for a capability.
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
   * §15.3 — the hash of the definition the caller made the call from, as it reports it. Required: a record of the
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
  /** The mandate's URN: what its evaluations name. */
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
  /** No entry named the tool: the policy's `default` decided how it is read. */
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
 * rules for the tool. Any failure denies, and the deny names where its rule stands.
 *
 * The order of refusals: the root rules; a tool the policy denies; a definition that changed, on record or in the
 * caller's hands (`tool_changed`); an
 * input the tool does not declare (`param_undeclared`); a token left in the arguments (`token_unfilled`, §14.5); the tool's rules (`policy_denied`, or, for a rule that
 * leaves its failure to a person, on to the mandate); a tool under the default, which nobody may grant
 * (`tool_not_covered`, on the policy); a tool that requires proof, for an agent that proves no definition
 * (`tool_proof_required`); then the mandate — none (`mandate_required`), one that does
 * not list the tool (`tool_not_covered`), another definition (`tool_changed`), a grantor the policy does not allow
 * (`grantor_not_allowed`), more than one call where one is required (`one_call_required`), its rules
 * (`rule_failed`).
 */
export async function decideLimits(policy: LimitsPolicy, call: LimitsCall, mandate: PresentedLimits | undefined, deps: LimitsDeps = {}): Promise<LimitsDecision> {
  const evaluations: LimitEvaluation[] = [];
  const policyRef = `${policy.$id}#${policy.version}`;
  const found = policyToolFor(policy, call.tool);
  const entry = found?.entry;
  const unset = found ? {} : ({ unset: true } as const);
  const deny = (reason: string, on: LimitsDecision["on"] = "policy", extra: Partial<LimitsDecision> = {}): LimitsDecision => ({ outcome: "deny", reason, evaluations, on, ...unset, ...extra });

  const mandateTool = mandate?.limits.tools?.[call.tool];
  const every = [...(policy.rules ?? []), ...(entry?.rules ?? []), ...(mandate?.limits.rules ?? []), ...(mandateTool?.rules ?? [])];
  let accreditation: Record<string, unknown> | undefined;
  if (reads(every, "accreditation")) {
    const loaded = deps.loadAccreditation ? await deps.loadAccreditation() : undefined;
    if (loaded && "denied" in loaded) return deny(String(loaded.reason));
    // An operator with no accreditation is the unverified tier (v0.3 §18.6); with no loader at all, the rule errors.
    accreditation = loaded ?? (deps.loadAccreditation ? { level: "unverified" } : undefined);
  }
  // §13.0 — a tool the policy knows by name only has no definition to read: its hash is its name's, its inputs unchecked.
  const nameOnly = entry?.nameOnly === true;
  if (!nameOnly && !call.capability && !call.definition) throw new TypeError("VIA: a call is decided against its tool's definition, or its capability's approved version (v0.4 §15.3)");
  const inputs = nameOnly ? undefined : call.capability ? capabilityInputSchema(call.capability.approved) : call.definition!.inputSchema;
  const env: RuleEnv = {
    params: inputsWithDefaults(inputs, call.params),
    agent: call.agent,
    ...(accreditation ? { accreditation } : {}),
    context: { ...(deps.context ?? NO_LAYER_CONTEXT) },
    ...(deps.checks ? { checks: deps.checks } : {}),
  };
  // §15.4 — a policy's rule that names its agents (`onlyFor`) runs for a call by one of them, by the DID the call
  // resolved to, which is `agent.did` in a rule. For any other it is `skip`: it neither passes nor fails the call,
  // and leaves nothing to a person. A mandate's rule names no agents: one that does is not run as if it applied.
  const run = (rules: LimitRule[] | undefined, at: Pick<LimitEvaluation, "in" | "tool">, from: "policy" | "mandate" = "policy") =>
    (rules ?? []).map((rule, i) => {
      const where = { ...at, rule: i };
      const result: LimitEvaluation =
        rule.onlyFor === undefined ? evaluateLimitRule(rule, env, where)
        : from === "mandate" ? { ...where, result: "error", reason: "a mandate's rule names no agents (`onlyFor`)" }
        : ruleAppliesTo(rule, call.agent.did) ? evaluateLimitRule(rule, env, where)
        : { ...where, result: "skip", reason: ONLY_FOR_SKIPPED };
      evaluations.push(result);
      return { rule, passed: result.result === "pass" || result.result === "skip" };
    });

  // 1. The policy's root rules: the agent and its accreditation, whatever the tool.
  if (run(policy.rules, { in: policyRef }).some((r) => !r.passed)) return deny("policy_denied");

  // 2. The tool's entry, its server's, or the default. A tool under `default: mandate` has no entry, so nobody to
  // grant it (§15.5): no mandate counts until a member names the tool in the policy, with its definition and its
  // approvers or consent. The call says so (`tool_not_covered`), as a request for it would: `mandate_required` would send the
  // agent to ask a person for what nobody can grant.
  if (entry ? entry.effect === "deny" : policy.default === "deny") return deny("policy_denied");
  if (!entry) return deny("tool_not_covered", "policy", { tool: call.tool, detail: "the policy does not name this tool" });
  // §13.0 — a tool Humanos routes is not asked for first: the agent's own code would make the call, and nothing
  // would hold it to what it asked. Unless a member said so for this tool, in a published version.
  if (deps.routed && (deps.context?.route ?? "agent") !== "gateway" && entry.selfCall !== true) {
    return deny("policy_denied", "policy", { tool: call.tool, detail: "this tool is reached through Humanos: the agent may not call it itself" });
  }

  // 3. The definition the call was made from, the one the policy pins, and the inputs the tool declares.
  const hash = nameOnly ? nameOnlyHash(call.tool)! : call.capability ? capabilityDigest(call.capability.approved) : toolDefinitionHash(call.definition!);
  if (call.unproven) {
    // §15.7.2 — nothing names the definition: a tool that asks for proof is refused until Humanos makes the call.
    if (entry.proofRequired === true) return deny("tool_proof_required", "policy", { tool: call.tool });
  } else {
    if (typeof call.madeFrom !== "string" || !call.madeFrom) return deny("tool_changed", "policy", { detail: "the call names no definition of the tool" });
    const known = !nameOnly && call.capability ? call.capability.published.includes(call.madeFrom) : call.madeFrom === hash;
    if (!known) return deny("tool_changed", "policy", { detail: "the call was made from another definition than the one on record" });
  }
  // §15.7.2 — a tool being upgraded has two approved definitions: the call is decided against the one it holds.
  const approved = [entry.hash, entry.earlier?.hash].filter((h): h is string => typeof h === "string");
  if (entry.hash !== undefined && !approved.includes(hash)) return deny("tool_changed");
  const undeclared = nameOnly ? null : undeclaredInput(inputs, call.params);
  if (undeclared) return deny("param_undeclared", "policy", { input: undeclared });
  // §14.5 — a token left in the arguments was refused, never issued, or marks a removed value: the tool never runs
  // with one. The reason is written for the model that made the call.
  const token = unfilledTokens(call.tool, call.params, policy.context)[0];
  if (token) return deny("token_unfilled", "policy", { input: token.at, detail: token.reason });

  // 4. The policy's rules for the tool. One that leaves its failure to a person sends the call to a mandate.
  const ran = run(entry.rules, { in: policyRef, tool: call.tool });
  if (ran.some((r) => !r.passed && r.rule.otherwise !== "mandate")) return deny("policy_denied");
  const settledByAPerson = ran.some((r) => !r.passed);
  if (entry.effect === "allow" && !settledByAPerson) return { outcome: "allow", evaluations, on: "policy" };

  // 5. A person's mandate. Under a v0.4 policy only one of §15.2's shape that lists the tool counts (§15.7).
  const consent = leavesToAPerson(entry) ? entry.consent : undefined;
  const approvers = leavesToAPerson(entry) && !consent ? entry.approvers : undefined;
  const asks = entry.reviewerRequired === true ? ({ reviewerRequired: true } as const) : {};
  const named = { tool: call.tool, ...(consent ? { consent } : {}), ...(approvers !== undefined ? { approvers } : {}) };
  // §15.5.1 — a tool only the session's person may grant is not reached outside a session.
  if (consent === "session" && !deps.madeFor?.session) return deny("session_required", "policy", { tool: call.tool });
  // §15.5.1 — a tool the person served may grant is not reached by an agent working for nobody: it would choose who is asked.
  if (consent === "person" && !deps.madeFor) return deny("person_required", "policy", { tool: call.tool });
  if (!mandate) return deny("mandate_required", "policy", named);
  if (!mandateTool) return deny("tool_not_covered", "mandate");
  if (mandateTool.hash !== hash) return deny("tool_changed", "mandate");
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
  if ((entry.oneCall === true || settledByAPerson) && mandate.limits.maxExecutions !== 1) return deny("one_call_required", "mandate", named);
  // §15.6 — an approval asked because a rule failed is for that call: the mandate pins each input it carries.
  const unpinned = settledByAPerson ? unpinnedInput(mandateTool.rules, call.params) : null;
  if (unpinned) return deny("exact_call_required", "mandate", { ...named, input: unpinned });

  // 6. The mandate's rules, frozen when it was signed.
  const own = [...run(mandate.limits.rules, { in: mandate.id }, "mandate"), ...run(mandateTool.rules, { in: mandate.id, tool: call.tool }, "mandate")];
  if (own.some((r) => !r.passed)) return deny("rule_failed", "mandate", asks);
  return { outcome: "allow", evaluations, on: "mandate", ...unset, ...asks };
}
