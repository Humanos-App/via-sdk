/**
 * v0.4 §15 — limits per tool. For an agent's tool call there is no VIAAction: each tool's limits are rules written
 * in the organization's policy and in the mandate a person accepted.
 */
import type { MandateDescription } from "../types.js";
import type { PolicyContext, ToolFill } from "../datalayer/policy.js";

/**
 * §15.4, §15.11 — a condition's operators. A condition on a list's items is written with `[]` on `left` (`tags[]`)
 * and the item's own operator; `includes_all` asks whether a list holds every value.
 */
export type LimitOperator =
  | "=="
  | "!="
  | "<"
  | "<="
  | ">"
  | ">="
  | "in"
  | "not_in"
  | "starts_with"
  | "ends_with"
  | "contains"
  | "includes_all";

/** §15.4 — what a condition compares in place of the value itself: a text's length, a list's number of items. */
export type LimitMeasure = "length" | "count";

/**
 * §15.4 — one comparison. `left` is one of the tool's inputs, written bare (`amount`, `recipient.iban`,
 * `lines[].price`), or `agent.*`, `accreditation.*`, `context.*`, `checks.{capability}.{field}`. It carries a `value`
 * written in the rule, or, in a policy's or an app's rule only, a `right` naming a check's answer.
 */
export interface LimitCondition {
  left: string;
  op: LimitOperator;
  value?: unknown;
  /** `checks.{capability}.{field}`: never an input of the same call, which would let the agent set its own ceiling. */
  right?: string;
  /** The name is *proposed* in §15.4. */
  measure?: LimitMeasure;
}

/** §15.4 — one limit. It has no name: its document, its tool and its position identify it. */
export interface LimitRule {
  conditions: LimitCondition[];
  /** The CEL that runs, generated from `conditions` when the document is signed (`ruleExpression`). */
  expression: string;
  /** §15.6 — in a policy's or an app's rule: its failure is settled by a person's one-call mandate. */
  otherwise?: "mandate";
  /**
   * §15.4 — in a policy's rule: the agents it applies to, by DID. It runs for a call by one of them and is `skip`
   * for any other, which it neither passes nor fails. Beside the `expression`, never in it: the expression is the
   * limit, this is who is under it.
   */
  onlyFor?: string[];
}

/** §15.1 — what the policy says of a tool. */
export type ToolEffect = "allow" | "mandate" | "deny";

export const TOOL_EFFECTS: readonly ToolEffect[] = ["allow", "mandate", "deny"];

/** §15.1 — a tool's entry in the policy. A `server/*` key takes `deny` and nothing else. */
export interface PolicyTool {
  effect: ToolEffect;
  /**
   * §15.3, §15.7.2 — the digest of the one definition a member reviewed. Required unless the effect is `deny`. A
   * call made from another definition is refused `tool_changed`.
   */
  digest?: string;
  /**
   * §15.7.2 — the tool is refused for an agent that proves no definition (a host that only speaks MCP), until
   * Humanos makes the call itself (§13.0). `true` or absent (§15.1).
   */
  proofRequired?: true;
  /** §13.1, §15.3 — a capability's entry: the version a member approved, whose digest is `digest`. */
  version?: number;
  /**
   * §13.0, §15.3 — a tool known by name only: a host's hook is handed its name and inputs and no definition. Its
   * `digest` is its name's alone (`nameOnlyDigest`). It takes an effect, rules on the agent and the reviewer; it takes
   * no rule on an input and no `fill`, and its inputs are not checked against a definition. The name is *proposed*.
   */
  nameOnly?: true;
  rules?: LimitRule[];
  /**
   * §15.5.3 — the end user's consent: the person the agent is working for must agree. `"session"`: the person the
   * organization's code named in a session; `"person"`: that person, or a member signed in with a host.
   * A tool that leaves calls to a person carries this or `approvers`, never both.
   */
  consent?: "session" | "person";
  /** §15.5.3 — the organization's permission: the members, by person DID, who may authorize a call, whoever it is for. */
  approvers?: string[];
  /** §15.6 — a mandate covers it only with `maxCalls: 1`. `true` or absent (§15.1); in no release yet. */
  oneCall?: true;
  /**
   * §13.0 — on a tool Humanos routes: the agent may ask first and call it itself. Absent, such a call is refused.
   * It loosens how an agent is held ("asked, not enforced"), so it changes only by a member's confirmed publish.
   */
  selfCall?: true;
  /** §15.2 — no mandate and no call under one without the reviewer's agreement. `true` or absent (§15.1). */
  reviewerRequired?: true;
  /** §14.3 — per parameter, the kinds of personal data that may be filled into it. For every agent. */
  fill?: ToolFill;
}

/** §15.1 — a policy version of v0.4's shape. */
export interface LimitsPolicy {
  $id: string;
  type: "VIAPolicy";
  version: number;
  /**
   * 5.2 — a tool `tools` does not name. Required. `allow`: the call is allowed with no pinned definition and no
   * limit on its inputs, and its record says so (`unset: true`). `mandate` (decided 2026-12-21, Q24): the call needs
   * a person's mandate that lists the tool, granted as `defaultConsent` or `defaultApprovers` say; with none, it is
   * refused `mandate_required`, and its record carries `unset: true`. `deny`: refused `tool_not_covered`.
   */
  default: "allow" | "deny" | "mandate";
  /**
   * 5.2 (decided 2026-12-21, Q24) — who approves a tool `tools` does not name, under `default: "mandate"`, with the
   * meanings a tool's `consent` and `approvers` have. Exactly one of the two under `mandate`; neither otherwise.
   */
  defaultConsent?: "session" | "person";
  defaultApprovers?: string[];
  /** Every call: the agent's record and its accreditation. */
  rules?: LimitRule[];
  tools: Record<string, PolicyTool>;
  /** §13.2 — the apps whose rules the organization adopted; read by the router, not here. */
  apps?: PolicyApp[];
  /** §14.3 — the context layer's settings. Absent, nothing is replaced. */
  context?: PolicyContext;
}

/** §13.2 — an app's pinned version in the policy. */
export interface PolicyApp {
  app: string;
  publisher: string;
  version: number;
  digestSRI: string;
  /**
   * §13.2 — the organization takes the tool definitions Humanos vetted for this app without a member's review, except
   * a change to an input one of its rules reads. `true` or absent (§15.11): only a member's confirmed publish sets it.
   */
  autoUpdate?: true;
}

/** §15.2 — a tool a mandate covers: the definition the person approved it for, and its limits. `rules` may be empty. */
export interface MandateTool {
  /** §13.1 — for a capability: the version the person approved it at, whose digest is `digest`. */
  version?: number;
  /** §15.3 — the digest of the definition the person approved it for. */
  digest: string;
  rules: LimitRule[];
  /**
   * §15.6 (decided 2026-12-31) — the policy's rules on this tool written `otherwise: "mandate"` that the mandate lifts,
   * each by its digest as the policy in force wrote it (`ruleDigest`): the ones the person was shown. A rule of that
   * kind that fails and is not named here refuses the call `mandate_required`; one that passes needs no entry. Absent,
   * the mandate lifts none.
   */
  lifts?: string[];
}

/**
 * §15.2 — what a mandate that binds an agent carries in place of an action: its words, how many calls it is good
 * for, and the tools it covers. Its credential is marked `specVersion: "0.4"`.
 */
export interface MandateLimits {
  /** Required. Who wrote it stays recorded (`author`, v0.3 §20.2). */
  description: MandateDescription;
  /** Required: a person never approves an unlimited number of calls by an omission. */
  maxCalls: number;
  /** On every tool it covers: the agent and its accreditation. */
  rules?: LimitRule[];
  tools: Record<string, MandateTool>;
}

/**
 * §15.8 — what the reviewer did, in one word: it `agreed`; it answered and does not enforce yet (`not_enforcing`:
 * its answer is recorded and refuses nothing); it gave no answer, being out of service or not deployed
 * (`unavailable`); it found the call outside the approved words (`denied`); or it could not settle it (`unsettled`).
 * The last two refuse `semantic_denied` where the reviewer enforces.
 */
export type ReviewVerdict = "agreed" | "not_enforcing" | "unavailable" | "denied" | "unsettled";

export const REVIEW_VERDICTS: readonly ReviewVerdict[] = ["agreed", "not_enforcing", "unavailable", "denied", "unsettled"];

/**
 * §15.8 — what the reviewer did, as a decision's event and a mandate carry it: `review { id, version, verdict }`.
 * `id` and `version` name the reviewer that answered; both are absent when none did (`unavailable` with no reviewer
 * deployed), a field with no value being absent (§15.11).
 */
export interface Review {
  id?: string;
  version?: string;
  verdict: ReviewVerdict;
}

/** The marker a §15.2 mandate carries (§15.7). A policy carries none. */
export const LIMITS_SPEC_VERSION = "0.4";

/** §15.3 — what a tool's `digest` is over. Anything else a server sends is not part of it. */
export interface ToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: JsonSchema;
  outputSchema?: JsonSchema;
  annotations?: Record<string, unknown>;
}

/** A JSON Schema, as a tool's definition carries one. Only what §15 reads is typed. */
export interface JsonSchema {
  type?: string | string[];
  format?: string;
  properties?: Record<string, JsonSchema>;
  items?: JsonSchema;
  default?: unknown;
  [keyword: string]: unknown;
}

/**
 * §15.8 — one rule that ran, on a decision's event and in `verify`'s answer. It carries the rule's own CEL in place
 * of its position, so a record is re-run without fetching a policy version and counting to a rule. A rule skipped
 * by `onlyFor` is not listed.
 */
export interface LimitEvaluation {
  /** The kind of document that held the rule. */
  in: "policy" | "app" | "mandate";
  /** With `in: "app"`: the app's DID. */
  app?: string;
  /** The tool's key; absent for a root rule. */
  tool?: string;
  /** The rule's CEL as signed. */
  expression: string;
  /** `true` when the expression held; `false` when it did not, or it errored. */
  passed: boolean;
  /** Why it did not pass, in words: the evaluator's reason, or its error. */
  reason?: string;
}
