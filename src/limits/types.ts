/**
 * v0.4 §15 — limits per tool. For an agent's tool call there is no VIAAction: each tool's limits are rules written
 * in the organization's policy and in the mandate a person accepted. v0.3's policy (`../policy`) and action
 * (`../action`) are untouched: a mandate says which it is by its `specVersion`, a policy by its shape (`isLimitsPolicy`).
 */
import type { MandateDescription } from "../types.js";
import type { PolicyContext, ToolFill } from "../datalayer/policy.js";

/** §15.4 — a condition's operators: v0.3 §0.6.2's, and the ones the platform's limits already ran. */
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
  | "every_in"
  | "none_in"
  | "includes_all"
  | "every_starts_with"
  | "every_ends_with"
  | "every_contains";

/** §15.4 — what a condition compares in place of the value itself: a text's length, a list's number of items. */
export type LimitMeasure = "length" | "count";

/**
 * §15.4 — one comparison. `left` is one of the tool's inputs, written bare (`amount`, `recipient.iban`,
 * `lines[].price`), or `agent.*`, `accreditation.*`, `context.*`, `checks.{capability}.{field}`. It carries a `value`
 * written in the rule, or, in a policy's or an app's rule only, a `right` naming a check's answer.
 */
export interface LimitCondition {
  left: string;
  operator: LimitOperator;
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
  /** §15.3 — the hash of the definition a member reviewed. Required unless the effect is `deny`. */
  hash?: string;
  /**
   * §15.7.2 — a second approved definition, the one the tool had before, while its server is upgraded across agents:
   * a call is decided against whichever of the two it names, and every rule fits both. At most one; the member
   * removes it when no agent holds it. The name is *proposed*.
   */
  earlier?: { hash: string; version?: number };
  /**
   * §15.7.2 — the tool is refused for an agent that proves no definition (a host that only speaks MCP), until
   * Humanos makes the call itself (§13.0). `true` or absent (§15.1).
   */
  proofRequired?: true;
  /** §13.1, §15.3 — a capability's entry: the version a member approved, whose digest is `hash`. */
  version?: number;
  /**
   * §13.0, §15.3 — a tool known by name only: a host's hook is handed its name and inputs and no definition. Its
   * `hash` is its name's alone (`nameOnlyHash`). It takes an effect, rules on the agent and the reviewer; it takes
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
  /** §15.6 — a mandate covers it only with `maxExecutions: 1`. `true` or absent (§15.1); in no release yet. */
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
  /** A tool `tools` does not name. Never `allow`: a tool nobody reviewed has no pinned definition and no limits. */
  default: "mandate" | "deny";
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
   * a change to an input one of its rules reads. Off unless a member's confirmed publish sets it.
   */
  autoUpdate?: boolean;
}

/** §15.2 — a tool a mandate covers: the definition the person approved it for, and its limits. `rules` may be empty. */
export interface MandateTool {
  /** §13.1 — for a capability: the version the person approved it at, whose digest is `hash`. */
  version?: number;
  hash: string;
  rules: LimitRule[];
}

/**
 * §15.2 — what a mandate that binds an agent carries in place of an action: its words, how many calls it is good
 * for, and the tools it covers. Its credential is marked `specVersion: "0.4"`.
 */
export interface MandateLimits {
  /** Required. Who wrote it stays recorded (`author`, v0.3 §20.2). */
  description: MandateDescription;
  /** Required: a person never approves an unlimited number of calls by an omission. */
  maxExecutions: number;
  /** On every tool it covers: the agent and its accreditation. */
  rules?: LimitRule[];
  tools: Record<string, MandateTool>;
}

/**
 * §15.2, §15.8 — what the reviewer did: it agreed; it answered and does not enforce yet (its answer is recorded and
 * refuses nothing); or it gave no answer, being out of service or not deployed. The spec's name for the field is
 * *proposed*.
 */
export type ReviewerPart = "agreed" | "not_enforcing" | "unavailable";

/** The marker a §15.2 mandate carries (§15.7). A policy carries none. */
export const LIMITS_SPEC_VERSION = "0.4";

/** §15.3 — what a tool's `hash` is over. Anything else a server sends is not part of it. */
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
 * §15.8 — one rule's result. A rule has no name, so the result names where it stands. The field names are
 * *proposed* in §15.8.
 */
export interface LimitEvaluation {
  /** The document: a policy's URN and version, or a mandate's URN. */
  in: string;
  /** The tool the rule is written for; absent for a root rule. */
  tool?: string;
  /** The rule's position in its list, from 0. */
  rule: number;
  /** `skip`: the rule is only for agents it names (§15.4 `onlyFor`), and the caller is not one. */
  result: "pass" | "fail" | "error" | "skip";
  reason?: string;
}
