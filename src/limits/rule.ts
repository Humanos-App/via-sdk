/**
 * v0.4 §15.4 — a rule: its conditions, the CEL generated from them, and what stops one being signed.
 *
 * The expression is all a verifier runs, so everything a condition means is written into it. An input the call
 * leaves out makes its condition FALSE, never an error and never a skip: each generated condition first tests that
 * the value is there (`"amount" in params && …`), after the tool's declared defaults were filled in
 * (`inputsWithDefaults`). So a rule on `currency` cannot be passed by leaving `currency` out, and an exception
 * joined by OR still decides when the other side is absent.
 */
import { canonicalizeRFC8785 } from "../crypto/canonicalize.js";
import { computeSRI } from "../crypto/digest.js";
import { DECIMAL_PATTERN, evaluateCel, lowerTrim } from "../cel/evaluate.js";
import { inputAt, parseInputPath, type InputKind } from "./tool.js";
import { isViaTime } from "./format.js";
import type { JsonSchema, LimitCondition, LimitEvaluation, LimitOperator, LimitRule } from "./types.js";

/** What a rule's condition may read besides the tool's inputs (§15.4). An input is written bare. */
export const RULE_SCOPES = ["agent", "accreditation", "context", "checks"] as const;
export type RuleScope = (typeof RULE_SCOPES)[number];

/** Where a rule is written: it decides how its conditions join and what they may read. */
export interface RulePlace {
  /** A policy's or an app's rule joins its conditions by OR; a mandate's has one condition. */
  document: "policy" | "app" | "mandate";
  /** The tool's input schema; absent for a root rule, which reads only `agent.*` and `accreditation.*`. */
  inputs?: JsonSchema;
  root: boolean;
}

const COMPARISONS: readonly LimitOperator[] = ["==", "!=", "<", "<=", ">", ">="];
const ORDERINGS: readonly LimitOperator[] = ["<", "<=", ">", ">="];
const TEXT_TESTS: Partial<Record<LimitOperator, string>> = {
  starts_with: "startsWith",
  ends_with: "endsWith",
  contains: "contains",
};
/** §15.4, §15.11 — what a list itself takes. A condition on its items is written with `[]` on `left` (`tags[]`). */
const LIST_OPERATORS: readonly LimitOperator[] = ["includes_all"];
/** §15.11 — the operators removed on 2026-12-18, each a second spelling of a condition written with `[]`. */
const GONE_OPERATORS: Readonly<Record<string, string>> = {
  every_in: "in",
  none_in: "not_in",
  every_starts_with: "starts_with",
  every_ends_with: "ends_with",
  every_contains: "contains",
};

/**
 * §15.4 — the operators an input of each kind takes. A list takes `includes_all`; a condition on its items names
 * them with `[]` and takes the item's own operators. An object takes none.
 */
export const OPERATORS_BY_KIND: Record<InputKind, readonly LimitOperator[]> = {
  number: [...COMPARISONS, "in", "not_in"],
  integer: [...COMPARISONS, "in", "not_in"],
  decimal: [...COMPARISONS, "in", "not_in"],
  text: ["==", "!=", "in", "not_in", "starts_with", "ends_with", "contains"],
  datetime: ORDERINGS,
  boolean: ["=="],
  list: LIST_OPERATORS,
  object: [],
  unknown: [],
};
/**
 * 6.4 (decided 2026-12-21, Q19) — the times a rule reads besides its inputs. Each, and every time a rule is compared
 * with, is RFC 3339 text in UTC with milliseconds, so the same text compares in order and a rule runs again on the
 * record as it ran on the call. A condition that compares one with a number is refused at publish or issue.
 */
export const RULE_TIMES: readonly string[] = ["agent.verifiedAt", "agent.runtime.at", "accreditation.verifiedAt"];

/** What `agent.*`, `accreditation.*`, `context.*` and `checks.*` take: their kinds are not declared to a rule. */
const SCOPED_OPERATORS: readonly LimitOperator[] = [...COMPARISONS, "in", "not_in"];

/**
 * §15.4 — the fields that are a ladder, each with its levels from the lowest and the function that ranks one. An
 * ordering operator on one compares places on the ladder, never the levels' spelling: as text, `"unverified"` would
 * pass a floor of `"domain"`.
 */
export const LADDERS: Readonly<Record<string, { levels: readonly string[]; rank: string }>> = {
  "agent.assurance": { levels: ["pop", "device", "hardware"], rank: "assuranceRank" },
  "accreditation.level": { levels: ["unverified", "domain", "verified"], rank: "accreditationRank" },
};

/** One of `RULE_TIMES`: text, compared by instant with a date written in the rule. */
const isScopedTime = (operand: LeftOperand) => RULE_TIMES.includes(`${operand.scope}.${operand.path}`);

/** §15.11 — what a ladder takes: an equality, or an order. Never `!=`, `in` or `not_in`: a rung added later between two would pass `>=` and fail the list. */
const LADDER_OPERATORS: readonly LimitOperator[] = ["==", "<", "<=", ">", ">="];

/** The ladder a condition orders, when its `left` is a ladder's field and its operator an ordering one. */
function ladderOrdered(condition: LimitCondition, operand: LeftOperand): { levels: readonly string[]; rank: string } | undefined {
  if (condition.measure !== undefined || !ORDERINGS.includes(condition.op)) return undefined;
  return LADDERS[`${operand.scope}.${operand.path}`];
}

const CEL_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CEL_WORDS: ReadonlySet<string> = new Set(["true", "false", "null", "in"]);

/** `base.name`, or `base["name"]` for a name CEL would not read as one. */
const member = (base: string, name: string) => (CEL_IDENTIFIER.test(name) && !CEL_WORDS.has(name) ? `${base}.${name}` : `${base}[${JSON.stringify(name)}]`);

/** A condition's `left`, read: the scope and the path inside it. */
export interface LeftOperand {
  scope: "params" | RuleScope;
  /** For `checks`: the capability, whose name holds dots (`order.get`). */
  capability?: string;
  path: string;
}

/**
 * §15.4 — read a `left` (or a `right`). `agent.`, `accreditation.`, `context.` and `checks.` name those; anything
 * else is one of the tool's inputs. `checks.{capability}.{field}`: the field is the last part, the capability the
 * rest.
 *
 * A tool may name an input `agent`, `accreditation`, `context` or `checks` itself. Written bare, those words keep
 * their meaning here, so such an input is written `params.agent.team`, and that is its one spelling. Any other
 * input is written bare and only bare (§15.11): `params.amount` names nothing.
 */
export function parseOperand(operand: string): LeftOperand | null {
  if (typeof operand !== "string" || operand.length === 0) return null;
  const dot = operand.indexOf(".");
  const head = dot < 0 ? "" : operand.slice(0, dot);
  if (head === "params") {
    const path = operand.slice(dot + 1);
    return prefixedInput(path) && parseInputPath(path) ? { scope: "params", path } : null;
  }
  if (!(RULE_SCOPES as readonly string[]).includes(head)) return parseInputPath(operand) ? { scope: "params", path: operand } : null;
  const rest = operand.slice(dot + 1);
  if (!rest || rest.split(".").some((part) => part.length === 0)) return null;
  if (head !== "checks") return { scope: head as RuleScope, path: rest };
  const last = rest.lastIndexOf(".");
  return last <= 0 ? null : { scope: "checks", capability: rest.slice(0, last), path: rest.slice(last + 1) };
}

/** Is this path's first input one of the four words a rule keeps for itself, so that it is written with `params.`? */
function prefixedInput(path: string): boolean {
  const first = path.split(".")[0]!.replace(/\[\]$/, "");
  return (RULE_SCOPES as readonly string[]).includes(first);
}

/** §15.11 — `left` is an input written with `params.` that is written bare: the bare name, else null. */
function needlessPrefix(left: unknown): string | null {
  if (typeof left !== "string" || !left.startsWith("params.")) return null;
  const path = left.slice("params.".length);
  return path && !prefixedInput(path) ? path : null;
}

/** A reference and the tests that it is there, innermost value last. */
interface Access {
  /** Tests joined by `&&` before the value is read. */
  guards: string[];
  ref: string;
  /** For a path through lists: wraps the comparison in one `.all(…)` per list, outermost first. */
  wrap: (inner: string) => string;
}

function access(operand: LeftOperand): Access {
  if (operand.scope === "checks") {
    const answers = `checks[${JSON.stringify(operand.capability)}]`;
    return {
      guards: [`${JSON.stringify(operand.capability)} in checks`, `${JSON.stringify(operand.path)} in ${answers}`],
      ref: member(answers, operand.path),
      wrap: (inner) => inner,
    };
  }
  const steps = parseInputPath(operand.path)!;
  let base: string = operand.scope;
  let guards: string[] = [];
  const opened: { guards: string[]; list: string; item: string }[] = [];
  for (const step of steps) {
    guards.push(`${JSON.stringify(step.name)} in ${base}`);
    base = member(base, step.name);
    if (step.each) {
      const item = `i${opened.length + 1}`;
      opened.push({ guards, list: base, item });
      guards = [];
      base = item;
    }
  }
  return {
    guards,
    ref: base,
    wrap: (inner) => opened.reduceRight((body, list) => [...list.guards, `${list.list}.all(${list.item}, ${body})`].join(" && "), inner),
  };
}

/** A value as CEL writes it. A number is written as a double: the call's numbers arrive as doubles. */
function literal(value: unknown, kind: InputKind): string {
  if (kind === "decimal") {
    // §13.1 — written as its text, never a number: a number was already a float.
    if (typeof value !== "string" || !DECIMAL_PATTERN.test(value)) throw new TypeError(`VIA: a decimal's value is written as a text of digits: ${JSON.stringify(value)}`);
    return `decimal(${JSON.stringify(value)})`;
  }
  if (typeof value === "string") return kind === "datetime" ? `timestamp(${JSON.stringify(value)})` : JSON.stringify(value);
  if (typeof value === "boolean") return String(value);
  if (typeof value === "number" && Number.isFinite(value)) return Number.isInteger(value) ? `${value}.0` : String(value);
  throw new TypeError(`VIA: a rule's value is none of a text, a number and a boolean: ${JSON.stringify(value)}`);
}

const listOf = (value: unknown, kind: InputKind) => `[${(Array.isArray(value) ? value : [value]).map((v) => literal(v, kind)).join(", ")}]`;

/** The kind a condition's `left` has: declared by the tool for an input, read off the value otherwise. */
function kindFor(condition: LimitCondition, operand: LeftOperand, inputs: JsonSchema | undefined): { kind: InputKind; items?: InputKind; format?: string } {
  if (operand.scope === "params") return inputAt(inputs, operand.path) ?? { kind: "unknown" };
  if (isScopedTime(operand)) return { kind: "datetime" };
  const sample = Array.isArray(condition.value) ? condition.value[0] : condition.value;
  return { kind: typeof sample === "number" ? "number" : typeof sample === "boolean" ? "boolean" : "text" };
}

/** §15.11 — the operators that compare a text with the rule's values, which an email or a host name takes folded. */
const FOLDED_OPERATORS: readonly LimitOperator[] = ["==", "!=", "in", "not_in", "starts_with", "ends_with", "contains"];

/**
 * §15.11 — is this condition compared lowercased and trimmed? One on an input the tool declares `format: "email"`
 * or `"hostname"`, itself or as a list's items (`emails[]`), under an operator that compares its text. A length is
 * not: it measures the value as sent.
 */
function folded(condition: LimitCondition, operand: LeftOperand, format: string | undefined): boolean {
  return operand.scope === "params" && format !== undefined && condition.measure === undefined && FOLDED_OPERATORS.includes(condition.op);
}

function conditionExpression(condition: LimitCondition, inputs: JsonSchema | undefined): string {
  const operand = parseOperand(condition.left);
  if (!operand) throw new TypeError(`VIA: a rule's \`left\` names nothing: ${JSON.stringify(condition.left)}`);
  const left = access(operand);
  const { kind, items, format } = kindFor(condition, operand, inputs);
  const of = kind === "list" ? (items ?? "unknown") : kind;
  // §15.11 — both sides lowercased and trimmed: the input by `lowerTrim` when the rule runs, the rule's own values
  // here, so the signed expression shows the values it compares with.
  const fold = folded(condition, operand, format);
  const typed = (ref: string, as: InputKind) => (fold ? `lowerTrim(${ref})` : as === "datetime" ? `timestamp(${ref})` : as === "decimal" ? `decimal(${ref})` : ref);
  const written = (v: unknown) => (fold && typeof v === "string" ? lowerTrim(v) : v);
  const value = typed(left.ref, kind);
  const guards = [...left.guards];
  let other: string | undefined;
  let answer: Access | undefined;
  if (condition.right !== undefined) {
    const right = parseOperand(condition.right);
    if (!right) throw new TypeError(`VIA: a rule's \`right\` names nothing: ${JSON.stringify(condition.right)}`);
    answer = access(right);
    guards.push(...answer.guards);
    other = typed(answer.ref, kind);
  }
  // A check's answer is read as it is; folded, each of its items is lowered as the rule runs (`item`), since it is
  // not known when the rule is written.
  const values = () => (answer ? (fold ? answer.ref : other!) : listOf(Array.isArray(condition.value) ? condition.value.map(written) : written(condition.value), of));
  const one = () => other ?? literal(written(condition.value), of);
  const item = (name: string) => (fold && answer ? `lowerTrim(${name})` : name);

  let comparison: string;
  const test = TEXT_TESTS[condition.op];
  if (condition.measure) {
    // A length or a count is a whole number, and `size()` answers an int.
    comparison = `size(${left.ref}) ${condition.op} ${Math.trunc(Number(condition.value))}`;
  } else {
    switch (condition.op) {
      case "in":
      case "not_in": {
        const held = fold && answer ? `${values()}.exists(v, ${value} == ${item("v")})` : `${value} in ${values()}`;
        comparison = condition.op === "in" ? held : `!(${held})`;
        break;
      }
      case "starts_with":
      case "ends_with":
      case "contains":
        comparison = `${values()}.exists(s, ${fold ? value : left.ref}.${test}(${item("s")}))`;
        break;
      case "includes_all":
        comparison = of === "decimal" ? `${values()}.all(value, ${left.ref}.exists(item, decimal(item) == value))` : `${values()}.all(value, value in ${left.ref})`;
        break;
      default: {
        const ladder = ladderOrdered(condition, operand);
        comparison = ladder ? `${ladder.rank}(${left.ref}) ${condition.op} ${ladder.rank}(${one()})` : `${value} ${condition.op} ${one()}`;
      }
    }
  }
  return left.wrap([...guards, comparison].join(" && "));
}

/**
 * §15.4 — the CEL a rule's conditions generate. One condition is written as it is; several, a policy's exception,
 * are joined by OR, each in parentheses. A signed rule's `expression` is this, byte for byte (`ruleIssues`).
 */
export function ruleExpression(conditions: LimitCondition[], inputs?: JsonSchema): string {
  const parts = conditions.map((c) => conditionExpression(c, inputs));
  return parts.length === 1 ? parts[0]! : parts.map((p) => `(${p})`).join(" || ");
}

/** Is this condition on `agent.did`? */
function onAgentDid(condition: LimitCondition): boolean {
  const operand = condition && typeof condition.left === "string" ? parseOperand(condition.left) : null;
  return operand?.scope === "agent" && operand.path === "did";
}

/**
 * A condition written `in` or `not_in` with exactly one value, which §15.11 signs as `==` or `!=`. A condition on
 * `agent.did` beside others is the exception (R1, confirmed 2026-12-21): there it is an exception naming the agents
 * that get it, and only `in` may say so. Alone in its rule, it is rewritten as any other.
 */
function oneValueList(condition: LimitCondition, conditions: number): boolean {
  return (
    !!condition &&
    (condition.op === "in" || condition.op === "not_in") &&
    condition.right === undefined &&
    condition.measure === undefined &&
    Array.isArray(condition.value) &&
    condition.value.length === 1 &&
    !(onAgentDid(condition) && conditions > 1)
  );
}

/**
 * §15.11 — conditions as the issuer signs them: `in` with exactly one value is written `==`, and `not_in` as `!=`,
 * so one meaning signs one rule. A condition on `agent.did` beside other conditions is the exception and keeps `in`
 * with one DID: §15.4 allows an exception no other form (6.5, R1). Anything else is returned as it came.
 */
export function signedConditions(conditions: LimitCondition[]): LimitCondition[] {
  return conditions.map((c) => (oneValueList(c, conditions.length) ? { ...c, op: c.op === "in" ? ("==" as const) : ("!=" as const), value: (c.value as unknown[])[0] } : c));
}

/**
 * A rule from its conditions, with the expression they generate, as the issuer signs it ({@link signedConditions}).
 * `onlyFor` (§15.4) is written beside the expression and changes nothing in it: the expression is what the
 * conditions say, of whoever the rule applies to.
 */
export function buildRule(conditions: LimitCondition[], inputs?: JsonSchema, otherwise?: "mandate", onlyFor?: string[]): LimitRule {
  const signed = signedConditions(conditions);
  return { conditions: signed, expression: ruleExpression(signed, inputs), ...(otherwise ? { otherwise } : {}), ...(onlyFor ? { onlyFor } : {}) };
}

/**
 * §15.6 (decided 2026-12-31) — the digest a mandate's `lifts` names a policy rule by: `sha256-` and the standard base64
 * of the SHA-256 of the rule's JCS form (RFC 8785, UTF-8), written as a tool's `digest` is (§15.3, `computeSRI`).
 * What is hashed is the rule object whole, as the policy in force wrote it in `tools.{key}.rules`: its `conditions`,
 * `expression`, `otherwise` and `onlyFor`, each as signed, and nothing set aside. So a rule a later policy version
 * changes in any field, or rewrites in another form, has another digest, and the person is asked about it again.
 */
export function ruleDigest(rule: LimitRule): string {
  return computeSRI(canonicalizeRFC8785(rule));
}

/**
 * §15.8 — the code a failed rule answers, by what it is about and whichever document held it: a rule on
 * `agent.did` alone is `agent_not_allowed`; on the key's binding, `agent_binding_insufficient`; on its root,
 * `root_not_accepted` (v0.3's codes for those two); on any other field of the agent, `agent_assurance_insufficient`;
 * on the operator's accreditation, `accreditation_insufficient`; anything else — a rule that reads an input, the
 * call's context or a check, alone or beside those — `rule_failed`.
 */
export function ruleFailureCode(rule: Pick<LimitRule, "conditions">): "agent_not_allowed" | "agent_binding_insufficient" | "root_not_accepted" | "agent_assurance_insufficient" | "accreditation_insufficient" | "rule_failed" {
  const lefts = (Array.isArray(rule?.conditions) ? rule.conditions : []).map((c) => (c && typeof c.left === "string" ? c.left : ""));
  if (lefts.length === 0) return "rule_failed";
  const every = (test: (left: string) => boolean) => lefts.every(test);
  if (every((l) => l === "agent.did")) return "agent_not_allowed";
  if (every((l) => l === "agent.binding")) return "agent_binding_insufficient";
  if (every((l) => l === "agent.root")) return "root_not_accepted";
  if (every((l) => l.startsWith("accreditation."))) return "accreditation_insufficient";
  if (every((l) => l.startsWith("agent."))) return "agent_assurance_insufficient";
  return "rule_failed";
}

const isScalar = (v: unknown) => typeof v === "string" || typeof v === "boolean" || (typeof v === "number" && Number.isFinite(v));

/** What a value must be for an operator over a kind; a sentence when it is not, else null. */
function valueIssue(condition: LimitCondition, kind: InputKind, items: InputKind | undefined): string | null {
  const { op, value } = condition;
  const fits = (v: unknown, of: InputKind) =>
    of === "number" || of === "integer" ? typeof v === "number" && Number.isFinite(v) && (of === "number" || Number.isInteger(v))
    : of === "boolean" ? typeof v === "boolean"
    : of === "text" ? typeof v === "string"
    : of === "datetime" ? isViaTime(v)
    : of === "decimal" ? typeof v === "string" && DECIMAL_PATTERN.test(v)
    : isScalar(v);
  if (condition.measure) return Number.isInteger(value) && (value as number) >= 0 ? null : "a length or a count is compared with a whole number";
  const of = kind === "list" ? (items ?? "unknown") : kind;
  const many = op === "in" || op === "not_in" || LIST_OPERATORS.includes(op);
  const anyOf = op in TEXT_TESTS;
  if (many) return Array.isArray(value) && value.length > 0 && value.every((v) => fits(v, of)) ? null : `\`${op}\` takes a list of values of the input's kind`;
  if (anyOf) {
    const texts = Array.isArray(value) ? value : [value];
    return texts.length > 0 && texts.every((v) => typeof v === "string" && v.length > 0) ? null : `\`${op}\` takes a text, or a list of them`;
  }
  return fits(value, of) ? null : `\`${op}\` takes one value of the input's kind`;
}

/** §15.4 — what a condition on `agent.did` may be compared with: a DID is named, never ordered. */
const AGENT_DID_OPERATORS: readonly LimitOperator[] = ["==", "!=", "in", "not_in"];

/**
 * §15.4 — what is wrong with a condition on `agent.did`, in words; null for none, and for any other `left`. A rule's
 * conditions join by OR, so beside another condition one on `agent.did` is an exception, and an exception names the
 * agents that get it: `in` with the DIDs written in the rule. Any other form (`!=`, `not_in`, an order, a list a
 * check answers) would give it to every agent registered later. Read off the conditions alone, so a verifier checks
 * a stored rule as the issuer checked it.
 */
export function agentConditionIssue(condition: LimitCondition, conditions: number): string | null {
  const operand = condition && typeof condition.left === "string" ? parseOperand(condition.left) : null;
  if (!operand || operand.scope !== "agent" || operand.path !== "did") return null;
  if (!AGENT_DID_OPERATORS.includes(condition.op)) return `\`${condition.op}\` does not compare an agent's DID: it takes \`in\`, \`not_in\`, \`==\` or \`!=\``;
  if (conditions <= 1) return null;
  if (condition.op !== "in") return `an exception names the agents that get it — \`in\`, never \`${condition.op}\`, beside other conditions`;
  if (condition.right !== undefined) return "an exception names the agents that get it in the rule itself, never by a check's answer";
  return null;
}

/** §15.4 — does a rule apply to this agent? One with no `onlyFor` applies to every agent. */
export function ruleAppliesTo(rule: Pick<LimitRule, "onlyFor">, agentDid: unknown): boolean {
  return rule.onlyFor === undefined || (Array.isArray(rule.onlyFor) && typeof agentDid === "string" && rule.onlyFor.includes(agentDid));
}

/**
 * §15.4 — what is wrong with a rule's `onlyFor`, in words; null for none, and for a rule without one. It is a
 * non-empty list of written DIDs, each once, on a policy's rule alone: a mandate names its agents itself. A rule
 * carrying it has no condition on `agent.did`: who is under a limit is said once. Read off the rule alone, so a
 * verifier checks a stored rule as the issuer checked it.
 */
export function onlyForIssue(rule: LimitRule, document: RulePlace["document"] = "policy"): string | null {
  const named: unknown = rule?.onlyFor;
  if (named === undefined) return null;
  if (document !== "policy") return `\`onlyFor\` is on a policy's rule alone: ${document === "mandate" ? "a mandate names its agents" : "an app does not know an organization's agents"}`;
  if (!Array.isArray(named) || named.length === 0) return "`onlyFor` is a list of at least one agent's DID";
  if (!named.every((did) => typeof did === "string" && did.startsWith("did:"))) return "`onlyFor` lists agents by their DIDs, written out";
  if (new Set(named).size !== named.length) return "`onlyFor` names an agent once";
  const onAgent = (rule.conditions ?? []).some((c) => {
    const operand = c && typeof c.left === "string" ? parseOperand(c.left) : null;
    return operand?.scope === "agent" && operand.path === "did";
  });
  return onAgent ? "a rule with `onlyFor` has no condition on `agent.did`: who is under the limit is said once" : null;
}

/**
 * §15.4 — what stops a rule being signed, in words; empty when it may be. The issuer's check, for a policy version
 * and for a mandate: a verifier runs a signed rule's expression as written.
 */
export function ruleIssues(rule: LimitRule, place: RulePlace): string[] {
  const issues: string[] = [];
  if (!rule || !Array.isArray(rule.conditions) || rule.conditions.length === 0) return ["a rule has no conditions"];
  if (place.document === "mandate" && rule.conditions.length !== 1) {
    issues.push("a mandate's rule has one condition: every condition must hold, so none is a way around another");
  }
  if (rule.otherwise !== undefined && (rule.otherwise !== "mandate" || place.document === "mandate")) {
    issues.push("`otherwise` is `mandate`, and only on a policy's or an app's rule");
  }
  const scoped = onlyForIssue(rule, place.document);
  if (scoped) issues.push(scoped);
  for (const c of rule.conditions) {
    const at = `condition on ${JSON.stringify(c?.left)}`;
    const operand = c ? parseOperand(c.left) : null;
    if (!operand) {
      const bare = needlessPrefix(c?.left);
      issues.push(bare ? `${at}: an input is written by its bare name, \`${bare}\`; \`params.\` is only for an input named ${RULE_SCOPES.join(", ")}` : `${at}: \`left\` names nothing`);
      continue;
    }
    const gone = GONE_OPERATORS[c.op as string];
    if (gone) {
      issues.push(`${at}: \`${c.op}\` is gone: a condition on a list's items is written with \`[]\` on \`left\` and \`${gone}\``);
      continue;
    }
    // §15.11 — a key's runtime is read as the record writes it.
    if (operand.scope === "agent" && (operand.path === "runtime" || operand.path === "runtimeAt")) {
      issues.push(`${at}: a key's runtime is read as \`agent.runtime.class\` and \`agent.runtime.at\``);
      continue;
    }
    // §15.11 — one meaning signs one rule.
    if (oneValueList(c, rule.conditions.length)) {
      issues.push(`${at}: \`${c.op}\` with one value is written \`${c.op === "in" ? "==" : "!="}\``);
      continue;
    }
    if (c.measure === undefined && LADDERS[`${operand.scope}.${operand.path}`] && !LADDER_OPERATORS.includes(c.op)) {
      issues.push(`${at}: a ladder takes \`==\`, \`<\`, \`<=\`, \`>\` and \`>=\`, never \`${c.op}\``);
      continue;
    }
    if ((c.value === undefined) === (c.right === undefined)) issues.push(`${at}: carries a \`value\` or a \`right\`, and only one`);
    if (c.right !== undefined) {
      if (place.document === "mandate") issues.push(`${at}: a mandate's condition carries a \`value\`, so a person approves numbers they can read`);
      else if (parseOperand(c.right)?.scope !== "checks") issues.push(`${at}: \`right\` names a check's answer (\`checks.{capability}.{field}\`), never an input of the same call`);
    }
    if (place.root && operand.scope !== "agent" && operand.scope !== "accreditation") {
      issues.push(`${at}: a root rule reads only \`agent.*\` and \`accreditation.*\``);
      continue;
    }
    if (place.document === "mandate" && operand.scope === "checks") issues.push(`${at}: a mandate's rule reads no check`);
    const onAgent = agentConditionIssue(c, rule.conditions.length);
    if (onAgent) issues.push(`${at}: ${onAgent}`);
    let kind: InputKind = "unknown";
    let items: InputKind | undefined;
    let format: string | undefined;
    if (operand.scope === "params") {
      const declared = inputAt(place.inputs, operand.path);
      if (!declared) {
        issues.push(`${at}: the tool declares no such input`);
        continue;
      }
      ({ kind, items, format } = declared);
    }
    if (c.measure !== undefined) {
      const measured = c.measure === "length" ? kind === "text" : c.measure === "count" ? kind === "list" : false;
      if (!measured) issues.push(`${at}: \`measure\` is \`length\` of a text or \`count\` of a list`);
      else if (!COMPARISONS.includes(c.op)) issues.push(`${at}: a length or a count takes a number comparison`);
    } else {
      const allowed =
        isScopedTime(operand) ? OPERATORS_BY_KIND.datetime
        : operand.scope !== "params" ? SCOPED_OPERATORS
        : kind === "list" ? (items === "unknown" || items === "object" || items === "list" || items === undefined ? [] : LIST_OPERATORS)
        : OPERATORS_BY_KIND[kind];
      if (!allowed.includes(c.op)) issues.push(`${at}: \`${c.op}\` is not an operator for ${isScopedTime(operand) ? "a time" : kind === "unknown" ? "an input of no declared kind" : `the kind ${kind}`}`);
    }
    const ladder = ladderOrdered(c, operand);
    if (ladder && c.right === undefined && !ladder.levels.includes(c.value as string)) {
      issues.push(`${at}: \`${c.op}\` compares a place on the ladder ${ladder.levels.join(" < ")}, and ${JSON.stringify(c.value)} is not on it`);
      continue;
    }
    if (c.right === undefined && c.value !== undefined) {
      const wrong = operand.scope === "params" ? valueIssue(c, kind, items) : valueIssue(c, isScopedTime(operand) ? "datetime" : "unknown", undefined);
      if (wrong) issues.push(`${at}: ${wrong}`);
      // §15.11 — an email or a host name is compared trimmed: a value of spaces alone would be the empty text,
      // which every text starts with, ends with and contains.
      else if (folded(c, operand, format) && c.op in TEXT_TESTS && (Array.isArray(c.value) ? c.value : [c.value]).some((v) => typeof v === "string" && lowerTrim(v) === "")) {
        issues.push(`${at}: \`${c.op}\` takes a text that is more than spaces`);
      }
    }
  }
  if (issues.length === 0) {
    let generated: string | undefined;
    try {
      generated = ruleExpression(rule.conditions, place.inputs);
    } catch (e) {
      issues.push((e as Error).message);
    }
    if (generated !== undefined && rule.expression !== generated) issues.push("`expression` is not what the conditions generate");
  }
  return issues;
}

/** What a rule reads when it runs (§15.4). `params` already carries the tool's defaults. */
export interface RuleEnv {
  params: Record<string, unknown>;
  agent: Record<string, unknown>;
  accreditation?: Record<string, unknown>;
  context?: Record<string, unknown>;
  /** §13.2 — each check's answer, by its capability's name. */
  checks?: Record<string, Record<string, unknown>>;
}

/**
 * §15.4, §15.8 — run one rule, and record it: the document that held it, its tool, its own CEL, and whether it
 * passed. Anything but `true` is not a pass; an expression that errored keeps its error in `reason`.
 */
export function evaluateLimitRule(rule: LimitRule, env: RuleEnv, at: Pick<LimitEvaluation, "in" | "app" | "tool">): LimitEvaluation {
  const ran = evaluateCel(rule.expression, { ...env, accreditation: env.accreditation ?? {}, context: env.context ?? {}, checks: env.checks ?? {} });
  return { ...at, expression: rule.expression, passed: ran.result === "pass", ...(ran.reason ? { reason: ran.reason } : {}) };
}
