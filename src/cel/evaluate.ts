import { Environment, evaluate as celEvaluate, parse as celParse } from "@marcbachmann/cel-js";
import { rewriteCelTimestamps } from "./timestamps.js";

export interface RuleEvaluation {
  rule: string;
  /**
   * `skip` (S13): the rule declares `appliesTo` and this call's tool is not in it, so the rule did
   * not run. Recorded rather than omitted — "did not apply" and "passed" are different facts, and
   * an audit that cannot tell them apart cannot answer what actually constrained a call.
   */
  result: "pass" | "fail" | "error" | "skip";
  reason?: string;
}

/**
 * v0.4 §13.1 — an exact decimal: an amount of money, which a float holds wrongly at the edges money reaches (one wei
 * over 1 ETH passes a 1 ETH cap) and a string compares letter by letter (`"150.00" <= "50"`). Whole units and the
 * number of digits after the point; nothing is rounded.
 */
export class ViaDecimal {
  constructor(
    readonly units: bigint,
    readonly scale: number,
  ) {}
}

/** What a decimal is written as: digits, and digits after one point. No exponent, no sign but a minus. */
export const DECIMAL_PATTERN = /^-?\d+(\.\d+)?$/;
/** A decimal longer than this is no amount; the bound keeps one value from costing a comparison. */
const DECIMAL_MAX_LENGTH = 80;

/** `decimal("12.50")` — from its text only: a number here was already a float, and is refused. */
export function parseDecimal(value: unknown): ViaDecimal {
  if (typeof value !== "string" || value.length > DECIMAL_MAX_LENGTH || !DECIMAL_PATTERN.test(value)) {
    throw new Error(`not a decimal: ${JSON.stringify(typeof value === "string" ? value.slice(0, DECIMAL_MAX_LENGTH) : value)}`);
  }
  const [whole, fraction = ""] = value.split(".") as [string, string?];
  return new ViaDecimal(BigInt(whole + fraction), fraction.length);
}

/** Negative, zero or positive as `a` is below, equal to or above `b`. */
export function compareDecimals(a: ViaDecimal, b: ViaDecimal): number {
  const scale = Math.max(a.scale, b.scale);
  const x = a.units * 10n ** BigInt(scale - a.scale);
  const y = b.units * 10n ** BigInt(scale - b.scale);
  return x < y ? -1 : x > y ? 1 : 0;
}

/**
 * v0.4 §15.11 — `lowerTrim(x)`: a text with the white space at its ends removed, then lowercased. A rule over an
 * input declared `format: "email"` or `"hostname"` compares both sides through it, so a block list is not passed
 * by a capital letter or a trailing space.
 *
 * The lowercasing is Unicode's (`String.prototype.toLowerCase`, no locale), not ASCII's: an email's local part may
 * hold letters outside ASCII, and `É@x.com` must meet `é@x.com`. That is why the engine's own `lowerAscii()` is not
 * what a signed expression names: cel-js happens to run it as `toLowerCase`, but by CEL's definition it lowers
 * A to Z only, and another verifier's engine would decide the same rule differently. `trim` is JavaScript's: Unicode
 * white space and line ends. Anything but a text is an error, and an error denies.
 */
export function lowerTrim(value: unknown): string {
  if (typeof value !== "string") throw new Error(`lowerTrim takes a text: got ${value === null ? "null" : typeof value}`);
  return value.trim().toLowerCase();
}

/**
 * ISO datetimes use native instant semantics; finite JSON numbers keep their exact value.
 * Return dyn for every overload: cel-js otherwise infers the first overload's timestamp type
 * even for a numeric runtime argument and applies timestamp operators to a number.
 * Equality needs an explicit refusal too: default cross-type != would allow a mixed pair.
 */
let CEL_ENVIRONMENT = new Environment({ unlistedVariablesAreDyn: true })
  .registerType("Decimal", { ctor: ViaDecimal, fields: {} })
  .registerFunction("decimal(dyn): Decimal", parseDecimal)
  .registerFunction("lowerTrim(dyn): string", lowerTrim)
  .registerFunction("viaTimestamp(string): dyn", nativeTimestamp)
  .registerFunction("viaTimestamp(int): dyn", nativeTimestamp)
  .registerFunction("viaTimestamp(double): dyn", (value: number) => {
    if (!Number.isFinite(value)) throw new Error("numeric datetime must be finite");
    return value;
  })
  .registerOperator("double == google.protobuf.Timestamp", () => {
    throw new Error("datetime comparison must not mix string and numeric representations");
  });

// v0.4 §13.1 — a decimal compares with a decimal, exactly. With a string or a float there is no overload, which is
// an error, and an error denies.
for (const [operator, holds] of [
  ["<", (c: number) => c < 0],
  ["<=", (c: number) => c <= 0],
  [">", (c: number) => c > 0],
  [">=", (c: number) => c >= 0],
  ["==", (c: number) => c === 0],
] as const) {
  CEL_ENVIRONMENT = CEL_ENVIRONMENT.registerOperator(`Decimal ${operator} Decimal`, (a: ViaDecimal, b: ViaDecimal) => holds(compareDecimals(a, b)));
}

function nativeTimestamp(value: unknown): unknown {
  return celEvaluate("timestamp(value)", { value });
}

/**
 * §16.8 — `assuranceRank(x)` maps the ordinal assurance ladder to an int
 * (`pop`=1, `device`=2, `hardware`=3) so CEL floors can compare. cel-js has no
 * user functions, so — as with `timestamp()` — we resolve each call against the
 * context and substitute the literal int before evaluating. The arg is either a
 * quoted literal (`assuranceRank("hardware")`) or a ref (`assuranceRank(agent.assurance)`).
 */
const ASSURANCE_RANK_RE = /assuranceRank\(([^()]*)\)/g;
const ASSURANCE_RANK: Record<string, number> = { pop: 1, device: 2, hardware: 3 };

/** §18 — the accreditation ladder, same ordinal trick as `assuranceRank`. */
const OPERATOR_RANK_RE = /accreditationRank\(([^()]*)\)/g;
const ACCREDITATION_RANK: Record<string, number> = { unverified: 1, domain: 2, verified: 3 };

function resolveAssuranceArg(ref: string, ctx: Record<string, unknown>): unknown {
  const t = ref.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) return t.slice(1, -1);
  return resolveRef(t, ctx);
}

/** Resolve a dotted ref (`agent.assurance`) against the context; undefined if not a plain path. */
function resolveRef(ref: string, ctx: Record<string, unknown>): unknown {
  let cur: unknown = ctx;
  for (const part of ref.split(".")) {
    if (cur == null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

/**
 * An argument that is not on the ladder is an AUTHORING ERROR, and it must not rank.
 *
 * Substituting `0` — what this did before 2026-09-12 — turns a rule that reads like a floor into one
 * that passes for everything: `assuranceRank(agent.runtime) >= assuranceRank("tee")` becomes
 * `0 >= 0`, i.e. TRUE for an actor with no runtime evidence at all, and a typo'd token
 * (`assuranceRank("hardwaer")`) does the same. §9.2 and §9.4ter say why the mistake is easy to make:
 * `binding`, `bootstrapAnchor` and `runtime` are CATEGORICAL and "MUST be matched categorically —
 * never passed to a rank helper".
 *
 * So throwing is the whole fix: `evaluateCel` catches it as `result: "error"`, a caller denies on
 * anything that is not `pass`, and the verifier reports the rule. That is the same fail-closed
 * reading the fold already takes on an unknown rung (`assurance_invalid`).
 */
const rank = (table: Record<string, number>, fn: string, inner: string, ctx: Record<string, unknown>): string => {
  const v = resolveAssuranceArg(inner, ctx);
  if (typeof v !== "string" || !(v in table)) {
    throw new Error(
      `${fn}(${inner.trim()}) is not on the ladder (${Object.keys(table).join(" < ")})${
        v === undefined ? ": the value is absent" : `: got ${JSON.stringify(v)}`
      }. A categorical axis is matched with \`in\`, never ranked (v0.3 §9.2).`,
    );
  }
  return String(table[v]);
};

function prepare(expression: string, ctx: Record<string, unknown>): string {
  let withRanks = expression.replace(ASSURANCE_RANK_RE, (_whole, inner: string) => rank(ASSURANCE_RANK, "assuranceRank", inner, ctx));
  withRanks = withRanks.replace(OPERATOR_RANK_RE, (_whole, inner: string) => rank(ACCREDITATION_RANK, "accreditationRank", inner, ctx));
  return rewriteCelTimestamps(withRanks);
}

/**
 * Does this expression PARSE? Syntax only — nothing is evaluated and no context is needed.
 *
 * For the boundary where a rule is written rather than run: a malformed expression is otherwise
 * stored intact and only shows up at verification, where it reads as `error` → deny. That is the
 * safe direction, but it strands a mandate nobody can use and blames the call instead of the rule.
 * Rejecting at the door hands the message to whoever can still fix it — which, since an agent may
 * PROPOSE rules, is often not a person.
 *
 * Parsing is not meaning: a rule that parses can still reference a param that does not exist, or
 * return a non-boolean. Both are caught at evaluation (`result: "error"`), and neither can be
 * decided here without the action's params and a runtime context.
 */
export const CEL_EXPRESSION_MAX_LENGTH = 2000;

export function validateCelExpression(expression: string): { ok: true } | { ok: false; error: string } {
  if (typeof expression !== "string" || expression.trim() === "") {
    return { ok: false, error: "expression is empty" };
  }
  // Size is the attack surface here, not semantics. PARSING never runs the expression — that is
  // `evaluate`, and nothing calls it at this door — so a hostile rule cannot compute. What it can
  // still do is make the PARSER work: a megabyte of operators, or nesting deep enough to exhaust
  // the stack. The length cap bounds both before the parser sees the string.
  if (expression.length > CEL_EXPRESSION_MAX_LENGTH) {
    return { ok: false, error: `expression is longer than ${CEL_EXPRESSION_MAX_LENGTH} characters` };
  }
  try {
    celParse(expression);
    return { ok: true };
  } catch (e) {
    // Catches RangeError (stack exhaustion from deep nesting) as well as ParseError: both are
    // "this is not a rule we accept", and neither should reach a caller as a 500.
    const first = (e as Error)?.message?.split("\n")[0]?.trim() ?? "";
    // The reason quotes the input back. Bound it: it travels into logs and into an agent's context.
    const reason = first.length > 200 ? `${first.slice(0, 200)}…` : first;
    return { ok: false, error: reason || "expression could not be parsed" };
  }
}

/**
 * v0.4 §15.4 — run one generated expression over the variables it names. `pass` only on `true`; `false` is `fail`;
 * anything else — a value that is not a boolean, a variable that is not there — is `error`. A caller denies on both.
 */
export function evaluateCel(expression: string, variables: Record<string, unknown>): { result: "pass" | "fail" | "error"; reason?: string } {
  try {
    // `prepare` also ranks a ladder's levels (§15.4): a level off the ladder throws, so the rule is an error.
    const value = CEL_ENVIRONMENT.evaluate(prepare(expression, variables), variables);
    if (typeof value !== "boolean") return { result: "error", reason: `rule did not return a boolean (got ${typeof value})` };
    return value ? { result: "pass" } : { result: "fail" };
  } catch (e) {
    return { result: "error", reason: (e as Error).message };
  }
}
