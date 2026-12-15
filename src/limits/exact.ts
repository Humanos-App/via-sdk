/**
 * v0.4 §15.6 — an approval asked because a rule failed is for that call. It is an ordinary mandate whose rules pin
 * the call: one rule of equality for each input it carries. Nothing here reads words: the person approved these
 * values, and a call with any other value fails a rule.
 */
import type { LimitCondition, LimitRule } from "./types.js";

type Scalar = string | number | boolean;
type Leaf = { path: string; value: Scalar } | { path: string; items: Scalar[] };

const isScalar = (v: unknown): v is Scalar => typeof v === "string" || typeof v === "number" || typeof v === "boolean";

/** Every value the call carries, by its path. A value no rule of equality can hold (`null`, a list of objects) is an issue. */
function leaves(params: Record<string, unknown>, prefix = ""): Leaf[] | { issue: string } {
  const out: Leaf[] = [];
  for (const [key, value] of Object.entries(params)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (isScalar(value)) out.push({ path, value });
    else if (Array.isArray(value)) {
      if (!value.every(isScalar)) return { issue: `\`${path}\` is a list of values a rule cannot pin: only texts, numbers and booleans` };
      out.push({ path, items: value });
    } else if (value && typeof value === "object") {
      const inner = leaves(value as Record<string, unknown>, path);
      if ("issue" in inner) return inner;
      out.push(...inner);
    } else return { issue: `\`${path}\` has no value a rule can pin` };
  }
  return out;
}

/** What pins a leaf: one condition for a value; for a list, its items both ways and how many there are. */
function pinsOf(leaf: Leaf): LimitCondition[] {
  if ("value" in leaf) return [{ left: leaf.path, operator: "==", value: leaf.value }];
  return [
    { left: leaf.path, operator: "every_in", value: leaf.items },
    { left: leaf.path, operator: "includes_all", value: leaf.items },
    { left: leaf.path, operator: "==", value: leaf.items.length, measure: "count" },
  ];
}

/**
 * §15.6 — the conditions that pin a call, one rule each: the approval's limits, written by the issuer from the call
 * the person is shown. A list is pinned by its items and their number, not by their order.
 */
export function exactCallConditions(params: Record<string, unknown>): { rules: LimitCondition[][] } | { issue: string } {
  const found = leaves(params);
  if ("issue" in found) return found;
  return { rules: found.flatMap((leaf) => pinsOf(leaf).map((condition) => [condition])) };
}

const same = (a: LimitCondition, b: LimitCondition) => a.left === b.left && a.operator === b.operator && a.measure === b.measure && a.right === undefined;

/**
 * §15.6 — does the mandate pin this call? Each value the call carries needs a rule of the mandate that is that one
 * condition and no other: a rule passes when any of its conditions holds, so a second condition would be a way out.
 * The values are not compared here: the rules run, and a pinned value that differs fails one.
 * @returns the first input the mandate does not pin, or `null`
 */
export function unpinnedInput(rules: LimitRule[] | undefined, params: Record<string, unknown>): string | null {
  const found = leaves(params);
  if ("issue" in found) return found.issue;
  const alone = (rules ?? []).filter((rule) => rule.conditions.length === 1 && rule.onlyFor === undefined).map((rule) => rule.conditions[0]!);
  for (const leaf of found) {
    if (!pinsOf(leaf).every((pin) => alone.some((condition) => same(condition, pin)))) return leaf.path;
  }
  return null;
}
