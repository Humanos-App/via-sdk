/**
 * v0.4 §15.6 — an approval asked because a rule failed is for that call. It is an ordinary mandate whose rules pin
 * the call: one rule of equality for each input it carries. Nothing here reads words: the person approved these
 * values, and a call with any other value fails a rule.
 */
import { signedConditions } from "./rule.js";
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

/**
 * What pins a leaf: one condition for a value; for a list, its items both ways and how many there are. Written as
 * the issuer signs them (§15.11): a condition on the items names them with `[]`, and one item is an equality. An
 * empty list is pinned by its number alone.
 */
function pinsOf(leaf: Leaf): LimitCondition[] {
  if ("value" in leaf) return [{ left: leaf.path, operator: "==", value: leaf.value }];
  const count: LimitCondition = { left: leaf.path, operator: "==", value: leaf.items.length, measure: "count" };
  if (leaf.items.length === 0) return [count];
  return signedConditions([
    { left: `${leaf.path}[]`, operator: "in", value: leaf.items },
    { left: leaf.path, operator: "includes_all", value: leaf.items },
    count,
  ]);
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

const on = (c: LimitCondition, left: string, operators: readonly string[], measure?: "count") => c.left === left && operators.includes(c.operator) && c.measure === measure && c.right === undefined;

/**
 * Do these conditions, each alone in its rule, pin this leaf? A value by its equality. A list by its number and by
 * its items both ways — the condition on the items being `in`, or `==` where the approved list held one (§15.11) —
 * or by its number alone where the approved list was empty. Which list the call carries is not read here: the rules
 * run, and a list that differs fails one.
 */
function pinned(leaf: Leaf, alone: LimitCondition[]): boolean {
  if ("value" in leaf) return alone.some((c) => on(c, leaf.path, ["=="]));
  const count = alone.find((c) => on(c, leaf.path, ["=="], "count"));
  if (!count) return false;
  if (count.value === 0) return true;
  return alone.some((c) => on(c, `${leaf.path}[]`, ["in", "=="])) && alone.some((c) => on(c, leaf.path, ["includes_all"]));
}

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
    if (!pinned(leaf, alone)) return leaf.path;
  }
  return null;
}
