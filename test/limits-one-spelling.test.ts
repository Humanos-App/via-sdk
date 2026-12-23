/**
 * v0.4 §15.11 — one spelling for one thing (2026-12-18): a list's items by `[]`, one-value lists, ladders, a key's
 * runtime, flags, periods and times, the code a failed rule answers, the rung a stale key is read at, and the worked
 * digest of one fixed definition (T7).
 */
import { describe, expect, it } from "vitest";
import { buildRule, evaluateLimitRule, ruleFailureCode, ruleIssues, signedConditions, type RulePlace } from "../src/limits/rule.js";
import { flagIssues, isViaTime, nullFields, parsePeriod, viaTime } from "../src/limits/format.js";
import { inputsWithDefaults, toolDefinitionDigest } from "../src/limits/tool.js";
import { effectiveRung, limitsAgentEnv } from "../src/agent/verify-limits.js";
import type { JsonSchema, LimitCondition } from "../src/limits/types.js";

const LISTS: JsonSchema = {
  type: "object",
  properties: {
    tags: { type: "array", items: { type: "string" } },
    amounts: { type: "array", items: { type: "number" } },
    counts: { type: "array", items: { type: "integer" } },
    flags: { type: "array", items: { type: "boolean" } },
    dates: { type: "array", items: { type: "string", format: "date-time" } },
    splits: { type: "array", items: { type: "string", format: "decimal" } },
    lines: { type: "array", items: { type: "object", properties: { sku: { type: "string" } } } },
    loose: { type: "array" },
    amount: { type: "number" },
  },
};
const place: RulePlace = { document: "policy", inputs: LISTS, root: false };
const issues = (conditions: LimitCondition[], at: RulePlace = place) => ruleIssues(buildRule(conditions, at.inputs), at);
const passes = (condition: LimitCondition, params: Record<string, unknown>) =>
  evaluateLimitRule(buildRule([condition], LISTS), { params: inputsWithDefaults(LISTS, params), agent: { did: "did:a" } }, { in: "policy" }).passed;

describe("a condition on a list's items (§15.11)", () => {
  // One row per kind an item can be: a condition that may be signed, a list that passes it, a list that fails it.
  const kinds: [string, LimitCondition, unknown[], unknown[]][] = [
    ["text", { left: "tags[]", operator: "in", value: ["a", "b"] }, ["a", "b", "a"], ["a", "c"]],
    ["text, by its ending", { left: "tags[]", operator: "ends_with", value: "@company.com" }, ["x@company.com"], ["x@company.com", "y@evil.com"]],
    ["text, by its start", { left: "tags[]", operator: "starts_with", value: ["PT", "ES"] }, ["PT50", "ES91"], ["PT50", "FR76"]],
    ["text, by what it holds", { left: "tags[]", operator: "contains", value: "ok" }, ["ok", "look"], ["ok", "no"]],
    ["text, kept out", { left: "tags[]", operator: "not_in", value: ["x", "y"] }, ["a"], ["a", "x"]],
    ["number", { left: "amounts[]", operator: "<=", value: 500 }, [1, 500], [1, 500.5]],
    ["integer", { left: "counts[]", operator: "in", value: [1, 2] }, [1, 2], [1, 3]],
    ["boolean", { left: "flags[]", operator: "==", value: true }, [true, true], [true, false]],
    ["datetime", { left: "dates[]", operator: "<", value: "2027-01-01T00:00:00.000Z" }, ["2026-06-01T00:00:00.000Z"], ["2026-06-01T00:00:00.000Z", "2027-06-01T00:00:00.000Z"]],
    ["decimal", { left: "splits[]", operator: "<=", value: "50" }, ["1.0", "50.00"], ["1.0", "150.00"]],
    ["an object's field", { left: "lines[].sku", operator: "in", value: ["A", "B"] }, [{ sku: "A" }], [{ sku: "A" }, { sku: "Z" }]],
  ];

  it.each(kinds)("is signed and run for items of kind %s: every item passes, one that does not fails, an empty list passes", (_kind, condition, good, bad) => {
    const list = condition.left.split("[]")[0]!;
    expect(issues([condition])).toEqual([]);
    expect(passes(condition, { [list]: good })).toBe(true);
    expect(passes(condition, { [list]: bad })).toBe(false);
    // §15.4 — a condition on every item holds for an empty list, and is never passed by leaving the list out.
    expect(passes(condition, { [list]: [] })).toBe(true);
    expect(passes(condition, {})).toBe(false);
  });

  // @refusal
  it.each([
    ["every_in", "in"],
    ["none_in", "not_in"],
    ["every_starts_with", "starts_with"],
    ["every_ends_with", "ends_with"],
    ["every_contains", "contains"],
  ])("refuses `%s`, which is gone, and names what to write", (gone, written) => {
    const found = ruleIssues({ conditions: [{ left: "tags", operator: gone as never, value: ["a", "b"] }], expression: "x" }, place);
    expect(found).toHaveLength(1);
    expect(found[0]).toContain(`\`${gone}\` is gone`);
    expect(found[0]).toContain(`\`${written}\``);
    expect(() => buildRule([{ left: "tags", operator: gone as never, value: ["a", "b"] }], LISTS)).toThrow();
  });

  it("keeps `includes_all` on the list itself, and nothing else there", () => {
    expect(issues([{ left: "tags", operator: "includes_all", value: ["audit"] }])).toEqual([]);
    expect(passes({ left: "tags", operator: "includes_all", value: ["audit"] }, { tags: ["audit", "x"] })).toBe(true);
    expect(passes({ left: "tags", operator: "includes_all", value: ["audit"] }, { tags: [] })).toBe(false);
    expect(ruleIssues({ conditions: [{ left: "tags", operator: "in", value: ["a", "b"] }], expression: "x" }, place).join()).toMatch(/not an operator for the kind list/);
    // A list whose items have no kind, or are objects, takes no operator on the list itself.
    for (const left of ["loose", "lines"]) {
      expect(ruleIssues({ conditions: [{ left, operator: "includes_all", value: ["a"] }], expression: "x" }, place).join()).toMatch(/not an operator/);
    }
  });
});

describe("`in` with one value (§15.11)", () => {
  it("is signed `==`, and `not_in` as `!=`", () => {
    expect(signedConditions([{ left: "amount", operator: "in", value: [5] }])).toEqual([{ left: "amount", operator: "==", value: 5 }]);
    expect(signedConditions([{ left: "tags[]", operator: "not_in", value: ["x"] }])).toEqual([{ left: "tags[]", operator: "!=", value: "x" }]);
    const rule = buildRule([{ left: "amount", operator: "in", value: [5] }], LISTS);
    expect(rule.conditions).toEqual([{ left: "amount", operator: "==", value: 5 }]);
    expect(rule.expression).toBe('"amount" in params && params.amount == 5.0');
    expect(ruleIssues(rule, place)).toEqual([]);
    // Two values, a check's answer and a measure are left as they came.
    const kept: LimitCondition[] = [{ left: "amount", operator: "in", value: [5, 6] }, { left: "amount", operator: "in", right: "checks.a.b" }];
    expect(signedConditions(kept)).toEqual(kept);
  });

  // @refusal a stored rule is checked as the issuer would have signed it.
  it("is refused where a stored rule still carries it", () => {
    expect(ruleIssues({ conditions: [{ left: "amount", operator: "in", value: [5] }], expression: '"amount" in params && params.amount in [5.0]' }, place)).toEqual([
      'condition on "amount": `in` with one value is written `==`',
    ]);
    expect(ruleIssues({ conditions: [{ left: "tags[]", operator: "not_in", value: ["x"] }], expression: "x" }, place)[0]).toMatch(/`not_in` with one value is written `!=`/);
  });

  // §15.4 allows an exception no other form than `in` over named agents, so the rewrite would produce a rule
  // publishing refuses.
  it("is kept on `agent.did`: one DID stays `in`", () => {
    const exception: LimitCondition[] = [{ left: "agent.did", operator: "in", value: ["did:support"] }, { left: "amount", operator: "<=", value: 500 }];
    expect(signedConditions(exception)).toEqual(exception);
    const rule = buildRule(exception, LISTS);
    expect(rule.conditions[0]).toEqual({ left: "agent.did", operator: "in", value: ["did:support"] });
    expect(ruleIssues(rule, place)).toEqual([]);
    expect(ruleIssues(buildRule([{ left: "agent.did", operator: "not_in", value: ["did:intern"] }], LISTS), place)).toEqual([]);
  });
});

describe("a ladder's operators (§15.11)", () => {
  const root: RulePlace = { document: "policy", root: true };

  it.each(["==", "<", "<=", ">", ">="] as const)("takes `%s`", (operator) => {
    expect(issues([{ left: "agent.assurance", operator, value: "device" }], root)).toEqual([]);
    expect(issues([{ left: "accreditation.level", operator, value: "domain" }], root)).toEqual([]);
  });

  // @refusal a rung added later between two would pass `>=` and fail the list.
  it.each([
    ["!=", "device"],
    ["in", ["device", "hardware"]],
    ["not_in", ["pop", "device"]],
    ["in", ["device"]],
  ] as const)("refuses `%s`", (operator, value) => {
    for (const left of ["agent.assurance", "accreditation.level"]) {
      const found = ruleIssues({ conditions: [{ left, operator, value: value as never }], expression: "x" }, root).join();
      // One value in a list is refused for that first; either way nothing is signed.
      expect(found).toMatch(/a ladder takes `==`, `<`, `<=`, `>` and `>=`|with one value is written/);
    }
  });

  it("leaves a field that is no ladder its operators", () => {
    expect(issues([{ left: "agent.binding", operator: "!=", value: "self" }], root)).toEqual([]);
    expect(issues([{ left: "agent.root", operator: "in", value: ["aws_nitro", "apple-app-attest"] }], root)).toEqual([]);
  });
});

describe("a key's runtime (§15.11)", () => {
  const root: RulePlace = { document: "policy", root: true };

  it("is read as the record writes it: `agent.runtime.class` and `agent.runtime.at`", () => {
    expect(issues([{ left: "agent.runtime.class", operator: "==", value: "tee" }], root)).toEqual([]);
    const rule = buildRule([{ left: "agent.runtime.class", operator: "==", value: "tee" }]);
    const run = (agent: Record<string, unknown>) => evaluateLimitRule(rule, { params: {}, agent: limitsAgentEnv(agent) }, { in: "policy" }).passed;
    // The flat pair a v0.3 projection gives is rewritten for a v0.4 rule.
    // …and its time is text (6.4, Q19).
    const at = "1970-01-01T00:00:00.001Z";
    expect(limitsAgentEnv({ did: "did:a", runtime: "tee", runtimeAt: 1 })).toEqual({ did: "did:a", runtime: { class: "tee", at } });
    expect(limitsAgentEnv({ did: "did:a", runtime: { class: "tee", at: 1 } })).toEqual({ did: "did:a", runtime: { class: "tee", at } });
    expect(limitsAgentEnv({ did: "did:a" })).toEqual({ did: "did:a" });
    expect(run({ did: "did:a", runtime: "tee", runtimeAt: 1 })).toBe(true);
    expect(run({ did: "did:a", runtime: "process" })).toBe(false);
    expect(run({ did: "did:a" })).toBe(false);
  });

  // @refusal
  it.each(["agent.runtime", "agent.runtimeAt"])("refuses the draft's `%s`", (left) => {
    expect(ruleIssues({ conditions: [{ left, operator: "==", value: "tee" }], expression: "x" }, root).join()).toMatch(/read as `agent\.runtime\.class` and `agent\.runtime\.at`/);
  });
});

describe("the code a failed rule answers (§15.8)", () => {
  const rule = (...lefts: string[]) => ({ conditions: lefts.map((left) => ({ left, operator: "==" as const, value: "x" })) });

  it.each([
    [["agent.did"], "agent_not_allowed"],
    [["agent.did", "agent.did"], "agent_not_allowed"],
    [["agent.binding"], "agent_binding_insufficient"],
    [["agent.root"], "root_not_accepted"],
    [["agent.assurance"], "agent_assurance_insufficient"],
    [["agent.runtime.class"], "agent_assurance_insufficient"],
    [["agent.operator.organization"], "agent_assurance_insufficient"],
    [["agent.assurance", "agent.binding"], "agent_assurance_insufficient"],
    [["agent.did", "agent.assurance"], "agent_assurance_insufficient"],
    [["accreditation.level"], "accreditation_insufficient"],
    [["accreditation.method", "accreditation.level"], "accreditation_insufficient"],
    [["amount"], "rule_failed"],
    [["context.madeFor"], "rule_failed"],
    [["checks.order.get.paid"], "rule_failed"],
    [["agent.did", "amount"], "rule_failed"],
    [["agent.assurance", "accreditation.level"], "rule_failed"],
    [["params.agent.did"], "rule_failed"],
  ] as const)("a rule on %j answers `%s`", (lefts, code) => {
    expect(ruleFailureCode(rule(...lefts))).toBe(code);
  });

  it("answers `rule_failed` for a rule it cannot read, and never `policy_denied`", () => {
    for (const unreadable of [{ conditions: [] }, {} as never, { conditions: [null] } as never, null as never]) expect(ruleFailureCode(unreadable)).toBe("rule_failed");
  });
});

describe("a flag is `true` or absent (§15.11)", () => {
  it("refuses `false`, and anything else that is not `true`", () => {
    expect(flagIssues({ oneCall: true }, ["oneCall", "selfCall"])).toEqual([]);
    expect(flagIssues({}, ["oneCall"])).toEqual([]);
    expect(flagIssues({ oneCall: false, selfCall: "yes" }, ["oneCall", "selfCall"])).toHaveLength(2);
    expect(flagIssues({ oneCall: false }, ["oneCall"])[0]).toMatch(/`oneCall` is true, or absent/);
    expect(flagIssues({ oneCall: null }, ["oneCall"])).toHaveLength(1);
  });
});

describe("a period and a time (§15.11)", () => {
  it.each([
    ["PT5M", 300],
    ["PT15M", 900],
    ["PT24H", 86_400],
    ["P1D", 86_400],
    ["P30D", 2_592_000],
    ["P1DT2H3M4S", 93_784],
    ["PT90S", 90],
    ["PT0S", 0],
  ])("reads %s as %d seconds", (period, seconds) => {
    expect(parsePeriod(period)).toBe(seconds);
  });

  // @refusal a month's and a year's length is not fixed, and so is a week's worth of them; a fraction is not written.
  it.each(["P1M", "P1Y", "P1W", "P1Y2M", "PT1.5H", "PT", "P", "P1DT", "5m", "300", "pt5m", " PT5M", "PT5M ", "PT-5M", "", "P1D2H"])("refuses %j", (period) => {
    expect(parsePeriod(period)).toBeNull();
  });

  it("refuses what is not a text", () => {
    for (const other of [300, null, undefined, {}, ["PT5M"]]) expect(parsePeriod(other)).toBeNull();
  });

  it("writes a time in UTC with milliseconds, whatever form it came in", () => {
    expect(viaTime("2026-12-18T10:00:00Z")).toBe("2026-12-18T10:00:00.000Z");
    expect(viaTime("2026-12-18T11:00:00+01:00")).toBe("2026-12-18T10:00:00.000Z");
    expect(viaTime(new Date("2026-12-18T10:00:00.123Z"))).toBe("2026-12-18T10:00:00.123Z");
    expect(viaTime(1_797_588_000_000)).toBe(new Date(1_797_588_000_000).toISOString());
    expect(() => viaTime("tomorrow")).toThrow();
    expect(isViaTime("2026-12-18T10:00:00.000Z")).toBe(true);
    for (const other of ["2026-12-18T10:00:00Z", "2026-12-18T11:00:00.000+01:00", "2026-12-18", 5, null]) expect(isViaTime(other)).toBe(false);
  });

  it("finds every field written `null`", () => {
    expect(nullFields({ a: 1, b: { c: [1, { d: 2 }] } })).toEqual([]);
    expect(nullFields({ a: null, b: { c: [1, { d: null }] } }).sort()).toEqual(["a", "b.c[1].d"]);
  });
});

describe("the rung a key is read at (§15.11)", () => {
  const now = new Date("2026-12-18T00:00:00.000Z");
  const DAY = 86_400_000;
  const hardware = { assurance: "hardware", binding: "attested" } as const;

  it("is its own while its evidence is fresh, to the millisecond", () => {
    expect(effectiveRung({ ...hardware, verifiedAt: now.getTime() - 30 * DAY }, now, 30 * DAY)).toEqual(hardware);
    expect(effectiveRung({ ...hardware, verifiedAt: "2026-12-17T00:00:00.000Z" }, now, 30 * DAY)).toEqual(hardware);
    expect(effectiveRung({ assurance: "device", binding: "custodial", verifiedAt: now.getTime() }, now, 0)).toEqual({ assurance: "device", binding: "custodial" });
  });

  it("is `pop` / `self` once the evidence is older than the window", () => {
    const stale = { assurance: "pop", binding: "self" };
    expect(effectiveRung({ ...hardware, verifiedAt: now.getTime() - 30 * DAY - 1 }, now, 30 * DAY)).toEqual(stale);
    expect(effectiveRung({ ...hardware, verifiedAt: "2026-01-01T00:00:00.000Z" }, now, 30 * DAY)).toEqual(stale);
    expect(effectiveRung({ assurance: "device", binding: "custodial", verifiedAt: 0 }, now, DAY)).toEqual(stale);
  });

  // @refusal evidence with no date that reads is not fresh.
  it("is `pop` / `self` when `verifiedAt` cannot be read", () => {
    for (const verifiedAt of [undefined, "never", NaN, null as never]) {
      expect(effectiveRung({ ...hardware, verifiedAt }, now, 30 * DAY)).toEqual({ assurance: "pop", binding: "self" });
    }
  });

  it("changes nothing of a key already at `pop` / `self`, and does not touch what it was given", () => {
    const key = { assurance: "pop", binding: "self", verifiedAt: 0 } as const;
    expect(effectiveRung(key, now, DAY)).toEqual({ assurance: "pop", binding: "self" });
    const given = { ...hardware, verifiedAt: 0 };
    effectiveRung(given, now, DAY);
    expect(given).toEqual({ ...hardware, verifiedAt: 0 });
  });
});

describe("a tool's digest, worked (§15.3, T7)", () => {
  // One fixed definition and the digest every implementation must compute for it: SHA-256 over its JCS form,
  //   {"description":"Refund a charge.","inputSchema":{"properties":{"amount":{"type":"number"},"charge":{"type":"string"}},"required":["amount","charge"],"type":"object"},"name":"create_refund"}
  // written as an SRI string. `required` is sorted before it is hashed; nothing else is changed.
  const DEFINITION = {
    name: "create_refund",
    description: "Refund a charge.",
    inputSchema: {
      type: "object",
      properties: { charge: { type: "string" }, amount: { type: "number" } },
      required: ["charge", "amount"],
    },
  };
  const DIGEST = "sha256-A+uygdC73vp1s4+b+5xV7e9T1FcBFIeIu1AloRD9FUE=";

  it("is this value for this definition", () => {
    expect(toolDefinitionDigest(DEFINITION)).toBe(DIGEST);
  });

  it("is another value for any other definition", () => {
    expect(toolDefinitionDigest({ ...DEFINITION, description: "Refund a charge" })).not.toBe(DIGEST);
    expect(toolDefinitionDigest({ ...DEFINITION, name: "create_refunds" })).not.toBe(DIGEST);
  });
});

// 6.4 (decided 2026-12-21, Q19): a time in a rule, and every time a rule reads, is RFC 3339 text in UTC with
// milliseconds, so the same text compares in order and a rule runs again on the record as it ran on the call.
describe("a time in a rule is text (6.4)", () => {
  const root: RulePlace = { document: "policy", root: true };
  const AT = "2026-12-01T00:00:00.000Z";

  // @refusal a time compared with a number, or written another way, is refused at publish or issue.
  it.each(["agent.verifiedAt", "agent.runtime.at", "accreditation.verifiedAt"])("refuses `%s` compared with a number", (left) => {
    expect(issues([{ left, operator: ">=", value: AT }], root)).toEqual([]);
    expect(issues([{ left, operator: ">=", value: Date.parse(AT) }], root)).not.toEqual([]);
    expect(issues([{ left, operator: ">=", value: "2026-12-01" }], root)).not.toEqual([]);
    expect(issues([{ left, operator: ">=", value: "2026-12-01T01:00:00.000+01:00" }], root)).not.toEqual([]);
  });

  // @refusal an input of format date-time takes the same text.
  it("refuses an input's time written with no milliseconds or an offset", () => {
    const inputs: JsonSchema = { type: "object", properties: { due: { type: "string", format: "date-time" } } };
    const at: RulePlace = { document: "policy", root: false, inputs };
    expect(ruleIssues(buildRule([{ left: "due", operator: "<=", value: AT }], inputs), at)).toEqual([]);
    expect(ruleIssues(buildRule([{ left: "due", operator: "<=", value: "2026-12-01T00:00:00Z" }], inputs), at)).not.toEqual([]);
  });

  it("gives a rule `agent.verifiedAt` as text, and compares it in order", () => {
    const env = limitsAgentEnv({ did: "did:a", verifiedAt: Date.parse("2026-12-10T09:00:00.000Z") });
    expect(env.verifiedAt).toBe("2026-12-10T09:00:00.000Z");
    const rule = buildRule([{ left: "agent.verifiedAt", operator: ">=", value: AT }]);
    expect(evaluateLimitRule(rule, { params: {}, agent: env }, { in: "policy" }).passed).toBe(true);
    const older = limitsAgentEnv({ did: "did:a", verifiedAt: "2026-11-30T23:59:59.999Z" });
    expect(evaluateLimitRule(rule, { params: {}, agent: older }, { in: "policy" }).passed).toBe(false);
  });
});

// 6.5 (R1, confirmed 2026-12-21): a condition on `agent.did` beside others keeps `in` with one DID, as the exception
// naming the agents that get it; alone in its rule, one value is written `==` as any other.
describe("one DID on agent.did (R1)", () => {
  const root: RulePlace = { document: "policy", root: true };
  const one = { left: "agent.did", operator: "in", value: ["did:web:a"] } as const;
  it("keeps `in` beside other conditions, and rewrites it alone", () => {
    const beside = [one, { left: "agent.assurance", operator: ">=", value: "hardware" }] as LimitCondition[];
    expect(signedConditions(beside)[0]).toMatchObject({ operator: "in", value: ["did:web:a"] });
    expect(issues(beside, root)).toEqual([]);
    expect(signedConditions([one as LimitCondition])[0]).toMatchObject({ operator: "==", value: "did:web:a" });
    // Signed as written, without the issuer's rewrite, it is an issue.
    expect(ruleIssues({ conditions: [one as LimitCondition], expression: 'agent.did in ["did:web:a"]' } as never, root).join()).toMatch(/with one value is written `==`/);
  });
});
