/**
 * v0.4 §15.3 (decided 2026-12-31): a policy or a mandate that names one tool twice is never decided by the order of its
 * keys. Refused where the document is made (`policy_invalid`, `consent_invalid`); one stored that way anyway is read so
 * the order never decides: a mandate names neither key, and in a policy a `deny` among them wins, else `policy_invalid`.
 */
import { describe, expect, it } from "vitest";
import {
  buildLimitsMandate,
  buildRule,
  decideLimits,
  limitsPolicyPublishIssues,
  mandateRequestRefusals,
  policyToolFor,
  toolDefinitionDigest,
  toolEntryFor,
  toolKeysTwice,
  type LimitsPolicy,
  type MandateLimits,
  type PolicyTool,
  type PresentedLimits,
  type ToolDefinition,
} from "../src/index.js";

const REFUND: ToolDefinition = { name: "create_refund", description: "Refund a charge.", inputSchema: { type: "object", properties: { amount: { type: "number" } } } };
const LIST: ToolDefinition = { name: "list_refunds", description: "List refunds.", inputSchema: { type: "object", properties: { limit: { type: "integer" } } } };
const ANA = "did:web:humanos.tech:user:ana";
const SUPPORT = "did:web:humanos.tech:agent:support";
const TOOL = "stripe/create_refund";
const SPELLED = "Stripe/create_refund";
const DIGEST = toolDefinitionDigest(REFUND);
const upTo = (value: number) => buildRule([{ left: "amount", op: "<=", value }], REFUND.inputSchema);

const policyOf = (tools: Record<string, PolicyTool>, over: Partial<LimitsPolicy> = {}): LimitsPolicy => ({
  $id: "urn:via:policy:acme",
  type: "VIAPolicy",
  version: 5,
  default: "deny",
  tools: { ...tools, "stripe/list_refunds": { effect: "allow", digest: toolDefinitionDigest(LIST) } },
  ...over,
});
const toMandate: PolicyTool = { effect: "mandate", digest: DIGEST, approvers: [ANA] };
const allowing: PolicyTool = { effect: "allow", digest: DIGEST };
const denying: PolicyTool = { effect: "deny" };
const limitsWith = (tools: MandateLimits["tools"]): MandateLimits => ({
  description: { text: "Refund order 1182 to the customer", lang: "en", author: "requester" },
  maxCalls: 1,
  tools,
});
const presented = (tools: MandateLimits["tools"]): PresentedLimits => ({ id: "urn:via:credential:m1", grantor: ANA, limits: limitsWith(tools) });
const agent = { did: SUPPORT, binding: "attested" };
const refund = (policy: LimitsPolicy, amount: number, mandate?: PresentedLimits, tool = TOOL) =>
  decideLimits(policy, { tool, params: { amount }, definition: REFUND, agent, madeFrom: DIGEST }, mandate, { isMember: () => true, isSuspended: () => false });
const list = (policy: LimitsPolicy) =>
  decideLimits(policy, { tool: "stripe/list_refunds", params: { limit: 5 }, definition: LIST, agent, madeFrom: toolDefinitionDigest(LIST) }, undefined);

describe("one tool named twice, refused where the document is made (§15.3)", () => {
  // @refusal a policy's publish: `policy_invalid`.
  it("refuses to publish a policy that names one tool twice, as its own key or as `server/*`", () => {
    const ctx = { definition: () => REFUND, isMember: () => true } as never;
    expect(limitsPolicyPublishIssues(policyOf({ [TOOL]: toMandate, [SPELLED]: allowing }), ctx)).toEqual(expect.arrayContaining([expect.stringMatching(/`Stripe\/create_refund` and `stripe\/create_refund` are one tool/)]));
    expect(limitsPolicyPublishIssues(policyOf({ "stripe/*": denying, "Stripe/*": denying }), ctx)).toEqual(expect.arrayContaining([expect.stringMatching(/are one tool/)]));
    expect(toolKeysTwice({ [TOOL]: 1, [SPELLED]: 2, "slack/post": 3 })).toEqual([[TOOL, SPELLED]]);
    expect(toolKeysTwice({ [TOOL]: 1, "slack/post": 3 })).toEqual([]);
  });

  // @refusal a request whose mandate lists both: `consent_invalid`, so a person is never shown two lines for one tool.
  it("refuses a request that lists one tool twice `consent_invalid`, and a mandate built so", () => {
    const tools = { [TOOL]: { digest: DIGEST, rules: [upTo(500)] }, [SPELLED]: { digest: DIGEST, rules: [upTo(50)] } };
    const refusals = mandateRequestRefusals(policyOf({ [TOOL]: toMandate }), { grantor: ANA, limits: limitsWith(tools) });
    expect(refusals[0]).toMatchObject({ tool: SPELLED, reason: "consent_invalid" });
    expect(mandateRequestRefusals(policyOf({ [TOOL]: toMandate }), { grantor: ANA, limits: limitsWith({ [TOOL]: tools[TOOL] }) })).toEqual([]);
    const input = { subjectOrg: "did:web:acme.example", grantor: ANA, authorizedDids: ["did:web:acme.example"], authorizedAgents: [{ did: SUPPORT, keyId: `${SUPPORT}#key-1` }], limits: limitsWith(tools), review: { verdict: "unavailable" as const }, validFrom: "2026-12-31T09:00:00.000Z" };
    expect(() => buildLimitsMandate(input as never, { definition: () => REFUND })).toThrow(/consent_invalid: .* are one tool/);
  });
});

describe("one tool named twice in a stored document: never decided by the order of its keys (§15.3)", () => {
  // @invariant a mandate listing the tool at €50 and at €500 never allows €400, whichever line comes first.
  it.each([
    ["€500 first", { [TOOL]: { digest: DIGEST, rules: [upTo(500)] }, [SPELLED]: { digest: DIGEST, rules: [upTo(50)] } }],
    ["€50 first", { [SPELLED]: { digest: DIGEST, rules: [upTo(50)] }, [TOOL]: { digest: DIGEST, rules: [upTo(500)] } }],
  ])("reads a mandate naming one tool twice as naming neither — %s", async (_case, tools) => {
    const policy = policyOf({ [TOOL]: toMandate });
    for (const amount of [40, 400]) {
      expect(await refund(policy, amount, presented(tools))).toMatchObject({ outcome: "deny", reason: "tool_not_covered", on: "mandate" });
    }
    expect(toolEntryFor(tools, TOOL)).toBeNull();
    // The same lines, one of them alone, decide as written.
    expect(await refund(policy, 400, presented({ [TOOL]: tools[TOOL] }))).toMatchObject({ outcome: "allow" });
    expect(await refund(policy, 400, presented({ [SPELLED]: tools[SPELLED] }))).toMatchObject({ outcome: "deny", on: "mandate" });
  });

  it.each([
    ["the `deny` first", { [TOOL]: denying, [SPELLED]: allowing }],
    ["the `deny` second", { [SPELLED]: allowing, [TOOL]: denying }],
  ])("lets a `deny` among a policy's two keys for the tool win — %s", async (_case, tools) => {
    expect(await refund(policyOf(tools), 10)).toMatchObject({ outcome: "deny", reason: "tool_denied" });
    expect(await refund(policyOf(tools), 10, undefined, SPELLED)).toMatchObject({ outcome: "deny", reason: "tool_denied" });
    expect(policyToolFor(policyOf(tools), TOOL)).toMatchObject({ key: TOOL, entry: { effect: "deny" } });
  });

  it.each([
    ["`allow` first", { [TOOL]: allowing, [SPELLED]: toMandate }],
    ["`mandate` first", { [SPELLED]: toMandate, [TOOL]: allowing }],
  ])("refuses `policy_invalid` a call to a tool the policy names twice with no `deny`, and decides its other tools — %s", async (_case, tools) => {
    const policy = policyOf(tools);
    expect(await refund(policy, 10)).toMatchObject({ outcome: "deny", reason: "policy_invalid", on: "policy" });
    expect(await refund(policy, 10, presented({ [TOOL]: { digest: DIGEST, rules: [] } }))).toMatchObject({ reason: "policy_invalid" });
    expect(await list(policy)).toMatchObject({ outcome: "allow" });
    // A caller that does not read `twice` is given a `deny`, never one of the two entries.
    expect(policyToolFor(policy, TOOL)).toMatchObject({ entry: { effect: "deny" }, twice: Object.keys(tools) });
    expect(mandateRequestRefusals(policy, { grantor: ANA, limits: limitsWith({ [TOOL]: { digest: DIGEST, rules: [] } }) })).toEqual([expect.objectContaining({ tool: TOOL, reason: "policy_invalid" })]);
  });

  it("reads a `server/*` key named twice the same way", async () => {
    const denied = policyOf({ "Stripe/*": allowing, "stripe/*": denying }, { default: "allow" });
    expect(await refund(denied, 10)).toMatchObject({ outcome: "deny", reason: "tool_denied" });
    const neither = policyOf({ "stripe/*": { effect: "mandate", approvers: [ANA] }, "Stripe/*": allowing }, { default: "allow" });
    expect(await refund(neither, 10)).toMatchObject({ outcome: "deny", reason: "policy_invalid" });
    // A tool's own entry still wins over its server's: the server's two keys are not read for it.
    expect(await list(neither)).toMatchObject({ outcome: "allow" });
  });
});
