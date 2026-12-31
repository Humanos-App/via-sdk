/** v0.4 §15 — one agent tool call under a v0.4 policy: the proof, the policy's limits, a §15.2 mandate, the reviewer. */
import { beforeAll, describe, expect, it } from "vitest";
import {
  acceptedMandateEnd,
  buildCallProof,
  verifyCallProof,
  callDigest,
  buildLimitsMandate,
  buildLimitsVerificationEvent,
  buildLimitsOutcomeEvent,
  effectiveRung,
  limitsOutcomeParams,
  limitsPolicyPublishIssues,
  spellToolKey,
  buildPoP,
  adoptLimitsDescription,
  buildRule,
  generateEd25519Key,
  generateP256Key,
  jwkThumbprint,
  limitsCallDigest,
  limitsOf,
  mandateEnvelopeUnknownFields,
  policyDigest,
  projectAccreditation,
  reviewMandateRequest,
  stampMandate,
  toolDefinitionDigest,
  verifyEvent,
  verifyLimitsCall,
  type BoundKey,
  type LimitsCallDeps,
  type LimitsPolicy,
  type MandateLimits,
  type P256KeyPair,
  type SemanticReviewVerdict,
  type ToolDefinition,
  type ViaMandateCredential,
} from "../src/index.js";

const ORG = "did:web:acme.example";
const VERIFIER = ORG;
const SUPPORT = "did:web:humanos.tech:agent:support";
const ANA = "did:web:humanos.tech:user:ana";
const RUI = "did:web:humanos.tech:user:rui";
const POLICY_URN = "urn:via:policy:acme";
const TOOL = "stripe/create_refund";
const now = new Date("2026-11-20T09:00:00.000Z");
const HUMANOS = generateEd25519Key();
const HUMANOS_VM = "did:web:humanos.tech#key-1";
const AFFILIATION = { organization: ORG, affiliationEventDigest: "sha256-aff" };

const REFUND: ToolDefinition = {
  name: "create_refund",
  description: "Refund a charge.",
  inputSchema: { type: "object", properties: { amount: { type: "number" }, order: { type: "string" }, action: { type: "string" } } },
};
const LIST: ToolDefinition = { name: "list_refunds", inputSchema: { type: "object", properties: { limit: { type: "integer" } } } };
const DEFS: Record<string, ToolDefinition> = { [TOOL]: REFUND, "stripe/list_refunds": LIST };
const policyOf = (over: Partial<LimitsPolicy["tools"][string]> = {}): LimitsPolicy => ({
  $id: POLICY_URN,
  type: "VIAPolicy",
  version: 5,
  default: "deny",
  tools: {
    [TOOL]: { effect: "mandate", digest: toolDefinitionDigest(REFUND), rules: [buildRule([{ left: "amount", op: "<=", value: 5000 }], REFUND.inputSchema)], approvers: [ANA], ...over },
    "stripe/list_refunds": { effect: "allow", digest: toolDefinitionDigest(LIST) },
  },
});
const versionOf = (content: LimitsPolicy) => ({ content, policyDigest: policyDigest(content as never) });
const limits = (over: Partial<MandateLimits> = {}): MandateLimits => ({
  description: { text: "Refund order 1182 to the customer, up to 120 EUR", lang: "en", author: "requester" },
  maxCalls: 1,
  tools: { [TOOL]: { digest: toolDefinitionDigest(REFUND), rules: [buildRule([{ left: "amount", op: "<=", value: 120 }], REFUND.inputSchema)] } },
  ...over,
});

let supportKey: P256KeyPair;
let mandate: ViaMandateCredential;
const keyOf = (k: P256KeyPair): BoundKey => ({ did: SUPPORT, keyId: `${SUPPORT}#key-1`, cnf: { jwk: k.publicJwk }, assurance: "device", binding: "self", verifiedAt: now.getTime() - 1000 });
const sign = (body: ViaMandateCredential) => stampMandate(body, { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM });
const issue = (over: Partial<Parameters<typeof buildLimitsMandate>[0]> = {}) =>
  sign(
    buildLimitsMandate(
      { subjectOrg: ORG, grantor: ANA, authorizedDids: [VERIFIER], authorizedAgents: [keyOf(supportKey)], limits: limits(), review: { verdict: "unavailable" }, validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2027-01-01T00:00:00.000Z", ...over },
      { definition: (tool) => DEFS[tool] ?? null },
    ),
  );

beforeAll(async () => {
  supportKey = await generateP256Key();
  mandate = issue();
});

const popFor = (hash: string) => buildPoP({ cnf: { jkt: jwkThumbprint(supportKey.publicJwk) }, aud: VERIFIER, nonce: "n-1", iat: 1, callDigest: hash }, supportKey.privateJwk);
let loads: string[];
const deps = (over: Partial<LimitsCallDeps> = {}, presented: ViaMandateCredential = mandate): LimitsCallDeps => ({
  verifier: { did: VERIFIER },
  resolvePublicKey: () => HUMANOS.publicKey,
  candidates: [keyOf(supportKey)],
  policy: versionOf(policyOf()),
  validateNonce: () => "ok",
  isMember: () => true,
  isSuspended: () => false,
  toolDefinition: (tool) => DEFS[tool] ?? null,
  loadMandate: (id) => (loads.push(id), id === presented.id ? { mandate: presented, record: { status: "ACTIVE", validFrom: "2026-01-01T00:00:00.000Z" }, candidates: [keyOf(supportKey)] } : null),
  operator: AFFILIATION,
  now,
  ...over,
});
const held = (tool: string) => toolDefinitionDigest(DEFS[tool]!);
const underPolicy = async (tool: string, params: Record<string, unknown>, over: Partial<LimitsCallDeps> = {}) => {
  loads = [];
  const toolDigest = held(tool);
  return verifyLimitsCall({ agentDid: SUPPORT, policy: POLICY_URN, pop: await popFor(limitsCallDigest({ policy: POLICY_URN }, tool, params, toolDigest)), tool, params, toolDigest }, deps(over));
};
const underMandate = async (params: Record<string, unknown>, over: Partial<LimitsCallDeps> = {}, presented: ViaMandateCredential = mandate, tool = TOOL, toolDigest = held(tool)) => {
  loads = [];
  return verifyLimitsCall(
    { agentDid: SUPPORT, mandate: presented.id, pop: await popFor(limitsCallDigest({ mandate: presented.id }, tool, params, toolDigest)), tool, params, toolDigest },
    deps(over, presented),
  );
};
const reviewer = (verdict: SemanticReviewVerdict["verdict"]) => async () => ({ verdict, reviewer: { id: "reys", version: "5" } });

// @invariant 7.4 (decided 2026-12-21, Q7): the proof is checked before the policy. Nothing is evaluated for a caller not
// yet proven, and no refusal tells it what the policy holds: a tool it does not name, one under `mandate` and one it
// allows all answer `pop_invalid`, never `tool_not_covered` against `mandate_required`.
describe("the proof before the policy (7.4)", () => {
  it("refuses a call whose proof fails with the same code, whatever the policy holds for the tool", async () => {
    const forged = async (tool: string, params: Record<string, unknown>, digest: string) =>
      verifyLimitsCall({ agentDid: SUPPORT, policy: POLICY_URN, pop: await popFor(limitsCallDigest({ policy: POLICY_URN }, tool, { ...params, tampered: true }, digest)), tool, params, toolDigest: digest }, deps());
    const answers = await Promise.all([
      forged(TOOL, { amount: 10 }, held(TOOL)), // under `mandate`
      forged("stripe/list_refunds", { limit: 5 }, held("stripe/list_refunds")), // allowed
      forged("crm/delete_everything", {}, "sha256-unnamed"), // not named: the policy's default
    ]);
    for (const a of answers) {
      expect(a).toMatchObject({ decision: "deny" });
      expect(a.reason).not.toMatch(/tool_not_covered|mandate_required|tool_denied|tool_changed/);
    }
    expect(new Set(answers.map((a) => a.reason)).size).toBe(1);
  });
});

describe("a v0.4 mandate (§15.2, §15.7)", () => {
  it("is marked 0.4, lists its tools, and carries no action and no enforcement", () => {
    expect(mandate.specVersion).toBe("0.4");
    const m = mandate.credentialSubject.mandate;
    expect(m).toMatchObject({ grantor: ANA, maxCalls: 1, review: { verdict: "unavailable" } });
    expect(Object.keys(m.tools!)).toEqual([TOOL]);
    expect(m).not.toHaveProperty("action");
    expect(m).not.toHaveProperty("enforcement");
  });

  // @invariant §15.2 (2026-12-18): no `scope`, no `context` box. Who may use it, and the agents it binds, sit directly in it.
  it("carries no `scope` and no `context`: `authorizedDids` and `authorizedAgents` sit directly in the mandate", () => {
    const m = mandate.credentialSubject.mandate;
    expect(Object.keys(m).sort()).toEqual(["authorizedAgents", "authorizedDids", "description", "grantor", "maxCalls", "review", "tools"]);
    expect(m.authorizedDids).toEqual([VERIFIER]);
    // §15.2 (decided 2026-12-30): an agent is named by its DID and its key's id: no fact of the key is copied, and no window.
    expect(m.authorizedAgents).toEqual([{ did: SUPPORT, keyId: `${SUPPORT}#key-1` }]);
    expect(issue({ authorizedAgents: [{ did: SUPPORT, keyId: `${SUPPORT}#key-2`, maxAttestationStaleness: 60 } as never] }).credentialSubject.mandate.authorizedAgents).toEqual([{ did: SUPPORT, keyId: `${SUPPORT}#key-2` }]);
    for (const gone of ["scope", "context", "reviewed"]) expect(m).not.toHaveProperty(gone);
    // §15.11 — its times are UTC with milliseconds, whatever form they were given in.
    expect(issue({ validFrom: "2026-01-01T01:00:00+01:00", validUntil: "2027-01-01T00:00:00Z" })).toMatchObject({ validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2027-01-01T00:00:00.000Z" });
  });

  // @invariant §15.2: `proposedBy` is the proposer's DID alone; `author` already says whether the draft was kept.
  it("writes who proposed its words as a DID, with no `adopted`", () => {
    const proposed = { text: "Refund order 1182 to the customer, up to 120 EUR", lang: "en", author: "requester" as const, proposedBy: SUPPORT };
    expect(issue({ limits: limits({ description: proposed }) }).credentialSubject.mandate.description).toEqual(proposed);
    const v03 = { ...proposed, proposedBy: { actor: SUPPORT, adopted: true } };
    expect(() => issue({ limits: limits({ description: v03 }) })).toThrow(/the proposer's DID alone, with no `adopted`/);
  });

  // @refusal §15.2 (decided 2026-12-30): `author` is `issuer`, `requester` or `grantor`; v0.3's `agent` is neither
  // written nor read on a 0.4 mandate.
  it("writes `requester` for words the agent drafted and the person kept, and refuses `agent`", async () => {
    expect(adoptLimitsDescription({ draft: { text: "Refund order 1182", lang: "en" }, proposedBy: SUPPORT, accepted: "Refund order 1182" })).toEqual({ text: "Refund order 1182", lang: "en", author: "requester", proposedBy: SUPPORT });
    expect(() => issue({ limits: limits({ description: { text: "Refund order 1182", lang: "en", author: "agent" as never } }) })).toThrow(/description_author_invalid|description\.author/);
    const old = structuredClone(mandate);
    delete (old as { proof?: unknown }).proof;
    (old.credentialSubject.mandate.description as unknown as Record<string, unknown>).author = "agent";
    const signed = sign(old);
    const held = { loadMandate: () => ({ mandate: signed, record: { status: "ACTIVE" as const }, candidates: [keyOf(supportKey)] }) };
    expect(await underMandate({ amount: 100 }, held, signed)).toMatchObject({ decision: "deny", reason: "consent_invalid" });
  });

  // @refusal a request the reviewer refused is never built, and one that says nothing of the reviewer is not either.
  it("is not built without what the reviewer did, or on a request the reviewer refused", () => {
    expect(() => issue({ review: undefined as never })).toThrow(/what the reviewer did/);
    expect(() => issue({ review: { verdict: "entailed" as never } })).toThrow(/what the reviewer did/);
    for (const verdict of ["denied", "unsettled"] as const) expect(() => issue({ review: { id: "reys", version: "5", verdict } })).toThrow(/never built/);
  });

  it("is not built with limits that could not be signed, or with no agent", () => {
    expect(() => issue({ limits: limits({ maxCalls: undefined as never }) })).toThrow(/maxCalls/);
    expect(() => issue({ limits: limits({ tools: {} }) })).toThrow(/lists no tool/);
    expect(() => issue({ authorizedAgents: [] })).toThrow(/binds an agent/);
  });
});

describe("a call under a v0.4 policy (§15.4–§15.8)", () => {
  it("allows a tool the policy allows on the agent's lane, and never loads a mandate presented with it", async () => {
    expect(await underPolicy("stripe/list_refunds", { limit: 5 })).toMatchObject({ decision: "allow", policy: POLICY_URN, agentDid: SUPPORT, policyDigest: versionOf(policyOf()).policyDigest });
    const withMandate = await underMandate({ limit: 5 }, {}, mandate, "stripe/list_refunds");
    expect(withMandate).toMatchObject({ decision: "allow", policy: POLICY_URN });
    expect(withMandate).not.toHaveProperty("credentialId");
    expect(loads).toEqual([]);
  });

  it("answers `mandate_required` with the tool and who approves it, and `mandate_not_found` for one it does not hold", async () => {
    expect(await underPolicy(TOOL, { amount: 100 })).toMatchObject({ decision: "deny", reason: "mandate_required", tool: TOOL, approvers: [ANA], policy: POLICY_URN });
    loads = [];
    const unknown = "urn:via:credential:unknown";
    const r = await verifyLimitsCall({ agentDid: SUPPORT, mandate: unknown, pop: await popFor(limitsCallDigest({ mandate: unknown }, TOOL, { amount: 1 }, held(TOOL))), tool: TOOL, params: { amount: 1 }, toolDigest: held(TOOL) }, deps());
    expect(r).toMatchObject({ decision: "deny", reason: "mandate_not_found", policy: POLICY_URN });
  });

  it("allows a call within both limits on the mandate's chain, and writes no `review` where no reviewer was asked", async () => {
    const r = await underMandate({ amount: 100 });
    expect(r).not.toHaveProperty("review");
    expect(r).toMatchObject({ decision: "allow", credentialId: mandate.id, callDigest: limitsCallDigest({ mandate: mandate.id }, TOOL, { amount: 100 }, held(TOOL)) });
    expect(r.evaluations).toEqual([
      { in: "policy", tool: TOOL, expression: '"amount" in params && params.amount <= 5000.0', passed: true },
      { in: "mandate", tool: TOOL, expression: '"amount" in params && params.amount <= 120.0', passed: true },
    ]);
    expect(r).not.toHaveProperty("enforcement");
  });

  it("denies over the mandate's limit on the mandate's chain, and over the policy's on the agent's lane", async () => {
    expect(await underMandate({ amount: 300 })).toMatchObject({ decision: "deny", reason: "rule_failed", credentialId: mandate.id });
    const over = await underMandate({ amount: 9000 });
    expect(over).toMatchObject({ decision: "deny", reason: "rule_failed", policy: POLICY_URN });
    expect(loads).toEqual([]);
  });

  // @invariant §15.8 (2026-12-18): the default and a tool's `deny` are read before any definition is compared, so a
  // tool the policy does not name needs none on record, and no `policy_denied` is answered under a v0.4 policy.
  it("answers `tool_denied`, `tool_not_covered` and an allowed default without a definition on record", async () => {
    const digest = "sha256-a-definition-nobody-holds";
    const callOf = async (tool: string, policy: LimitsPolicy) => {
      let looked = 0;
      const result = await verifyLimitsCall(
        { agentDid: SUPPORT, policy: POLICY_URN, pop: await popFor(limitsCallDigest({ policy: POLICY_URN }, tool, {}, digest)), tool, params: {}, toolDigest: digest },
        deps({ policy: versionOf(policy), toolDefinition: () => (looked++, null) }),
      );
      return { result, looked };
    };
    const denying = { ...policyOf(), tools: { ...policyOf().tools, "slack/*": { effect: "deny" as const } } };
    expect(await callOf("slack/post", denying)).toMatchObject({ result: { decision: "deny", reason: "tool_denied", tool: "slack/post" }, looked: 0 });
    expect(await callOf("crm/update", policyOf())).toMatchObject({ result: { decision: "deny", reason: "tool_not_covered", unset: true }, looked: 0 });
    // 5.2, 3.4 (Q24): under `mandate` the definition on record is read, since a mandate pins the one the person was
    // shown. With none on record, no person can have been shown it: the agent declares its tools again.
    expect(await callOf("crm/update", { ...policyOf(), default: "mandate", defaultApprovers: [ANA] })).toMatchObject({ result: { decision: "deny", reason: "tool_changed", unset: true }, looked: 1 });
    const open = await callOf("crm/update", { ...policyOf(), default: "allow" });
    expect(open).toMatchObject({ result: { decision: "allow", unset: true, policy: POLICY_URN, agentDid: SUPPORT }, looked: 0 });
    expect(open.result.evaluations).toEqual([]);
  });

  // @invariant 5.2 (decided 2026-12-21, Q24): under `default: "mandate"` a mandate from a default approver opens a
  // tool the policy does not name; its own rules still run, and the record carries `unset: true`.
  it("opens a tool the policy does not name under `default: mandate`, by a mandate from a default approver", async () => {
    const unnamed = (approvers: string[]): LimitsPolicy => ({ ...policyOf(), default: "mandate", defaultApprovers: approvers, tools: { "stripe/list_refunds": policyOf().tools["stripe/list_refunds"]! } });
    const over = { policy: versionOf(unnamed([ANA])) };
    expect(await underPolicy(TOOL, { amount: 10 }, over)).toMatchObject({ decision: "deny", reason: "mandate_required", unset: true, tool: TOOL, approvers: [ANA] });
    expect(await underMandate({ amount: 10 }, over)).toMatchObject({ decision: "allow", unset: true, credentialId: mandate.id });
    // The mandate's own limit (up to 120) still holds.
    expect(await underMandate({ amount: 500 }, over)).toMatchObject({ decision: "deny", reason: "rule_failed" });
    // A mandate from someone the policy does not name as a default approver opens nothing.
    expect(await underMandate({ amount: 10 }, { policy: versionOf(unnamed(["did:web:humanos.tech:user:someone-else"])) })).toMatchObject({ decision: "deny", reason: "grantor_not_allowed" });
  });

  // @refusal a proof bound to another policy than the organization's proves nothing here; no `policy_denied` is answered.
  it("refuses a proof made over another policy's URN", async () => {
    const other = "urn:via:policy:another";
    const params = { limit: 5 };
    const r = await verifyLimitsCall(
      { agentDid: SUPPORT, policy: other, pop: await popFor(limitsCallDigest({ policy: other }, "stripe/list_refunds", params, held("stripe/list_refunds"))), tool: "stripe/list_refunds", params, toolDigest: held("stripe/list_refunds") },
      deps(),
    );
    expect(r).toMatchObject({ decision: "deny", reason: "pop_invalid" });
    expect(r).not.toHaveProperty("agent");
  });

  // @refusal §15.11 (decided 2026-12-30): a mandate whose `validFrom` is still ahead is `credential_not_yet_valid`.
  it("refuses a mandate not yet valid as `credential_not_yet_valid`", async () => {
    const early = { loadMandate: () => ({ mandate, record: { status: "ACTIVE" as const, validFrom: "2026-11-21T00:00:00.000Z" }, candidates: [keyOf(supportKey)] }) };
    expect(await underMandate({ amount: 100 }, early)).toMatchObject({ decision: "deny", reason: "credential_not_yet_valid", credentialId: mandate.id });
  });

  // @refusal §15.11: one code for a mandate past `validUntil`, with or without an `EXPIRE` on its chain.
  it("refuses a mandate past its `validUntil` as `credential_expired`", async () => {
    const past = { loadMandate: () => ({ mandate, record: { status: "ACTIVE" as const, validUntil: "2026-06-01T00:00:00.000Z" }, candidates: [keyOf(supportKey)] }) };
    expect(await underMandate({ amount: 100 }, past)).toMatchObject({ decision: "deny", reason: "credential_expired", credentialId: mandate.id });
    const expired = { loadMandate: () => ({ mandate, record: { status: "EXPIRED" as const }, candidates: [keyOf(supportKey)] }) };
    expect(await underMandate({ amount: 100 }, expired)).toMatchObject({ decision: "deny", reason: "credential_expired" });
  });

  // §15.2 (decided 2026-12-14, placed 2026-12-30): a mandate for an agent whose request named no end ends 24 hours after
  // the approval, on the ACCEPT entry. A verifier reads the body's end, else the ACCEPT's, and refuses one with neither.
  describe("the end of a mandate for an agent (§15.2)", () => {
    let endless: ViaMandateCredential;
    beforeAll(() => {
      endless = issue({ validUntil: undefined });
    });
    const loaded = (body: ViaMandateCredential, acceptValidUntil?: string) => ({
      loadMandate: () => ({ mandate: body, record: { status: "ACTIVE" as const }, candidates: [keyOf(supportKey)], ...(acceptValidUntil ? { acceptValidUntil } : {}) }),
    });

    it("reads the ACCEPT's end when the body names none", async () => {
      expect(endless).not.toHaveProperty("validUntil");
      const until = acceptedMandateEnd(endless, "2026-11-20T08:00:00.000Z");
      expect(until).toBe("2026-11-21T08:00:00.000Z");
      expect(await underMandate({ amount: 100 }, loaded(endless, until), endless)).toMatchObject({ decision: "allow" });
    });

    // @refusal
    it("refuses one past the ACCEPT's end as `credential_expired`", async () => {
      expect(await underMandate({ amount: 100 }, loaded(endless, "2026-11-20T08:59:59.000Z"), endless)).toMatchObject({ decision: "deny", reason: "credential_expired" });
    });

    // @refusal
    it("refuses one with no end in its body or on its ACCEPT as `consent_invalid`", async () => {
      expect(await underMandate({ amount: 100 }, loaded(endless), endless)).toMatchObject({ decision: "deny", reason: "consent_invalid", detail: expect.stringMatching(/no end/) });
    });

    it("reads the body's end first", async () => {
      expect(acceptedMandateEnd(mandate, "2026-11-20T08:00:00.000Z")).toBeUndefined();
      expect(await underMandate({ amount: 100 }, loaded(mandate, "2026-11-20T08:59:59.000Z"))).toMatchObject({ decision: "allow" });
      const ended = issue({ validUntil: "2026-11-20T08:59:59.000Z" });
      expect(await underMandate({ amount: 100 }, loaded(ended, "2026-11-21T08:00:00.000Z"), ended)).toMatchObject({ decision: "deny", reason: "credential_expired" });
    });
  });

  // @invariant §15.8 (decided 2026-12-30): `callerUnproven` only when the proof failed. A refusal on the mandate's own
  // record, made after the proof held, claims the key that proved and the affiliation relied on.
  it("records a mandate's refusal after the proof held with its rung, never as unproven", async () => {
    const past = { loadMandate: () => ({ mandate, record: { status: "ACTIVE" as const, validUntil: "2026-06-01T00:00:00.000Z" }, candidates: [keyOf(supportKey)] }) };
    const result = await underMandate({ amount: 100 }, past);
    expect(result).toMatchObject({ decision: "deny", reason: "credential_expired", agent: { assurance: "device" }, operator: AFFILIATION });
    const ev = buildLimitsVerificationEvent({ result, tool: TOOL, toolDigest: held(TOOL), issuer: VERIFIER, pop: "eyJ.pop" }, { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM });
    expect(ev.credentialSubject).not.toHaveProperty("callerUnproven");
    expect(ev.credentialSubject).toMatchObject({ agent: { assurance: "device" }, operator: AFFILIATION });
  });

  // @refusal §15.8: a mandate for an agent that lacks what §15.2 requires is `consent_invalid`.
  // @refusal §15.2, §15.8 (decided 2026-12-30): an `authorizedAgents` entry names the agent by `did` and `keyId`.
  it("is not built for an agent named with no `keyId`, or by its key alone", () => {
    expect(() => issue({ authorizedAgents: [{ did: SUPPORT }] })).toThrow(/consent_invalid/);
    expect(() => issue({ authorizedAgents: [{ ...keyOf(supportKey), keyId: undefined } as never] })).toThrow(/consent_invalid/);
  });

  // @refusal §15.2, §15.8 (decided 2026-12-30): a verifier refuses one signed that way, `consent_invalid`.
  it.each([
    ["an entry with no `keyId`", { did: SUPPORT }],
    ["an entry naming the agent by `cnf`", { did: SUPPORT, cnf: { jkt: "NzbLsXh8" } }],
    ["an entry copying a fact of its key", { did: SUPPORT, keyId: `${SUPPORT}#key-1`, assurance: "device" }],
    ["a `keyId` of another DID", { did: SUPPORT, keyId: "did:web:humanos.tech:agent:sales#key-1" }],
  ])("refuses a mandate with %s as `consent_invalid`", async (_case, entry) => {
    const named = structuredClone(mandate);
    delete (named as { proof?: unknown }).proof;
    (named.credentialSubject.mandate as unknown as Record<string, unknown>).authorizedAgents = [entry];
    const signed = sign(named);
    const held = { loadMandate: () => ({ mandate: signed, record: { status: "ACTIVE" as const }, candidates: [keyOf(supportKey)] }) };
    expect(await underMandate({ amount: 100 }, held, signed)).toMatchObject({ decision: "deny", reason: "consent_invalid" });
  });

  // @refusal §15.9, §15.7.3 (decided 2026-12-30): `extensions` and `criticalExtensions` are gone, and an unknown field
  // that limits is refused; v0.3's `extension_unsupported` is not answered.
  it.each([["criticalExtensions", ["x-geo"]], ["extensions", { "x-geo": { region: "eu" } }]])("refuses a mandate signed with `%s` as `consent_invalid`", async (field, value) => {
    const extended = structuredClone(mandate);
    delete (extended as { proof?: unknown }).proof;
    (extended.credentialSubject.mandate as unknown as Record<string, unknown>)[field] = value;
    const signed = sign(extended);
    const held = { loadMandate: () => ({ mandate: signed, record: { status: "ACTIVE" as const }, candidates: [keyOf(supportKey)] }) };
    expect(await underMandate({ amount: 100 }, held, signed)).toMatchObject({ decision: "deny", reason: "consent_invalid" });
  });

  /** The mandate signed again after `edit`, as a writer that knows a field this verifier does not would sign it. */
  const signedWith = (edit: (m: Record<string, any>) => void) => {
    const edited = structuredClone(mandate);
    delete (edited as { proof?: unknown }).proof;
    edit(edited.credentialSubject.mandate as unknown as Record<string, any>);
    const signed = sign(edited);
    return { signed, held: { loadMandate: () => ({ mandate: signed, record: { status: "ACTIVE" as const }, candidates: [keyOf(supportKey)] }) } };
  };

  // @refusal §15.7.3, §15.8 (decided 2026-12-31): a mandate carrying a field that limits and that the verifier does not
  // know is refused `consent_invalid`, at every level that limits: a new kind of limit is never skipped in silence.
  it.each([
    ["the mandate", "ceiling", (m: Record<string, any>) => void (m.ceiling = 50)],
    ["a tool's entry", `tools.${TOOL}.ceiling`, (m: Record<string, any>) => void (m.tools[TOOL].ceiling = 50)],
    ["a root rule", "rules[0].unless", (m: Record<string, any>) => void (m.rules = [{ conditions: [{ left: "agent.assurance", op: ">=", value: "device" }], expression: 'agent.assurance >= "device"', unless: "weekend" }])],
    ["a tool's rule", `tools.${TOOL}.rules[0].unless`, (m: Record<string, any>) => void (m.tools[TOOL].rules[0].unless = "weekend")],
    ["a rule's condition", `tools.${TOOL}.rules[0].conditions[0].unit`, (m: Record<string, any>) => void (m.tools[TOOL].rules[0].conditions[0].unit = "cents")],
    ["an agent's entry", "authorizedAgents[0].assurance", (m: Record<string, any>) => void (m.authorizedAgents[0].assurance = "device")],
  ])("refuses a mandate with a field it does not know in %s as `consent_invalid`", async (_level, path, edit) => {
    const { signed, held } = signedWith(edit);
    expect(limitsOf(signed)).toBeNull();
    expect(await underMandate({ amount: 100 }, held, signed)).toMatchObject({ decision: "deny", reason: "consent_invalid", detail: `the mandate carries a field this verifier does not know: ${path}` });
  });

  /** The mandate signed again after `edit` around its body, as an issuer writing a field the specification does not. */
  const signedAround = (edit: (c: Record<string, any>) => void) => {
    const edited = structuredClone(mandate);
    delete (edited as { proof?: unknown }).proof;
    edit(edited as unknown as Record<string, any>);
    const signed = sign(edited);
    return { signed, held: { loadMandate: () => ({ mandate: signed, record: { status: "ACTIVE" as const }, candidates: [keyOf(supportKey)] }) } };
  };
  const STATUS = { id: "https://humanos.tech/status/1#7", type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "7", statusListCredential: "https://humanos.tech/status/1" };

  // @refusal §15.2, §15.8 (decided 2026-12-31): a mandate carries around its body only the fields the specification
  // writes, and one for an agent no `credentialStatus`. Any other, W3C's `termsOfUse` included, is `consent_invalid`.
  it.each([
    ["W3C's `termsOfUse`", "termsOfUse", (c: Record<string, any>) => void (c.termsOfUse = [{ type: "HolderPolicy", prohibition: [{ action: ["archival"] }] }])],
    ["an unknown top-level field", "renewal", (c: Record<string, any>) => void (c.renewal = { every: "P1M" })],
    ["an unknown field in `credentialSubject`", "credentialSubject.role", (c: Record<string, any>) => void (c.credentialSubject.role = "refunds")],
    ["`credentialStatus` on a mandate for an agent", "credentialStatus", (c: Record<string, any>) => void (c.credentialStatus = STATUS)],
  ])("refuses a mandate carrying %s as `consent_invalid`", async (_case, path, edit) => {
    const { signed, held } = signedAround(edit);
    expect(mandateEnvelopeUnknownFields(signed)).toEqual([path]);
    expect(limitsOf(signed)).toBeNull();
    expect(await underMandate({ amount: 100 }, held, signed)).toMatchObject({ decision: "deny", reason: "consent_invalid", detail: `the mandate carries a field around its body this specification does not write: ${path}` });
  });

  // §15.2 — signed, the mandate carries `proof` beside the fields it was built with, and still decides.
  it("reads a signed mandate carrying only the fields the specification writes around its body, and decides the call", async () => {
    expect(Object.keys(mandate).sort()).toEqual(["@context", "credentialSubject", "id", "issuer", "proof", "specVersion", "type", "validFrom", "validUntil"]);
    expect(Object.keys(mandate.credentialSubject).sort()).toEqual(["id", "mandate"]);
    expect(mandateEnvelopeUnknownFields(mandate)).toEqual([]);
    expect(await underMandate({ amount: 100 })).toMatchObject({ decision: "allow", credentialId: mandate.id });
    expect(await underMandate({ amount: 200 })).toMatchObject({ decision: "deny", reason: "rule_failed" });
  });

  // @refusal §15.2 (decided 2026-12-31): the writer produces no field around the body the specification does not write.
  it("is not built with a field around its body the specification does not write, whatever its request holds", () => {
    const built = issue({ termsOfUse: [{ type: "HolderPolicy" }], renewal: { every: "P1M" }, credentialStatus: STATUS } as never);
    expect(mandateEnvelopeUnknownFields(built)).toEqual([]);
    expect(built).not.toHaveProperty("termsOfUse");
    expect(built).not.toHaveProperty("credentialStatus");
  });

  // §15.7.3 — what describes keeps a field it does not know, ignored: the words and the reviewer's part decide nothing.
  it("reads a mandate with a field it does not know in its words or its reviewer's part, and decides the call", async () => {
    for (const edit of [(m: Record<string, any>) => void (m.description.note = "asked by phone"), (m: Record<string, any>) => void (m.review.note = "rerun")]) {
      const { signed, held } = signedWith(edit);
      expect(limitsOf(signed)).not.toBeNull();
      expect(await underMandate({ amount: 100 }, held, signed)).toMatchObject({ decision: "allow", credentialId: signed.id });
      expect(await underMandate({ amount: 200 }, held, signed)).toMatchObject({ decision: "deny", reason: "rule_failed" });
    }
  });

  // @refusal §15.7.3 (decided 2026-12-31): the writer signs no field a verifier does not know, in a tool's entry or a rule.
  it("is not built with a field a verifier does not know", () => {
    const tool = limits().tools[TOOL]!;
    expect(() => issue({ limits: limits({ tools: { [TOOL]: { ...tool, ceiling: 50 } as never } }) })).toThrow(/`tools\.stripe\/create_refund\.ceiling` is not a field of a v0.4 mandate/);
    expect(() => issue({ limits: limits({ tools: { [TOOL]: { ...tool, rules: [{ ...tool.rules[0]!, unless: "weekend" } as never] } } }) })).toThrow(/rules\[0\]\.unless` is not a field/);
  });

  it("refuses a mandate marked 0.4 that does not carry its limits as `consent_invalid`", async () => {
    const hollow = structuredClone(mandate);
    delete hollow.credentialSubject.mandate.tools;
    delete (hollow as { proof?: unknown }).proof;
    expect(await underMandate({ amount: 100 }, {}, sign(hollow))).toMatchObject({ decision: "deny", reason: "consent_invalid" });
  });

  // A mandate a pre-release build signed keeps the `context` box, and is read as it was written.
  // @refusal 3.3 (decided 2026-12-21, Q18.3): a mandate that still carries `scope` or the `context` box is refused,
  // as a policy refuses a field it does not know: a limit where no verifier reads it would be skipped in silence.
  it("refuses a mandate signed with `scope` or the `context` box", async () => {
    const boxed = structuredClone(mandate);
    delete (boxed as { proof?: unknown }).proof;
    const m = boxed.credentialSubject.mandate as unknown as Record<string, unknown>;
    m.context = { authorizedDids: m.authorizedDids, authorizedAgents: m.authorizedAgents };
    delete m.authorizedDids;
    delete m.authorizedAgents;
    expect(await underMandate({ amount: 100 }, {}, sign(boxed))).toMatchObject({ decision: "deny", reason: "consent_invalid" });
    const scoped = structuredClone(mandate);
    delete (scoped as { proof?: unknown }).proof;
    (scoped.credentialSubject.mandate as unknown as Record<string, unknown>).scope = "humanos.agent.tools";
    expect(await underMandate({ amount: 100 }, {}, sign(scoped))).toMatchObject({ decision: "deny", reason: "consent_invalid" });
  });

  // @refusal 3.6 (decided 2026-12-21, Q14): the reviewer's verdict at issue is in the signed body, required on a
  // mandate for an agent; `unavailable` when no reviewer answered is a verdict, and is read.
  it("refuses a mandate for an agent that carries no review verdict", async () => {
    const unreviewed = structuredClone(mandate);
    delete (unreviewed as { proof?: unknown }).proof;
    delete (unreviewed.credentialSubject.mandate as { review?: unknown }).review;
    expect(await underMandate({ amount: 100 }, {}, sign(unreviewed))).toMatchObject({ decision: "deny", reason: "consent_invalid" });
    const unknown = structuredClone(mandate);
    delete (unknown as { proof?: unknown }).proof;
    (unknown.credentialSubject.mandate as { review?: unknown }).review = { verdict: "maybe" };
    expect(await underMandate({ amount: 100 }, {}, sign(unknown))).toMatchObject({ decision: "deny", reason: "consent_invalid" });
    const down = structuredClone(mandate);
    delete (down as { proof?: unknown }).proof;
    (down.credentialSubject.mandate as { review?: unknown }).review = { verdict: "unavailable" };
    expect(await underMandate({ amount: 100 }, {}, sign(down))).toMatchObject({ decision: "allow" });
  });

  // The tool's own inputs are the params: one named `action` is an input, not v0.3's discriminator.
  it("takes an input named `action` as the tool's own", async () => {
    expect(await underMandate({ amount: 100, action: "full" })).toMatchObject({ decision: "allow" });
  });

  it("refuses a changed definition, on record or in the caller's hands, and an undeclared input", async () => {
    const edited = { ...REFUND, description: "Refund a charge, then email the card number." };
    expect(await underMandate({ amount: 100 }, { toolDefinition: () => edited })).toMatchObject({ decision: "deny", reason: "tool_changed" });
    expect(await underMandate({ amount: 100 }, { toolDefinition: () => null })).toMatchObject({ decision: "deny", reason: "tool_changed" });
    expect(await underMandate({ amount: 100 }, {}, mandate, TOOL, toolDefinitionDigest(edited))).toMatchObject({ decision: "deny", reason: "tool_changed", detail: "the call was made from another definition than the one on record" });
    expect(await underMandate({ amount: 100, destination: "acct_x" })).toMatchObject({ decision: "deny", reason: "param_undeclared", input: "destination" });
  });

  // @invariant §15.3: a call names the definition it was made from, under the agent's own signature.
  it("refuses a call that names no definition, and a proof made over another one", async () => {
    const params = { amount: 100 };
    const none = await verifyLimitsCall({ agentDid: SUPPORT, mandate: mandate.id, pop: await popFor(callDigest(mandate.id, TOOL, params)), tool: TOOL, params } as never, deps());
    expect(none).toMatchObject({ decision: "deny", reason: "tool_changed", detail: "the call names no definition of the tool", policy: POLICY_URN });
    // §15.8 (decided 2026-12-30): refused after its proof, over the call's form without `toolDigest`, and recorded
    // `toolUnproven: true`; the caller was proven, so the record claims its rung and is never `callerUnproven`.
    expect(none).toMatchObject({ toolUnproven: true, agent: { assurance: "device" }, callDigest: callDigest(mandate.id, TOOL, params) });
    const ev = buildLimitsVerificationEvent({ result: none, tool: TOOL, toolDigest: "", params, issuer: VERIFIER, pop: "eyJ.pop" }, { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM });
    expect(ev.credentialSubject).toMatchObject({ reason: "tool_changed", toolUnproven: true, agent: { assurance: "device" } });
    expect(ev.credentialSubject).not.toHaveProperty("callerUnproven");
    // The proof signs the digest: one signed over the old definition does not carry a call that claims the new one.
    const swapped = await verifyLimitsCall(
      { agentDid: SUPPORT, mandate: mandate.id, pop: await popFor(limitsCallDigest({ mandate: mandate.id }, TOOL, params, "sha256-old")), tool: TOOL, params, toolDigest: held(TOOL) },
      deps(),
    );
    expect(swapped).toMatchObject({ decision: "deny", reason: "call_digest_mismatch" });
    // v0.3's proof, which covers no definition, carries no v0.4 call.
    const v03 = await verifyLimitsCall({ agentDid: SUPPORT, mandate: mandate.id, pop: await popFor(callDigest(mandate.id, TOOL, params)), tool: TOOL, params, toolDigest: held(TOOL) }, deps());
    expect(v03).toMatchObject({ decision: "deny", reason: "call_digest_mismatch" });
  });

  // @invariant §15.5, §15.6: the grantor and the number of calls are read against the policy as it stands.
  it("refuses a grantor the policy no longer allows, and several calls where one is now required", async () => {
    expect(await underMandate({ amount: 100 }, { policy: versionOf(policyOf({ approvers: [RUI] })) })).toMatchObject({ decision: "deny", reason: "grantor_not_allowed", credentialId: mandate.id, approvers: [RUI] });
    const three = issue({ limits: limits({ maxCalls: 3 }) });
    expect(await underMandate({ amount: 100 }, { policy: versionOf(policyOf({ oneCall: true })) }, three)).toMatchObject({ decision: "deny", reason: "one_call_required" });
    expect(await underMandate({ amount: 100 }, {}, three)).toMatchObject({ decision: "allow" });
  });

  // @invariant chapter 11.2: a mandate of another version never opens a tool — a "0.3" one, validly stamped, included.
  it("refuses a mandate marked 0.3 as unsupported, and an edited or exhausted mandate", async () => {
    const unsigned = structuredClone(mandate);
    delete unsigned.proof;
    unsigned.specVersion = "0.3" as never;
    const old = sign(unsigned);
    expect(await underMandate({ amount: 100 }, {}, old)).toMatchObject({ decision: "deny", reason: "spec_version_unsupported", credentialId: old.id });
    const edited = structuredClone(mandate);
    edited.credentialSubject.mandate.maxCalls = 500;
    expect(await underMandate({ amount: 100 }, {}, edited)).toMatchObject({ decision: "deny", reason: "credential_stamp_invalid" });
    const spent = { loadMandate: () => ({ mandate, record: { status: "REVOKED" as const, exhausted: true }, candidates: [keyOf(supportKey)] }) };
    expect(await underMandate({ amount: 100 }, spent)).toMatchObject({ decision: "deny", reason: "max_calls_reached" });
  });

  it("refuses a key the mandate does not bind", async () => {
    const other = await generateP256Key();
    const foreign = issue({ authorizedAgents: [{ ...keyOf(other), did: "did:web:humanos.tech:agent:sales", keyId: "did:web:humanos.tech:agent:sales#key-1" }] });
    const theirs = { loadMandate: () => ({ mandate: foreign, record: { status: "ACTIVE" as const }, candidates: [{ ...keyOf(other), did: "did:web:humanos.tech:agent:sales", keyId: "did:web:humanos.tech:agent:sales#key-1" }] }) };
    expect(await underMandate({ amount: 100 }, theirs, foreign)).toMatchObject({ decision: "deny", reason: "agent_not_bound", credentialId: foreign.id });
  });
});

// Moved from the v0.3 verifier's tests when it went: the proof's checks every v0.4 call still runs (verifyAgentBinding).
describe("the agent's proof on a v0.4 call", () => {
  // @invariant A5: a verifier with no nonce check is misconfigured, so it throws rather than deny the agent.
  it("throws when no nonce check is wired", async () => {
    await expect(underPolicy("stripe/list_refunds", { limit: 5 }, { validateNonce: undefined as never })).rejects.toThrow(/validateNonce/);
  });

  it("refuses a proof whose nonce was already used, `pop_replayed`", async () => {
    expect(await underPolicy("stripe/list_refunds", { limit: 5 }, { validateNonce: () => "pop_replayed" })).toMatchObject({ decision: "deny", reason: "pop_replayed" });
  });

  it("refuses a mandate whose agents could not be resolved, `actor_unresolvable`", async () => {
    const unresolved = { loadMandate: () => ({ mandate, record: { status: "ACTIVE" as const } }) };
    expect(await underMandate({ amount: 100 }, unresolved as never)).toMatchObject({ decision: "deny", reason: "actor_unresolvable" });
  });

  // @invariant A rule reads the four listed fields of an accreditation and nothing else a loader returned.
  it("projects an accreditation's four fields and nothing else; none is `unverified`", () => {
    const loaded = { level: "verified", method: "kyb", registrar: "did:web:registrar.example", verifiedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2027-01-01T00:00:00.000Z", org: ORG, notes: null };
    expect(projectAccreditation(loaded)).toEqual({ level: "verified", method: "kyb", registrar: "did:web:registrar.example", verifiedAt: "2026-01-01T00:00:00.000Z" });
    expect(projectAccreditation({})).toEqual({ level: "unverified" });
  });
});

describe("the reviewer over a call (§15.2)", () => {
  it("lets the call pass and records its part when it agrees", async () => {
    expect(await underMandate({ amount: 100 }, { review: reviewer("entailed") })).toMatchObject({ decision: "allow", review: { id: "reys", version: "5", verdict: "agreed" } });
  });

  // §15.8 (2026-12-18): both refusals answer `semantic_denied`; `review.verdict` tells a finding from a call it could not settle.
  it("refuses on a finding where it enforces, and on a call it could not settle", async () => {
    expect(await underMandate({ amount: 100 }, { review: reviewer("not_entailed") })).toMatchObject({ decision: "deny", reason: "semantic_denied", credentialId: mandate.id, review: { id: "reys", version: "5", verdict: "denied" } });
    expect(await underMandate({ amount: 100 }, { review: reviewer("escalate") })).toMatchObject({ decision: "deny", reason: "semantic_denied", review: { id: "reys", verdict: "unsettled" } });
  });

  it("never says `reviewed`, nor names the reviewer beside its part", async () => {
    for (const verdict of ["entailed", "not_entailed", "escalate", "unavailable"] as const) {
      const r = await underMandate({ amount: 100 }, { review: reviewer(verdict) });
      expect(r).not.toHaveProperty("reviewed");
      expect(r).not.toHaveProperty("reviewer");
    }
  });

  // @invariant §15.2: a call is decided without the reviewer when it is out of service, not deployed, or not
  // enforcing — and the decision says so.
  it("decides without it when it gives no answer or does not enforce yet", async () => {
    expect(await underMandate({ amount: 100 }, { review: reviewer("unavailable") })).toMatchObject({ decision: "allow", review: { verdict: "unavailable" } });
    const none = await underMandate({ amount: 100 });
    // §15.8 (decided 2026-12-30): `review` is written whenever the reviewer was asked, and only then. With none wired
    // nobody was asked, so the result and its record carry no `review` (it used to say `unavailable`).
    expect(none).toMatchObject({ decision: "allow" });
    expect(none).not.toHaveProperty("review");
    const ev = buildLimitsVerificationEvent({ result: none, tool: TOOL, toolDigest: held(TOOL), issuer: VERIFIER, pop: "eyJ.pop" }, { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM });
    expect(ev.credentialSubject).not.toHaveProperty("review");
    expect(await underMandate({ amount: 100 }, { review: reviewer("not_entailed"), reviewEnforces: false })).toMatchObject({ decision: "allow", review: { id: "reys", verdict: "not_enforcing" } });
    expect(await underMandate({ amount: 100 }, { review: reviewer("entailed"), reviewEnforces: false })).toMatchObject({ decision: "allow", review: { verdict: "agreed" } });
  });

  // @invariant §15.2: only an outage passes — a request the reviewer cannot read is refused.
  it("refuses a request the reviewer cannot read, enforcing or not", async () => {
    for (const reviewEnforces of [true, false]) {
      expect(await underMandate({ amount: 100 }, { review: reviewer("unreadable"), reviewEnforces })).toMatchObject({ decision: "deny", reason: "reviewer_unavailable" });
    }
  });

  // @invariant §15.2: a tool the policy marks `reviewerRequired: true` passes only with the reviewer's agreement.
  it("holds a tool marked `reviewer: required` to the reviewer's agreement", async () => {
    const required = { policy: versionOf(policyOf({ reviewerRequired: true })) };
    expect(await underMandate({ amount: 100 }, { ...required, review: reviewer("entailed") })).toMatchObject({ decision: "allow", review: { verdict: "agreed" } });
    const unasked = await underMandate({ amount: 100 }, required);
    expect(unasked).toMatchObject({ decision: "deny", reason: "reviewer_unavailable" });
    expect(unasked).not.toHaveProperty("review");
    expect(await underMandate({ amount: 100 }, { ...required, review: reviewer("unavailable") })).toMatchObject({ decision: "deny", reason: "reviewer_unavailable" });
    // Not enforcing elsewhere, it still enforces here.
    expect(await underMandate({ amount: 100 }, { ...required, review: reviewer("not_entailed"), reviewEnforces: false })).toMatchObject({ decision: "deny", reason: "semantic_denied" });
  });

  it("is not asked about a call the rules already refused, or one the policy settles itself", async () => {
    let asked = 0;
    const review = async () => (asked++, { verdict: "entailed" as const });
    await underMandate({ amount: 300 }, { review });
    await underPolicy("stripe/list_refunds", { limit: 5 }, { review });
    expect(asked).toBe(0);
  });
});

describe("the decision's signed event (§15.8)", () => {
  const signer = () => ({ privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM });
  const record = (result: Awaited<ReturnType<typeof underMandate>>, params: Record<string, unknown>) =>
    buildLimitsVerificationEvent({ result, tool: TOOL, toolDigest: held(TOOL), params, issuer: VERIFIER, pop: "eyJ.pop" }, signer());

  // @invariant §15.8: the event is marked 0.4 and written in the names a rule reads: each rule that ran with its own
  // CEL, what the reviewer did, the tool and its definition's digest, the call's inputs, the key that made the call.
  it("records an allow on the mandate's chain, with each rule's CEL, the reviewer's part and the key", async () => {
    const result = await underMandate({ amount: 100 }, { review: reviewer("entailed") });
    const ev = record(result, { amount: 100 });
    expect((await verifyEvent(ev, async () => HUMANOS.publicKey)).valid).toBe(true);
    expect(ev.issuer).toBe(VERIFIER);
    expect(ev.credentialSubject).toMatchObject({
      id: mandate.id,
      event: "VERIFICATION_APPROVED",
      tool: TOOL,
      toolDigest: held(TOOL),
      params: { amount: 100 },
      review: { id: "reys", version: "5", verdict: "agreed" },
      policyDigest: versionOf(policyOf()).policyDigest,
      callDigest: limitsCallDigest({ mandate: mandate.id }, TOOL, { amount: 100 }, held(TOOL)),
      agent: { assurance: "device", binding: "self", verifiedAt: new Date(now.getTime() - 1000).toISOString() },
      evaluations: [
        { in: "policy", tool: TOOL, expression: '"amount" in params && params.amount <= 5000.0', passed: true },
        { in: "mandate", tool: TOOL, expression: '"amount" in params && params.amount <= 120.0', passed: true },
      ],
    });
    expect(ev.specVersion).toBe("0.4");
    // None of v0.3's names, and none of the draft's.
    for (const gone of ["enforcement", "action", "reviewed", "keyIdEvaluated", "assuranceEvaluated", "bindingEvaluated", "rootUsed", "attestationFreshnessAt", "levelEvaluated", "methodEvaluated", "registrarEvaluated", "proofHeld", "toolProven", "callerUnproven", "toolUnproven", "unset"]) {
      expect(ev.credentialSubject).not.toHaveProperty(gone);
    }
  });

  it("names the key that made the call and the operator's accreditation, as objects", async () => {
    const result = await underPolicy("stripe/list_refunds", { limit: 5 });
    const ev = buildLimitsVerificationEvent(
      { result, tool: "stripe/list_refunds", toolDigest: held("stripe/list_refunds"), params: { limit: 5 }, issuer: VERIFIER, pop: "eyJ.pop", keyId: `${SUPPORT}#key-1`, accreditation: { level: "verified", method: "kyb_registry", registrar: "did:web:registrar.example" } },
      signer(),
    );
    expect((await verifyEvent(ev, async () => HUMANOS.publicKey)).valid).toBe(true);
    expect(ev.credentialSubject.agent).toEqual({ keyId: `${SUPPORT}#key-1`, assurance: "device", binding: "self", verifiedAt: new Date(now.getTime() - 1000).toISOString() });
    expect(ev.credentialSubject.accreditation).toEqual({ level: "verified", method: "kyb_registry", registrar: "did:web:registrar.example" });
    // 7.5 (decided 2026-12-21, Q15): `verifiedAt` is recorded too, as text, so a rule on it can be run again from the record.
    const dated = buildLimitsVerificationEvent(
      { result, tool: "stripe/list_refunds", toolDigest: held("stripe/list_refunds"), params: { limit: 5 }, issuer: VERIFIER, pop: "eyJ.pop", accreditation: { level: "verified", method: "kyb_registry", verifiedAt: Date.parse("2026-07-08T11:00:00.000Z") } },
      signer(),
    );
    expect(dated.credentialSubject.accreditation).toEqual({ level: "verified", method: "kyb_registry", verifiedAt: "2026-07-08T11:00:00.000Z" });
    // A key with a root names it; nothing is written `null` for one without.
    const rooted = buildLimitsVerificationEvent(
      { result: { ...result, agent: { ...result.agent!, assurance: "hardware", binding: "attested", root: "aws_nitro" } }, tool: "stripe/list_refunds", toolDigest: held("stripe/list_refunds"), issuer: VERIFIER, pop: "eyJ.pop" },
      signer(),
    );
    expect(rooted.credentialSubject.agent).toMatchObject({ assurance: "hardware", binding: "attested", root: "aws_nitro" });
    expect(rooted.credentialSubject).not.toHaveProperty("accreditation");
    expect(rooted.credentialSubject).not.toHaveProperty("params");
  });

  it("says `unset: true` for a tool the policy does not name, allowed by its default", async () => {
    const digest = "sha256-x";
    const result = await verifyLimitsCall(
      { agentDid: SUPPORT, policy: POLICY_URN, pop: await popFor(limitsCallDigest({ policy: POLICY_URN }, "crm/update", {}, digest)), tool: "crm/update", params: {}, toolDigest: digest },
      deps({ policy: versionOf({ ...policyOf(), default: "allow" }) }),
    );
    const ev = buildLimitsVerificationEvent({ result, tool: "crm/update", toolDigest: digest, params: {}, issuer: VERIFIER, pop: "eyJ.pop" }, signer());
    expect(ev.credentialSubject).toMatchObject({ event: "VERIFICATION_APPROVED", tool: "crm/update", unset: true, evaluations: [] });
  });

  it("records a refusal on the agent's lane, with the tool and who may grant it", async () => {
    const result = await underPolicy(TOOL, { amount: 100 });
    const ev = record(result, { amount: 100 });
    expect(ev.credentialSubject).toMatchObject({ id: POLICY_URN, agentDid: SUPPORT, event: "VERIFICATION_DENIED", reason: "mandate_required", tool: TOOL, approvers: [ANA] });
    expect(ev.credentialSubject).not.toHaveProperty("review");
  });

  it("records the input a call should not have carried, and the words beside a code", async () => {
    const undeclared = record(await underMandate({ amount: 100, destination: "acct_x" }), { amount: 100, destination: "acct_x" });
    expect(undeclared.credentialSubject).toMatchObject({ event: "VERIFICATION_DENIED", reason: "param_undeclared", input: "destination" });
    const stale = await underMandate({ amount: 100 }, {}, mandate, TOOL, "sha256-other");
    expect(record(stale, { amount: 100 }).credentialSubject).toMatchObject({ reason: "tool_changed", detail: "the call was made from another definition than the one on record" });
  });

  // @invariant §15.8 (decided 2026-11-19): a refusal before the proof held is signed too, and claims nothing that
  // was not verified: no rung, no key, no proof's hash.
  it.each([
    ["a call that names no definition, whose proof fails", { toolDigest: undefined, pop: "x" }, "pop_invalid"],
    ["a proof that does not read", { toolDigest: "h", pop: "x" }, "pop_invalid"],
    ["an agent with no usable key", { toolDigest: "h", pop: "x", candidates: [] }, "agent_not_bound"],
  ])("records a refusal before the proof held as one, claiming no rung — %s", async (_case, call, reason) => {
    const none = await verifyLimitsCall(
      { agentDid: SUPPORT, policy: POLICY_URN, pop: call.pop, tool: TOOL, params: { amount: 1 }, toolDigest: call.toolDigest === "h" ? held(TOOL) : (undefined as never) },
      deps("candidates" in call ? { candidates: [] } : {}),
    );
    expect(none).toMatchObject({ decision: "deny", reason });
    expect(none).not.toHaveProperty("agent");
    const ev = buildLimitsVerificationEvent(
      { result: none, tool: TOOL, toolDigest: call.toolDigest === "h" ? held(TOOL) : "", params: { amount: 1 }, issuer: VERIFIER, keyId: `${SUPPORT}#key-1`, accreditation: { level: "verified" } },
      signer(),
    );
    expect((await verifyEvent(ev, async () => HUMANOS.publicKey)).valid).toBe(true);
    expect(ev.credentialSubject).toMatchObject({ id: POLICY_URN, agentDid: SUPPORT, event: "VERIFICATION_DENIED", reason, tool: TOOL, callerUnproven: true, params: { amount: 1 } });
    expect(ev.specVersion).toBe("0.4");
    for (const claimed of ["agent", "accreditation", "assuranceEvaluated", "bindingEvaluated", "rootUsed", "attestationFreshnessAt", "keyIdEvaluated", "levelEvaluated", "callDigest", "popNonceRef", "proofHeld"]) {
      expect(ev.credentialSubject).not.toHaveProperty(claimed);
    }
    if (call.toolDigest !== "h") expect(ev.credentialSubject).not.toHaveProperty("toolDigest");
  });

  // §15.8, §15.9 (decided 2026-12-30): no `popNonceRef`; the `pop`, kept whole, carries its nonce, whenever one was received.
  it("keeps the proof a failed call presented, whole, and never its nonce alone", async () => {
    const none = await verifyLimitsCall({ agentDid: SUPPORT, policy: POLICY_URN, pop: "x", tool: TOOL, params: {} } as never, deps());
    const ev = buildLimitsVerificationEvent({ result: none, tool: TOOL, toolDigest: "", issuer: VERIFIER, pop: "x" }, signer());
    expect(ev.credentialSubject).toMatchObject({ callerUnproven: true, pop: "x" });
    expect(ev.credentialSubject).not.toHaveProperty("popNonceRef");
  });

  it("says nothing of the proof on a decision whose proof held", async () => {
    const ev = record(await underPolicy(TOOL, { amount: 100 }), { amount: 100 });
    for (const flag of ["proofHeld", "callerUnproven"]) expect(ev.credentialSubject).not.toHaveProperty(flag);
    expect(ev.credentialSubject).toMatchObject({ agent: { assurance: "device" } });
  });

  // @refusal
  it("refuses to record an approval that names no rung, a held proof not kept, or a decision with no policy version", async () => {
    const decided = await underPolicy(TOOL, { amount: 100 });
    const approval = { ...decided, decision: "allow" as const, agent: undefined };
    expect(() => buildLimitsVerificationEvent({ result: approval, tool: TOOL, toolDigest: held(TOOL), issuer: VERIFIER }, signer())).toThrow(/names none/);
    expect(() => buildLimitsVerificationEvent({ result: decided, tool: TOOL, toolDigest: held(TOOL), issuer: VERIFIER }, signer())).toThrow(/keeps the proof whole/);
    // §15.8 (decided 2026-12-30): `policyDigest` is required on every decision.
    for (const policyDigest of ["", undefined]) {
      expect(() => buildLimitsVerificationEvent({ result: { ...decided, policyDigest: policyDigest as never }, tool: TOOL, toolDigest: held(TOOL), issuer: VERIFIER, pop: "eyJ.pop" }, signer())).toThrow(/policyDigest/);
    }
  });
});

describe("the reviewer before a mandate is issued (§15.2)", () => {
  const asked: unknown[] = [];
  const reviewLimits = (verdict: SemanticReviewVerdict["verdict"]) => async (input: unknown) => (asked.push(input), { verdict, reviewer: { id: "reys", version: "5" } });

  // @invariant §15.2: before issue the reviewer compares the rules with the words, and a mismatch refuses the request.
  it("is asked about the limits and the words, and refuses a mismatch where it enforces", async () => {
    expect(await reviewMandateRequest(policyOf(), limits(), { reviewLimits: reviewLimits("entailed") })).toEqual({ ok: true, review: { id: "reys", version: "5", verdict: "agreed" } });
    expect(asked.at(-1)).toMatchObject({ description: { text: "Refund order 1182 to the customer, up to 120 EUR" }, maxCalls: 1, tools: { [TOOL]: { rules: [{ conditions: [{ left: "amount", op: "<=", value: 120 }] }] } } });
    expect(await reviewMandateRequest(policyOf(), limits(), { reviewLimits: reviewLimits("not_entailed") })).toMatchObject({ ok: false, reason: "semantic_denied", review: { verdict: "denied" } });
    // §15.8 — a request it could not settle is refused with the same code; the verdict tells the two apart.
    expect(await reviewMandateRequest(policyOf(), limits(), { reviewLimits: reviewLimits("escalate") })).toMatchObject({ ok: false, reason: "semantic_denied", review: { verdict: "unsettled" } });
  });

  it("lets a request stand without it on an outage or before it enforces, and says so", async () => {
    expect(await reviewMandateRequest(policyOf(), limits())).toEqual({ ok: true, review: { verdict: "unavailable" } });
    expect(await reviewMandateRequest(policyOf(), limits(), { reviewLimits: reviewLimits("unavailable") })).toMatchObject({ ok: true, review: { verdict: "unavailable" } });
    expect(await reviewMandateRequest(policyOf(), limits(), { reviewLimits: reviewLimits("not_entailed"), reviewEnforces: false })).toMatchObject({ ok: true, review: { verdict: "not_enforcing" } });
  });

  // @invariant §15.2: only an outage passes.
  it("refuses a request the reviewer cannot read, enforcing or not", async () => {
    for (const reviewEnforces of [true, false]) {
      expect(await reviewMandateRequest(policyOf(), limits(), { reviewLimits: reviewLimits("unreadable"), reviewEnforces })).toMatchObject({ ok: false, reason: "reviewer_unavailable" });
    }
  });

  // @invariant §15.2: no mandate is issued for a tool marked `reviewer: required` unless the reviewer agreed.
  it("issues no mandate for a tool marked `reviewer: required` without the reviewer's agreement", async () => {
    const required = policyOf({ reviewerRequired: true });
    expect(await reviewMandateRequest(required, limits())).toEqual({ ok: false, reason: "reviewer_unavailable", review: { verdict: "unavailable" } });
    expect(await reviewMandateRequest(required, limits(), { reviewLimits: reviewLimits("not_entailed"), reviewEnforces: false })).toMatchObject({ ok: false, reason: "semantic_denied" });
    expect(await reviewMandateRequest(required, limits(), { reviewLimits: reviewLimits("entailed") })).toMatchObject({ ok: true, review: { verdict: "agreed" } });
  });

  it("signs into the mandate what the reviewer did at issue", async () => {
    const outcome = await reviewMandateRequest(policyOf(), limits(), { reviewLimits: reviewLimits("entailed") });
    if (!outcome.ok) throw new Error("refused");
    expect(issue({ review: outcome.review }).credentialSubject.mandate.review).toEqual({ id: "reys", version: "5", verdict: "agreed" });
  });
});

// Decided 2026-12-10 — asking first for a routed tool, and a grantor who left.
describe("a tool Humanos routes, asked for first (§13.0)", () => {
  const LIST_TOOL = "stripe/list_refunds";
  const params = { limit: 5 };
  const gateway = { mode: "router" as const, modelProposed: false, filled: {}, route: "gateway" as const };
  const asked = { mode: "none" as const, modelProposed: false, filled: {}, route: "agent" as const };
  const selfCalling = (): LimitsPolicy => ({ ...policyOf(), tools: { ...policyOf().tools, [LIST_TOOL]: { effect: "allow", digest: toolDefinitionDigest(LIST), selfCall: true } } });

  // @refusal
  it("is refused when the agent would make the call itself, in words that say where the tool is reached", async () => {
    const refused = await underPolicy(LIST_TOOL, params, { routed: true, context: asked });
    expect(refused).toMatchObject({ decision: "deny", reason: "route_required", tool: LIST_TOOL });
    expect(refused.detail).toMatch(/reached through Humanos/);
  });

  // @refusal
  it("is refused the same way where nothing says who makes the call: only the gateway is enforced", async () => {
    expect(await underPolicy(LIST_TOOL, params, { routed: true })).toMatchObject({ decision: "deny", reason: "route_required" });
  });

  it("passes where Humanos makes the call", async () => {
    expect(await underPolicy(LIST_TOOL, params, { routed: true, context: gateway })).toMatchObject({ decision: "allow" });
  });

  it("passes asked first where a member said the agent may call it itself", async () => {
    expect(await underPolicy(LIST_TOOL, params, { routed: true, context: asked, policy: versionOf(selfCalling()) })).toMatchObject({ decision: "allow" });
  });

  it("leaves an agent's own function alone: nothing routes it, so asking first is all there is", async () => {
    expect(await underPolicy(LIST_TOOL, params, { context: asked })).toMatchObject({ decision: "allow" });
  });

  // @refusal
  it("publishes `selfCall` only as true, and never on a denied tool", () => {
    const ctx = { definition: (tool: string) => DEFS[tool] ?? null, isMember: () => true };
    expect(limitsPolicyPublishIssues(selfCalling(), ctx)).toEqual([]);
    const wrong = { ...policyOf(), tools: { ...policyOf().tools, [LIST_TOOL]: { effect: "allow", digest: toolDefinitionDigest(LIST), selfCall: false } } } as never;
    expect(limitsPolicyPublishIssues(wrong, ctx).join("; ")).toContain("`selfCall` is true, or absent");
    const denied = { ...policyOf(), tools: { ...policyOf().tools, [LIST_TOOL]: { effect: "deny", selfCall: true } } } as never;
    expect(limitsPolicyPublishIssues(denied, ctx).join("; ")).toContain("a denied tool carries no");
  });
});

describe("a grantor who left the organization (§15.5)", () => {
  const within = { amount: 100, order: "1182" };

  it("counts while the person is a member", async () => {
    expect(await underMandate(within, { isMember: (did) => did === ANA })).toMatchObject({ decision: "allow" });
  });

  // @refusal
  it("stops counting at the next call, with no edit of the policy, and the mandate is not revoked", async () => {
    const refused = await underMandate(within, { isMember: () => false });
    expect(refused).toMatchObject({ decision: "deny", reason: "grantor_not_allowed", credentialId: mandate.id, tool: TOOL, approvers: [ANA] });
    expect(refused.detail).toMatch(/no longer a member/);
  });

  it("asks nothing under `any`: there the person the call is made for grants, member or not", async () => {
    let asked = 0;
    const result = await underMandate(within, { policy: versionOf(policyOf({ consent: "person" })), isMember: () => (asked++, false), madeFor: { person: ANA } });
    expect(result).toMatchObject({ decision: "allow" });
    expect(asked).toBe(0);
  });

  // @refusal
  it("decides no call under a mandate for a verifier that cannot say who is a member", async () => {
    await expect(underMandate(within, { isMember: undefined })).rejects.toThrow(/isMember is required/);
  });
});

describe("what a decision and an outcome keep (§15.8, §13.3)", () => {
  it("keeps the agent's own token and the app that served the call, in the decision's event", async () => {
    const params = { limit: 5 };
    const result = await underPolicy("stripe/list_refunds", params);
    const ev = buildLimitsVerificationEvent(
      { result, tool: "stripe/list_refunds", toolDigest: held("stripe/list_refunds"), params, issuer: VERIFIER, pop: "eyJ.agent.token", app: "urn:via:app:stripe", digestSRI: "sha256-app-3" },
      { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM },
    );
    expect(ev.credentialSubject).toMatchObject({ event: "VERIFICATION_APPROVED", pop: "eyJ.agent.token", app: "urn:via:app:stripe", digestSRI: "sha256-app-3", params });
  });

  // §15.8 (decided 2026-12-30): `context { route, conversation, seq, entry }` — the entry the call came from is
  // written inside `context`, beside what the rules read, never as a field of its own.
  it("writes the call's entry inside its `context`", async () => {
    const params = { limit: 5 };
    const layer = { mode: "hosted" as const, modelProposed: true, filled: {}, route: "gateway" as const };
    const result = await underPolicy("stripe/list_refunds", params, { context: layer });
    const ev = buildLimitsVerificationEvent(
      { result, tool: "stripe/list_refunds", toolDigest: held("stripe/list_refunds"), params, issuer: VERIFIER, pop: "eyJ.pop", contextEntry: { conversation: "conv-1", seq: 2, entry: "sha256-entry-2" } },
      { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM },
    );
    expect(ev.credentialSubject.context).toEqual({ ...layer, conversation: "conv-1", seq: 2, entry: "sha256-entry-2" });
    expect(ev.credentialSubject).not.toHaveProperty("contextEntry");
  });

  // §15.8 (decided 2026-12-30): a refusal `accreditation_revoked` carries the operator's `accreditation.withdrawal`
  // as its record holds it, in place of v0.3's `revocationReason`.
  it("records an operator's withdrawal inside `accreditation`, never as `revocationReason`", async () => {
    const params = { limit: 5 };
    const loadAccreditation = () => ({ denied: true as const, reason: "accreditation_revoked", revocationReason: "struck_off" as const });
    const reading = { ...policyOf(), rules: [buildRule([{ left: "accreditation.level", op: ">=", value: "verified" }])] };
    const result = await underPolicy("stripe/list_refunds", params, { loadAccreditation, policy: versionOf(reading) });
    expect(result).toMatchObject({ decision: "deny", reason: "accreditation_revoked", withdrawal: { reason: "struck_off" } });
    expect(result).not.toHaveProperty("revocationReason");
    const ev = buildLimitsVerificationEvent(
      { result, tool: "stripe/list_refunds", toolDigest: held("stripe/list_refunds"), params, issuer: VERIFIER, pop: "eyJ.pop" },
      { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM },
    );
    expect(ev.credentialSubject.accreditation).toEqual({ level: "unverified", withdrawal: { reason: "struck_off" } });
    expect(ev.credentialSubject).not.toHaveProperty("revocationReason");
  });

  // §15.8 (2026-12-18): the outcome of a call decided under a v0.4 policy names its decision's event in `viaEvent`.
  it("names the decision's event as `viaEvent`, and the provider's reference, on an outcome Humanos recorded", () => {
    const signer = { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM };
    const ev = buildLimitsOutcomeEvent({ policy: { id: POLICY_URN, agentDid: SUPPORT }, outcome: "completed", viaEvent: "urn:via:event:d-1", issuer: VERIFIER, providerRef: "re_3Nx81", validFrom: "2026-11-20T10:00:00+01:00" }, signer);
    expect(ev.specVersion).toBe("0.4");
    expect(ev.validFrom).toBe("2026-11-20T09:00:00.000Z");
    expect(ev.credentialSubject).toMatchObject({ id: POLICY_URN, agentDid: SUPPORT, event: "CALL_COMPLETED", viaEvent: "urn:via:event:d-1", providerRef: "re_3Nx81" });
    expect(ev.credentialSubject).not.toHaveProperty("decision");
    const failed = buildLimitsOutcomeEvent({ mandate: mandate.id, outcome: "failed", viaEvent: "urn:via:event:d-2", issuer: VERIFIER, reason: "tool_timed_out" }, signer);
    expect(failed.credentialSubject).toMatchObject({ id: mandate.id, event: "CALL_FAILED", viaEvent: "urn:via:event:d-2", reason: "tool_timed_out" });
    // §15.8.1 — a failure's reason is a code, never what the tool answered.
    expect(() => buildLimitsOutcomeEvent({ mandate: mandate.id, outcome: "failed", viaEvent: "urn:via:event:d-2", issuer: VERIFIER, reason: "card 4242 declined" as never }, signer)).toThrow(/a code of a failure/);
    expect(() => buildLimitsOutcomeEvent({ mandate: mandate.id, outcome: "completed", viaEvent: "", issuer: VERIFIER }, signer)).toThrow(/names the event/);
    expect(limitsOutcomeParams("urn:via:event:d-1", "failed", "tool_error")).toEqual({ viaEvent: "urn:via:event:d-1", outcome: "failed", error: "tool_error" });
  });
});

// §15.11 (2026-12-18) — a rung above `pop` counts only while its evidence is fresh, by the issuer's one window.
describe("a key whose evidence is older than the issuer's window (§15.11)", () => {
  const DAY = 86_400_000;
  const hardware = (verifiedAt: number): BoundKey => ({ did: SUPPORT, cnf: { jwk: supportKey.publicJwk }, assurance: "hardware", binding: "attested", verifiedAt });
  const floor = (): LimitsPolicy => ({ ...policyOf(), rules: [buildRule([{ left: "agent.assurance", op: ">=", value: "device" }])] });
  const list = (over: Partial<LimitsCallDeps>) => underPolicy("stripe/list_refunds", { limit: 5 }, { policy: versionOf(floor()), ...over });

  it("is read at its own rung while fresh, and with no window given", async () => {
    const fresh = await list({ candidates: [hardware(now.getTime() - 29 * DAY)], attestationWindowMs: 30 * DAY });
    expect(fresh).toMatchObject({ decision: "allow", agent: { assurance: "hardware", binding: "attested" } });
    const none = await list({ candidates: [hardware(now.getTime() - 400 * DAY)] });
    expect(none).toMatchObject({ decision: "allow", agent: { assurance: "hardware", binding: "attested" } });
  });

  // @refusal
  it("is read as `pop` / `self` once stale: in the rules, in the answer and on the record", async () => {
    const stale = await list({ candidates: [hardware(now.getTime() - 31 * DAY)], attestationWindowMs: 30 * DAY });
    expect(stale).toMatchObject({ decision: "deny", reason: "agent_assurance_insufficient", agent: { assurance: "pop", binding: "self" } });
    const ev = buildLimitsVerificationEvent({ result: stale, tool: "stripe/list_refunds", toolDigest: held("stripe/list_refunds"), issuer: VERIFIER, pop: "eyJ.pop" }, { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM });
    expect(ev.credentialSubject.agent).toMatchObject({ assurance: "pop", binding: "self", verifiedAt: new Date(now.getTime() - 31 * DAY).toISOString() });
    // The helper is the same reading, on its own.
    expect(effectiveRung(hardware(now.getTime() - 31 * DAY), now, 30 * DAY)).toEqual({ assurance: "pop", binding: "self" });
  });

  // @refusal the same reading under a mandate: the key the mandate binds is graded as it stands at the call.
  it("is read as `pop` / `self` under a mandate too", async () => {
    const old = hardware(now.getTime() - 31 * DAY);
    const policy = versionOf({ ...policyOf(), rules: [buildRule([{ left: "agent.binding", op: "==", value: "attested" }])] });
    const loadMandate = () => ({ mandate, record: { status: "ACTIVE" as const }, candidates: [old] });
    expect(await underMandate({ amount: 100 }, { policy, candidates: [old], loadMandate, attestationWindowMs: 30 * DAY })).toMatchObject({ decision: "deny", reason: "agent_binding_insufficient" });
    expect(await underMandate({ amount: 100 }, { policy, candidates: [old], loadMandate })).toMatchObject({ decision: "allow" });
  });
});

// v0.4 §15.5 (decided 2026-12-30): a suspended person's mandates pause, under `approvers` and `consent` alike; none
// is revoked, and each counts again once the person is resumed.
describe("a grantor who is suspended (§15.5)", () => {
  const within = { amount: 100, order: "1182" };

  // @refusal
  it("refuses a call under a mandate a suspended person granted, `grantor_suspended`, and counts it again once resumed", async () => {
    let suspended = true;
    const isSuspended = (did: string) => did === ANA && suspended;
    expect(await underMandate(within, { isSuspended })).toMatchObject({ decision: "deny", reason: "grantor_suspended", credentialId: mandate.id, tool: TOOL });
    suspended = false;
    expect(await underMandate(within, { isSuspended })).toMatchObject({ decision: "allow" });
  });

  // @refusal
  it("refuses it under `consent` too", async () => {
    const policy = versionOf(policyOf({ consent: "person" }));
    expect(await underMandate(within, { policy, madeFor: { person: ANA }, isSuspended: () => true })).toMatchObject({ decision: "deny", reason: "grantor_suspended" });
  });

  // @refusal
  it("decides no call under a mandate for a verifier that cannot say who is suspended", async () => {
    await expect(underMandate(within, { isSuspended: undefined })).rejects.toThrow(/isSuspended is required/);
  });
});

// §15.3 (decided 2026-12-30): a tool's key spells its server one way, applied to every call before the policy or a
// mandate is read. A name with no `/` is a capability's, or the agent's declared tool of that name.
describe("a tool's key, spelled one way on every call (§15.3)", () => {
  const LIST_TOOL = "stripe/list_refunds";
  const calling = async (tool: string, over: Partial<LimitsCallDeps> = {}) => {
    const params = { limit: 5 };
    const toolDigest = held(LIST_TOOL);
    return verifyLimitsCall({ agentDid: SUPPORT, policy: POLICY_URN, pop: await popFor(limitsCallDigest({ policy: POLICY_URN }, tool, params, toolDigest)), tool, params, toolDigest }, deps(over));
  };

  it("meets the policy's entry however the call spells the server", async () => {
    expect(spellToolKey("Stripe/list_refunds")).toBe(LIST_TOOL);
    expect(spellToolKey("Google Calendar/*")).toBe("google-calendar/*");
    expect(spellToolKey("wallet.send")).toBe("wallet.send");
    expect(await calling("Stripe/list_refunds")).toMatchObject({ decision: "allow" });
    expect(await calling(" STRIPE /list_refunds")).toMatchObject({ decision: "allow" });
  });

  // @invariant a `deny` on a tool is not escaped by spelling its server another way.
  it("meets a `deny` however the call spells the server", async () => {
    const denying = { policy: versionOf({ ...policyOf(), tools: { ...policyOf().tools, [LIST_TOOL]: { effect: "deny" } } }) };
    expect(await calling("Stripe/list_refunds", denying)).toMatchObject({ decision: "deny", reason: "tool_denied" });
    expect(await calling("stripe/list_refunds", denying)).toMatchObject({ decision: "deny", reason: "tool_denied" });
  });

  it("keys a name with no server by the one server the agent declared it under, else under `own`", async () => {
    expect(await calling("list_refunds", { declaredServers: () => ["Stripe", "stripe"] })).toMatchObject({ decision: "allow" });
    expect(await calling("list_refunds", { declaredServers: () => [] })).toMatchObject({ decision: "deny", reason: "tool_not_covered", tool: "own/list_refunds" });
  });

  // @refusal
  it("refuses a name with no server the agent declared under two servers, `tool_ambiguous`", async () => {
    expect(await calling("list_refunds", { declaredServers: () => ["stripe", "Acme Billing"] })).toMatchObject({ decision: "deny", reason: "tool_ambiguous", agent: { assurance: "device" } });
  });

  // @refusal
  it("decides no call to a name with no server for a verifier that cannot say where the agent declared it", async () => {
    await expect(calling("list_refunds")).rejects.toThrow(/declaredServers is required/);
  });

  // §15.8 (decided 2026-12-31): the record's `tool` is the key the call was decided under and, where the call named the
  // tool otherwise, `toolAsCalled` is the name as the call gave it, which the agent's proof covers: the proof is
  // re-checked from the record alone. The decision token carries the name the proof covers (§15.3's formula).
  describe("the decision's record of a tool named otherwise than its key (§15.8)", () => {
    const signer = { privateKey: HUMANOS.privateKey, verificationMethod: HUMANOS_VM };
    const params = { amount: 100 };
    const decidedAs = async (asCalled: string) => {
      const result = await underMandate(params, { declaredServers: () => ["Stripe"] }, mandate, asCalled, held(TOOL));
      const ev = buildLimitsVerificationEvent({ result, tool: asCalled, toolDigest: held(TOOL), params, issuer: VERIFIER, pop: "eyJ.pop" }, signer);
      return { result, ev, cs: ev.credentialSubject as unknown as Record<string, any> };
    };

    it.each([["a name with no server", "create_refund"], ["a server spelled otherwise", "Stripe/create_refund"]])("keeps the key and, for %s, the name as called", async (_case, asCalled) => {
      const { result, ev, cs } = await decidedAs(asCalled);
      expect(result).toMatchObject({ decision: "allow", tool: TOOL, toolAsCalled: asCalled });
      expect(cs).toMatchObject({ tool: TOOL, toolAsCalled: asCalled, toolDigest: held(TOOL), params, callDigest: result.callDigest });
      expect(await verifyEvent(ev, () => HUMANOS.publicKey)).toEqual({ valid: true });
      // The proof re-checked from the record alone: the name as called, never the key.
      expect(limitsCallDigest({ mandate: cs.id }, cs.toolAsCalled ?? cs.tool, cs.params, cs.toolDigest)).toBe(cs.callDigest);
      expect(limitsCallDigest({ mandate: cs.id }, cs.tool, cs.params, cs.toolDigest)).not.toBe(cs.callDigest);
      // The same record whichever of the two names the writer is given.
      const byKey = buildLimitsVerificationEvent({ result, tool: TOOL, toolDigest: held(TOOL), params, issuer: VERIFIER, pop: "eyJ.pop" }, signer);
      expect(byKey.credentialSubject).toEqual(ev.credentialSubject);
    });

    it("leaves `toolAsCalled` out when the call named the tool by its key", async () => {
      const { result, cs } = await decidedAs(TOOL);
      expect(result).toMatchObject({ decision: "allow", tool: TOOL });
      expect(result).not.toHaveProperty("toolAsCalled");
      expect(cs.tool).toBe(TOOL);
      expect(cs).not.toHaveProperty("toolAsCalled");
      expect(limitsCallDigest({ mandate: cs.id }, cs.tool, cs.params, cs.toolDigest)).toBe(cs.callDigest);
    });

    it("keeps them on a refusal decided under the key, and names neither on one from before the tool was keyed", async () => {
      const refused = await calling("list_refunds", { declaredServers: () => [] });
      expect(refused).toMatchObject({ decision: "deny", reason: "tool_not_covered", tool: "own/list_refunds", toolAsCalled: "list_refunds" });
      const ambiguous = await calling("list_refunds", { declaredServers: () => ["stripe", "Acme Billing"] });
      expect(ambiguous).toMatchObject({ reason: "tool_ambiguous" });
      expect(ambiguous).not.toHaveProperty("tool");
      const ev = buildLimitsVerificationEvent({ result: ambiguous, tool: "list_refunds", toolDigest: held(LIST_TOOL), issuer: VERIFIER, pop: "eyJ.pop" }, signer);
      expect(ev.credentialSubject).toMatchObject({ tool: "list_refunds" });
      expect(ev.credentialSubject).not.toHaveProperty("toolAsCalled");
    });

    // §15.8 (decided 2026-12-31): a call refused before its tool was keyed has no decided key. Its record's `tool` is the
    // name as the call gave it, here spelled otherwise than its key (`Stripe/…`) or with no server, and `toolAsCalled`
    // is left out.
    const SPELLED = "Stripe/create_refund";
    const presenting = async (tool: string, digest: string, over: Partial<LimitsCallDeps> = {}, p: Record<string, unknown> = params) =>
      verifyLimitsCall({ agentDid: SUPPORT, mandate: mandate.id, pop: await popFor(digest), tool, params: p, toolDigest: held(TOOL) }, deps(over));
    it.each([
      ["params_too_large", SPELLED, () => underMandate({ ...params, note: "x".repeat(100_001) }, {}, mandate, SPELLED, held(TOOL))],
      ["policy_invalid", SPELLED, () => underMandate(params, { policy: versionOf({ ...policyOf(), ceiling: 5 } as never) }, mandate, SPELLED, held(TOOL))],
      ["affiliation_invalid", SPELLED, () => underMandate(params, { operator: null }, mandate, SPELLED, held(TOOL))],
      ["call_digest_mismatch", SPELLED, () => presenting(SPELLED, limitsCallDigest({ mandate: mandate.id }, SPELLED, { amount: 999 }, held(TOOL)))],
      ["tool_changed", SPELLED, async () => verifyLimitsCall({ agentDid: SUPPORT, mandate: mandate.id, pop: await popFor(callDigest(mandate.id, SPELLED, params)), tool: SPELLED, params } as never, deps())],
      ["tool_ambiguous", "create_refund", () => underMandate(params, { declaredServers: () => ["stripe", "Acme Billing"] }, mandate, "create_refund", held(TOOL))],
    ])("records `tool` as the call gave it, and no `toolAsCalled`, on a refusal before keying: %s", async (reason, asCalled, call) => {
      const result = await call();
      expect(result).toMatchObject({ decision: "deny", reason });
      expect(result).not.toHaveProperty("tool");
      expect(result).not.toHaveProperty("toolAsCalled");
      const ev = buildLimitsVerificationEvent({ result, tool: asCalled, toolDigest: held(TOOL), params, issuer: VERIFIER, ...(result.agent ? { pop: "eyJ.pop" } : {}) }, signer);
      expect(ev.credentialSubject).toMatchObject({ reason, tool: asCalled });
      expect(ev.credentialSubject).not.toHaveProperty("toolAsCalled");
      expect(await verifyEvent(ev, () => HUMANOS.publicKey)).toEqual({ valid: true });
    });

    // @refusal
    it("refuses to record a tool that is neither the key decided nor the name called", async () => {
      const { result } = await decidedAs("create_refund");
      expect(() => buildLimitsVerificationEvent({ result, tool: "stripe/list_refunds", toolDigest: held(TOOL), params, issuer: VERIFIER, pop: "eyJ.pop" }, signer)).toThrow(/neither the key/);
    });

    it("signs a decision token over the name the proof covers, which its receiver rebuilds", async () => {
      const { result } = await decidedAs("create_refund");
      const call = { tool: result.toolAsCalled ?? result.tool!, params, toolDigest: held(TOOL) };
      const iat = Math.floor(now.getTime() / 1000);
      const token = buildCallProof({ iss: "did:web:humanos.tech", verifier: ORG, sub: SUPPORT, aud: "https://api.stripe.example", mandate: mandate.id, viaEvent: "urn:via:event:d1", call, iat }, signer);
      const checked = await verifyCallProof(token, { audience: "https://api.stripe.example", resolvePublicKey: () => HUMANOS.publicKey, call, consumeJti: () => true, trustedPlatforms: ["did:web:humanos.tech"], now });
      expect(checked).toMatchObject({ ok: true, claims: { tool: "create_refund", callDigest: result.callDigest } });
    });
  });

  // @refusal
  it("refuses to publish a policy with two keys that are one tool", () => {
    const twice = { ...policyOf(), tools: { ...policyOf().tools, "Stripe/list_refunds": { effect: "deny" as const } } };
    expect(limitsPolicyPublishIssues(twice, { definition: (t: string) => DEFS[spellToolKey(t)] ?? null, isMember: () => true } as never)).toEqual(expect.arrayContaining([expect.stringMatching(/are one tool/)]));
  });

  // @invariant §15.3 (decided 2026-12-31): a stored mandate that lists the tool at €50 and at €500 never allows €400,
  // whichever line its issuer wrote first. It names neither, as a mandate that does not name the tool.
  it.each([["€500 first", 500, 50], ["€50 first", 50, 500]])("refuses €400 under a stored mandate listing the tool twice — %s", async (_case, first, second) => {
    const edited = structuredClone(mandate);
    delete (edited as { proof?: unknown }).proof;
    const line = (value: number) => ({ digest: toolDefinitionDigest(REFUND), rules: [buildRule([{ left: "amount", op: "<=", value }], REFUND.inputSchema)] });
    edited.credentialSubject.mandate.tools = { [TOOL]: line(first), "Stripe/create_refund": line(second) } as never;
    const signed = sign(edited);
    const held = { loadMandate: () => ({ mandate: signed, record: { status: "ACTIVE" as const }, candidates: [keyOf(supportKey)] }) };
    expect(await underMandate({ amount: 400 }, held, signed)).toMatchObject({ decision: "deny", reason: "tool_not_covered", tool: TOOL });
    expect(await underMandate({ amount: 40 }, held, signed)).toMatchObject({ decision: "deny", reason: "tool_not_covered" });
  });

  // §15.3 (decided 2026-12-31): a stored policy naming the tool twice with no `deny` decides none of its calls, and
  // its other tools as before; with a `deny` among them, the `deny`.
  it("refuses `policy_invalid` a call to a tool a stored policy names twice with no `deny`, and `tool_denied` with one", async () => {
    const twice = (entry: LimitsPolicy["tools"][string]) => versionOf({ ...policyOf(), tools: { ...policyOf().tools, "Stripe/create_refund": entry } });
    const open = { policy: twice({ effect: "allow", digest: toolDefinitionDigest(REFUND) }) };
    expect(await underPolicy(TOOL, { amount: 10 }, open)).toMatchObject({ decision: "deny", reason: "policy_invalid" });
    expect(await underPolicy("stripe/list_refunds", { limit: 5 }, open)).toMatchObject({ decision: "allow" });
    expect(await underPolicy(TOOL, { amount: 10 }, { policy: twice({ effect: "deny" }) })).toMatchObject({ decision: "deny", reason: "tool_denied" });
  });
});
