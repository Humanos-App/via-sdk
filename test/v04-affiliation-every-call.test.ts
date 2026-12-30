/**
 * v0.4 §15.11, chapter 7.4 check 5 (decided 2026-12-30): an agent with no affiliation, or one whose `validUntil` has
 * passed, is refused `affiliation_invalid` on every call, whatever the rules read; the decision's record names the
 * affiliation relied on, `operator { organization, affiliationEventDigest }` (§15.8), in place of v0.3's
 * `affiliationRef`. An affiliation is written only for an agent.
 */
import { beforeAll, describe, expect, it } from "vitest";
import {
  buildAffiliation,
  buildLimitsVerificationEvent,
  DOMAIN_CHANGED,
  buildPoP,
  generateEd25519Key,
  generateP256Key,
  jwkThumbprint,
  limitsCallDigest,
  policyDigest,
  toolDefinitionDigest,
  verifyLimitsCall,
  type BoundKey,
  type LimitsCallDeps,
  type LimitsPolicy,
  type P256KeyPair,
  type ToolDefinition,
} from "../src/index.js";

const ORG = "did:web:acme.example";
const AGENT = "did:web:humanos.tech:agent:support";
const POLICY_URN = "urn:via:policy:acme";
const TOOL = "stripe/list_refunds";
const LIST: ToolDefinition = { name: "list_refunds", inputSchema: { type: "object", properties: { limit: { type: "integer" } } } };
const now = new Date("2026-12-30T09:00:00.000Z");
const policy: LimitsPolicy = { $id: POLICY_URN, type: "VIAPolicy", version: 1, default: "deny", tools: { [TOOL]: { effect: "allow", digest: toolDefinitionDigest(LIST) } } };
const AFFILIATION = { organization: ORG, affiliationEventDigest: "sha256-aff" };

let key: P256KeyPair;
beforeAll(async () => {
  key = await generateP256Key();
});
const bound = (): BoundKey => ({ did: AGENT, keyId: `${AGENT}#key-1`, cnf: { jwk: key.publicJwk }, assurance: "device", binding: "self", verifiedAt: now.getTime() - 1000 });
const deps = (over: Partial<LimitsCallDeps> = {}): LimitsCallDeps => ({
  verifier: { did: ORG },
  resolvePublicKey: () => new Uint8Array(32),
  candidates: [bound()],
  policy: { content: policy, policyDigest: policyDigest(policy as never) },
  validateNonce: () => "ok",
  toolDefinition: () => LIST,
  operator: AFFILIATION,
  now,
  ...over,
});
const call = async (d: LimitsCallDeps) => {
  const params = { limit: 5 };
  const toolDigest = toolDefinitionDigest(LIST);
  const pop = await buildPoP({ cnf: { jkt: jwkThumbprint(key.publicJwk) }, aud: ORG, nonce: "n-1", iat: 1, callDigest: limitsCallDigest({ policy: POLICY_URN }, TOOL, params, toolDigest) }, key.privateJwk);
  return verifyLimitsCall({ agentDid: AGENT, policy: POLICY_URN, pop, tool: TOOL, params, toolDigest }, d);
};
const signer = () => {
  const k = generateEd25519Key();
  return { privateKey: k.privateKey, verificationMethod: `${ORG}#key-1` };
};

describe("an affiliation on every call (v0.4 §15.11)", () => {
  it("allows a call by an affiliated agent, and names the affiliation relied on", async () => {
    const result = await call(deps());
    expect(result).toMatchObject({ decision: "allow", operator: AFFILIATION });
    const ev = buildLimitsVerificationEvent({ result, tool: TOOL, toolDigest: toolDefinitionDigest(LIST), issuer: ORG, pop: "eyJ.pop" }, signer());
    expect(ev.credentialSubject.operator).toEqual(AFFILIATION);
    expect(ev.credentialSubject).not.toHaveProperty("affiliationRef");
  });

  it("refuses an agent with no affiliation at all, `affiliation_invalid`, before its proof is read", async () => {
    const result = await call(deps({ operator: null }));
    expect(result).toMatchObject({ decision: "deny", reason: "affiliation_invalid" });
    expect(result).not.toHaveProperty("agent");
    expect(result).not.toHaveProperty("operator");
  });

  it("refuses an agent whose affiliation lapsed, whatever the rules read", async () => {
    const lapsed = { ...AFFILIATION, validUntil: "2026-12-29T00:00:00.000Z" };
    expect(await call(deps({ operator: lapsed }))).toMatchObject({ decision: "deny", reason: "affiliation_invalid" });
    expect(await call(deps({ operator: { ...AFFILIATION, validUntil: "2027-01-01T00:00:00.000Z" } }))).toMatchObject({ decision: "allow" });
  });

  it("is a wiring error, never an allow, when the verifier passes no affiliation", async () => {
    const { operator: _none, ...rest } = deps();
    await expect(call(rest as LimitsCallDeps)).rejects.toThrow(/deps.operator is required/);
  });
});

describe("an affiliation is written only for an agent (v0.4 §15.11)", () => {
  const org = generateEd25519Key();
  const s = { privateKey: org.privateKey, verificationMethod: `${ORG}#key-1` };
  it("refuses one for an organization or a person", () => {
    expect(() => buildAffiliation({ subject: "did:web:sandbox.acme.example", organization: ORG }, s)).toThrow(/affiliation_invalid/);
    expect(() => buildAffiliation({ subject: "did:web:humanos.tech:user:ana", organization: ORG }, s)).toThrow(/affiliation_invalid/);
  });
  it("writes one for an agent", () => {
    expect(buildAffiliation({ subject: AGENT, organization: ORG }, s).credentialSubject).toMatchObject({ event: "ACTOR_AFFILIATED", operator: { organization: ORG } });
  });
});

// v0.4 §15.12 (decided 2026-12-30): after a domain change each agent is pointed at the new organization, by an event
// that says why and names the retired operator; the issuer checks the retired chain when it writes it.
describe("an affiliation after a domain change (v0.4 §15.12)", () => {
  const NEW = "did:web:acme-group.example";
  const key = generateEd25519Key();
  const s = { privateKey: key.privateKey, verificationMethod: `${NEW}#key-1` };
  const retired = { id: ORG, actorType: "organization", status: "retired", succeededBy: NEW };

  it("says `domain_changed` and names the retired operator", () => {
    const cs = buildAffiliation({ subject: AGENT, organization: NEW, domainChangedFrom: retired }, s).credentialSubject;
    expect(cs).toMatchObject({ event: "ACTOR_AFFILIATED", reason: DOMAIN_CHANGED, operator: { organization: NEW, previousOrganization: ORG } });
  });

  // @refusal
  it.each([
    ["an operator still active", { ...retired, status: "active" }],
    ["an operator retired into someone else", { ...retired, succeededBy: "did:web:other.example" }],
    ["an operator that is not an organization", { ...retired, actorType: "agent" }],
  ])("is not written from %s", (_case, from) => {
    expect(() => buildAffiliation({ subject: AGENT, organization: NEW, domainChangedFrom: from }, s)).toThrow(/affiliation_invalid/);
  });
});
