/**
 * v0.4 §15.3, §15.8 — the tool a call names, however it spells it, and a call too large to record. Decided 2026-12-30:
 * a member's `deny` holds for `Stripe/create_refund` as for `stripe/create_refund`.
 */
import { beforeAll, describe, expect, it } from "vitest";
import {
  PARAMS_MAX_BYTES,
  buildLimitsVerificationEvent,
  buildPoP,
  decideLimits,
  generateEd25519Key,
  generateP256Key,
  jwkThumbprint,
  limitsCallDigest,
  limitsPolicyPublishIssues,
  policyDigest,
  policyToolFor,
  spellToolKey,
  toolDefinitionDigest,
  toolEntryFor,
  verifyLimitsCall,
  type LimitsCallDeps,
  type LimitsPolicy,
  type P256KeyPair,
} from "../src/index.js";

const ORG = "did:web:acme.example";
const SUPPORT = "did:web:humanos.tech:agent:support";
const POLICY_URN = "urn:via:policy:acme";
const DENIED = "stripe/create_refund";
const policyOf = (tools: LimitsPolicy["tools"], over: Partial<LimitsPolicy> = {}): LimitsPolicy => ({ $id: POLICY_URN, type: "VIAPolicy", version: 5, default: "allow", tools, ...over });
const denying = policyOf({ [DENIED]: { effect: "deny" } });

let key: P256KeyPair;
beforeAll(async () => {
  key = await generateP256Key();
});

const call = async (tool: string, over: Partial<LimitsCallDeps> = {}, { policy = denying, params = {}, pop }: { policy?: LimitsPolicy; params?: Record<string, unknown>; pop?: string } = {}) => {
  const toolDigest = toolDefinitionDigest({ name: "create_refund" });
  const proof = pop ?? (await buildPoP({ cnf: { jkt: jwkThumbprint(key.publicJwk) }, aud: ORG, nonce: "n-1", iat: 1, callDigest: limitsCallDigest({ policy: POLICY_URN }, tool, params, toolDigest) }, key.privateJwk));
  return verifyLimitsCall(
    { agentDid: SUPPORT, policy: POLICY_URN, pop: proof, tool, params, toolDigest },
    {
      verifier: { did: ORG },
      resolvePublicKey: () => new Uint8Array(),
      candidates: [{ did: SUPPORT, cnf: { jwk: key.publicJwk }, assurance: "pop", binding: "self", verifiedAt: 0 }],
      policy: { content: policy, policyDigest: policyDigest(policy as never) },
      validateNonce: () => "ok",
      toolDefinition: () => ({ name: "create_refund" }),
      operator: { organization: ORG, affiliationEventDigest: "sha256-aff" },
      ...over,
    },
  );
};

describe("a call's tool is spelled the decided way before the policy is read (§15.3)", () => {
  // @invariant a `deny` cannot be passed by spelling the tool's server another way
  it.each(["stripe/create_refund", "Stripe/create_refund", " STRIPE /create_refund", "stripe_/create_refund"])("denies %j where the policy denies stripe/create_refund", async (tool) => {
    expect(await call(tool)).toMatchObject({ decision: "deny", reason: "tool_denied", tool: DENIED });
  });

  it("denies every tool of a denied server, in any spelling of the server, on either side", async () => {
    const policy = policyOf({ "Google Calendar/*": { effect: "deny" } });
    for (const tool of ["google-calendar/list", "google_calendar/list", "Google Calendar/list"]) expect(await call(tool, {}, { policy })).toMatchObject({ reason: "tool_denied" });
  });

  it("keeps a tool's own name as its server gives it: another case is another tool", async () => {
    expect(await call("stripe/Create_Refund")).toMatchObject({ decision: "allow", unset: true });
  });

  it("reads a bare name as the tool the agent declared by it", async () => {
    expect(await call("create_refund", { declaredServers: () => ["stripe"] })).toMatchObject({ reason: "tool_denied", tool: DENIED, toolAsCalled: "create_refund" });
  });

  it("refuses `tool_ambiguous` for a bare name declared under two servers, once the proof held", async () => {
    const declaredServers = () => ["stripe", "adyen"];
    const refused = await call("create_refund", { declaredServers });
    expect(refused).toMatchObject({ decision: "deny", reason: "tool_ambiguous", agent: { assurance: "pop" } });
    // §15.8 (decided 2026-12-31): refused before its tool was keyed, it names no decided key.
    expect(refused).not.toHaveProperty("tool");
    expect(await call("create_refund", { declaredServers }, { pop: "not-a-proof" })).not.toMatchObject({ reason: "tool_ambiguous" });
  });

  it("keys a bare name nobody declared `own/<name>`", async () => {
    const policy = policyOf({ "own/create_refund": { effect: "deny" } });
    expect(await call("create_refund", { declaredServers: () => [] }, { policy })).toMatchObject({ reason: "tool_denied", tool: "own/create_refund" });
  });

  it("reads a dotted name as a capability's only when the policy names one or one is published", async () => {
    const asked: string[] = [];
    const declaredServers = (name: string) => (asked.push(name), ["files"]);
    expect(await call("files.read", { declaredServers }, { policy: policyOf({ "files.read": { effect: "deny" } }) })).toMatchObject({ reason: "tool_denied" });
    expect(asked).toEqual([]);
    expect(await call("files.read", { declaredServers, capabilityVersions: () => [] }, { policy: policyOf({ "files/*": { effect: "deny" } }) })).toMatchObject({ reason: "tool_denied", tool: "files/files.read" });
    expect(asked).toEqual(["files.read"]);
  });

  it("refuses to publish a policy that names one tool in two spellings, and finds a mandate's entry in either", () => {
    const tools = { "Stripe/create_refund": { effect: "allow" as const, digest: "x" }, [DENIED]: { effect: "deny" as const } };
    expect(limitsPolicyPublishIssues(policyOf(tools), { definition: () => ({ name: "create_refund" }), isMember: () => true } as never)).toEqual(expect.arrayContaining([expect.stringMatching(/are one tool/)]));
    expect(toolEntryFor({ "Stripe/create_refund": 1 }, DENIED)).toEqual({ key: "Stripe/create_refund", entry: 1 });
  });

  it("answers no key inherited from an object, and leaves what is no key as it is", () => {
    expect(policyToolFor({ tools: {} }, "constructor")).toBeNull();
    expect(["a/b/c", "wallet.send", "create_refund", ""].map(spellToolKey)).toEqual(["a/b/c", "wallet.send", "create_refund", ""]);
  });

  it("reads one server in two spellings as one server", async () => {
    expect(await call("create_refund", { declaredServers: () => ["Stripe", "stripe"] })).toMatchObject({ reason: "tool_denied", tool: DENIED });
  });
});

describe("a call over 100,000 bytes (§15.8)", () => {
  const params = { note: "x".repeat(PARAMS_MAX_BYTES) };

  // @invariant no record Humanos signs holds inputs over the limit, whoever sent them
  it("is refused before its proof is read, and its record carries no `params`", async () => {
    const result = await call("stripe/list", { validateNonce: () => { throw new Error("the proof was read"); } }, { params, pop: "not-a-proof" });
    expect(result).toMatchObject({ decision: "deny", reason: "params_too_large" });
    expect(result.agent).toBeUndefined();
    const signer = { privateKey: generateEd25519Key().privateKey, verificationMethod: `${ORG}#key-1` };
    const event = buildLimitsVerificationEvent({ issuer: ORG, result, tool: "stripe/list", toolDigest: "", params }, signer);
    expect(event.credentialSubject).toMatchObject({ reason: "params_too_large", callerUnproven: true, tool: "stripe/list" });
    expect(event.credentialSubject).not.toHaveProperty("params");
    // §15.8: "That refusal's record carries no `params`, and no `callDigest`: its proof was not checked".
    expect(result).not.toHaveProperty("callDigest");
    expect(event.credentialSubject).not.toHaveProperty("callDigest");
  });

  it("records no `callDigest` even when the call carries a proof that would hold", async () => {
    const result = await call("stripe/list", {}, { params });
    expect(result).toMatchObject({ decision: "deny", reason: "params_too_large" });
    expect(result).not.toHaveProperty("callDigest");
    const signer = { privateKey: generateEd25519Key().privateKey, verificationMethod: `${ORG}#key-1` };
    const event = buildLimitsVerificationEvent({ issuer: ORG, result, tool: "stripe/list", toolDigest: "", params }, signer);
    expect(event.credentialSubject).not.toHaveProperty("callDigest");
    expect(event.credentialSubject).not.toHaveProperty("params");
  });

  it("answers its size before the policy's own refusal", async () => {
    expect(await decideLimits(denying, { tool: DENIED, params, agent: { did: SUPPORT }, madeFrom: "x" }, undefined)).toMatchObject({ reason: "params_too_large" });
  });
});
