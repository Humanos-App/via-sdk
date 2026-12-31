/**
 * v0.4 §15.3, §15.8 — the tool a call names, however it spells it, and a call too large to record. Decided 2026-12-30:
 * a member's `deny` holds for `Stripe/create_refund` as for `stripe/create_refund`.
 */
import { beforeAll, describe, expect, it } from "vitest";
import {
  PARAMS_MAX_BYTES,
  buildLimitsVerificationEvent,
  buildPoP,
  calledToolKey,
  decideLimits,
  generateEd25519Key,
  generateP256Key,
  jwkThumbprint,
  limitsCallDigest,
  mandateToolFor,
  policyDigest,
  policyToolFor,
  spelledToolKey,
  toolDefinitionDigest,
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
    expect(await call("create_refund", { declaredKeys: () => [DENIED] })).toMatchObject({ reason: "tool_denied" });
  });

  it("refuses `tool_ambiguous` for a bare name declared under two servers, once the proof held", async () => {
    const declaredKeys = () => [DENIED, "adyen/create_refund"];
    expect(await call("create_refund", { declaredKeys })).toMatchObject({ decision: "deny", reason: "tool_ambiguous", tool: "create_refund", agent: { assurance: "pop" } });
    expect(await call("create_refund", { declaredKeys }, { pop: "not-a-proof" })).not.toMatchObject({ reason: "tool_ambiguous" });
  });

  it("keys a bare name nobody declared `own/<name>`", async () => {
    const policy = policyOf({ "own/create_refund": { effect: "deny" } });
    expect(await call("create_refund", {}, { policy })).toMatchObject({ reason: "tool_denied" });
  });

  it("reads a dotted name as a capability's only when the policy names one or one is published", async () => {
    const asked: string[] = [];
    const declaredKeys = (name: string) => (asked.push(name), ["files/files.read"]);
    expect(await call("files.read", { declaredKeys }, { policy: policyOf({ "files.read": { effect: "deny" } }) })).toMatchObject({ reason: "tool_denied" });
    expect(asked).toEqual([]);
    expect(await call("files.read", { declaredKeys }, { policy: policyOf({ "files/*": { effect: "deny" } }) })).toMatchObject({ reason: "tool_denied" });
  });

  it("lets a `deny` win where a policy names one tool in two spellings, and reads no mandate that does", () => {
    const tools = { "Stripe/create_refund": { effect: "allow" as const, digest: "x" }, [DENIED]: { effect: "deny" as const } };
    expect(policyToolFor({ tools }, "Stripe/create_refund")).toMatchObject({ entry: { effect: "deny" } });
    expect(mandateToolFor({ "Stripe/create_refund": 1, [DENIED]: 2 }, DENIED)).toBeUndefined();
    expect(mandateToolFor({ "Stripe/create_refund": 1 }, DENIED)).toBe(1);
  });

  it("answers no key inherited from an object, and leaves what is no key as it is", () => {
    expect(policyToolFor({ tools: {} }, "constructor")).toBeNull();
    expect(["a/b/c", "wallet.send", "create_refund", ""].map(spelledToolKey)).toEqual(["a/b/c", "wallet.send", "create_refund", ""]);
    expect(calledToolKey("create_refund", ["Stripe/create_refund", "stripe/create_refund"])).toBe(DENIED);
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
  });

  it("answers its size before the policy's own refusal", async () => {
    expect(await decideLimits(denying, { tool: DENIED, params, agent: { did: SUPPORT }, madeFrom: "x" }, undefined)).toMatchObject({ reason: "params_too_large" });
  });
});
