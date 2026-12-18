import { describe, it, expect, beforeAll } from "vitest";
import {
  generateEd25519Key,
  buildLimitsOutcomeEvent,
  eventScopeOf,
  verifyEvent,
  walkEventChain,
  computeSRI,
  canonicalizeRFC8785,
  type Ed25519KeyPair,
} from "../src/index.js";

const VM = "did:web:humanos.tech#key-1";
let humanos: Ed25519KeyPair;
const resolve = async (vm: string) => {
  if (vm !== VM) throw new Error("unknown key");
  return humanos.publicKey;
};

beforeAll(async () => {
  humanos = generateEd25519Key();
});

const signer = () => ({ privateKey: humanos.privateKey, verificationMethod: VM });

const VERIFIER = "did:web:acme-bank.example";
const DECISION = "urn:via:event:decision-1";

describe("§16.9 the outcome of a call", () => {
  // v0.4 §15.8: an outcome names the event that recorded the decision it closes in `decisionEvent`; the deciding verifier signs it.
  it("an outcome names the decision it closes, and carries the failure's code", async () => {
    const done = buildLimitsOutcomeEvent({ mandate: "m1", outcome: "completed", decisionEvent: DECISION, issuer: VERIFIER }, signer());
    const failed = buildLimitsOutcomeEvent({ mandate: "m1", outcome: "failed", decisionEvent: DECISION, issuer: VERIFIER, reason: "tool_timeout", previousEvent: computeSRI(canonicalizeRFC8785(done)) }, signer());
    expect(done.specVersion).toBe("0.4");
    expect(done.credentialSubject).toMatchObject({ event: "ACTION_COMPLETED", decisionEvent: DECISION });
    expect(failed.credentialSubject).toMatchObject({ event: "ACTION_FAILED", decisionEvent: DECISION, reason: "tool_timeout" });
    expect(done.issuer).toBe(VERIFIER);
    expect((await verifyEvent(done, resolve)).valid).toBe(true);
    expect((await walkEventChain([done, failed])).ok).toBe(true);
  });

  // @invariant §21.5: an outcome with no mandate is about the policy and the agent, policy-scoped.
  it("puts an outcome with no mandate on the policy and the agent, and scopes it there", () => {
    const policy = { id: "urn:via:policy:acme", agentDid: "did:web:humanos.tech:agent:support" };
    const outcome = buildLimitsOutcomeEvent({ policy, outcome: "completed", decisionEvent: DECISION, issuer: VERIFIER }, signer());
    expect(outcome.credentialSubject).toMatchObject({ id: policy.id, agentDid: policy.agentDid });
    expect(eventScopeOf(outcome)).toBe("policy");
    const onMandate = buildLimitsOutcomeEvent({ mandate: "urn:via:credential:x", outcome: "completed", decisionEvent: DECISION, issuer: VERIFIER }, signer());
    expect(eventScopeOf(onMandate)).toBe("credential");
    expect(() => buildLimitsOutcomeEvent({ outcome: "completed", decisionEvent: DECISION, issuer: VERIFIER }, signer())).toThrow(/exactly one/);
  });
});
