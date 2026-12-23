import { describe, it, expect } from "vitest";
import {
  buildChainedEvent,
  generateEd25519Key,
  signEvent,
  verifyAffiliation,
  verifyEvent,
  type ViaEvent,
} from "../src/index.js";

/**
 * `type` is part of what a verifier checks, not decoration (v0.3 §3.1: a VIAEvent's `type` carries
 * `VIAEvent`; the signed VIAActor and its `type` check are v0.4's). A correctly signed
 * artifact of another kind must not pass as one of these — the signature alone says who signed,
 * not what was signed.
 */
const VM = "did:web:humanos.tech#key-1";
const key = generateEd25519Key();
const signer = { privateKey: key.privateKey, verificationMethod: VM };
const resolve = () => key.publicKey;

const event = () =>
  buildChainedEvent({
    subject: "did:web:humanos.tech:agent:a1",
    event: "ACTOR_REGISTERED",
    previous: null,
    actorType: "agent",
    signer: { ...signer, created: "2026-09-28T00:00:00.000Z" },
  });

describe("verifiers check `type`", () => {
  it("verifyEvent refuses a correctly signed artifact that is not a VIAEvent", async () => {
    const e = event();
    const { proof: _proof, ...unsigned } = e as ViaEvent & { proof?: unknown };
    const mistyped = signEvent({ ...unsigned, type: ["VerifiableCredential", "VIAMandate"] } as ViaEvent, {
      ...signer,
      created: "2026-09-28T00:00:00.000Z",
    } as never);
    await expect(verifyEvent(e, resolve)).resolves.toEqual({ valid: true });
    await expect(verifyEvent(mistyped, resolve)).resolves.toMatchObject({ valid: false, reason: "type_invalid" });
  });

});

describe("verifyAffiliation reads the org where the spec puts it", () => {
  const acme = { privateKey: key.privateKey, verificationMethod: "did:web:acme.example#key-1", created: "2026-09-28T00:00:00.000Z" };
  const affiliation = (detail: Record<string, unknown>): ViaEvent =>
    buildChainedEvent({ subject: "did:web:humanos.tech:agent:a1", event: "ACTOR_AFFILIATED", previous: null, ...detail, signer: acme });

  it("accepts an affiliation whose org is in `operator`", async () => {
    await expect(
      verifyAffiliation(affiliation({ operator: { organization: "did:web:acme.example", relation: "operates" } }), resolve, { subject: "did:web:humanos.tech:agent:a1", org: "did:web:acme.example" }),
    ).resolves.toMatchObject({ valid: true });
  });
});
