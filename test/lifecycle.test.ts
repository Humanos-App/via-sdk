import { describe, it, expect, beforeAll } from "vitest";
import {
  generateEd25519Key,
  VIA_PLATFORM_DID,
  generateViaDID,
  buildConsentMandate,
  stampMandate,
  verifyStamp,
  buildEvent,
  buildOtpGrantorBinding,
  signEvent,
  verifyEvent,
  walkEventChain,
  canonicalizeRFC8785,
  computeSRI,
  buildPresentation,
  verifyPresentation,
  verify,
  type ViaMandateCredential,
  type ViaEvent,
  type VerifiablePresentation,
  type Ed25519KeyPair,
  type CredentialRecord,
} from "../src/index.js";

let platform: Ed25519KeyPair, org: Ed25519KeyPair, user: Ed25519KeyPair;
let orgDid: string, userDid: string;
const verifierDid = "did:web:fidelidade.pt";
let registry: Record<string, Uint8Array>;
let mandate: ViaMandateCredential;
let issueEvent: ViaEvent, acceptEvent: ViaEvent;
let vp: VerifiablePresentation;

const resolvePublicKey = async (vmId: string): Promise<Uint8Array> => {
  const k = registry[vmId];
  if (!k) throw new Error(`unknown key: ${vmId}`);
  return k;
};
const vm = (did: string) => `${did}#key-1`;
const activeRecord: CredentialRecord = { status: "ACTIVE", validFrom: "2026-01-01T00:00:00.000Z" };

beforeAll(() => {
  platform = generateEd25519Key();
  org = generateEd25519Key();
  user = generateEd25519Key();
  orgDid = generateViaDID("org", { uuid: "org-1" });
  userDid = generateViaDID("user", { uuid: "user-1" });
  registry = {
    [vm(VIA_PLATFORM_DID)]: platform.publicKey,
    [vm(orgDid)]: org.publicKey,
    [vm(userDid)]: user.publicKey,
  };

  mandate = buildConsentMandate({
    subjectOrg: orgDid,
    grantor: userDid,
    authorizedDids: [verifierDid],
    validFrom: "2026-01-01T00:00:00.000Z",
    description: { text: "Share my policy documents with Fidelidade.", lang: "en", author: "grantor" },
  });
  // Securing model (spec §0.5): the mandate carries ONE content-bound STAMP; the
  // ISSUE/ACCEPT consents are standalone content-bound VIAEvents in the chain.
  mandate = stampMandate(mandate, { privateKey: platform.privateKey, verificationMethod: vm(VIA_PLATFORM_DID) });

  issueEvent = signEvent(
    buildEvent({ subject: mandate.id, event: "ISSUE", issuer: orgDid, credential: mandate, previousEventDigest: null }),
    { privateKey: org.privateKey, verificationMethod: vm(orgDid) },
  );
  acceptEvent = signEvent(
    buildEvent({
      subject: mandate.id,
      event: "ACCEPT",
      grantorBinding: buildOtpGrantorBinding(userDid, "email", "2026-01-01T00:00:00.000Z"),
      issuer: userDid,
      credential: mandate,
      previousEventDigest: computeSRI(canonicalizeRFC8785(issueEvent)),
    }),
    { privateKey: user.privateKey, verificationMethod: vm(userDid) },
  );

  vp = buildPresentation({
    credential: mandate,
    holder: VIA_PLATFORM_DID,
    privateKey: platform.privateKey,
    verificationMethod: vm(VIA_PLATFORM_DID),
  });
});

describe("mandate securing STAMP + consent events", () => {
  it("mandate carries a single STAMP proof; verifyStamp valid + tamper detected", async () => {
    expect(Array.isArray(mandate.proof)).toBe(false);
    expect(mandate.proof?.event).toBe("STAMP");
    expect((await verifyStamp(mandate, resolvePublicKey)).valid).toBe(true);

    const tampered = { ...mandate, issuer: "did:web:evil" };
    expect((await verifyStamp(tampered, resolvePublicKey)).valid).toBe(false);
  });

  it("ISSUE/ACCEPT are standalone content-bound events that verify and chain", async () => {
    expect(issueEvent.credentialSubject.event).toBe("ISSUE");
    expect(acceptEvent.credentialSubject.event).toBe("ACCEPT");
    // content-bound: both carry the mandate digest, signed by different keys
    expect(issueEvent.credentialSubject.credentialDigest).toBe(acceptEvent.credentialSubject.credentialDigest);
    expect((await verifyEvent(issueEvent, resolvePublicKey, { credential: mandate })).valid).toBe(true);
    expect((await verifyEvent(acceptEvent, resolvePublicKey, { credential: mandate })).valid).toBe(true);

    // digest binding rejects a different credential body
    const bad = await verifyEvent(acceptEvent, resolvePublicKey, { credential: { ...mandate, issuer: "did:web:evil" } });
    expect(bad.valid).toBe(false);
    expect(bad.reason).toBe("credentialDigest_mismatch");

    // ordered chain: previousEventDigest must reference the prior event; reorder breaks it
    expect((await walkEventChain([issueEvent, acceptEvent])).ok).toBe(true);
    expect((await walkEventChain([acceptEvent, issueEvent])).ok).toBe(false);
  });
});

describe("presentation", () => {
  it("VP is Humanos-signed and verifies; embedded VC keeps its single STAMP proof (N18)", async () => {
    expect(vp.holder).toBe(VIA_PLATFORM_DID);
    expect(Array.isArray(vp.verifiableCredential.proof)).toBe(false);
    expect(vp.verifiableCredential.proof?.event).toBe("STAMP");
    const r = await verifyPresentation(vp, resolvePublicKey);
    expect(r.valid).toBe(true);
  });
});

describe("verify flow (§0.8)", () => {
  const deps = () => ({
    verifier: { did: verifierDid },
    resolvePublicKey,
    loadCredentialRecord: async () => activeRecord,
    now: new Date("2026-06-23T00:00:00.000Z"),
  });

  it("allows a consent this verifier may read, and evaluates nothing: a consent carries no rules", async () => {
    const r = await verify({ presentation: vp }, deps());
    expect(r).toMatchObject({ decision: "allow", credentialId: mandate.id, specVersion: "0.4" });
    expect(r.evaluations).toEqual([]);
  });

  it.each([
    ["an unauthorized verifier", "verifier_not_authorized", { verifier: { did: "did:web:intruder.tld" } }],
    ["a revoked credential", "credential_revoked", { loadCredentialRecord: async () => ({ status: "REVOKED" as const }) }],
    // @invariant §19.5: a spent grant was used exactly as agreed, not withdrawn — the issuer's record says so.
    ["a spent grant", "max_calls_reached", { loadCredentialRecord: async () => ({ status: "REVOKED" as const, exhausted: true }) }],
    ["a consent not yet valid", "credential_not_yet_valid", { loadCredentialRecord: async () => ({ ...activeRecord, validFrom: "2027-01-01T00:00:00.000Z" }) }],
    ["an expired consent", "credential_expired", { loadCredentialRecord: async () => ({ ...activeRecord, validUntil: "2026-01-02T00:00:00.000Z" }) }],
  ])("denies %s", async (_why, reason, over) => {
    const r = await verify({ presentation: vp }, { ...deps(), ...over });
    expect(r).toMatchObject({ decision: "deny", reason });
  });

  // @invariant §16.10: the VP path carries no proof-of-possession, so a mandate bound to agents fails
  // closed here — never verified on `authorizedDids` alone.
  it("refuses a mandate bound to agents on the VP path, which carries no PoP", async () => {
    const unsigned = structuredClone(mandate);
    delete unsigned.proof;
    unsigned.credentialSubject.mandate.authorizedAgents = [{ did: "did:web:humanos.tech:agent:a1" }];
    const bound = stampMandate(unsigned, { privateKey: platform.privateKey, verificationMethod: vm(VIA_PLATFORM_DID) });
    const boundVp = buildPresentation({ credential: bound, holder: VIA_PLATFORM_DID, privateKey: platform.privateKey, verificationMethod: vm(VIA_PLATFORM_DID) });
    expect(await verify({ presentation: boundVp }, deps())).toMatchObject({ decision: "deny", reason: "pop_invalid" });
  });

  it("rejects a VP not signed by Humanos", async () => {
    const forged = buildPresentation({
      credential: mandate,
      holder: VIA_PLATFORM_DID,
      privateKey: org.privateKey, // wrong signer
      verificationMethod: vm(VIA_PLATFORM_DID),
    });
    const r = await verify({ presentation: forged }, deps());
    expect(r.decision).toBe("deny");
    expect(r.reason).toBe("vp_signature_invalid");
  });
});
