/**
 * Spec-version readiness guards.
 *
 * Pins: v0.4 is VIA's first version, so builders stamp `"0.4"` and nothing else is read; the marker is covered by
 * the signature; `detectSpecVersion` routes mandates and VPs; and every reader fails CLOSED on a spec version it does
 * not support — `"0.3"` included (chapter 11.2).
 */
import { describe, it, expect, beforeAll } from "vitest";
import {
  VIA_SPEC_VERSION,
  SUPPORTED_SPEC_VERSIONS,
  VIA_CONTEXT_VERSION,
  detectSpecVersion,
  isSupportedSpecVersion,
  generateEd25519Key,
  generateViaDID,
  VIA_PLATFORM_DID,
  buildAccreditation,
  buildAffiliation,
  buildConsentMandate,
  buildEvent,
  buildPresentation,
  foldActorChain,
  signEvent,
  stampMandate,
  verify,
  verifyAccreditation,
  verifyEvent,
  auditEventChain,
  type Ed25519KeyPair,
  type VerifyDeps,
  type ViaEvent,
  type ViaMandateCredential,
} from "../src/index.js";
import { verifyDataIntegrityProof } from "../src/crypto/proof.js";

const vmPlatform = `${VIA_PLATFORM_DID}#key-1`;
const verifierDid = "did:web:verifier.example";
const newMandate = () =>
  buildConsentMandate({
    subjectOrg: generateViaDID("org", { uuid: "o" }),
    grantor: generateViaDID("user", { uuid: "u" }),
    authorizedDids: [verifierDid],
    validFrom: "2026-01-01T00:00:00.000Z",
    description: { text: "Act for Acme within this scope.", lang: "en", author: "grantor" },
  });

/** The same artefact marked another version, unsigned: sign it again and only the marker differs. */
const remarked = <T extends { specVersion?: unknown; proof?: unknown }>(artefact: T, marker: string): T => {
  const { proof: _signed, ...unsigned } = structuredClone(artefact);
  return { ...unsigned, specVersion: marker } as T;
};

describe("version identity", () => {
  it("exposes the spec version, supported set, and context version", () => {
    expect(VIA_SPEC_VERSION).toBe("0.4");
    expect(SUPPORTED_SPEC_VERSIONS).toEqual(["0.4"]);
    expect(VIA_CONTEXT_VERSION).toBe("v1");
  });
  it("isSupportedSpecVersion gates on the supported set", () => {
    expect(isSupportedSpecVersion("0.4")).toBe(true);
    expect(isSupportedSpecVersion("0.3")).toBe(false);
    expect(isSupportedSpecVersion("0.2")).toBe(false);
    expect(isSupportedSpecVersion(undefined)).toBe(false);
  });
});

describe("builders stamp the marker", () => {
  it("a consent, an event, an accreditation and an affiliation carry 0.4", () => {
    const key = generateEd25519Key();
    const signer = { privateKey: key.privateKey, verificationMethod: vmPlatform };
    expect(newMandate().specVersion).toBe("0.4");
    expect(buildEvent({ subject: "urn:via:credential:x", event: "ISSUE", issuer: VIA_PLATFORM_DID, previousEventDigest: null }).specVersion).toBe("0.4");
    expect(buildAccreditation({ subject: "did:web:acme.com", level: "domain", method: "dns_challenge", validUntil: "2028-01-01T00:00:00.000Z", registrarDid: VIA_PLATFORM_DID }, signer).specVersion).toBe("0.4");
    expect(buildAffiliation({ subject: "did:web:humanos.tech:agent:a", organization: "did:web:acme.com" }, signer).specVersion).toBe("0.4");
  });
});

describe("detectSpecVersion — supported (marker present & known)", () => {
  it("mandate with marker → 0.4", () => {
    expect(detectSpecVersion(newMandate())).toBe("0.4");
  });
  it("real signed presentation delegates to its credential → 0.4", () => {
    const vp = buildPresentation({
      credential: newMandate(),
      holder: VIA_PLATFORM_DID,
      privateKey: generateEd25519Key().privateKey,
      verificationMethod: vmPlatform,
    });
    expect(detectSpecVersion(vp)).toBe("0.4");
  });
  it("presentation as a plain object delegates to its credential → 0.4", () => {
    expect(detectSpecVersion({ verifiableCredential: { specVersion: "0.4" } })).toBe("0.4");
  });
  it.each(["0.3", "0.2"])("a %s marker → unknown: it is no longer read", (marker) => {
    expect(detectSpecVersion({ verifiableCredential: { specVersion: marker } })).toBe("unknown");
    expect(detectSpecVersion({ specVersion: marker })).toBe("unknown");
  });
});

describe("detectSpecVersion — unknown (marker PRESENT but unsupported/malformed → fail closed)", () => {
  it("future version string → unknown", () => {
    expect(detectSpecVersion({ specVersion: "0.5" })).toBe("unknown");
  });
  it("presentation wrapping a future-version credential → unknown", () => {
    expect(detectSpecVersion({ verifiableCredential: { specVersion: "0.5" } })).toBe("unknown");
  });
  it("empty-string marker → unknown (not legacy: a marker IS present)", () => {
    expect(detectSpecVersion({ specVersion: "" } as unknown as Record<string, unknown>)).toBe("unknown");
  });
  it("non-string marker (number) → unknown (spec requires a string)", () => {
    expect(detectSpecVersion({ specVersion: 0.4 } as unknown as Record<string, unknown>)).toBe("unknown");
  });
});

describe("the marker is signed (tamper-evident)", () => {
  it("flipping specVersion invalidates the proof", () => {
    const key = generateEd25519Key();
    const signed = stampMandate(newMandate(), { privateKey: key.privateKey, verificationMethod: vmPlatform });
    const proof = signed.proof!;
    expect(verifyDataIntegrityProof(signed as unknown as Record<string, unknown>, proof, key.publicKey)).toBe(true);
    const tampered = { ...signed, specVersion: "0.3" };
    expect(verifyDataIntegrityProof(tampered as unknown as Record<string, unknown>, proof, key.publicKey)).toBe(false);
  });
});

describe("verify is forward-safe (fails closed on unsupported versions)", () => {
  let platform: Ed25519KeyPair;
  let deps: VerifyDeps;
  beforeAll(() => {
    platform = generateEd25519Key();
    deps = {
      verifier: { did: verifierDid },
      resolvePublicKey: async () => platform.publicKey,
      loadCredentialRecord: async () => ({ status: "ACTIVE", validFrom: "2026-01-01T00:00:00.000Z" }),
      now: new Date("2026-06-23T12:00:00.000Z"),
    };
  });
  const present = (credential: ViaMandateCredential) =>
    buildPresentation({
      credential: stampMandate(credential, { privateKey: platform.privateKey, verificationMethod: vmPlatform }),
      holder: VIA_PLATFORM_DID,
      privateKey: platform.privateKey,
      verificationMethod: vmPlatform,
    });

  it("allows a current-version VP and reports its specVersion", async () => {
    const r = await verify({ presentation: present(newMandate()) }, deps);
    expect(r.decision).toBe("allow");
    expect(r.specVersion).toBe("0.4");
  });

  // @invariant chapter 11.2: 0.3 is not read — a consent of today's shape, validly signed, marked 0.3 is refused.
  it.each(["0.3", "0.2", "0.5"])("denies a validly-signed VP whose credential is marked %s", async (marker) => {
    const r = await verify({ presentation: present(remarked(newMandate(), marker)) }, deps);
    expect(r).toMatchObject({ decision: "deny", reason: "spec_version_unsupported", specVersion: "unknown" });
  });

  it("denies a credential with no marker at all", async () => {
    const { specVersion: _none, ...unmarked } = newMandate();
    const r = await verify({ presentation: present(unmarked as ViaMandateCredential) }, deps);
    expect(r).toMatchObject({ decision: "deny", reason: "spec_version_unsupported", specVersion: "unknown" });
  });
});

describe("an event marked 0.3 is refused (chapter 11.2)", () => {
  const registrar = generateEd25519Key();
  const signer = { privateKey: registrar.privateKey, verificationMethod: vmPlatform };
  const resign = (event: ViaEvent) => signEvent(remarked(event, "0.3"), signer);

  it("by the actor fold", () => {
    const genesis = signEvent(
      buildEvent({
        subject: "did:web:acme.com",
        event: "ACTOR_REGISTERED",
        issuer: VIA_PLATFORM_DID,
        previousEventDigest: null,
        actorType: "organization",
        keyId: "did:web:acme.com#key-1",
        publicKeyMultibase: "z6MkAcme",
        bootstrapAnchor: "manual",
      }),
      signer,
    );
    expect(foldActorChain([genesis])).toMatchObject({ ok: true });
    expect(foldActorChain([resign(genesis)])).toMatchObject({ ok: false, reason: "spec_version_unsupported", at: 0 });
  });

  it("by the accreditation verifier", async () => {
    const accreditation = buildAccreditation({ subject: "did:web:acme.com", level: "domain", method: "dns_challenge", validUntil: "2028-01-01T00:00:00.000Z", registrarDid: VIA_PLATFORM_DID }, signer);
    const r = await verifyAccreditation(
      { agentDid: "did:web:humanos.tech:agent:a", accreditation: resign(accreditation) },
      { resolvePublicKey: () => registrar.publicKey },
    );
    expect(r).toMatchObject({ ok: false, accreditation: { level: "unverified" } });
    expect(r.detail).toContain("spec_version_unsupported");
  });

  it("by verifyEvent and auditEventChain, though its signature holds", async () => {
    const issue = signEvent(
      buildEvent({ subject: "urn:via:credential:x", event: "ISSUE", issuer: VIA_PLATFORM_DID, previousEventDigest: null }),
      signer,
    );
    const key = () => registrar.publicKey;
    expect(await verifyEvent(issue, key)).toEqual({ valid: true });
    expect(await verifyEvent(resign(issue), key)).toEqual({ valid: false, reason: "spec_version_unsupported" });
    const audit = await auditEventChain("urn:via:credential:x", [resign(issue)], key);
    expect(audit).toMatchObject({ ok: false, reason: "spec_version_unsupported" });
  });
});

describe("an event is written as v0.4 wants it", () => {
  it("its validFrom in UTC with milliseconds, whatever form it was given in", () => {
    const e = buildEvent({ subject: "urn:via:credential:x", event: "ISSUE", issuer: VIA_PLATFORM_DID, validFrom: "2026-12-18T10:00:00Z" });
    expect(e.validFrom).toBe("2026-12-18T10:00:00.000Z");
    expect(e.specVersion).toBe("0.4");
  });
});
