import { describe, it, expect, beforeAll } from "vitest";
import {
  generateEd25519Key,
  generateViaDID,
  VIA_PLATFORM_DID,
  buildConsentMandate,
  buildEvidence,
  buildSdJwtMandate,
  presentSdJwt,
  verifySdJwtPresentation,
  SD_JWT_TYP,
  type Ed25519KeyPair,
  type ViaMandateCredential,
} from "../src/index.js";
import { fromBase64Url, fromUtf8 } from "../src/crypto/encoding.js";

let issuer: Ed25519KeyPair, holder: Ed25519KeyPair;
let credential: ViaMandateCredential;
let sdJwt: string;

beforeAll(async () => {
  issuer = generateEd25519Key();
  holder = generateEd25519Key();
  const orgDid = generateViaDID("org", { uuid: "o" });
  const userDid = generateViaDID("user", { uuid: "u" });

  credential = buildConsentMandate({
    subjectOrg: orgDid,
    grantor: userDid,
    scope: "humanos.credential.request",
    authorizedDIDs: ["did:web:verifier.example"],
    validFrom: "2026-01-01T00:00:00.000Z",
    description: { text: "Share my signed policy with the verifier.", lang: "en", author: "grantor" },
    evidence: [buildEvidence({ location: "https://api.humanos.tech/documents/policy.pdf", content: "the policy", mediaType: "application/pdf" })],
  });

  sdJwt = await buildSdJwtMandate({
    credential,
    issuerPrivateKey: issuer.privateKey,
    issuerVerificationMethod: `${VIA_PLATFORM_DID}#key-1`,
    holderPublicKey: holder.publicKey,
  });
});

describe("SD-JWT VC presentation (D-f)", () => {
  it("issues a dc+sd-jwt with disclosures", () => {
    const header = JSON.parse(fromUtf8(fromBase64Url(sdJwt.split(".")[0]!))) as Record<string, unknown>;
    expect(header.typ).toBe(SD_JWT_TYP);
    expect(header.alg).toBe("EdDSA");
    expect(sdJwt.split("~").length).toBeGreaterThan(1); // has disclosures
  });

  it("discloses the evidence only when asked; verifies with key binding", async () => {
    const present = (evidence: boolean, nonce: string) =>
      presentSdJwt({ sdJwt, holderPrivateKey: holder.privateKey, disclose: { evidence }, audience: "did:web:verifier.example", nonce });
    const shown = await verifySdJwtPresentation({ presentation: await present(true, "n-1"), issuerPublicKey: issuer.publicKey, nonce: "n-1", audience: "did:web:verifier.example" });
    expect(shown.valid).toBe(true);
    expect(shown.nonce).toBe("n-1");
    expect(shown.claims.evidence).toEqual(credential.evidence); // disclosed
    expect((shown.claims.credentialSubject as { mandate: { description?: unknown } }).mandate.description).toBeDefined(); // always present
    const withheld = await verifySdJwtPresentation({ presentation: await present(false, "n-0"), issuerPublicKey: issuer.publicKey, nonce: "n-0", audience: "did:web:verifier.example" });
    expect(withheld.claims.evidence).toBeUndefined();
  });

  it("rejects a replayed/wrong nonce", async () => {
    const presentation = await presentSdJwt({
      sdJwt,
      holderPrivateKey: holder.privateKey,
      disclose: { evidence: true },
      audience: "did:web:verifier.example",
      nonce: "good",
    });
    await expect(
      verifySdJwtPresentation({ presentation, issuerPublicKey: issuer.publicKey, nonce: "wrong" }),
    ).rejects.toThrow();
  });

  /**
   * The guard this pins came from the platform's dev line, where it lived only in the VENDORED copy
   * — which carries no tests, and which `sync-via-sdk` overwrites wholesale. It was one sync away
   * from disappearing. The test is the point: an empty nonce must not reach the underlying verifier,
   * because that library reads "" as opting OUT of key binding, and the presentation would then
   * verify without the holder having proven anything at all.
   */
  it("refuses an empty or missing nonce instead of passing it down as 'no key binding'", async () => {
    const presentation = await presentSdJwt({
      sdJwt,
      holderPrivateKey: holder.privateKey,
      disclose: { evidence: true },
      audience: "did:web:verifier.example",
      nonce: "n-3",
    });
    await expect(
      verifySdJwtPresentation({ presentation, issuerPublicKey: issuer.publicKey, nonce: "" }),
    ).rejects.toThrow(/non-empty nonce/);
    await expect(
      verifySdJwtPresentation({ presentation, issuerPublicKey: issuer.publicKey, nonce: undefined as unknown as string }),
    ).rejects.toThrow(/non-empty nonce/);
    // …and the same presentation still verifies with the nonce it was actually made for.
    await expect(
      verifySdJwtPresentation({ presentation, issuerPublicKey: issuer.publicKey, nonce: "n-3", audience: "did:web:verifier.example" }),
    ).resolves.toMatchObject({ valid: true, nonce: "n-3" });
  });

  it("rejects a wrong issuer key", async () => {
    const presentation = await presentSdJwt({
      sdJwt,
      holderPrivateKey: holder.privateKey,
      disclose: { evidence: true },
      audience: "did:web:verifier.example",
      nonce: "n-2",
    });
    const wrong = generateEd25519Key();
    await expect(
      verifySdJwtPresentation({ presentation, issuerPublicKey: wrong.publicKey, nonce: "n-2" }),
    ).rejects.toThrow();
  });
});
