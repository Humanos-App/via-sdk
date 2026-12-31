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
import { fromBase64Url, fromUtf8, toBase64Url, utf8 } from "../src/crypto/encoding.js";
import { signRaw } from "../src/crypto/ed25519.js";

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
    authorizedDids: ["did:web:verifier.example"],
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
    // Each entry is its own disclosure (7.6): withheld, the list is there and empty.
    const withheld = await verifySdJwtPresentation({ presentation: await present(false, "n-0"), issuerPublicKey: issuer.publicKey, nonce: "n-0", audience: "did:web:verifier.example" });
    expect(withheld.claims.evidence).toEqual([]);
  });

  // 7.6 (decided 2026-12-21, E5): each `evidence` entry is disclosable, and nothing else is.
  it("discloses each evidence entry on its own, and nothing but evidence", async () => {
    const two = buildConsentMandate({
      subjectOrg: generateViaDID("org", { uuid: "o2" }),
      grantor: generateViaDID("user", { uuid: "u2" }),
      authorizedDids: ["did:web:verifier.example"],
      validFrom: "2026-01-01T00:00:00.000Z",
      description: { text: "Share two documents.", lang: "en", author: "grantor" },
      evidence: [
        buildEvidence({ location: "https://api.humanos.tech/documents/a.pdf", content: "a", mediaType: "application/pdf" }),
        buildEvidence({ location: "https://api.humanos.tech/documents/b.pdf", content: "b", mediaType: "application/pdf" }),
      ],
    });
    const issued = await buildSdJwtMandate({ credential: two, issuerPrivateKey: issuer.privateKey, issuerVerificationMethod: `${VIA_PLATFORM_DID}#key-1`, holderPublicKey: holder.publicKey });
    // One disclosure per entry, and no other: everything a verifier decides with is in the signed payload itself.
    expect(issued.split("~").filter(Boolean).length - 1).toBe(2);
    const payload = JSON.parse(fromUtf8(fromBase64Url(issued.split("~")[0]!.split(".")[1]!))) as Record<string, unknown>;
    expect(payload.credentialSubject).toEqual(two.credentialSubject);
    expect(JSON.stringify(payload.credentialSubject)).not.toContain("_sd");
    const second = await presentSdJwt({ sdJwt: issued, holderPrivateKey: holder.privateKey, disclose: { evidence: [1] }, audience: "did:web:verifier.example", nonce: "n-5" });
    const read = await verifySdJwtPresentation({ presentation: second, issuerPublicKey: issuer.publicKey, nonce: "n-5", audience: "did:web:verifier.example" });
    expect(read.claims.evidence).toEqual([two.evidence![1]]);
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

  // @refusal §15.2 (decided 2026-12-31): the rule reads the credential, never the SD-JWT's own claims (`iss`, `vct`,
  // `iat`, `cnf`, and `_sd` / `_sd_alg`, read away with the disclosures). The builder copies only the fields it writes,
  // so a credential carrying another is refused, not laundered; a payload carrying another is refused when verified.
  it("refuses a credential carrying a field around its body the specification does not write", async () => {
    const issue = (c: ViaMandateCredential) => buildSdJwtMandate({ credential: c, issuerPrivateKey: issuer.privateKey, issuerVerificationMethod: `${VIA_PLATFORM_DID}#key-1`, holderPublicKey: holder.publicKey });
    await expect(issue({ ...credential, termsOfUse: [{ type: "HolderPolicy" }] } as never)).rejects.toThrow(/^consent_invalid: the credential carries termsOfUse/);
    await expect(issue({ ...credential, credentialSubject: { ...credential.credentialSubject, role: "insurer" } } as never)).rejects.toThrow(/carries credentialSubject\.role/);
    // A consent keeps `credentialStatus`: issued and verified.
    const status = { id: "https://humanos.tech/status/1#7", type: "BitstringStatusListEntry" as const, statusPurpose: "revocation" as const, statusListIndex: "7", statusListCredential: "https://humanos.tech/status/1" };
    const kept = await presentSdJwt({ sdJwt: await issue({ ...credential, credentialStatus: status }), holderPrivateKey: holder.privateKey, disclose: { evidence: true }, audience: "did:web:verifier.example", nonce: "n-6" });
    expect((await verifySdJwtPresentation({ presentation: kept, issuerPublicKey: issuer.publicKey, nonce: "n-6" })).claims.credentialStatus).toEqual(status);

    // An issuer-signed payload written by another builder, with `termsOfUse` beside the credential: refused when read.
    const [jwt, ...disclosures] = sdJwt.split("~");
    const [header, body] = jwt!.split(".");
    const payload = { ...(JSON.parse(fromUtf8(fromBase64Url(body!))) as Record<string, unknown>), termsOfUse: [{ type: "HolderPolicy" }] };
    const signingInput = `${header}.${toBase64Url(utf8(JSON.stringify(payload)))}`;
    const forged = [`${signingInput}.${toBase64Url(signRaw(signingInput, issuer.privateKey))}`, ...disclosures].join("~");
    const presentation = await presentSdJwt({ sdJwt: forged, holderPrivateKey: holder.privateKey, disclose: { evidence: true }, audience: "did:web:verifier.example", nonce: "n-7" });
    await expect(verifySdJwtPresentation({ presentation, issuerPublicKey: issuer.publicKey, nonce: "n-7" })).rejects.toThrow(/^consent_invalid: the credential carries termsOfUse/);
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
