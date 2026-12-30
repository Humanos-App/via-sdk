import { describe, it, expect, beforeAll } from "vitest";
import { generateP256Key, signES256, jwkThumbprint, type P256KeyPair } from "../src/crypto/p256.js";
import { verifyWebauthnAssertion } from "../src/crypto/webauthn.js";
import {
  enrollGrantor,
  grantorBindingMethod,
  grantorTermsDigest,
  mandateBodyTermsDigest,
  verifyGrantorAssertion,
  buildGrantorBinding,
  buildOtpGrantorBinding,
} from "../src/grantor/binding.js";
import { createHash } from "node:crypto";
import { canonicalizeRFC8785 } from "../src/crypto/canonicalize.js";

const te = new TextEncoder();
const RP_ID = "humanos.tech";
const ORIGIN = "https://humanos.tech";
/** The grantor is a PERSON ACTOR (§3.5): one DID per party, never one per passkey (§3.6). */
const GRANTOR = "did:web:humanos.tech:user:68c0a1b2c3d4e5f6a7b8c9d0";

// Mint a WebAuthn `get` assertion the way a passkey would (challenge = b64u(nonce·termsDigest)),
// signing authenticatorData ‖ SHA-256(clientDataJSON) with the credential's P-256 key.
async function mintAssertion(
  key: P256KeyPair,
  opts: { nonce: string; termsDigest: string; rpId?: string; origin?: string; up?: boolean; uv?: boolean },
) {
  const rpIdHash = new Uint8Array(createHash("sha256").update(Buffer.from(opts.rpId ?? RP_ID, "utf8")).digest());
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = (opts.up === false ? 0x00 : 0x01) | (opts.uv === false ? 0x00 : 0x04); // user-present, user-verified
  const clientData = Buffer.from(
    JSON.stringify({
      type: "webauthn.get",
      challenge: Buffer.from(te.encode(`${opts.nonce}.${opts.termsDigest}`)).toString("base64url"),
      origin: opts.origin ?? ORIGIN,
    }),
    "utf8",
  );
  const cdHash = new Uint8Array(createHash("sha256").update(clientData).digest());
  const signed = new Uint8Array(authData.length + cdHash.length);
  signed.set(authData, 0);
  signed.set(cdHash, authData.length);
  const sig = await signES256(signed, key.privateJwk);
  return {
    authenticatorDataB64: Buffer.from(authData).toString("base64url"),
    clientDataJSONB64: clientData.toString("base64url"),
    signatureB64: Buffer.from(sig).toString("base64url"),
  };
}

let key: P256KeyPair, cnf: string;
beforeAll(async () => {
  key = await generateP256Key();
  cnf = jwkThumbprint(key.publicJwk);
});

describe("§17 grantor binding (M5)", () => {
  it("enroll returns the passkey thumbprint beside the person's actor DID — it mints nothing (§3.6)", () => {
    const { did, cnf: c } = enrollGrantor(key.publicJwk, GRANTOR);
    expect(c).toBe(cnf);
    expect(did).toBe(GRANTOR);
    // Any WebAuthn key family enrols (§16.6bis); the thumbprint is RFC 7638 for each.
    const rsa = { kty: "RSA", n: "AQAB-n", e: "AQAB" };
    expect(enrollGrantor(rsa, GRANTOR).cnf).toBe(jwkThumbprint(rsa));
    expect(() => enrollGrantor(key.publicJwk, "")).toThrow(/actor DID/);
    expect(() => enrollGrantor(key.publicJwk, "user:abc")).toThrow(/actor DID/);
  });

  // §17.3 + §20.1 — the WORDS are part of what the passkey signs. A signature over the constraints
  // alone would let the sentence beside them change without breaking anything, which is exactly the
  // gap that makes "grantor-authored" a claim rather than a fact.
  it("binds the description and the lifetime, and omits them when there are none", () => {
    const base = { purpose: "mandate" as const, agentDid: "did:web:x:agent:1", constraints: [{ type: "amount_max", value: 100 }] };
    const words = { text: "Move money between my own accounts.", lang: "en", author: "grantor" };
    const plain = grantorTermsDigest(base);

    expect(grantorTermsDigest({ ...base, description: words })).not.toBe(plain);
    expect(grantorTermsDigest({ ...base, description: { ...words, text: "Move money anywhere." } })).not.toBe(
      grantorTermsDigest({ ...base, description: words }),
    );
    expect(grantorTermsDigest({ ...base, ttlSeconds: 3600 })).not.toBe(plain);
    // @invariant An absent field must not change the digest of a grant that never had one —
    // JCS keeps an explicit null, so writing them unconditionally would move every existing digest.
    expect(grantorTermsDigest({ ...base, description: undefined, ttlSeconds: undefined })).toBe(plain);
  });

  it("records the signed digest in the binding, and leaves it out when nothing signed one", () => {
    const at = "2026-09-22T10:00:00.000Z";
    expect(buildGrantorBinding("did:web:humanos.tech:user:jo", "jkt-1", at, "sha256-terms")).toMatchObject({
      method: "passkey",
      termsDigest: "sha256-terms",
    });
    expect(buildGrantorBinding("did:web:humanos.tech:user:jo", "jkt-1", at)).not.toHaveProperty("termsDigest");
  });

  it("termsDigest is a digestSRI, deterministic and purpose/scope-sensitive", () => {
    const m = grantorTermsDigest({ purpose: "mandate", agentDid: "did:web:x:agent:1", constraints: [{ type: "amount_max", value: 100 }] });
    const s = grantorTermsDigest({ purpose: "stepup", mandate: "m1", amount: 250, currency: "USD", item: "gpu" });
    expect(m).toMatch(/^sha256-/);
    expect(s).toMatch(/^sha256-/);
    expect(m).not.toBe(s);
    expect(grantorTermsDigest({ purpose: "stepup", mandate: "m1", amount: 250, item: "gpu" })).toBe(s); // USD default
    expect(grantorTermsDigest({ purpose: "stepup", mandate: "m1", amount: 999, item: "gpu" })).not.toBe(s);
  });

  it("verifies a valid grantor assertion and builds the binding with `method`, not a rung", async () => {
    const nonce = "n-abc";
    const termsDigest = grantorTermsDigest({ purpose: "stepup", mandate: "m1", amount: 250, item: "gpu" });
    const assertion = await mintAssertion(key, { nonce, termsDigest });
    const v = await verifyGrantorAssertion(assertion, key.publicJwk, { nonce, termsDigest, rpId: RP_ID, origin: ORIGIN });
    expect(v.ok).toBe(true);

    const gb = buildGrantorBinding(GRANTOR, cnf, "2026-07-20T00:00:00.000Z");
    expect(gb).toEqual({
      grantor: GRANTOR,
      cnf: { jkt: cnf }, // D2: RFC 7800 object form
      method: "passkey",
      verifiedAt: "2026-07-20T00:00:00.000Z",
    });
    expect(gb).not.toHaveProperty("assurance");
    expect(grantorBindingMethod(gb)).toBe("passkey");
  });

  it("records where the ceremony ran: its origin, and the page around it only when framed (§17.1–§17.2)", () => {
    const at = "2026-11-08T10:00:00.000Z";
    const jo = "did:web:humanos.tech:user:jo";
    expect(
      buildGrantorBinding(jo, "jkt-1", at, "sha256-terms", { origin: "https://app.humanos.tech", topOrigin: "https://loans.bank.example" }),
    ).toMatchObject({ origin: "https://app.humanos.tech", topOrigin: "https://loans.bank.example" });
    const topLevel = buildGrantorBinding(jo, "jkt-1", at, undefined, { origin: "https://app.humanos.id" });
    expect(topLevel).toMatchObject({ origin: "https://app.humanos.id" });
    expect(topLevel).not.toHaveProperty("topOrigin");
    expect(buildGrantorBinding(jo, "jkt-1", at)).not.toHaveProperty("origin");
  });

  // @refusal
  it("reads the earlier `webauthn` as no method", () => {
    expect(grantorBindingMethod({ grantor: GRANTOR, cnf: { jkt: cnf }, method: "webauthn", verifiedAt: "x" } as never)).toBeNull();
  });

  it("reads no `assurance: \"passkey\"` (the v0.2 encoding) as a method, and nothing else as one", () => {
    expect(grantorBindingMethod({ grantor: GRANTOR, cnf: { jkt: cnf }, assurance: "passkey", verifiedAt: "2026-01-01T00:00:00.000Z" })).toBeNull();
    expect(grantorBindingMethod({ grantor: GRANTOR, cnf: { jkt: cnf }, assurance: "hardware", verifiedAt: "x" })).toBeNull();
    expect(grantorBindingMethod({})).toBeNull();
  });

  it("builds the otp arm with the channel KIND and no cnf — the ordinary path is recorded too", () => {
    const gb = buildOtpGrantorBinding(GRANTOR, "email", "2026-01-01T00:00:00.000Z");
    expect(gb).toEqual({ grantor: GRANTOR, method: "otp", channel: "email", verifiedAt: "2026-01-01T00:00:00.000Z" });
    // @invariant no key is named, because none signed: a reader must see that at a glance.
    expect("cnf" in gb).toBe(false);
    expect(grantorBindingMethod(gb)).toBe("otp");
  });

  it("carries the channel's KIND, never the address — the mandate travels to relying parties", () => {
    const sms = buildOtpGrantorBinding(GRANTOR, "sms", "2026-01-01T00:00:00.000Z");
    expect(sms.channel).toBe("sms");
    expect(JSON.stringify(sms)).not.toMatch(/@|\+\d/);
  });

  it("an absent binding is not a method: nothing reads as otp unless it says so", () => {
    // The reason the otp arm exists. Absence used to mean four things — code-approved, pre-§17.2,
    // multi-grantor, no session — and a reader had to guess which.
    expect(grantorBindingMethod({})).toBeNull();
    expect(grantorBindingMethod({ grantor: GRANTOR, verifiedAt: "x" })).toBeNull();
    expect(grantorBindingMethod({ grantor: GRANTOR, method: "sms-code", verifiedAt: "x" })).toBeNull();
  });

  it("tampered terms → call_digest_mismatch (signed a different payment) — the one code shared with §16.7", async () => {
    const nonce = "n-abc";
    const realTerms = grantorTermsDigest({ purpose: "stepup", mandate: "m1", amount: 250, item: "gpu" });
    const signedTerms = grantorTermsDigest({ purpose: "stepup", mandate: "m1", amount: 5000, item: "gpu" });
    const assertion = await mintAssertion(key, { nonce, termsDigest: signedTerms }); // human signed 5000...
    const v = await verifyGrantorAssertion(assertion, key.publicJwk, { nonce, termsDigest: realTerms, rpId: RP_ID, origin: ORIGIN }); // ...verifier expects 250
    expect(v.ok).toBe(false);
    expect(v.reason).toBe("call_digest_mismatch");
  });

  it("wrong origin (agent's page, not Humanos's) → grantor_assertion_invalid, never the agent's pop_invalid (§17.5)", async () => {
    const nonce = "n-abc";
    const termsDigest = grantorTermsDigest({ purpose: "mandate", agentDid: "a", constraints: [] });
    const assertion = await mintAssertion(key, { nonce, termsDigest, origin: "https://evil-agent.app" });
    const v = await verifyGrantorAssertion(assertion, key.publicJwk, { nonce, termsDigest, rpId: RP_ID, origin: ORIGIN });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe("grantor_assertion_invalid");
  });

  it("wrong key → grantor_assertion_invalid", async () => {
    const other = await generateP256Key();
    const nonce = "n-abc";
    const termsDigest = grantorTermsDigest({ purpose: "mandate", agentDid: "a", constraints: [] });
    const assertion = await mintAssertion(key, { nonce, termsDigest });
    const v = await verifyGrantorAssertion(assertion, other.publicJwk, { nonce, termsDigest, rpId: RP_ID, origin: ORIGIN });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe("grantor_assertion_invalid");
  });

  // @refusal v0.4 §15.2 (decided 2026-12-30): a passkey approval carries user verification, not only a touch.
  it("refuses a grantor's assertion without the user-verified flag, `grantor_assertion_invalid`", async () => {
    const nonce = "n";
    const termsDigest = grantorTermsDigest({ purpose: "mandate", agentDid: "a", constraints: [] });
    const touched = await mintAssertion(key, { nonce, termsDigest, uv: false });
    expect(await verifyGrantorAssertion(touched, key.publicJwk, { nonce, termsDigest, rpId: RP_ID, origin: ORIGIN })).toEqual({ ok: false, reason: "grantor_assertion_invalid" });
    expect((await verifyGrantorAssertion(await mintAssertion(key, { nonce, termsDigest }), key.publicJwk, { nonce, termsDigest, rpId: RP_ID, origin: ORIGIN })).ok).toBe(true);
    // The bare check asks for it only when told to.
    expect((await verifyWebauthnAssertion(touched, key.publicJwk, { nonce, callDigest: termsDigest, rpId: RP_ID, origin: ORIGIN })).ok).toBe(true);
    expect(await verifyWebauthnAssertion(touched, key.publicJwk, { nonce, callDigest: termsDigest, rpId: RP_ID, origin: ORIGIN, userVerified: true })).toEqual({ ok: false, reason: "pop_invalid" });
  });

  it("verifyWebauthnAssertion rejects a cleared user-present flag", async () => {
    const nonce = "n";
    const termsDigest = grantorTermsDigest({ purpose: "mandate", agentDid: "a", constraints: [] });
    const assertion = await mintAssertion(key, { nonce, termsDigest, up: false });
    const v = await verifyWebauthnAssertion(assertion, key.publicJwk, { nonce, callDigest: termsDigest, rpId: RP_ID, origin: ORIGIN });
    expect(v.ok).toBe(false);
    expect(v.reason).toBe("pop_invalid");
  });
});

describe("§17.4 — a step-up over a tool call co-signs the agent's own callDigest", () => {
  it("the terms digest of { mandate, tool, params } IS the PoP callDigest for the same call", async () => {
    const { callDigest } = await import("../src/agent/pop.js");
    const params = { tool: "slack_send_message", channel_id: "C0BVB1KBPG8", message: "ship it" };
    const digest = grantorTermsDigest({ purpose: "stepup", mandate: "urn:via:credential:m", tool: "slack_send_message", params });
    expect(digest).toBe(callDigest("urn:via:credential:m", "slack_send_message", params));
    // Any change to the call is a different digest — the human's yes does not travel to another call.
    expect(grantorTermsDigest({ purpose: "stepup", mandate: "urn:via:credential:m", tool: "slack_send_message", params: { ...params, channel_id: "C0OTHER" } })).not.toBe(digest);
  });

  it("the purchase-shaped variant still digests as before", () => {
    const a = grantorTermsDigest({ purpose: "stepup", mandate: "urn:via:credential:m", amount: 120, currency: "EUR", item: "hotel" });
    const b = grantorTermsDigest({ purpose: "stepup", mandate: "urn:via:credential:m", amount: 120, currency: "EUR", item: "hotel" });
    expect(a).toBe(b);
    expect(a).toMatch(/^sha256-/);
  });
});

// @invariant v0.4 §15.2 (decided 2026-12-30): the passkey signs the WHOLE mandate body — every agent, every term,
// its id, its grantor. A second agent, another verifier, a different bound, another grantor, or the same terms on
// another mandate each change the digest.
describe("mandateBodyTermsDigest (v0.4 §15.2)", () => {
  const body = () => ({
    id: "urn:via:credential:m1",
    validFrom: "2026-10-01T00:00:00.000Z",
    validUntil: "2026-11-01T00:00:00.000Z",
    credentialSubject: {
      id: "did:web:humanos.tech:org:acme",
      mandate: {
        grantor: "",
        scope: "agent.tool-call",
        context: { authorizedDids: ["did:web:rp"], authorizedAgents: [{ did: "did:web:humanos.tech:agent:a" }] },
        description: { text: "Book loads.", lang: "en", author: "issuer" },
        enforcement: "rules",
        maxCalls: 3,
      } as Record<string, unknown>,
    },
  });
  it("changes with every term, the grantor included", () => {
    const base = mandateBodyTermsDigest(body());
    const more = body();
    (more.credentialSubject.mandate.context as { authorizedAgents: unknown[] }).authorizedAgents.push({ did: "did:web:humanos.tech:agent:b" });
    expect(mandateBodyTermsDigest(more)).not.toBe(base);
    const rp = body();
    (rp.credentialSubject.mandate.context as { authorizedDids: string[] }).authorizedDids.push("did:web:other");
    expect(mandateBodyTermsDigest(rp)).not.toBe(base);
    const bound = body();
    bound.credentialSubject.mandate.maxCalls = 30;
    expect(mandateBodyTermsDigest(bound)).not.toBe(base);
    expect(mandateBodyTermsDigest({ ...body(), id: "urn:via:credential:m2" })).not.toBe(base);
    expect(mandateBodyTermsDigest({ ...body(), validFrom: "2026-10-02T00:00:00.000Z" })).not.toBe(base);
    // v0.3 §17.3 left `grantor` out; v0.4 signs it: the body is fixed at request, and the binding is the ACCEPT's.
    const other = body();
    other.credentialSubject.mandate.grantor = "did:web:humanos.tech:person:p";
    expect(mandateBodyTermsDigest(other)).not.toBe(base);
  });

  // 3.9 (decided 2026-12-21, E2): the input has the names of the agent's proof, `mandate` and `tool`, not v0.3's.
  it("is over JCS({ mandate: \"grant:<id>\", tool: \"grant\", params }), never v0.3's mandateId and action", () => {
    const b = body();
    const params = { subject: b.credentialSubject.id, mandate: b.credentialSubject.mandate, validFrom: b.validFrom, validUntil: b.validUntil };
    const sri = (o: unknown) => `sha256-${createHash("sha256").update(canonicalizeRFC8785(o)).digest("base64")}`;
    expect(mandateBodyTermsDigest(b)).toBe(sri({ mandate: `grant:${b.id}`, tool: "grant", params }));
    expect(mandateBodyTermsDigest(b)).not.toBe(sri({ mandateId: `grant:${b.id}`, action: "grant", params }));
  });
});
