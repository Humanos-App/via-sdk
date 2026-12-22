import { describe, it, expect, beforeAll } from "vitest";
import { createHash } from "node:crypto";
import {
  algForKey,
  allowedPopAlgs,
  generateP256Key,
  jwkThumbprint,
  actionHash,
  limitsActionHash,
  limitsUnprovenActionHash,
  limitsOutcomeActionHash,
  limitsOutcomeParams,
  verifyAgentBinding,
  policyActionHash,
  buildPoP,
  decodePoP,
  verifyPoPSignature,
  canonicalizeRFC8785,
  type BoundKey,
  type P256KeyPair,
  type PopCheckInput,
  type PopPayload,
} from "../src/index.js";

let key: P256KeyPair, jkt: string;
beforeAll(async () => {
  key = await generateP256Key();
  jkt = jwkThumbprint(key.publicJwk);
});

const mkPayload = (): PopPayload => ({
  cnf: { jkt },
  aud: "fidelidade.pt",
  nonce: "n-123",
  iat: 1751792400,
  action_hash: actionHash("urn:via:credential:1", "transfer_funds", { amount: 40000 }),
});

describe("actionHash (§16.6 / §0.5.3)", () => {
  it("is the self-describing sha256- digestSRI form", () => {
    const h = actionHash("m1", "pay", { amount: 10 });
    expect(h).toMatch(/^sha256-[A-Za-z0-9+/]+=*$/); // sha256- + standard base64
  });
  it("is deterministic and param-sensitive", () => {
    expect(actionHash("m1", "pay", { amount: 10 })).toBe(actionHash("m1", "pay", { amount: 10 }));
    expect(actionHash("m1", "pay", { amount: 10 })).not.toBe(actionHash("m1", "pay", { amount: 11 }));
  });
  it("matches an independent digestSRI computation (kya interop formula)", () => {
    const canonical = canonicalizeRFC8785({ mandateId: "m1", action: "pay", params: { amount: 10 } });
    const expected = "sha256-" + createHash("sha256").update(Buffer.from(canonical, "utf8")).digest("base64");
    expect(actionHash("m1", "pay", { amount: 10 })).toBe(expected);
  });
});

// v0.4 §15.3, §15.8 (2026-12-18) — what a proof under a v0.4 policy is made over, written in the names a rule reads.
describe("the v0.4 action hash (v0.4 §15.3)", () => {
  const sri = (input: unknown) => "sha256-" + createHash("sha256").update(Buffer.from(canonicalizeRFC8785(input), "utf8")).digest("base64");
  const params = { amount: 10 };

  it("is over `{ mandate, action, params, toolDigest }` under a mandate", () => {
    expect(limitsActionHash({ mandate: "urn:via:credential:m1" }, "stripe/create_refund", params, "sha256-def")).toBe(
      sri({ mandate: "urn:via:credential:m1", action: "stripe/create_refund", params, toolDigest: "sha256-def" }),
    );
  });

  it("is over `{ policy, action, params, toolDigest }` with no mandate", () => {
    expect(limitsActionHash({ policy: "urn:via:policy:p1" }, "wallet.send", params, "sha256-def")).toBe(sri({ policy: "urn:via:policy:p1", action: "wallet.send", params, toolDigest: "sha256-def" }));
  });

  it("is over `toolUnproven: true` in place of the digest for an agent that proves no definition", () => {
    expect(limitsUnprovenActionHash({ mandate: "urn:via:credential:m1" }, "crm/search", params)).toBe(sri({ mandate: "urn:via:credential:m1", action: "crm/search", params, toolUnproven: true }));
    expect(limitsUnprovenActionHash({ policy: "urn:via:policy:p1" }, "crm/search", params)).toBe(sri({ policy: "urn:via:policy:p1", action: "crm/search", params, toolUnproven: true }));
  });

  // @refusal each kind of call has its own hash: a proof made for one is never read as another's.
  it("is none of v0.3's hashes, nor the draft's, for the same call", () => {
    const now = limitsActionHash({ mandate: "m1" }, "pay", params, "sha256-def");
    expect(now).not.toBe(actionHash("m1", "pay", params));
    expect(now).not.toBe(sri({ mandateId: "m1", action: "pay", params, toolHash: "sha256-def" }));
    expect(limitsUnprovenActionHash({ mandate: "m1" }, "pay", params)).not.toBe(sri({ mandateId: "m1", action: "pay", params, toolProven: false }));
    expect(limitsActionHash({ policy: "p1" }, "pay", params, "sha256-def")).not.toBe(policyActionHash("p1", "pay", params));
  });

  // @refusal a proof names the mandate or, with none, the policy: exactly one.
  it("is made over exactly one of a mandate and a policy", () => {
    for (const authority of [{}, { mandate: "m1", policy: "p1" }, { mandateId: "m1" }, { mandate: "" }]) {
      expect(() => limitsActionHash(authority as never, "pay", params, "sha256-def")).toThrow(/exactly one/);
      expect(() => limitsUnprovenActionHash(authority as never, "pay", params)).toThrow(/exactly one/);
    }
  });

  it("leaves v0.3's hashes as they were: `mandateId`, and no definition", () => {
    expect(actionHash("m1", "pay", params)).toBe(sri({ mandateId: "m1", action: "pay", params }));
  });
});

describe("PoP build/decode/verify (§16.6–§16.7)", () => {
  it("build → decode round-trips; jkt (A2 selector) is extracted", async () => {
    const jws = await buildPoP(mkPayload(), key.privateJwk);
    const d = decodePoP(jws);
    expect(d.ok).toBe(true);
    expect(d.alg).toBe("ES256");
    expect(d.jkt).toBe(jkt);
    expect(d.payload?.aud).toBe("fidelidade.pt");
  });

  it("verifies the signature (A3) and rejects a tampered payload", async () => {
    const jws = await buildPoP(mkPayload(), key.privateJwk);
    expect(await verifyPoPSignature(jws, key.publicJwk)).toBe(true);
    // splice a different (valid) payload onto the original header+sig → sig must fail
    const [h, , s] = jws.split(".");
    const forgedPayload = Buffer.from(JSON.stringify({ ...mkPayload(), aud: "evil.com" })).toString("base64url");
    expect(await verifyPoPSignature(`${h}.${forgedPayload}.${s}`, key.publicJwk)).toBe(false);
  });

  it("A1 rejects a wrong typ, and `none`/`HS256`, which can never reach the key check", async () => {
    const p = Buffer.from(JSON.stringify(mkPayload())).toString("base64url");
    const hdr = (h: object) => Buffer.from(JSON.stringify(h)).toString("base64url");
    expect(decodePoP(`${hdr({ alg: "ES256", typ: "jwt" })}.${p}.x`).reason).toBe("pop_invalid");
    expect(decodePoP(`${hdr({ alg: "none", typ: "via-pop+jwt" })}.${p}.x`).reason).toBe("pop_invalid");
    expect(decodePoP(`${hdr({ alg: "HS256", typ: "via-pop+jwt" })}.${p}.x`).reason).toBe("pop_invalid");
    // EdDSA and RS256 are now RECOGNISED at decode. Whether they are ACCEPTABLE needs the key, and
    // that decision deliberately lives at A3 — deciding it here would mean choosing a verification
    // routine from a header, which is the confusion this design exists to prevent.
    expect(decodePoP(`${hdr({ alg: "EdDSA", typ: "via-pop+jwt" })}.${p}.x`).ok).toBe(true);
  });

  // @refusal §16.6: `cnf` is `{ jkt }` only — nothing sends a bare thumbprint, and accepting it only widened A1 (2026-10-26).
  it("refuses a bare-string cnf", () => {
    const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "via-pop+jwt" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ ...mkPayload(), cnf: jkt })).toString("base64url"); // cnf = bare string
    expect(decodePoP(`${header}.${payload}.x`)).toMatchObject({ ok: false, reason: "pop_invalid" });
  });
});

// ── §16.6 multi-algorithm PoP (F19) ──────────────────────────────────────────
//
// The security property is ORDER: resolve the key, derive the algorithm from it, then require the
// header to match. A verifier that picks its routine from the header lets an attacker pick the
// algorithm (RFC 8725 §3.1). These tests exist to keep that order.

describe("§16.6 — the KEY decides the algorithm", () => {
  it("derives the algorithm from each key type", async () => {
    const ec = (await generateP256Key()).publicJwk;
    expect(algForKey(ec)).toBe("ES256");
    expect(algForKey({ kty: "OKP", crv: "Ed25519", x: "abc" })).toBe("EdDSA");
    expect(algForKey({ kty: "RSA", n: "A".repeat(344), e: "AQAB" })).toBe("RS256"); // ~2048-bit
  });

  it("REFUSES an undersized RSA key — a 512-bit key is forgeable and would verify honestly", () => {
    expect(algForKey({ kty: "RSA", n: "A".repeat(86), e: "AQAB" })).toBeNull(); // ~512-bit
  });

  it("refuses key types it cannot name", () => {
    expect(algForKey({ kty: "oct", k: "secret" })).toBeNull();          // symmetric — never
    expect(algForKey({ kty: "EC", crv: "P-521", x: "a", y: "b" })).toBeNull();
  });

  it("CONFUSION — a header claiming an algorithm the key cannot do is refused", async () => {
    const { privateJwk, publicJwk } = await generateP256Key();
    const jws = await buildPoP(mkPayload(), privateJwk);
    const [, p, sig] = jws.split(".");
    // Same signature, same key, header rewritten to RS256. The signature is genuinely valid for the
    // EC key — only the claimed algorithm is a lie, and that alone must be fatal.
    const forged = `${Buffer.from(JSON.stringify({ alg: "RS256", typ: "via-pop+jwt" })).toString("base64url")}.${p}.${sig}`;
    expect(await verifyPoPSignature(forged, publicJwk)).toBe(false);
  });

  it("scopes by actor type: an AGENT presenting RS256 is refused even with a valid key", async () => {
    const rsa = { kty: "RSA", n: "A".repeat(344), e: "AQAB" };
    // The key could sign RS256, but §16.2 fixed agent keys at P-256 — the issuer chooses those.
    expect(allowedPopAlgs("agent").has("RS256")).toBe(false);
    expect(allowedPopAlgs("user").has("RS256")).toBe(true);
    expect(await verifyPoPSignature("a.b.c", rsa, allowedPopAlgs("agent"))).toBe(false);
  });

  it("round-trips an Ed25519 PoP — a person's security key", async () => {
    const { generateKeyPairSync } = await import("node:crypto");
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const priv = privateKey.export({ format: "jwk" }) as never;
    const pub = publicKey.export({ format: "jwk" }) as never;
    const jws = await buildPoP(mkPayload(), priv);
    expect(await verifyPoPSignature(jws, pub, allowedPopAlgs("user"))).toBe(true);
    expect(await verifyPoPSignature(jws, pub, allowedPopAlgs("agent"))).toBe(false); // agents: ES256 only
  });
});

// v0.4 §15.8 (2026-12-18) — an outcome report names no tool definition by design: its proof has its own input.
describe("the v0.4 action hash of an outcome report (v0.4 §15.8)", () => {
  const sri = (input: unknown) => "sha256-" + createHash("sha256").update(Buffer.from(canonicalizeRFC8785(input), "utf8")).digest("base64");
  const MANDATE = "urn:via:credential:m1";
  const POLICY = "urn:via:policy:p1";
  const ACTION = "report_outcome";
  const params = limitsOutcomeParams("urn:via:event:d-1", "failed", "tool_error");
  const VERIFIER = "did:web:humanos.tech";
  const bound = (): BoundKey[] => [{ did: "did:web:humanos.tech:agent:a1", cnf: { jwk: key.publicJwk }, assurance: "pop", binding: "self", verifiedAt: "2026-12-18T09:00:00.000Z" } as unknown as BoundKey];
  const popOver = (action_hash: string) => buildPoP({ cnf: { jkt }, aud: VERIFIER, nonce: "n-1", iat: 1, action_hash }, key.privateJwk);
  const check = async (hash: string, as: Partial<PopCheckInput>) =>
    verifyAgentBinding({ authorizedAgents: bound(), pop: await popOver(hash), verifier: VERIFIER, action: ACTION, params, ...as }, { validateNonce: () => "ok" });

  it("is over `{ mandate | policy, action, params, noTool: true }`: `mandate`, never `mandateId`", () => {
    expect(limitsOutcomeActionHash({ mandate: MANDATE }, ACTION, params)).toBe(sri({ mandate: MANDATE, action: ACTION, params, noTool: true }));
    expect(limitsOutcomeActionHash({ policy: POLICY }, ACTION, params)).toBe(sri({ policy: POLICY, action: ACTION, params, noTool: true }));
  });

  // Why `noTool` is written: without it the policy's form is v0.3 §21.4's input, byte for byte.
  it("is none of the other hashes for the same authority, action and params", () => {
    expect(sri({ policy: POLICY, action: ACTION, params })).toBe(policyActionHash(POLICY, ACTION, params));
    for (const authority of [{ mandate: MANDATE }, { policy: POLICY }]) {
      const report = limitsOutcomeActionHash(authority, ACTION, params);
      const others = [
        actionHash(MANDATE, ACTION, params),
        policyActionHash(POLICY, ACTION, params),
        limitsActionHash(authority, ACTION, params, "sha256-def"),
        limitsUnprovenActionHash(authority, ACTION, params),
      ];
      expect(others).not.toContain(report);
    }
  });

  // @refusal a report names the mandate or, with none, the policy: exactly one.
  it("is made over exactly one of a mandate and a policy", () => {
    for (const authority of [{}, { mandate: MANDATE, policy: POLICY }, { mandateId: MANDATE }, { policy: "" }]) {
      expect(() => limitsOutcomeActionHash(authority as never, ACTION, params)).toThrow(/exactly one/);
    }
  });

  it.each([
    ["under a mandate", { mandate: MANDATE }, { mandateId: MANDATE }],
    ["under the policy", { policy: POLICY }, { policy: POLICY }],
  ])("verifies as an outcome report — %s", async (_name, authority, named) => {
    const hash = limitsOutcomeActionHash(authority, ACTION, params);
    expect(await check(hash, { ...named, noTool: true })).toMatchObject({ ok: true, actionHash: hash });
  });

  // @refusal a proof made for an outcome report is never a tool call's proof, of any kind.
  it.each([
    ["a v0.4 call that names a definition", { toolDigest: "sha256-def" }],
    ["a v0.4 call that proves no definition", { toolUnproven: true as const }],
    ["a v0.3 call", {}],
  ])("refuses a report's proof presented as %s", async (_name, kind) => {
    for (const [authority, named] of [[{ mandate: MANDATE }, { mandateId: MANDATE }], [{ policy: POLICY }, { policy: POLICY }]] as const) {
      expect(await check(limitsOutcomeActionHash(authority, ACTION, params), { ...named, ...kind })).toEqual({ ok: false, reason: "action_hash_mismatch" });
    }
  });

  // @refusal and a tool call's proof, of any kind, is never an outcome report's.
  it.each([
    ["a v0.4 call that names a definition", (a: { mandate: string } | { policy: string }) => limitsActionHash(a, ACTION, params, "sha256-def")],
    ["a v0.4 call that proves no definition", (a: { mandate: string } | { policy: string }) => limitsUnprovenActionHash(a, ACTION, params)],
    ["a v0.3 call", (a: { mandate: string } | { policy: string }) => ("mandate" in a ? actionHash(a.mandate, ACTION, params) : policyActionHash(a.policy, ACTION, params))],
  ])("refuses the proof of %s presented as an outcome report", async (_name, hashOf) => {
    for (const [authority, named] of [[{ mandate: MANDATE }, { mandateId: MANDATE }], [{ policy: POLICY }, { policy: POLICY }]] as const) {
      expect(await check(hashOf(authority), { ...named, noTool: true })).toEqual({ ok: false, reason: "action_hash_mismatch" });
    }
  });

  it("refuses a report made for another authority or other params", async () => {
    const hash = limitsOutcomeActionHash({ mandate: MANDATE }, ACTION, params);
    expect(await check(hash, { mandateId: "urn:via:credential:m2", noTool: true })).toMatchObject({ ok: false, reason: "action_hash_mismatch" });
    expect(await check(hash, { policy: POLICY, noTool: true })).toMatchObject({ ok: false, reason: "action_hash_mismatch" });
    const other = limitsOutcomeActionHash({ mandate: MANDATE }, ACTION, limitsOutcomeParams("urn:via:event:d-1", "completed"));
    expect(await check(other, { mandateId: MANDATE, noTool: true })).toMatchObject({ ok: false, reason: "action_hash_mismatch" });
  });

  // A verifier that says two kinds of call at once is miswired: thrown, before the nonce is spent.
  it("throws when a call is said to name no tool and to name a definition", async () => {
    let spent = 0;
    const input = { authorizedAgents: bound(), pop: await popOver(limitsOutcomeActionHash({ mandate: MANDATE }, ACTION, params)), verifier: VERIFIER, mandateId: MANDATE, action: ACTION, params, noTool: true as const };
    const deps = { validateNonce: () => (spent++, "ok") };
    await expect(verifyAgentBinding({ ...input, toolDigest: "sha256-def" }, deps)).rejects.toThrow(/names no tool/);
    await expect(verifyAgentBinding({ ...input, toolUnproven: true }, deps)).rejects.toThrow(/names no tool/);
    expect(spent).toBe(0);
  });

  it("leaves a v0.3 outcome report's proof as it was", async () => {
    const hash = actionHash(MANDATE, ACTION, { decisionEventId: "urn:via:event:d-1", outcome: "completed" });
    expect(hash).toBe(sri({ mandateId: MANDATE, action: ACTION, params: { decisionEventId: "urn:via:event:d-1", outcome: "completed" } }));
  });
});
