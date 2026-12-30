import { describe, it, expect, beforeAll } from "vitest";
import { createHash } from "node:crypto";
import {
  algForKey,
  allowedPopAlgs,
  generateP256Key,
  jwkThumbprint,
  callDigest,
  limitsCallDigest,
  limitsUnprovenCallDigest,
  limitsOutcomeCallDigest,
  limitsOutcomeParams,
  selfKeyCallDigest,
  verifyAgentBinding,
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
  callDigest: callDigest("urn:via:credential:1", "transfer_funds", { amount: 40000 }),
});

describe("callDigest (§16.6 / §0.5.3)", () => {
  it("is the self-describing sha256- digestSRI form", () => {
    const h = callDigest("m1", "pay", { amount: 10 });
    expect(h).toMatch(/^sha256-[A-Za-z0-9+/]+=*$/); // sha256- + standard base64
  });
  it("is deterministic and param-sensitive", () => {
    expect(callDigest("m1", "pay", { amount: 10 })).toBe(callDigest("m1", "pay", { amount: 10 }));
    expect(callDigest("m1", "pay", { amount: 10 })).not.toBe(callDigest("m1", "pay", { amount: 11 }));
  });
  it("matches an independent digestSRI computation (kya interop formula)", () => {
    const canonical = canonicalizeRFC8785({ mandate: "m1", tool: "pay", params: { amount: 10 } });
    const expected = "sha256-" + createHash("sha256").update(Buffer.from(canonical, "utf8")).digest("base64");
    expect(callDigest("m1", "pay", { amount: 10 })).toBe(expected);
  });
});

// v0.4 §15.3, §15.8 (2026-12-18) — what a proof under a v0.4 policy is made over, written in the names a rule reads.
describe("the v0.4 call digest (v0.4 §15.3)", () => {
  const sri = (input: unknown) => "sha256-" + createHash("sha256").update(Buffer.from(canonicalizeRFC8785(input), "utf8")).digest("base64");
  const params = { amount: 10 };

  it("is over `{ mandate, tool, params, toolDigest }` under a mandate", () => {
    expect(limitsCallDigest({ mandate: "urn:via:credential:m1" }, "stripe/create_refund", params, "sha256-def")).toBe(
      sri({ mandate: "urn:via:credential:m1", tool: "stripe/create_refund", params, toolDigest: "sha256-def" }),
    );
  });

  it("is over `{ policy, tool, params, toolDigest }` with no mandate", () => {
    expect(limitsCallDigest({ policy: "urn:via:policy:p1" }, "wallet.send", params, "sha256-def")).toBe(sri({ policy: "urn:via:policy:p1", tool: "wallet.send", params, toolDigest: "sha256-def" }));
  });

  // §15.3 (decided 2026-12-30): a call that names no definition is over the call's form without `toolDigest`.
  it("is the call's form without `toolDigest` for a call that names no definition", () => {
    expect(limitsUnprovenCallDigest({ mandate: "urn:via:credential:m1" }, "crm/search", params)).toBe(sri({ mandate: "urn:via:credential:m1", tool: "crm/search", params }));
    expect(limitsUnprovenCallDigest({ policy: "urn:via:policy:p1" }, "crm/search", params)).toBe(sri({ policy: "urn:via:policy:p1", tool: "crm/search", params }));
    expect(limitsUnprovenCallDigest({ mandate: "m1" }, "crm/search", params)).not.toBe(sri({ mandate: "m1", tool: "crm/search", params, toolUnproven: true }));
  });

  // @refusal each kind of call has its own hash: a proof made for one is never read as another's.
  it("names the tool's definition: the bare call is another hash", () => {
    const now = limitsCallDigest({ mandate: "m1" }, "pay", params, "sha256-def");
    expect(now).not.toBe(callDigest("m1", "pay", params));
    expect(limitsUnprovenCallDigest({ mandate: "m1" }, "pay", params)).not.toBe(sri({ mandate: "m1", tool: "pay", params, toolProven: false }));
  });

  // @refusal a proof names the mandate or, with none, the policy: exactly one.
  it("is made over exactly one of a mandate and a policy", () => {
    for (const authority of [{}, { mandate: "m1", policy: "p1" }, { mandate: "" }, { policy: "" }]) {
      expect(() => limitsCallDigest(authority as never, "pay", params, "sha256-def")).toThrow(/exactly one/);
      expect(() => limitsUnprovenCallDigest(authority as never, "pay", params)).toThrow(/exactly one/);
    }
  });

  it("is over the mandate, the tool and the params for the terms a passkey signs", () => {
    expect(callDigest("grant:m1", "grant", params)).toBe(sri({ mandate: "grant:m1", tool: "grant", params }));
  });
});

// v0.4 §15.3, §16.5 (decided 2026-12-30): the self-service key proof is a signed call that names no tool by design.
describe("the self-service key proof's call digest (v0.4 §16.5)", () => {
  const sri = (input: unknown) => "sha256-" + createHash("sha256").update(Buffer.from(canonicalizeRFC8785(input), "utf8")).digest("base64");
  const AGENT = "did:web:humanos.tech:agent:a1";
  const add = { cnf: { jkt: "NzbLsXh8" } };
  const rotate = { cnf: { jkt: "NzbLsXh8" }, predecessorId: `${AGENT}#key-1` };

  it("is over `{ mandate: \"self:<did>\", tool, params, noTool: true }`", () => {
    expect(selfKeyCallDigest(AGENT, "key_add", add)).toBe(sri({ mandate: `self:${AGENT}`, tool: "key_add", params: add, noTool: true }));
    expect(selfKeyCallDigest(AGENT, "key_rotate", rotate)).toBe(sri({ mandate: `self:${AGENT}`, tool: "key_rotate", params: rotate, noTool: true }));
    // v0.3's form, with no `noTool`, is another hash.
    expect(selfKeyCallDigest(AGENT, "key_add", add)).not.toBe(callDigest(`self:${AGENT}`, "key_add", add));
  });

  it("verifies as a call that names no tool, and never as a tool call", async () => {
    const bound = [{ did: AGENT, cnf: { jwk: key.publicJwk }, assurance: "pop", binding: "self", verifiedAt: "2026-12-18T09:00:00.000Z" } as unknown as BoundKey];
    const pop = await buildPoP({ cnf: { jkt }, aud: "did:web:humanos.tech", nonce: "n-1", iat: 1, callDigest: selfKeyCallDigest(AGENT, "key_add", add) }, key.privateJwk);
    const as = { authorizedAgents: bound, pop, verifier: "did:web:humanos.tech", mandate: `self:${AGENT}`, tool: "key_add", params: add };
    expect(await verifyAgentBinding({ ...as, noTool: true }, { validateNonce: () => "ok" })).toMatchObject({ ok: true });
    expect(await verifyAgentBinding({ ...as, toolUnproven: true }, { validateNonce: () => "ok" })).toEqual({ ok: false, reason: "call_digest_mismatch" });
  });

  // @refusal
  it("is made for the agent's own DID, and for `key_add` or `key_rotate` only", () => {
    expect(() => selfKeyCallDigest("", "key_add", add)).toThrow(/own DID/);
    expect(() => selfKeyCallDigest(AGENT, "key_revoke" as never, add)).toThrow(/key_add/);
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
    expect(allowedPopAlgs("person").has("RS256")).toBe(true);
    expect(await verifyPoPSignature("a.b.c", rsa, allowedPopAlgs("agent"))).toBe(false);
  });

  it("round-trips an Ed25519 PoP — a person's security key", async () => {
    const { generateKeyPairSync } = await import("node:crypto");
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const priv = privateKey.export({ format: "jwk" }) as never;
    const pub = publicKey.export({ format: "jwk" }) as never;
    const jws = await buildPoP(mkPayload(), priv);
    expect(await verifyPoPSignature(jws, pub, allowedPopAlgs("person"))).toBe(true);
    expect(await verifyPoPSignature(jws, pub, allowedPopAlgs("agent"))).toBe(false); // agents: ES256 only
  });
});

// v0.4 §15.8 (2026-12-18) — an outcome report names no tool definition by design: its proof has its own input.
describe("the v0.4 call digest of an outcome report (v0.4 §15.8)", () => {
  const sri = (input: unknown) => "sha256-" + createHash("sha256").update(Buffer.from(canonicalizeRFC8785(input), "utf8")).digest("base64");
  const MANDATE = "urn:via:credential:m1";
  const POLICY = "urn:via:policy:p1";
  const ACTION = "report_outcome";
  const params = limitsOutcomeParams("urn:via:event:d-1", "failed", "tool_error");
  const VERIFIER = "did:web:humanos.tech";
  const bound = (): BoundKey[] => [{ did: "did:web:humanos.tech:agent:a1", cnf: { jwk: key.publicJwk }, assurance: "pop", binding: "self", verifiedAt: "2026-12-18T09:00:00.000Z" } as unknown as BoundKey];
  const popOver = (callDigest: string) => buildPoP({ cnf: { jkt }, aud: VERIFIER, nonce: "n-1", iat: 1, callDigest }, key.privateJwk);
  const check = async (hash: string, as: Partial<PopCheckInput>) =>
    verifyAgentBinding({ authorizedAgents: bound(), pop: await popOver(hash), verifier: VERIFIER, tool: ACTION, params, ...as }, { validateNonce: () => "ok" });

  it("is over `{ mandate | policy, tool, params, noTool: true }`: `mandate`, never `mandateId`", () => {
    expect(limitsOutcomeCallDigest({ mandate: MANDATE }, ACTION, params)).toBe(sri({ mandate: MANDATE, tool: ACTION, params, noTool: true }));
    expect(limitsOutcomeCallDigest({ policy: POLICY }, ACTION, params)).toBe(sri({ policy: POLICY, tool: ACTION, params, noTool: true }));
  });

  it("is none of the other hashes for the same authority, action and params", () => {
    for (const authority of [{ mandate: MANDATE }, { policy: POLICY }]) {
      const report = limitsOutcomeCallDigest(authority, ACTION, params);
      const others = [
        callDigest(MANDATE, ACTION, params),
        sri({ policy: POLICY, tool: ACTION, params }),
        limitsCallDigest(authority, ACTION, params, "sha256-def"),
        limitsUnprovenCallDigest(authority, ACTION, params),
      ];
      expect(others).not.toContain(report);
    }
  });

  // @refusal a report names the mandate or, with none, the policy: exactly one.
  it("is made over exactly one of a mandate and a policy", () => {
    for (const authority of [{}, { mandate: MANDATE, policy: POLICY }, { mandate: "" }, { policy: "" }]) {
      expect(() => limitsOutcomeCallDigest(authority as never, ACTION, params)).toThrow(/exactly one/);
    }
  });

  it.each([
    ["under a mandate", { mandate: MANDATE }, { mandate: MANDATE }],
    ["under the policy", { policy: POLICY }, { policy: POLICY }],
  ])("verifies as an outcome report — %s", async (_name, authority, named) => {
    const hash = limitsOutcomeCallDigest(authority, ACTION, params);
    expect(await check(hash, { ...named, noTool: true })).toMatchObject({ ok: true, callDigest: hash });
  });

  // @refusal a proof made for an outcome report is never a tool call's proof, of any kind.
  it.each([
    ["a v0.4 call that names a definition", { toolDigest: "sha256-def" }],
    ["a v0.4 call that proves no definition", { toolUnproven: true as const }],
  ])("refuses a report's proof presented as %s", async (_name, kind) => {
    for (const [authority, named] of [[{ mandate: MANDATE }, { mandate: MANDATE }], [{ policy: POLICY }, { policy: POLICY }]] as const) {
      expect(await check(limitsOutcomeCallDigest(authority, ACTION, params), { ...named, ...kind })).toEqual({ ok: false, reason: "call_digest_mismatch" });
    }
  });

  // @refusal and a tool call's proof, of any kind, is never an outcome report's.
  it.each([
    ["a v0.4 call that names a definition", (a: { mandate: string } | { policy: string }) => limitsCallDigest(a, ACTION, params, "sha256-def")],
    ["a v0.4 call that proves no definition", (a: { mandate: string } | { policy: string }) => limitsUnprovenCallDigest(a, ACTION, params)],
    ["a bare call", (a: { mandate: string } | { policy: string }) => ("mandate" in a ? callDigest(a.mandate, ACTION, params) : sri({ policy: a.policy, tool: ACTION, params }))],
  ])("refuses the proof of %s presented as an outcome report", async (_name, hashOf) => {
    for (const [authority, named] of [[{ mandate: MANDATE }, { mandate: MANDATE }], [{ policy: POLICY }, { policy: POLICY }]] as const) {
      expect(await check(hashOf(authority), { ...named, noTool: true })).toEqual({ ok: false, reason: "call_digest_mismatch" });
    }
  });

  it("refuses a report made for another authority or other params", async () => {
    const hash = limitsOutcomeCallDigest({ mandate: MANDATE }, ACTION, params);
    expect(await check(hash, { mandate: "urn:via:credential:m2", noTool: true })).toMatchObject({ ok: false, reason: "call_digest_mismatch" });
    expect(await check(hash, { policy: POLICY, noTool: true })).toMatchObject({ ok: false, reason: "call_digest_mismatch" });
    const other = limitsOutcomeCallDigest({ mandate: MANDATE }, ACTION, limitsOutcomeParams("urn:via:event:d-1", "completed"));
    expect(await check(other, { mandate: MANDATE, noTool: true })).toMatchObject({ ok: false, reason: "call_digest_mismatch" });
  });

  // A verifier that says two kinds of call at once is miswired: thrown, before the nonce is spent.
  it("throws when a call is said to name no tool and to name a definition", async () => {
    let spent = 0;
    const input = { authorizedAgents: bound(), pop: await popOver(limitsOutcomeCallDigest({ mandate: MANDATE }, ACTION, params)), verifier: VERIFIER, mandate: MANDATE, tool: ACTION, params, noTool: true as const };
    const deps = { validateNonce: () => (spent++, "ok") };
    await expect(verifyAgentBinding({ ...input, toolDigest: "sha256-def" }, deps)).rejects.toThrow(/names no tool/);
    await expect(verifyAgentBinding({ ...input, toolUnproven: true }, deps)).rejects.toThrow(/names no tool/);
    expect(spent).toBe(0);
  });

  // @refusal a call under a policy that says neither its definition, nor that it proves none, is miswired.
  it("throws for a call under a policy that names no kind", async () => {
    const input = { authorizedAgents: bound(), pop: await popOver("sha256-x"), verifier: VERIFIER, policy: POLICY, tool: ACTION, params };
    await expect(verifyAgentBinding(input, { validateNonce: () => "ok" })).rejects.toThrow(TypeError);
  });
});
