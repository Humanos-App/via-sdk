import { describe, it, expect } from "vitest";
import {
  generateEd25519Key,
  buildCallProof,
  verifyCallProof,
  actionHash,
  limitsActionHash,
  limitsUnprovenActionHash,
  policyActionHash,
  outcomeParams,
  CALL_PROOF_MAX_LIFETIME,
  AGENT_RECORD_TYP,
  buildAgentRecord,
  readCallProof,
  type AgentRecordSummary,
  type CallProofCall,
} from "../src/index.js";
import { signRaw } from "../src/crypto/ed25519.js";

const ISS = "did:web:acme-bank.example";
const VM = `${ISS}#key-1`;
const key = generateEd25519Key();
const other = generateEd25519Key();
const signer = { privateKey: key.privateKey, verificationMethod: VM };
const resolvePublicKey = (vm: string) => {
  if (vm !== VM) throw new Error("unknown key");
  return key.publicKey;
};

const AUD = "https://api.provider.example";
const MANDATE = "urn:via:credential:9c1e";
const POLICY = "urn:via:policy:4d2a";
const CALL: CallProofCall = { action: "transfer", params: { amount: 10, to: "PT50" } };
const IAT = 1_790_000_000;
const AT = new Date(IAT * 1000 + 60_000);

const proof = (over: Partial<Parameters<typeof buildCallProof>[0]> = {}) =>
  buildCallProof(
    { iss: ISS, sub: "did:web:humanos.tech:agent:a1", aud: AUD, mandate: MANDATE, decision: "urn:via:event:d1", call: CALL, iat: IAT, jti: "j-1", ...over } as Parameters<typeof buildCallProof>[0],
    signer,
  );

/** A receiver's jti store: first use answers true. */
const store = () => {
  const seen = new Set<string>();
  return (jti: string) => (seen.has(jti) ? false : (seen.add(jti), true));
};

const check = (token: unknown, over: Partial<Parameters<typeof verifyCallProof>[1]> = {}) =>
  verifyCallProof(token, { audience: AUD, resolvePublicKey, call: CALL, consumeJti: store(), now: AT, trustedPlatforms: [ISS], ...over });

/** Re-sign a proof's header and claims after a change — a forgery by a holder of the key. */
const resign = (token: string, edit: (h: Record<string, unknown>, c: Record<string, unknown>) => void, privateKey = key.privateKey) => {
  const [h, c] = token.split(".").slice(0, 2).map((p) => JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<string, unknown>);
  edit(h!, c!);
  const input = `${Buffer.from(JSON.stringify(h)).toString("base64url")}.${Buffer.from(JSON.stringify(c)).toString("base64url")}`;
  return `${input}.${Buffer.from(signRaw(new TextEncoder().encode(input), privateKey)).toString("base64url")}`;
};

describe("§16.16 the call proof", () => {
  it("is accepted by its receiver, with the claims it was signed with", async () => {
    const r = await check(proof());
    expect(r).toEqual({
      ok: true,
      claims: {
        iss: ISS,
        sub: "did:web:humanos.tech:agent:a1",
        aud: AUD,
        mandate: MANDATE,
        decision: "urn:via:event:d1",
        action_hash: actionHash(MANDATE, CALL.action, CALL.params),
        iat: IAT,
        exp: IAT + CALL_PROOF_MAX_LIFETIME,
        jti: "j-1",
      },
    });
  });

  it("binds the policy in place of the mandate, with the digest of the version that decided (§21.4)", async () => {
    const r = await check(proof({ mandate: undefined, policy: POLICY, policyDigest: "sha256-v3" } as never));
    expect(r.ok && r.claims.action_hash).toBe(policyActionHash(POLICY, CALL.action, CALL.params));
    expect(r.ok && "mandate" in r.claims).toBe(false);
    expect(r.ok && r.claims.policyDigest).toBe("sha256-v3");
  });

  it("is signed EdDSA, with the decision signer's verification method as kid", () => {
    const header = JSON.parse(Buffer.from(proof().split(".")[0]!, "base64url").toString("utf8"));
    expect(header).toEqual({ alg: "EdDSA", typ: "via-call-proof+jwt", kid: VM });
  });

  // @refusal
  it("is never built with a life over five minutes, or with a key outside its iss", () => {
    expect(() => proof({ ttlSeconds: CALL_PROOF_MAX_LIFETIME + 1 })).toThrow(/between 1 and 300/);
    expect(() => proof({ iss: "did:web:other.example" })).toThrow(/verification method of its iss/);
  });

  // @refusal
  it.each([
    ["a token of another type", (t: string) => resign(t, (h) => (h.typ = "via-pop+jwt"))],
    ["a header naming another algorithm", (t: string) => resign(t, (h) => (h.alg = "ES256"))],
    ["a kid outside iss", (t: string) => resign(t, (h) => (h.kid = "did:web:other.example#key-1"))],
    ["both a mandate and a policy", (t: string) => resign(t, (_h, c) => (c.policy = POLICY))],
    ["a policy without the digest of its version", (t: string) => resign(t, (_h, c) => { delete c.mandate; c.policy = POLICY; })],
    ["a mandate with a policy digest", (t: string) => resign(t, (_h, c) => (c.policyDigest = "sha256-v3"))],
    ["a life over five minutes", (t: string) => resign(t, (_h, c) => (c.exp = (c.iat as number) + CALL_PROOF_MAX_LIFETIME + 1))],
    ["not a JWS", () => "not.a-jws"],
  ])("refuses as invalid — %s", async (_name, mangle) => {
    expect(await check(mangle(proof()))).toEqual({ ok: false, reason: "call_proof_invalid" });
  });

  // @refusal
  it.each([
    ["a signature by another key", (t: string) => resign(t, () => {}, other.privateKey)],
    ["claims changed after signing", (t: string) => {
      const [h, , s] = t.split(".");
      return `${h}.${Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(t.split(".")[1]!, "base64url").toString()), aud: "x" })).toString("base64url")}.${s}`;
    }],
  ])("refuses the signature — %s", async (_name, mangle) => {
    expect(await check(mangle(proof()))).toEqual({ ok: false, reason: "signature_invalid" });
  });

  // @refusal
  it("refuses a key its resolver cannot find", async () => {
    expect(await check(proof(), { resolvePublicKey: () => { throw new Error("no such key"); } })).toEqual({ ok: false, reason: "signature_invalid" });
  });

  // @refusal
  it("refuses a proof for another receiver", async () => {
    expect(await check(proof({ aud: "did:web:other.example" }))).toEqual({ ok: false, reason: "aud_mismatch" });
  });

  it("accepts any of the receiver's names", async () => {
    expect((await check(proof({ aud: "did:web:provider.example" }), { audience: [AUD, "did:web:provider.example"] })).ok).toBe(true);
  });

  // @refusal
  it.each([
    ["after exp", new Date((IAT + CALL_PROOF_MAX_LIFETIME + 31) * 1000)],
    ["before iat", new Date((IAT - 31) * 1000)],
  ])("refuses a proof outside its life, beyond the skew — %s", async (_name, now) => {
    expect(await check(proof(), { now })).toEqual({ ok: false, reason: "call_proof_expired" });
  });

  it("allows the receiver's clock skew at either end", async () => {
    expect((await check(proof(), { now: new Date((IAT + CALL_PROOF_MAX_LIFETIME + 30) * 1000) })).ok).toBe(true);
    expect((await check(proof(), { now: new Date((IAT - 30) * 1000) })).ok).toBe(true);
  });

  // @refusal
  it.each([
    ["other params", { ...CALL, params: { amount: 11, to: "PT50" } }],
    ["another tool", { ...CALL, action: "withdraw" }],
  ])("refuses a proof for another call — %s", async (_name, call) => {
    expect(await check(proof(), { call })).toEqual({ ok: false, reason: "action_hash_mismatch" });
  });

  // A proof of a call decided under a v0.4 policy names its decision's event as `decisionEvent` (v0.4 §15.8).
  const v04 = (over: Partial<Parameters<typeof buildCallProof>[0]> = {}) => proof({ decision: undefined, decisionEvent: "urn:via:event:d1", ...over });

  // v0.4 §15.3 (decided 2026-11-19): under a v0.4 policy the proof covers the digest of the tool's definition, as the
  // agent's own proof does.
  it("covers the tool's definition under a v0.4 policy: the receiver checks the call with the digest of the definition it serves", async () => {
    const call = { ...CALL, toolDigest: "sha256-def" };
    const token = v04({ call });
    const claims = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")) as { action_hash: string };
    expect(claims.action_hash).toBe(limitsActionHash({ mandate: MANDATE }, CALL.action, CALL.params, "sha256-def"));
    expect((await check(token, { call })).ok).toBe(true);
    const underPolicy = v04({ call, mandate: undefined, policy: "urn:via:policy:p1", policyDigest: "sha256-p" } as never);
    expect(JSON.parse(Buffer.from(underPolicy.split(".")[1]!, "base64url").toString("utf8")).action_hash).toBe(
      limitsActionHash({ policy: "urn:via:policy:p1" }, CALL.action, CALL.params, "sha256-def"),
    );
  });

  // v0.4 §15.7.2: an agent that proves no definition has a proof that names none, and says so.
  it("covers a call that names no definition under a v0.4 policy with the hash that says so", async () => {
    const call = { ...CALL, toolUnproven: true as const };
    const token = v04({ call });
    expect(JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")).action_hash).toBe(limitsUnprovenActionHash({ mandate: MANDATE }, CALL.action, CALL.params));
    expect((await check(token, { call })).ok).toBe(true);
    expect(await check(token, { call: CALL })).toEqual({ ok: false, reason: "action_hash_mismatch" });
  });

  // @refusal
  it.each([
    ["another definition of the tool", { ...CALL, toolDigest: "sha256-other" }],
    ["no definition named", CALL],
  ])("refuses a v0.4 proof for a call made from %s", async (_name, call) => {
    expect(await check(v04({ call: { ...CALL, toolDigest: "sha256-def" } }), { call })).toEqual({ ok: false, reason: "action_hash_mismatch" });
  });

  // v0.4 §15.8 (2026-12-18): the event that recorded the decision is `decisionEvent` under a v0.4 policy; a v0.3
  // proof keeps `decision`. Exactly one, by the kind of call.
  it("names the decision's event as `decisionEvent` under a v0.4 policy, and as `decision` under v0.3", async () => {
    const call = { ...CALL, toolDigest: "sha256-def" };
    const claimsOf = (token: string) => JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
    const under = claimsOf(v04({ call }));
    expect(under.decisionEvent).toBe("urn:via:event:d1");
    expect(under).not.toHaveProperty("decision");
    const read = await check(v04({ call }), { call });
    expect(read).toMatchObject({ ok: true, claims: { decisionEvent: "urn:via:event:d1" } });
    const before = claimsOf(proof());
    expect(before.decision).toBe("urn:via:event:d1");
    expect(before).not.toHaveProperty("decisionEvent");
  });

  // @refusal
  it("is not built with the other version's name for the decision's event, with both, or with neither", () => {
    const call = { ...CALL, toolDigest: "sha256-def" };
    expect(() => proof({ call })).toThrow(/names `decisionEvent`, and no `decision`/);
    expect(() => proof({ call, decisionEvent: "urn:via:event:d1" })).toThrow(/names `decisionEvent`, and no `decision`/);
    expect(() => proof({ call, decision: undefined })).toThrow(/names `decisionEvent`/);
    expect(() => proof({ decisionEvent: "urn:via:event:d1" })).toThrow(/names `decision`, and no `decisionEvent`/);
    expect(() => proof({ decision: undefined })).toThrow(/names `decision`/);
  });

  // @refusal a v0.3 proof is not read as a v0.4 one, nor the reverse, whatever its hash is over.
  it("refuses a token that names both events, or neither", async () => {
    const forge = (claims: Record<string, unknown>) => {
      const [h, p] = v04({ call: { ...CALL, toolDigest: "sha256-def" } }).split(".");
      const body = { ...(JSON.parse(Buffer.from(p!, "base64url").toString("utf8")) as Record<string, unknown>), ...claims };
      return `${h}.${Buffer.from(JSON.stringify(body)).toString("base64url")}.AAAA`;
    };
    for (const claims of [{ decision: "urn:via:event:d1" }, { decisionEvent: undefined }]) {
      expect(await check(forge(claims), { call: { ...CALL, toolDigest: "sha256-def" } })).toMatchObject({ ok: false });
    }
  });

  // @refusal
  it("refuses a jti seen before", async () => {
    const consumeJti = store();
    expect((await check(proof(), { consumeJti })).ok).toBe(true);
    expect(await check(proof(), { consumeJti })).toEqual({ ok: false, reason: "call_proof_replayed" });
  });

  // @invariant §16.16: the checks run in order, so a forged proof never spends its jti.
  it("never consumes a jti for a proof that fails an earlier check", async () => {
    const seen: string[] = [];
    await check(proof(), { call: { ...CALL, action: "withdraw" }, consumeJti: (j) => (seen.push(j), true) });
    expect(seen).toEqual([]);
  });
});

describe("§16.16 the platform signs: the decision token's verifier, and the record token", () => {
  const PLATFORM = "did:web:humanos.tech";
  const PVM = `${PLATFORM}#key-1`;
  const platformKey = generateEd25519Key();
  const platformSigner = { privateKey: platformKey.privateKey, verificationMethod: PVM };
  const resolveBoth = (vm: string) => (vm === PVM ? platformKey.publicKey : resolvePublicKey(vm));
  const ORG = "did:web:humanos.tech:org:acme";
  const SUB = "did:web:humanos.tech:agent:a1";
  const AGENT: AgentRecordSummary = {
    status: "active",
    assurance: "pop",
    binding: "custodial",
    bootstrapAnchor: "api_key",
    operator: { org: ORG, level: "verified", method: "kyb-registry", registrar: PLATFORM },
  };
  const decision = (over: Partial<Parameters<typeof buildCallProof>[0]> = {}) =>
    buildCallProof(
      { iss: PLATFORM, verifier: ORG, sub: SUB, aud: AUD, mandate: MANDATE, decision: "urn:via:event:d1", call: CALL, iat: IAT, jti: "j-1", ...over } as Parameters<typeof buildCallProof>[0],
      platformSigner,
    );
  const claimsOf = (t: string) => JSON.parse(Buffer.from(t.split(".")[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
  const checkWith = (token: unknown, over: Partial<Parameters<typeof verifyCallProof>[1]> = {}) =>
    verifyCallProof(token, { audience: AUD, resolvePublicKey: resolveBoth, call: CALL, consumeJti: store(), now: AT, trustedPlatforms: [PLATFORM], ...over });

  it("names the organization it verified for in verifier, accepted under a platform the receiver trusts", async () => {
    const r = await checkWith(decision());
    expect(r.ok && [r.claims.iss, r.claims.verifier]).toEqual([PLATFORM, ORG]);
  });

  // @refusal
  it.each([
    ["a platform the receiver does not list", () => decision(), []],
    ["a signer outside the list, naming no verifier", () => proof(), [PLATFORM]],
    ["a signer outside the list, naming a verifier", () => resign(proof(), (_h, c) => (c.verifier = ORG)), [PLATFORM]],
  ])("refuses a token from a signer the receiver does not trust — %s", async (_name, token, trustedPlatforms) => {
    expect(await checkWith(token(), { trustedPlatforms })).toEqual({ ok: false, reason: "issuer_untrusted" });
  });

  // @invariant §16.16: an untrusted signer's key is never fetched — a DID document anyone can publish proves nothing.
  it("never resolves the key of a signer it does not trust", async () => {
    const asked: string[] = [];
    await checkWith(proof(), { resolvePublicKey: (vm: string) => (asked.push(vm), resolveBoth(vm)) });
    expect(asked).toEqual([]);
  });

  it("gives the receiver the agent's record when the record token comes with it", async () => {
    const d = decision();
    const r = await checkWith(d, { agentRecord: buildAgentRecord(d, AGENT, platformSigner) });
    expect(r.ok && r.agent).toEqual(AGENT);
  });

  it("binds the record to its decision token: sub, aud, jti and its life are the token's own", () => {
    const d = decision({ ttlSeconds: 60 });
    const record = buildAgentRecord(d, AGENT, platformSigner);
    const header = JSON.parse(Buffer.from(record.split(".")[0]!, "base64url").toString("utf8"));
    const c = claimsOf(record);
    expect(header).toEqual({ alg: "EdDSA", typ: AGENT_RECORD_TYP, kid: PVM });
    expect(c).toEqual({ iss: PLATFORM, sub: SUB, aud: AUD, jti: "j-1", iat: IAT, exp: IAT + 60, agent: AGENT });
  });

  // v0.4 §15.8 (2026-12-18): for a call decided under a v0.4 policy the record names the key that made it and the
  // operator's accreditation in the names the decision's record uses.
  it("names the key and the operator's accreditation as the decision's record does, where they are given", async () => {
    const d = decision();
    const agent: AgentRecordSummary = { ...AGENT, keyId: `${SUB}#key-1`, root: "aws-nitro", verifiedAt: "2026-12-01T00:00:00.000Z" };
    const accreditation = { level: "verified" as const, method: "kyb-registry" as const, registrar: PLATFORM };
    const record = buildAgentRecord(d, agent, platformSigner, accreditation);
    expect(claimsOf(record)).toMatchObject({ agent, accreditation });
    const r = await checkWith(d, { agentRecord: record });
    expect(r).toMatchObject({ ok: true, agent, accreditation });
    // A record that names none says nothing of it, and writes no `null`.
    expect(claimsOf(buildAgentRecord(d, AGENT, platformSigner))).not.toHaveProperty("accreditation");
    const levelless = resign(record, (_h, c) => (c.accreditation = { method: "kyb-registry" }), platformKey.privateKey);
    expect(await checkWith(d, { agentRecord: levelless })).toEqual({ ok: false, reason: "agent_record_invalid" });
  });

  // @invariant §16.16: nothing in the record token names a person — only the summary's fields are signed.
  it("signs only the summary's fields, whatever else the record carries", () => {
    const record = buildAgentRecord(decision(), { ...AGENT, anchoredBy: { actor: "did:web:humanos.tech:user:u1" } } as AgentRecordSummary, platformSigner);
    expect(claimsOf(record).agent).toEqual(AGENT);
  });

  // @refusal
  it("refuses a call without a record token only when the receiver requires one", async () => {
    expect(await checkWith(decision(), { requireAgentRecord: true })).toEqual({ ok: false, reason: "agent_record_missing" });
    const r = await checkWith(decision());
    expect(r.ok && "agent" in r).toBe(false);
  });

  // @refusal
  it.each([
    ["a decision token in its place", (d: string) => d, "agent_record_invalid"],
    ["a status outside the spec's", (d: string) => resign(buildAgentRecord(d, AGENT, platformSigner), (_h, c) => ((c.agent as AgentRecordSummary).status = "paused" as never), platformKey.privateKey), "agent_record_invalid"],
    ["a platform the receiver does not trust", (d: string) => buildAgentRecord(d, AGENT, { privateKey: other.privateKey, verificationMethod: "did:web:other-platform.example#key-1" }), "agent_record_untrusted"],
    ["a signature by another key", (d: string) => resign(buildAgentRecord(d, AGENT, platformSigner), () => {}, other.privateKey), "agent_record_signature_invalid"],
    ["another call's record", () => buildAgentRecord(decision({ jti: "j-2" }), AGENT, platformSigner), "agent_record_mismatch"],
    ["a record outliving its decision token", (d: string) => resign(buildAgentRecord(d, AGENT, platformSigner), (_h, c) => (c.exp = IAT + 120), platformKey.privateKey), "agent_record_mismatch"],
    ["a record past its own life", (d: string) => resign(buildAgentRecord(d, AGENT, platformSigner), (_h, c) => (c.exp = IAT + 1), platformKey.privateKey), "agent_record_expired"],
  ])("refuses the record — %s", async (_name, record, reason) => {
    const d = decision({ ttlSeconds: 60 });
    expect(await checkWith(d, { agentRecord: record(d) })).toEqual({ ok: false, reason });
  });
});

describe("§16.16 redemption reads the decision token: signature and life, nothing spent", () => {
  const read = (token: unknown, now = AT) => readCallProof(token, { resolvePublicKey, now });

  it("reads a decision token whose signature and life hold, without its call or receiver", async () => {
    expect(await read(proof())).toMatchObject({ ok: true, claims: { iss: ISS, mandate: MANDATE, jti: "j-1" } });
  });

  // @refusal
  it.each([
    ["not a decision token", () => "not.a-jws", AT, "call_proof_invalid"],
    ["a signature by another key", () => resign(proof(), () => {}, other.privateKey), AT, "signature_invalid"],
    ["past its life", () => proof(), new Date((IAT + CALL_PROOF_MAX_LIFETIME + 31) * 1000), "call_proof_expired"],
  ])("refuses to read %s", async (_name, token, now, reason) => {
    expect(await read(token(), now)).toEqual({ ok: false, reason });
  });
});

describe("§2.1 outcomeParams — the outcome report, as the agent signs it", () => {
  // The golden vectors the platform's outcome-params.spec.ts and agent-sdk pin: a change of shape or key
  // order fails here instead of every report failing with action_hash_mismatch.
  it.each([
    ["failed, with the error", outcomeParams("urn:via:event:golden", "failed", "carrier timeout"), "sha256-4tU+bpbcVH3SreXW2ZiVj8QEQu58OnLZPc0MRfr7cfA="],
    ["completed", outcomeParams("urn:via:event:golden", "completed"), "sha256-2yRGCiqttP5rmvG/RjaNjsM4PPXcubQigkRRiAbYr9Q="],
  ])("hashes to the shared golden vector — %s", (_name, params, hash) => {
    expect(actionHash("urn:via:credential:golden", "report_outcome", params)).toBe(hash);
  });
});
