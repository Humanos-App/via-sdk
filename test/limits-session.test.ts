/** v0.4 §15.5.1, §15.5.2 — the session: whom a call is made for, whose mandate then counts, and the token that says so. */
import { describe, expect, it } from "vitest";
import {
  SESSION_KEYED_LIFETIME,
  SESSION_LIFETIME,
  SESSION_TYP,
  buildSession,
  generateEd25519Key,
  signRaw,
  looksLikeSession,
  verifySession,
} from "../src/index.js";
import {
  buildRule,
  decideLimits,
  exactCallConditions,
  limitsPolicyPublishIssues,
  mandateRequestRefusals,
  ruleDigest,
  toolDefinitionDigest,
  unpinnedInput,
  type LimitsDeps,
  type LimitsPolicy,
  type MandateLimits,
  type PolicyTool,
  type PresentedLimits,
  type ToolDefinition,
} from "../src/limits/index.js";

const SEND: ToolDefinition = {
  name: "send_money",
  description: "Send money to a recipient.",
  inputSchema: { type: "object", properties: { amount: { type: "number" }, to: { type: "string" }, tags: { type: "array", items: { type: "string" } } } },
};
const TOOL = "bank/send_money";
const HASH = toolDefinitionDigest(SEND);
const MARIA = "did:web:humanos.tech:user:maria";
const PEDRO = "did:web:humanos.tech:user:pedro";
const RUI = "did:web:humanos.tech:user:rui";
const AGENT = "did:web:humanos.tech:agent:neobank";
const SESSION = "urn:via:session:5b0c";
const rule = (conditions: Parameters<typeof buildRule>[0], otherwise?: "mandate") => buildRule(conditions, SEND.inputSchema, otherwise);

/** The neobank's policy: up to 100 passes; above, the person the call is made for approves. */
const UP_TO_100 = rule([{ left: "amount", op: "<=", value: 100 }], "mandate");
const policy = (entry: Partial<PolicyTool> = {}): LimitsPolicy => ({
  $id: "urn:via:policy:9d1c",
  type: "VIAPolicy",
  version: 4,
  default: "deny",
  tools: { [TOOL]: { effect: "allow", digest: HASH, consent: "session", rules: [UP_TO_100], ...entry } },
});
const pinning = (params: Record<string, unknown>, grantor = MARIA): PresentedLimits => {
  const pinned = exactCallConditions(params);
  if ("issue" in pinned) throw new Error(pinned.issue);
  const limits: MandateLimits = {
    description: { text: "Send 250 to João", lang: "en", author: "requester" },
    maxCalls: 1,
    // §15.6 (decided 2026-12-31) — it names the policy's rule the person was shown, which it lifts.
    tools: { [TOOL]: { digest: HASH, rules: pinned.rules.map((c) => rule(c)), lifts: [ruleDigest(UP_TO_100)] } },
  };
  return { id: "urn:via:credential:m1", grantor, limits };
};
const send = (params: Record<string, unknown>, mandate: PresentedLimits | undefined, deps: LimitsDeps = {}, p = policy()) =>
  decideLimits(p, { tool: TOOL, params, definition: SEND, agent: { did: AGENT }, madeFrom: HASH }, mandate, { isMember: (did) => did === RUI, ...deps });
const forMaria = { madeFor: { session: SESSION, person: MARIA } };
const BIG = { amount: 250, to: "João" };

describe("a tool only the session's person may grant (§15.5.1)", () => {
  it("is published with `consent: \"session\"`, which names no member", () => {
    expect(limitsPolicyPublishIssues(policy(), { definition: () => SEND, isMember: () => false })).toEqual([]);
  });

  it("decides a call that needs no approval as any other, in a session or outside one", async () => {
    expect(await send({ amount: 80, to: "João" }, undefined, forMaria)).toMatchObject({ outcome: "allow", on: "policy" });
    expect(await send({ amount: 80, to: "João" }, undefined)).toMatchObject({ outcome: "allow", on: "policy" });
  });

  // @refusal
  it("refuses `session_required` a call that needs the person's approval, made outside a session", async () => {
    expect(await send(BIG, undefined)).toMatchObject({ outcome: "deny", reason: "session_required", tool: TOOL });
    expect(await send(BIG, pinning(BIG))).toMatchObject({ outcome: "deny", reason: "session_required" });
    // A member signed in with a host is a person, and no session: the tool is not reached there either.
    expect(await send(BIG, pinning(BIG), { madeFor: { person: MARIA } })).toMatchObject({ outcome: "deny", reason: "session_required" });
  });

  it("asks for the person's approval in a session, then passes the exact call they approved", async () => {
    expect(await send(BIG, undefined, forMaria)).toMatchObject({ outcome: "deny", reason: "mandate_required", consent: "session" });
    expect(await send(BIG, pinning(BIG), forMaria)).toMatchObject({ outcome: "allow", on: "mandate" });
  });

  // @refusal the rule of §15.5.1: an approval opens a call only for the person who gave it.
  it.each([
    ["another person's session", { madeFor: { session: SESSION, person: PEDRO } }],
    ["a session whose person Humanos knows no DID for", { madeFor: { session: SESSION } }],
  ])("refuses `grantor_not_allowed` Maria's approval in %s", async (_case, deps) => {
    expect(await send(BIG, pinning(BIG), deps)).toMatchObject({ outcome: "deny", reason: "grantor_not_allowed" });
  });

  // @refusal
  it("refuses `session_required` a request for a mandate made outside a session", () => {
    const { limits } = pinning(BIG);
    expect(mandateRequestRefusals(policy(), { grantor: MARIA, limits })).toMatchObject([{ tool: TOOL, reason: "session_required" }]);
    expect(mandateRequestRefusals(policy(), { grantor: MARIA, limits, session: true })).toEqual([]);
  });
});

describe("whose approval counts, by what the policy says of the tool (§15.5, §15.5.1)", () => {
  // @refusal under `"any"` the approval rests on who the person is, so it follows the person.
  it("refuses under `any` an approval given by another person than the one the call is made for", async () => {
    const any = policy({ consent: "person" });
    expect(await send(BIG, pinning(BIG), forMaria, any)).toMatchObject({ outcome: "allow" });
    expect(await send(BIG, pinning(BIG), { madeFor: { session: SESSION, person: PEDRO } }, any)).toMatchObject({ outcome: "deny", reason: "grantor_not_allowed" });
    expect(await send(BIG, pinning(BIG), { madeFor: { person: PEDRO } }, any)).toMatchObject({ outcome: "deny", reason: "grantor_not_allowed" });
  });

  // @refusal an agent working for nobody would choose who is asked: under `any` it is not asked for.
  it("refuses `person_required` under `any` a call made for nobody", async () => {
    expect(await send(BIG, pinning(BIG), {}, policy({ consent: "person" }))).toMatchObject({ outcome: "deny", reason: "person_required" });
    expect(await send({ amount: 80, to: "João" }, undefined, {}, policy({ consent: "person" }))).toMatchObject({ outcome: "allow", on: "policy" });
  });

  it("counts a named approver's approval for a call made for someone else: it rests on their role", async () => {
    const finance = policy({ consent: undefined, approvers: [RUI] });
    expect(await send(BIG, pinning(BIG, RUI), { madeFor: { person: MARIA } }, finance)).toMatchObject({ outcome: "allow", on: "mandate" });
    expect(await send(BIG, pinning(BIG, MARIA), { madeFor: { person: MARIA } }, finance)).toMatchObject({ outcome: "deny", reason: "grantor_not_allowed" });
  });
});

describe("the rules that pin one call (§15.6)", () => {
  it("writes one rule of equality for each value the call carries, at any depth", () => {
    expect(exactCallConditions({ amount: 250, to: { iban: "PT50" } })).toEqual({
      rules: [[{ left: "amount", op: "==", value: 250 }], [{ left: "to.iban", op: "==", value: "PT50" }]],
    });
  });

  it("pins a list by its items, both ways, and their number", () => {
    expect(exactCallConditions({ tags: ["rent", "may"] })).toEqual({
      rules: [
        [{ left: "tags[]", op: "in", value: ["rent", "may"] }],
        [{ left: "tags", op: "includes_all", value: ["rent", "may"] }],
        [{ left: "tags", op: "==", value: 2, measure: "count" }],
      ],
    });
    // §15.11 — one item is an equality, as the issuer signs it; an empty list is pinned by its number alone.
    expect(exactCallConditions({ tags: ["rent"] })).toEqual({
      rules: [
        [{ left: "tags[]", op: "==", value: "rent" }],
        [{ left: "tags", op: "includes_all", value: ["rent"] }],
        [{ left: "tags", op: "==", value: 1, measure: "count" }],
      ],
    });
    expect(exactCallConditions({ tags: [] })).toEqual({ rules: [[{ left: "tags", op: "==", value: 0, measure: "count" }]] });
  });

  // @refusal
  it.each([
    ["an empty value", { to: null }],
    ["a list of objects", { lines: [{ price: 1 }] }],
  ])("says so when the call carries %s, which no rule can pin", (_case, params) => {
    expect(exactCallConditions(params)).toHaveProperty("issue");
  });

  // @invariant a rule passes when any of its conditions holds: a pin beside another condition is a way out.
  it("does not count a pin written beside another condition in the same rule", () => {
    const loose = [rule([{ left: "amount", op: "==", value: 250 }, { left: "amount", op: "<=", value: 100000 }])];
    expect(unpinnedInput(loose, { amount: 250 })).toBe("amount");
    expect(unpinnedInput([rule([{ left: "amount", op: "==", value: 250 }])], { amount: 250 })).toBeNull();
  });

  it("decides a call with a pinned list, and refuses one whose list differs", async () => {
    const call = { amount: 250, to: "João", tags: ["rent", "may"] };
    expect(await send(call, pinning(call), forMaria)).toMatchObject({ outcome: "allow" });
    expect(await send({ ...call, tags: ["rent"] }, pinning(call), forMaria)).toMatchObject({ outcome: "deny", reason: "rule_failed" });
    expect(await send({ ...call, tags: ["rent", "may", "x"] }, pinning(call), forMaria)).toMatchObject({ outcome: "deny", reason: "rule_failed" });
    expect(await send({ ...call, tags: [] }, pinning(call), forMaria)).toMatchObject({ outcome: "deny", reason: "rule_failed" });
    // One item, signed as an equality, and none: each opens the list it pinned and no other.
    for (const tags of [["rent"], []]) {
      const one = { ...call, tags };
      expect(await send(one, pinning(one), forMaria)).toMatchObject({ outcome: "allow" });
      expect(await send({ ...one, tags: ["other"] }, pinning(one), forMaria)).toMatchObject({ outcome: "deny", reason: "rule_failed" });
      expect(await send({ ...one, tags: ["rent", "may"] }, pinning(one), forMaria)).toMatchObject({ outcome: "deny", reason: "rule_failed" });
    }
  });
});

describe("the session's token (§15.5.2)", () => {
  const ISS = "did:web:humanos.tech";
  const VM = `${ISS}#key-1`;
  const key = generateEd25519Key();
  const signer = { privateKey: key.privateKey, verificationMethod: VM };
  const resolvePublicKey = (vm: string) => {
    if (vm !== VM) throw new Error("unknown key");
    return key.publicKey;
  };
  const IAT = 1_797_350_400;
  const at = (seconds: number) => new Date((IAT + seconds) * 1000);
  const open = (over: Partial<Parameters<typeof buildSession>[0]> = {}) => buildSession({ iss: ISS, agent: AGENT, person: MARIA, iat: IAT, jti: SESSION, ...over }, signer);
  const check = (token: unknown, now = at(60), over: Partial<Parameters<typeof verifySession>[1]> = {}) =>
    verifySession(token, { trustedIssuers: [ISS], resolvePublicKey, now, ...over });
  /** The same claims, signed again by the issuer's own key under another `typ`. */
  const retyped = (token: string, typ: string) => {
    const [h, c] = token.split(".");
    const header = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(h!, "base64url").toString("utf8")), typ })).toString("base64url");
    return `${header}.${c}.${Buffer.from(signRaw(new TextEncoder().encode(`${header}.${c}`), key.privateKey)).toString("base64url")}`;
  };

  it("names the session, the person, the agent acting for them, and when it ends", async () => {
    expect(await check(open())).toEqual({
      ok: true,
      claims: { iss: ISS, jti: SESSION, sub: MARIA, act: { sub: AGENT }, iat: IAT, exp: IAT + SESSION_LIFETIME.default },
    });
    expect(looksLikeSession(open())).toBe(true);
    expect(looksLikeSession("hmn_live_abc")).toBe(false);
    expect(JSON.parse(Buffer.from(open().split(".")[0]!, "base64url").toString("utf8"))).toEqual({ alg: "EdDSA", typ: SESSION_TYP, kid: VM });
  });

  it("names nobody when the agent works for nobody: an instance's certificate", async () => {
    const result = await check(open({ person: undefined, jkt: "Nz-thumb" }));
    expect(result).toMatchObject({ ok: true, claims: { cnf: { jkt: "Nz-thumb" }, exp: IAT + SESSION_KEYED_LIFETIME.default } });
    expect(result.ok && result.claims).not.toHaveProperty("sub");
  });

  // @refusal a session that names no key is short: a copied one works until it ends.
  it("is not issued for longer than its kind allows", () => {
    expect(SESSION_LIFETIME.max).toBe(3600);
    expect(SESSION_KEYED_LIFETIME.max).toBe(86_400);
    expect(() => open({ validFor: "PT1H1S" })).toThrow(/between 1 and 3600/);
    expect(() => open({ validFor: "PT1H" })).not.toThrow();
    expect(() => open({ jkt: "Nz", validFor: "P1D" })).not.toThrow();
    expect(() => open({ jkt: "Nz", validFor: "P1DT1S" })).toThrow(/between 1 and 86400/);
    expect(() => open({ validFor: "PT0S" })).toThrow(/between 1 and 3600/);
  });

  // §15.5.2, §15.11 — its life is a period: ISO 8601 with days, hours, minutes and seconds only.
  it("lives for the period it is given, written `validFor`", async () => {
    expect(await check(open({ validFor: "PT15M" }))).toMatchObject({ ok: true, claims: { exp: IAT + 900 } });
    expect(await check(open({ validFor: "PT90S" }))).toMatchObject({ ok: true, claims: { exp: IAT + 90 } });
  });

  // @refusal
  it.each(["15m", "900", "P1M", "PT0.5H", 900 as never, "ttl"])("refuses a life written %j", (validFor) => {
    expect(() => open({ validFor })).toThrow(/`validFor` is a period/);
  });

  // @refusal
  it.each([
    ["once its time is up", () => check(open(), at(SESSION_LIFETIME.default)), "session_expired"],
    ["from an issuer the verifier does not trust", () => check(open(), at(60), { trustedIssuers: ["did:web:other.example"] }), "session_untrusted"],
    ["whose claims were changed after it was signed", () => check(open().replace(/\.[^.]+\./, `.${Buffer.from(JSON.stringify({ iss: ISS, jti: SESSION, sub: PEDRO, act: { sub: AGENT }, iat: IAT, exp: IAT + 900 })).toString("base64url")}.`)), "session_signature_invalid"],
    ["that is not a session at all", () => check("not.a.token"), "session_malformed"],
    // v0.4 §15.11 (decided 2026-12-30): a reader checks a token's `typ`. Humanos signs several kinds under one DID; a
    // validly signed token of another type is no session.
    ["of another type, validly signed by the issuer", () => check(retyped(open(), "via-call-proof+jwt")), "session_malformed"],
  ])("refuses a session %s", async (_case, run, reason) => {
    expect(await run()).toEqual({ ok: false, reason });
  });
});
