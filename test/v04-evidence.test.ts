// v0.4, decided 2026-12-10 — what a mandate for an agent carries and what it does not; a person's passkey result
// kept in `ACCEPT`; a member's in `confirmation`.
import { beforeAll, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import {
  agentRefsOf,
  authorizedDidsOf,
  buildChainedEvent,
  buildConfirmation,
  buildConsentMandate,
  buildPresentation,
  consentIssues,
  consentUnknownFields,
  isConsentMandate,
  acceptedBinding,
  verify,
  buildGrantorBinding,
  buildLimitsMandate,
  buildRule,
  credentialDigestOf,
  generateEd25519Key,
  generateP256Key,
  jwkThumbprint,
  limitsFromRequest,
  mandateLimitsIssues,
  mandateBodyTermsDigest,
  signES256,
  stampMandate,
  toolDefinitionDigest,
  verifyEvent,
  verifyKeptAssertion,
  type BoundKey,
  type BuildConsentMandateInput,
  type MandateLimitsRequest,
  type P256KeyPair,
  type ToolDefinition,
} from "../src/index.js";
import { carriesRemovedBox } from "../src/limits/consent.js";

const ORG = "did:web:acme.example";
const ANA = "did:web:humanos.tech:user:ana";
const AGENT = "did:web:humanos.tech:agent:support";
const TOOL = "stripe/create_refund";
const RP_ID = "humanos.tech";
const ORIGIN = "https://humanos.tech";
const HUMANOS = generateEd25519Key();
const ANA_KEY = generateEd25519Key();
const REFUND: ToolDefinition = { name: "create_refund", inputSchema: { type: "object", properties: { amount: { type: "number" } } } };

let passkey: P256KeyPair;
let agentKey: P256KeyPair;
beforeAll(async () => {
  passkey = await generateP256Key();
  agentKey = await generateP256Key();
});

/** A WebAuthn assertion as a passkey makes one: the challenge is `nonce · termsDigest`. */
async function assertion(key: P256KeyPair, nonce: string, termsDigest: string, origin = ORIGIN) {
  const authData = new Uint8Array(37);
  authData.set(new Uint8Array(createHash("sha256").update(RP_ID).digest()), 0);
  authData[32] = 0x05; // user-present and user-verified (v0.4 §15.2)
  const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: Buffer.from(`${nonce}.${termsDigest}`).toString("base64url"), origin }));
  const signed = new Uint8Array([...authData, ...createHash("sha256").update(clientData).digest()]);
  return {
    authenticatorDataB64: Buffer.from(authData).toString("base64url"),
    clientDataJSONB64: clientData.toString("base64url"),
    signatureB64: Buffer.from(await signES256(signed, key.privateJwk)).toString("base64url"),
  };
}

const resolved = (): BoundKey => ({ did: AGENT, keyId: `${AGENT}#key-1`, cnf: { jwk: agentKey.publicJwk }, assurance: "device", binding: "custodial", root: "tee", verifiedAt: Date.parse("2026-12-01T00:00:00Z") });
const mandateFor = (over: Record<string, unknown> = {}) =>
  buildLimitsMandate(
    {
      subjectOrg: ORG,
      grantor: ANA,
      authorizedDids: [ORG],
      authorizedAgents: [resolved()],
      limits: {
        description: { text: "Refund order 1182 to the customer, up to 120 EUR", lang: "en", author: "requester" },
        maxCalls: 1,
        tools: { [TOOL]: { digest: toolDefinitionDigest(REFUND), rules: [buildRule([{ left: "amount", op: "<=", value: 120 }], REFUND.inputSchema)] } },
      },
      review: { verdict: "unavailable" },
      validFrom: "2026-12-10T00:00:00.000Z",
      ...over,
    } as never,
    { definition: () => REFUND },
  );

describe("a mandate for an agent (§15.2)", () => {
  it("names each agent by its DID and its key, and copies nothing of the key", () => {
    const m = mandateFor();
    // §15.2 (2026-12-18): directly in the mandate, which has no `context` box.
    expect(m.credentialSubject.mandate.authorizedAgents).toEqual([{ did: AGENT, keyId: `${AGENT}#key-1` }]);
    expect(m.credentialSubject.mandate).not.toHaveProperty("context");
    expect(agentRefsOf(m)).toEqual([{ did: AGENT, keyId: `${AGENT}#key-1` }]);
    expect(authorizedDidsOf(m)).toEqual([ORG]);
  });

  // §15.11 (2026-12-18): the issuer publishes one window for every key; no field of the mandate sets one.
  it("carries no re-attest window, whatever its request holds", () => {
    const m = mandateFor({ maxAttestationStaleness: 600, authorizedAgents: [{ ...resolved(), maxAttestationStaleness: 60 }] });
    expect(agentRefsOf(m)).toEqual([{ did: AGENT, keyId: `${AGENT}#key-1` }]);
    expect(JSON.stringify(m)).not.toContain("maxAttestationStaleness");
  });

  // A mandate a pre-release build signed with the `context` box is refused before anything reads it (3.3, decided
  // 2026-12-21, Q18.3), so the box names nobody; and its window is gone (§15.11).
  it("reads nothing from the `context` box a pre-release build signed: the mandate is refused", () => {
    const m = mandateFor();
    const body = m.credentialSubject.mandate;
    const before = { ...m, credentialSubject: { ...m.credentialSubject, mandate: { ...body, authorizedDids: undefined, authorizedAgents: undefined, scope: "humanos.agent.tools", context: { authorizedDids: [ORG], authorizedAgents: [{ did: AGENT, keyId: `${AGENT}#key-1`, maxAttestationStaleness: 600 }] } } } };
    expect(carriesRemovedBox(before.credentialSubject.mandate)).toBe(true);
    expect(agentRefsOf(before as never)).toEqual([]);
    expect(authorizedDidsOf(before as never)).toEqual([]);
  });

  // @refusal the top-level lists are v0.4's: on a document marked 0.3 `authorizedDids` is no field, and authorizes
  // nobody. Its agents are still read, so it reads as binding them, never as binding none: a path that refuses an
  // agent's mandate still refuses it.
  it("reads who may use it only on a document marked 0.4, and its agents on any", () => {
    const m = mandateFor();
    const marked03 = { ...m, specVersion: "0.3" };
    expect(authorizedDidsOf(marked03 as never)).toEqual([]);
    expect(agentRefsOf(marked03 as never)).toEqual([{ did: AGENT, keyId: `${AGENT}#key-1` }]);
  });

  it("carries no grantorBinding and no credentialStatus, whatever its request holds", () => {
    const m = mandateFor({ grantorBinding: { grantor: ANA, method: "otp", channel: "email", verifiedAt: "x" }, credentialStatus: { id: "x" } });
    expect(m.credentialSubject.mandate).not.toHaveProperty("grantorBinding");
    expect(m).not.toHaveProperty("credentialStatus");
  });

  // §15.2 (2026-12-18): a v0.4 mandate carries no `scope`: nothing was decided from the label.
  it("carries no `scope`, whatever label its request carried", () => {
    expect(mandateFor({ scope: "humanos.pdf.signature" }).credentialSubject.mandate).not.toHaveProperty("scope");
  });

  // @refusal
  it("refuses an agent named by no DID, and a key that is not that agent's", () => {
    expect(() => mandateFor({ authorizedAgents: [{ keyId: `${AGENT}#key-1` }] })).toThrow(/requires did/);
    expect(() => mandateFor({ authorizedAgents: [{ did: AGENT, keyId: "did:web:other#key-1" }] })).toThrow(/not a key of did/);
  });
});

describe("the person's passkey result, kept in ACCEPT (§15.2)", () => {
  const build = async () => {
    const mandate = mandateFor();
    const termsDigest = mandateBodyTermsDigest(mandate as never);
    const signed = await assertion(passkey, "n-7", termsDigest);
    const binding = buildGrantorBinding(ANA, jwkThumbprint(passkey.publicJwk), "2026-12-10T10:00:00.000Z", termsDigest, { origin: ORIGIN }, signed);
    // v0.4 writes `passkey`; a v0.3 mandate's binding, built without the assertion, keeps the earlier name (#633).
    expect(binding.method).toBe("passkey");
    expect(buildGrantorBinding(ANA, "thumb", "2026-12-10T10:00:00.000Z", termsDigest).method).toBe("passkey");
    const accept = buildChainedEvent({
      subject: mandate.id,
      event: "ACCEPT",
      credential: mandate as never,
      grantorBinding: binding,
      previous: null,
      signer: { privateKey: ANA_KEY.privateKey, verificationMethod: `${ANA}#key-1` },
    });
    return { mandate, termsDigest, binding, accept };
  };

  it("is signed into the entry, with the assertion, and the mandate it names is unchanged by it", async () => {
    const { mandate, accept, binding } = await build();
    expect((await verifyEvent(accept, async () => ANA_KEY.publicKey)).valid).toBe(true);
    expect(accept.credentialSubject).toMatchObject({ event: "ACCEPT", grantorBinding: binding, credentialDigest: credentialDigestOf(mandate) });
    expect(binding.assertion).toEqual({ authenticatorData: expect.any(String), clientDataJSON: expect.any(String), signature: expect.any(String) });
    // The same bytes before the person accepted and after the stamp, less the stamp itself.
    const stamped = stampMandate(mandate, { privateKey: HUMANOS.privateKey, verificationMethod: "did:web:humanos.tech#key-1" });
    expect(credentialDigestOf(stamped)).toBe(accept.credentialSubject.credentialDigest);
  });

  it("is checked by a reader later, against the person's key, with nothing but the entry", async () => {
    const { binding } = await build();
    expect(await verifyKeptAssertion(binding, passkey.publicJwk, { rpId: RP_ID })).toEqual({ ok: true });
  });

  // @refusal
  it("refuses a binding whose digest is not the one the passkey signed", async () => {
    const { binding } = await build();
    expect(await verifyKeptAssertion({ ...binding, termsDigest: "sha256-other" }, passkey.publicJwk, { rpId: RP_ID })).toEqual({ ok: false, reason: "call_digest_mismatch" });
  });

  // @refusal
  it("refuses another key, another relying party and another page", async () => {
    const { binding } = await build();
    const other = await generateP256Key();
    expect((await verifyKeptAssertion(binding, other.publicJwk, { rpId: RP_ID })).ok).toBe(false);
    expect((await verifyKeptAssertion(binding, passkey.publicJwk, { rpId: "evil.example" })).ok).toBe(false);
    expect((await verifyKeptAssertion(binding, passkey.publicJwk, { rpId: RP_ID, origin: "https://evil.example" })).ok).toBe(false);
  });

  it("says so when no assertion was kept: the binding is then the issuer's word", async () => {
    const plain = buildGrantorBinding(ANA, jwkThumbprint(passkey.publicJwk), "2026-12-10T10:00:00.000Z", "sha256-t");
    expect(plain).not.toHaveProperty("assertion");
    expect(await verifyKeptAssertion(plain, passkey.publicJwk, { rpId: RP_ID })).toEqual({ ok: false, reason: "assertion_not_kept" });
  });
});

describe("a member's passkey result, kept as `confirmation` (§13.2)", () => {
  it("holds the key, the instant, the digest signed and the assertion, and a reader checks it", async () => {
    const termsDigest = "sha256-policy-version-8";
    const confirmation = buildConfirmation(jwkThumbprint(passkey.publicJwk), "2026-12-10T11:00:00.000Z", termsDigest, await assertion(passkey, "n-8", termsDigest));
    expect(Object.keys(confirmation).sort()).toEqual(["assertion", "cnf", "termsDigest", "verifiedAt"]);
    expect(await verifyKeptAssertion(confirmation, passkey.publicJwk, { rpId: RP_ID, origin: ORIGIN })).toEqual({ ok: true });
  });
});

describe("a requested mandate's rules: conditions in, the issuer generates the rest (§15.4)", () => {
  const request = (rules: unknown[]) =>
    ({
      description: { text: "Refund order 1182 to the customer, up to 120 EUR", lang: "en", author: "requester" },
      maxCalls: 1,
      tools: { [TOOL]: { digest: toolDefinitionDigest(REFUND), rules } },
    }) as MandateLimitsRequest;
  const ctx = { definition: () => REFUND };
  const upTo120 = { conditions: [{ left: "amount", op: "<=" as const, value: 120 }] };

  it("generates each rule's expression from its conditions, the same one an SDK would have built", () => {
    const limits = limitsFromRequest(request([upTo120]), ctx);
    expect(limits.tools[TOOL]!.rules).toEqual([buildRule(upTo120.conditions, REFUND.inputSchema)]);
    expect(mandateLimitsIssues(limits, ctx)).toEqual([]);
  });

  it("does not read an expression the request carries: what runs is what the conditions say", () => {
    const limits = limitsFromRequest(request([{ ...upTo120, expression: "true" }]), ctx);
    expect(limits.tools[TOOL]!.rules[0]!.expression).toBe(buildRule(upTo120.conditions, REFUND.inputSchema).expression);
    expect(limits.tools[TOOL]!.rules[0]!.expression).not.toBe("true");
  });

  // @refusal
  it("still refuses conditions the tool cannot carry, in words, once the limits are checked", () => {
    const limits = limitsFromRequest(request([{ conditions: [{ left: "nope", op: "<=", value: 1 }] }]), ctx);
    expect(mandateLimitsIssues(limits, ctx).join("; ")).toContain("the tool declares no such input");
  });
});

// Decided 2026-12-11 (Artur) — a person's consent changes shape with the rest of v0.4, and carries no rules.
describe("a person's consent under v0.4 (§15)", () => {
  const FIDELIDADE = "did:web:fidelidade.pt";
  const VM = "did:web:humanos.tech#key-1";
  const evidence = [{ id: "urn:via:evidence:9b2e", type: ["VIAEvidence"], mediaType: "application/pdf", digestSRI: "sha256-abc123" }] as never;
  const consent = (over: Partial<BuildConsentMandateInput> = {}) =>
    stampMandate(
      buildConsentMandate({ credentialId: "urn:via:credential:consent-1", subjectOrg: ORG, grantor: ANA, authorizedDids: [FIDELIDADE], evidence, validFrom: "2026-12-11T10:00:00.000Z", ...over }),
      { privateKey: HUMANOS.privateKey, verificationMethod: VM },
    );
  const present = (credential: ReturnType<typeof consent>) => buildPresentation({ credential, holder: "did:web:humanos.tech", privateKey: HUMANOS.privateKey, verificationMethod: VM });
  const deps = (over: Record<string, unknown> = {}) => ({
    verifier: { did: FIDELIDADE },
    resolvePublicKey: async () => HUMANOS.publicKey,
    loadCredentialRecord: async () => ({ status: "ACTIVE" as const, validFrom: "2026-12-11T10:00:00.000Z" }),
    loadActionVersion: async () => {
      throw new Error("a v0.4 consent has no action to load");
    },
    now: new Date("2026-12-12T00:00:00.000Z"),
    ...over,
  });

  // @refusal §7.6: a presentation bound to a verifier answers that verifier's challenge.
  it("is refused when bound to a verifier with no challenge", async () => {
    const bound = buildPresentation({ credential: consent(), holder: "did:web:humanos.tech", privateKey: HUMANOS.privateKey, verificationMethod: VM, domain: "fidelidade.pt" } as never);
    expect(await verify({ presentation: bound }, deps())).toMatchObject({ decision: "deny", reason: "vp_challenge_missing" });
  });

  it("is marked 0.4 and carries who, for whom and what was signed: no action, no enforcement, no binding", () => {
    const c = consent();
    expect(c.specVersion).toBe("0.4");
    // §15.2 (2026-12-18): no `scope`, no `context` box, and for a document no generated `description`: `evidence` pins what was signed.
    expect(c.credentialSubject.mandate).toEqual({ grantor: ANA, authorizedDids: [FIDELIDADE, ORG] });
    expect(c.evidence).toEqual(evidence);
    expect(isConsentMandate(c)).toBe(true);
    expect(consentIssues(c)).toEqual([]);
    expect(c.validFrom).toBe("2026-12-11T10:00:00.000Z");
  });

  it("keeps an authorization's own words and a number of uses where it was given them", () => {
    const m = consent({ description: { text: "Share my ID card with Fidelidade", lang: "en", author: "grantor" }, maxCalls: 3 }).credentialSubject.mandate;
    expect(m).toMatchObject({ description: { text: "Share my ID card with Fidelidade" }, maxCalls: 3 });
  });

  // @refusal §15.2 (2026-12-18): no sentence Humanos generated about a document or a form, no label, and v0.4's `proposedBy`.
  it("is not built with a generated description, a `scope`, or v0.3's `proposedBy`", () => {
    expect(() => consent({ description: { text: "Consent to sign contract.pdf", lang: "en", author: "issuer" } })).toThrow(/carries no generated description/);
    expect(() => consent({ scope: "humanos.pdf.signature" } as never)).toThrow(/carries no `scope`/);
    expect(() => consent({ description: { text: "Share my ID card", lang: "en", author: "requester", proposedBy: { actor: AGENT, adopted: true } } })).toThrow(/the proposer's DID alone/);
    expect(consent({ description: { text: "Share my ID card", lang: "en", author: "requester", proposedBy: AGENT } }).credentialSubject.mandate.description).toMatchObject({ proposedBy: AGENT });
  });

  // @refusal 3.3 (decided 2026-12-21, Q18.3): `scope` or the `context` box is refused, not read.
  it("is refused when it carries a `scope` or the `context` box", async () => {
    const c = consent();
    const shapes = [
      { grantor: ANA, scope: "humanos.credential.request", context: { authorizedDids: [FIDELIDADE, ORG] } },
      { grantor: ANA, authorizedDids: [FIDELIDADE, ORG], scope: "humanos.credential.request" },
      { grantor: ANA, context: { authorizedDids: [FIDELIDADE, ORG] } },
    ];
    for (const mandate of shapes) {
      const boxed = stampMandate({ ...c, proof: undefined, credentialSubject: { ...c.credentialSubject, mandate } } as never, { privateKey: HUMANOS.privateKey, verificationMethod: VM });
      expect(consentIssues(boxed).length).toBeGreaterThan(0);
      expect(await verify({ presentation: present(boxed) }, deps())).toMatchObject({ decision: "deny", reason: "consent_invalid" });
    }
  });

  it("is verified at a presentation with nothing to evaluate, and reports no enforcement", async () => {
    const r = await verify({ presentation: present(consent()) }, deps());
    expect(r).toEqual({ decision: "allow", credentialId: "urn:via:credential:consent-1", evaluations: [], specVersion: "0.4" });
  });

  // @refusal
  it.each([
    ["a verifier it does not name", { verifier: { did: "did:web:other.example" } }, "verifier_not_authorized"],
    ["a withdrawn consent", { loadCredentialRecord: async () => ({ status: "REVOKED" as const }) }, "credential_revoked"],
    ["one used as many times as it allowed", { loadCredentialRecord: async () => ({ status: "INACTIVE" as const, exhausted: true }) }, "max_calls_reached"],
    ["one past its end", { loadCredentialRecord: async () => ({ status: "ACTIVE" as const, validUntil: "2026-12-11T12:00:00.000Z" }) }, "credential_expired"],
  ])("is refused for %s", async (_case, over, reason) => {
    expect(await verify({ presentation: present(consent()) }, deps(over))).toMatchObject({ decision: "deny", reason });
  });

  // @refusal
  it("is not what a mandate for an agent is: that one is never presented", async () => {
    const agents = present(stampMandate(mandateFor(), { privateKey: HUMANOS.privateKey, verificationMethod: VM }) as never);
    expect(await verify({ presentation: agents }, deps({ verifier: { did: ORG } }))).toMatchObject({ decision: "deny", reason: "pop_invalid" });
  });

  // @refusal §15.8 (the `consent_invalid` row, 2026-12-30): a consent that carries `action`, `userParams`,
  // `enforcement`, `stepUp`, `grantorBinding`, `rules` or `tools` is `consent_invalid`. Until 2026-12-31 this test
  // expected `spec_version_unsupported` for all but `tools`, which the row no longer allows.
  // @refusal §15.7.3 (decided 2026-12-31): so is one carrying a field this verifier does not know (`purpose`).
  it.each(["action", "userParams", "enforcement", "stepUp", "grantorBinding", "rules", "tools", "purpose"])("is refused when marked 0.4 and carrying `%s`", async (field) => {
    const c = consent();
    const edited = { ...c, credentialSubject: { ...c.credentialSubject, mandate: { ...c.credentialSubject.mandate, [field]: field === "enforcement" ? "none" : {} } } };
    expect(consentIssues(edited as never)).toEqual([`it carries \`${field}\``]);
    const restamped = stampMandate({ ...edited, proof: undefined } as never, { privateKey: HUMANOS.privateKey, verificationMethod: VM });
    expect(await verify({ presentation: present(restamped) }, deps())).toMatchObject({ decision: "deny", reason: "consent_invalid" });
  });

  // @refusal §15.2, §15.8 (decided 2026-12-31): around its body a consent carries only the fields the specification
  // writes, and `credentialStatus`. W3C's `termsOfUse`, another top-level field, or a stranger in `credentialSubject`
  // is `consent_invalid`. The VP's own wrapping (`holder`, its proof) is not the credential's, and is not read so.
  it.each([
    ["termsOfUse", (c: Record<string, any>) => ({ ...c, termsOfUse: [{ type: "HolderPolicy", prohibition: [{ action: ["archival"] }] }] })],
    ["renewal", (c: Record<string, any>) => ({ ...c, renewal: { every: "P1M" } })],
    ["credentialSubject.role", (c: Record<string, any>) => ({ ...c, credentialSubject: { ...c.credentialSubject, role: "insurer" } })],
  ])("is refused when it carries `%s` around its body", async (path, edit) => {
    const edited = edit(consent()) as never;
    expect(consentUnknownFields(edited)).toEqual([path]);
    expect(isConsentMandate(edited)).toBe(false);
    const restamped = stampMandate({ ...(edited as object), proof: undefined } as never, { privateKey: HUMANOS.privateKey, verificationMethod: VM });
    expect(await verify({ presentation: present(restamped) }, deps())).toMatchObject({ decision: "deny", reason: "consent_invalid" });
  });

  // §15.2: a consent keeps v0.3's optional `credentialStatus`, and is verified with it.
  it("keeps `credentialStatus`, and is verified with it", async () => {
    const status = { id: "https://humanos.tech/status/1#7", type: "BitstringStatusListEntry" as const, statusPurpose: "revocation" as const, statusListIndex: "7", statusListCredential: "https://humanos.tech/status/1" };
    const c = consent({ credentialStatus: status });
    expect(c.credentialStatus).toEqual(status);
    expect(consentUnknownFields(c)).toEqual([]);
    expect(isConsentMandate(c)).toBe(true);
    expect(await verify({ presentation: present(c) }, deps())).toEqual({ decision: "allow", credentialId: c.id, evaluations: [], specVersion: "0.4" });
  });

  // §15.2 (decided 2026-12-31): the writer produces no field around the body the specification does not write.
  it("is not built with a field around its body the specification does not write, whatever its request holds", () => {
    const c = consent({ termsOfUse: [{ type: "HolderPolicy" }], renewal: { every: "P1M" } } as never);
    expect(Object.keys(c).sort()).toEqual(["@context", "credentialSubject", "evidence", "id", "issuer", "proof", "specVersion", "type", "validFrom"]);
    expect(consentUnknownFields(c)).toEqual([]);
  });

  it("has its binding in its ACCEPT, bound to the terms as signed, with the passkey's result to check", async () => {
    const c = consent();
    const termsDigest = mandateBodyTermsDigest(c as never);
    const signed = await assertion(passkey, "n-9", termsDigest);
    const binding = buildGrantorBinding(ANA, jwkThumbprint(passkey.publicJwk), "2026-12-11T10:05:00.000Z", termsDigest, { origin: ORIGIN }, signed);
    const accept = buildChainedEvent({ subject: c.id, event: "ACCEPT", credential: c as never, grantorBinding: binding, previous: null, signer: { privateKey: ANA_KEY.privateKey, verificationMethod: `${ANA}#key-1` } });
    const read = acceptedBinding(accept, c);
    expect(read).toEqual(binding);
    expect(await verifyKeptAssertion(read as never, passkey.publicJwk, { rpId: RP_ID, origin: ORIGIN })).toEqual({ ok: true });
    // Another consent's ACCEPT, or terms that moved since, bind nothing.
    expect(acceptedBinding(accept, consent({ credentialId: "urn:via:credential:consent-2" }))).toBeNull();
    expect(acceptedBinding(accept, { ...c, validUntil: "2030-01-01T00:00:00.000Z" })).toBeNull();
    // @refusal 3.9 (decided 2026-12-21, Q21): a binding that does not say when the person authenticated binds nothing.
    const { verifiedAt: _t, ...undated } = binding as unknown as Record<string, unknown>;
    const undatedAccept = { ...accept, credentialSubject: { ...accept.credentialSubject, grantorBinding: undated } } as unknown as typeof accept;
    expect(acceptedBinding(undatedAccept, c)).toBeNull();
  });

  // Decided 2026-12-11 (Artur): several people may sign the one consent, as v0.3 has it.
  describe("several grantors", () => {
    const BRUNO = "did:web:humanos.tech:user:bruno";
    const shared = () => consent({ grantor: [ANA, BRUNO] });
    const acceptBy = (who: string, c: ReturnType<typeof consent>, names = true) => {
      const binding = { ...buildGrantorBinding(who, "thumb", "2026-12-11T10:05:00.000Z"), ...(names ? {} : { grantor: undefined }) };
      return buildChainedEvent({ subject: c.id, event: "ACCEPT", credential: c as never, grantorBinding: binding as never, previous: null, signer: { privateKey: ANA_KEY.privateKey, verificationMethod: `${ANA}#key-1` } });
    };

    it("is a consent, presented and verified as one with a single grantor", async () => {
      const c = shared();
      expect(c.credentialSubject.mandate.grantor).toEqual([ANA, BRUNO]);
      expect(consentIssues(c)).toEqual([]);
      expect(await verify({ presentation: present(c) }, deps())).toMatchObject({ decision: "allow", specVersion: "0.4" });
    });

    it("binds each person by their own ACCEPT, which names them", () => {
      const c = shared();
      expect(acceptedBinding(acceptBy(ANA, c), c)).toMatchObject({ grantor: ANA });
      expect(acceptedBinding(acceptBy(BRUNO, c), c)).toMatchObject({ grantor: BRUNO });
    });

    // @refusal
    it("reads no binding from an ACCEPT that names nobody, or somebody the consent does not", () => {
      const c = shared();
      expect(acceptedBinding(acceptBy(ANA, c, false), c)).toBeNull();
      expect(acceptedBinding(acceptBy("did:web:humanos.tech:user:carla", c), c)).toBeNull();
    });

    // @refusal
    it.each([[[]], [[ANA]], [[ANA, ANA]], [[ANA, ""]], [""]])("refuses to build a consent whose grantor is %j", (grantor) => {
      expect(() => consent({ grantor: grantor as never })).toThrow(/names its grantor/);
    });
  });
});
