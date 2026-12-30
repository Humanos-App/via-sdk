import type { ViaEvent } from "../src/types.js";
import { describe, it, expect, beforeAll } from "vitest";
import {
  generateEd25519Key,
  buildAccreditation,
  buildAffiliation,
  buildEvent,
  signEvent,
  claimValidUntil,
  verifyAccreditation,
  accreditationRank,
  meetsAccreditation,
  type Ed25519KeyPair,
} from "../src/index.js";

const AGENT = "did:web:humanos.tech:agent:atlas-7";
const ACME = "did:web:acme.com";
const REGISTRAR = "did:web:humanos.tech";
const VM_REG = `${REGISTRAR}#key-1`;
const VM_ACME = `${ACME}#key-1`;
const VM_EVIL = "did:web:evil.example#key-1";
const now = new Date("2026-07-23T12:00:00.000Z");

let registrar: Ed25519KeyPair, acme: Ed25519KeyPair, evil: Ed25519KeyPair;
const resolvePublicKey = async (vm: string) => {
  if (vm === VM_REG) return registrar.publicKey;
  if (vm === VM_ACME) return acme.publicKey;
  if (vm === VM_EVIL) return evil.publicKey;
  throw new Error(`unknown key ${vm}`);
};

beforeAll(() => {
  registrar = generateEd25519Key();
  acme = generateEd25519Key();
  evil = generateEd25519Key();
});

/** A registrar-signed "Acme is KYB-verified" — an ACCREDITED event on Acme's own chain (§18). */
function acmeVerified(over: Record<string, unknown> = {}): ViaEvent {
  const { id, status, ...rest } = over as { id?: string; status?: unknown };
  return buildAccreditation(
    {
      subject: (id as string) ?? ACME,
      level: "verified",
      method: "kyb_registry",
      subjectType: "organization",
      verifiedAt: "2026-01-01T00:00:00.000Z",
      // v0.4 §15.11 (decided 2026-12-30): a claim above `unverified` carries its period.
      validUntil: "2028-01-01T00:00:00.000Z",
      registrarDid: REGISTRAR,
      ...(rest as Record<string, never>),
      ...(status ? { status } : {}),
    } as never,
    { privateKey: registrar.privateKey, verificationMethod: VM_REG },
  );
}
/** Acme's own signature: "this agent operates for us" — the ∧ link. */
const acmeLink = (over: { subject?: string; org?: string; validUntil?: string } = {}) =>
  buildAffiliation(
    { subject: over.subject ?? AGENT, organization: over.org ?? ACME, ...(over.validUntil ? { validUntil: over.validUntil } : {}) },
    { privateKey: acme.privateKey, verificationMethod: VM_ACME },
  );

describe("operator ladder (ordinal)", () => {
  it("ranks unverified < domain < verified", () => {
    expect(accreditationRank("unverified")).toBeLessThan(accreditationRank("domain"));
    expect(accreditationRank("domain")).toBeLessThan(accreditationRank("verified"));
    expect(meetsAccreditation("verified", "domain")).toBe(true);
    expect(meetsAccreditation("domain", "verified")).toBe(false);
    expect(meetsAccreditation("domain", "domain")).toBe(true);
  });
});

describe("§18 O1–O4 + the ∧ composition", () => {
  it("honest: registrar credential ∧ org affiliation → verified, org attributed", async () => {
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: acmeVerified(), affiliation: acmeLink() }, { resolvePublicKey, now });
    expect(r.ok).toBe(true);
    expect(r.accreditation).toMatchObject({ level: "verified", method: "kyb_registry", organization: ACME });
  });

  // ── absence ≠ impersonation (the ❔ tier, must NOT be flagged) ──────────────
  it("no credential at all → unverified and PASSES (normal tier, not a failure)", async () => {
    const r = await verifyAccreditation({ agentDid: AGENT }, { resolvePublicKey, now });
    expect(r.ok).toBe(true);
    expect(r.accreditation.level).toBe("unverified");
    expect(r.reason).toBeUndefined();
  });

  it("verified credential but NO affiliation → floors at unverified, still passes", async () => {
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: acmeVerified() }, { resolvePublicKey, now });
    expect(r.ok).toBe(true);
    expect(r.accreditation.level).toBe("unverified"); // inheritance needs the org's own signature
    expect(r.reason).toBeUndefined();
  });

  // @invariant v0.3 §18.5 O1: a valid signature says who signed, not that the signer is a registrar.
  it("refuses an ACCREDITED the operator signed about itself — a correctly signed self-claim", async () => {
    const selfClaim = buildAccreditation(
      { subject: ACME, level: "verified", method: "kyb_registry", subjectType: "organization", registrar: "humanos", verifiedAt: "2026-01-01T00:00:00.000Z", validUntil: "2028-01-01T00:00:00.000Z", registrarDid: ACME } as never,
      { privateKey: acme.privateKey, verificationMethod: VM_ACME },
    );
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: selfClaim, affiliation: acmeLink() }, { resolvePublicKey, now });
    expect(r).toMatchObject({ ok: false, reason: "accreditation_signature_invalid" });
    expect(r.accreditation.level).toBe("unverified");
  });

  it("counts an ACCREDITED signed by the environment's own registrar DID", async () => {
    const r = await verifyAccreditation(
      { agentDid: AGENT, accreditation: acmeVerified(), affiliation: acmeLink() },
      { resolvePublicKey, now, registrarDid: REGISTRAR },
    );
    expect(r.ok).toBe(true);
  });

  // ── the inheritance spoof: presented-and-failed ⇒ ⚠️ ───────────────────────
  it("affiliation signed by someone OTHER than the named org → affiliation_invalid", async () => {
    const forged = buildAffiliation(
      { subject: AGENT, organization: ACME },
      { privateKey: evil.privateKey, verificationMethod: VM_EVIL }, // evil signs a claim about Acme
    );
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: acmeVerified(), affiliation: forged }, { resolvePublicKey, now });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("affiliation_invalid");
    expect(r.accreditation.level).toBe("unverified");
  });

  // v0.4 §15.11 (2026-12-18): an affiliation writes no `operator.relation`: an agent acts only for the organization
  // that operates it.
  it("an affiliation is the operator's own, and inherits as one", async () => {
    const plain = buildAffiliation({ subject: AGENT, organization: ACME }, { privateKey: acme.privateKey, verificationMethod: VM_ACME });
    expect(plain.credentialSubject.operator).toEqual({ organization: ACME });
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: acmeVerified(), affiliation: plain }, { resolvePublicKey, now });
    expect(r).toMatchObject({ ok: true, accreditation: { level: "verified" } });
  });

  it("affiliation naming a different org than the credential → affiliation_invalid", async () => {
    const other = buildAffiliation(
      { subject: AGENT, organization: "did:web:other.example" },
      { privateKey: acme.privateKey, verificationMethod: VM_ACME },
    );
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: acmeVerified(), affiliation: other }, { resolvePublicKey, now });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("affiliation_invalid");
  });

  it("affiliation for a DIFFERENT agent → affiliation_invalid", async () => {
    const r = await verifyAccreditation(
      { agentDid: AGENT, accreditation: acmeVerified(), affiliation: acmeLink({ subject: "did:web:humanos.tech:agent:someone-else" }) },
      { resolvePublicKey, now },
    );
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("affiliation_invalid");
  });

  // ── O1 forged accreditation ────────────────────────────────────────────────
  it("accreditation not signed by the registrar → operator_signature_invalid", async () => {
    // Signed with the wrong key while NAMING the registrar's verification method — a self-claimed
    // "verified". O1 resolves the vm it names and the signature does not check out.
    const selfClaimed = buildAccreditation(
      { subject: ACME, level: "verified", method: "kyb_registry", subjectType: "organization",
        registrar: "humanos", verifiedAt: "2026-01-01T00:00:00.000Z", validUntil: "2028-01-01T00:00:00.000Z", registrarDid: REGISTRAR } as never,
      { privateKey: evil.privateKey, verificationMethod: VM_REG },
    );
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: selfClaimed, affiliation: acmeLink() }, { resolvePublicKey, now });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("accreditation_signature_invalid");
  });

  it("tampered level (domain → verified) invalidates the signature", async () => {
    const cred = acmeVerified({ level: "domain", method: "dns_challenge" });
    const tampered = { ...cred, credentialSubject: { ...cred.credentialSubject,
      accreditation: { ...(cred.credentialSubject as never as { accreditation: object }).accreditation, level: "verified" } } } as never;
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: tampered, affiliation: acmeLink() }, { resolvePublicKey, now });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("accreditation_signature_invalid");
  });

  // ── O3 (v0.3 §18.2, §18.5): withdrawn for cause — no published list in v0.3 ──
  it("withdrawn for cause → accreditation_revoked with the reason", async () => {
    const cred = acmeVerified({ level: "unverified", method: undefined, verifiedAt: undefined, validUntil: undefined, withdrawal: { reason: "struck_off" } });
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: cred, affiliation: acmeLink() }, { resolvePublicKey, now });
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("accreditation_revoked");
    expect(r.revocationReason).toBe("struck_off");
  });

  it("refuses to build a withdrawal above the bottom rung", () => {
    expect(() => acmeVerified({ withdrawal: { reason: "fraud" } })).toThrow(/level unverified/);
  });

  // @refusal v0.4 §15.11 (decided 2026-12-30): a claim above `unverified` carries `verifiedAt` and `validUntil`, so
  // it cannot outlive the registrar's period; a withdrawal carries neither.
  it("refuses to build a claim above unverified with no `validUntil`, or a withdrawal with a period", () => {
    for (const level of [{ level: "verified" }, { level: "domain", method: "dns_challenge" }]) {
      expect(() => acmeVerified({ ...level, validUntil: undefined })).toThrow(/accreditation_invalid/);
    }
    expect(() => acmeVerified({ level: "unverified", method: undefined, validUntil: undefined, withdrawal: { reason: "fraud" } })).toThrow(/accreditation_invalid/);
    const withdrawn = acmeVerified({ level: "unverified", method: undefined, verifiedAt: undefined, validUntil: undefined, withdrawal: { reason: "fraud" } });
    const claim = (withdrawn.credentialSubject as unknown as { accreditation: Record<string, unknown> }).accreditation;
    expect(claim).toEqual({ level: "unverified", withdrawal: { reason: "fraud" } });
    // A plain `unverified`, no withdrawal, needs no period.
    expect(() => acmeVerified({ level: "unverified", method: undefined, validUntil: undefined })).not.toThrow();
  });

  // ── O4 decay ───────────────────────────────────────────────────────────────
  it("expired credential → operator_expired (identity decays)", async () => {
    const r = await verifyAccreditation(
      { agentDid: AGENT, accreditation: acmeVerified({ level: "domain", method: "dns_challenge", validUntil: "2026-04-01T00:00:00.000Z" }), affiliation: acmeLink() },
      { resolvePublicKey, now },
    );
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("accreditation_expired");
  });

  it("expired affiliation → affiliation_invalid", async () => {
    const r = await verifyAccreditation(
      { agentDid: AGENT, accreditation: acmeVerified(), affiliation: acmeLink({ validUntil: "2026-04-01T00:00:00.000Z" }) },
      { resolvePublicKey, now },
    );
    expect(r.ok).toBe(false);
    expect(r.reason).toBe("affiliation_invalid");
  });

  // @invariant v0.3 §18.2: the registrar is who signed. The claim does not restate it, and what a
  // rule reads as `accreditation.registrar` is the signer O1 just checked — never a self-given name.
  it("names the signer as the registrar, and writes no registrar into the claim", async () => {
    const event = acmeVerified();
    const claim = (event.credentialSubject as unknown as { accreditation: Record<string, unknown> }).accreditation;
    expect(claim).not.toHaveProperty("registrar");
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: event, affiliation: acmeLink() }, { resolvePublicKey, now });
    expect(r).toMatchObject({ ok: true, accreditation: { level: "verified", registrar: REGISTRAR } });
    // A claim that names itself something else: the signer still wins.
    const legacy = signEvent(
      buildEvent({
        subject: ACME, event: "ACTOR_ACCREDITED", issuer: REGISTRAR, previousEventDigest: null,
        validFrom: "2026-01-01T00:00:00.000Z",
        accreditation: { level: "verified", method: "kyb_registry", registrar: "a-name-it-gave-itself", verifiedAt: "2026-01-01T00:00:00.000Z" },
      }),
      { privateKey: registrar.privateKey, verificationMethod: VM_REG },
    );
    const old = await verifyAccreditation({ agentDid: AGENT, accreditation: legacy, affiliation: acmeLink() }, { resolvePublicKey, now });
    expect(old).toMatchObject({ ok: true, accreditation: { registrar: REGISTRAR } });
  });

  it("writes `validUntil`, never `expiresAt`", () => {
    const acc = acmeVerified({ validUntil: "2027-01-01T00:00:00.000Z" }).credentialSubject as unknown as { accreditation: Record<string, unknown> };
    expect(acc.accreditation).toMatchObject({ validUntil: "2027-01-01T00:00:00.000Z" });
    expect(acc.accreditation).not.toHaveProperty("expiresAt");
    const link = acmeLink({ validUntil: "2027-01-01T00:00:00.000Z" }).credentialSubject as unknown as { operator: Record<string, unknown> };
    expect(link.operator).toMatchObject({ validUntil: "2027-01-01T00:00:00.000Z" });
    expect(link.operator).not.toHaveProperty("expiresAt");
  });

  // @invariant Dropping a lapse's old name refuses the old claim — it is never read as one with no lapse, which
  // would hold an expired accreditation or affiliation valid forever.
  describe("a claim that names its lapse `expiresAt` is refused, never read as having none", () => {
    const signedBy = (event: ViaEvent, key: Ed25519KeyPair, vm: string) => signEvent(event, { privateKey: key.privateKey, verificationMethod: vm });
    const oldAccreditation = () =>
      signedBy(
        buildEvent({
          subject: ACME, event: "ACTOR_ACCREDITED", issuer: REGISTRAR, previousEventDigest: null, validFrom: "2026-01-01T00:00:00.000Z",
          accreditation: { level: "verified", method: "kyb_registry", subjectType: "organization", verifiedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2026-02-01T00:00:00.000Z" },
        }),
        registrar, VM_REG,
      );
    const oldLink = () =>
      signedBy(
        buildEvent({
          subject: AGENT, event: "ACTOR_AFFILIATED", issuer: ACME, previousEventDigest: null, validFrom: "2026-01-01T00:00:00.000Z",
          operator: { organization: ACME, expiresAt: "2026-02-01T00:00:00.000Z" },
        }),
        acme, VM_ACME,
      );

    it("an accreditation", async () => {
      const r = await verifyAccreditation({ agentDid: AGENT, accreditation: oldAccreditation(), affiliation: acmeLink() }, { resolvePublicKey, now });
      expect(r).toMatchObject({ ok: false, reason: "accreditation_signature_invalid", accreditation: { level: "unverified" } });
      expect(r.detail).toContain("expiresAt");
    });

    it("an affiliation", async () => {
      const r = await verifyAccreditation({ agentDid: AGENT, accreditation: acmeVerified(), affiliation: oldLink() }, { resolvePublicKey, now });
      expect(r).toMatchObject({ ok: false, reason: "affiliation_invalid", accreditation: { level: "unverified" } });
      expect(r.detail).toContain("expiresAt");
      const alone = await verifyAccreditation({ agentDid: AGENT, affiliation: oldLink() }, { resolvePublicKey, now });
      expect(alone).toMatchObject({ ok: false, reason: "affiliation_invalid" });
    });
  });

  // @invariant chapter 11.2: fail closed — an event of a version the SDK does not read, or of another kind, is no
  // accreditation and no affiliation, however well signed.
  describe("an accreditation or an affiliation of an unsupported version, or another kind, is refused", () => {
    const remarked = (event: ViaEvent, marker: string | undefined, key: Ed25519KeyPair, vm: string) => {
      const { proof: _p, ...unsigned } = event as ViaEvent & { proof?: unknown };
      const edited = { ...unsigned } as Record<string, unknown>;
      if (marker === undefined) delete edited.specVersion;
      else edited.specVersion = marker;
      return signEvent(edited as unknown as ViaEvent, { privateKey: key.privateKey, verificationMethod: vm });
    };

    it.each([["0.3"], ["0.2"], ["9.9"], [undefined]])("specVersion %s", async (marker) => {
      const acc = remarked(acmeVerified(), marker, registrar, VM_REG);
      const r = await verifyAccreditation({ agentDid: AGENT, accreditation: acc, affiliation: acmeLink() }, { resolvePublicKey, now });
      expect(r).toMatchObject({ ok: false, reason: "accreditation_signature_invalid" });
      expect(r.detail).toContain("spec_version_unsupported");
      const link = remarked(acmeLink(), marker, acme, VM_ACME);
      const a = await verifyAccreditation({ agentDid: AGENT, accreditation: acmeVerified(), affiliation: link }, { resolvePublicKey, now });
      expect(a).toMatchObject({ ok: false, reason: "affiliation_invalid" });
      expect(a.detail).toContain("spec_version_unsupported");
    });

    it("an event of another kind presented as the accreditation", async () => {
      const r = await verifyAccreditation({ agentDid: AGENT, accreditation: acmeLink(), affiliation: acmeLink() }, { resolvePublicKey, now });
      expect(r).toMatchObject({ ok: false, reason: "accreditation_signature_invalid", detail: "not an ACTOR_ACCREDITED event" });
    });
  });

  it("claimValidUntil reads `validUntil`", () => {
    expect(claimValidUntil({ validUntil: "2027-01-01T00:00:00.000Z" })).toBe("2027-01-01T00:00:00.000Z");
    expect(claimValidUntil({})).toBeUndefined();
    expect(claimValidUntil(undefined)).toBeUndefined();
    expect(claimValidUntil({ validUntil: 42 })).toBeUndefined();
  });

  // @invariant v0.3 §18.4: an agent never holds standing of its own — it inherits its operator's.
  it("refuses a credential about the agent itself, even registrar-signed", async () => {
    const direct = acmeVerified({ id: AGENT, subjectType: "individual", method: "kyc_doc" });
    const r = await verifyAccreditation({ agentDid: AGENT, accreditation: direct }, { resolvePublicKey, now });
    expect(r).toMatchObject({ ok: false, reason: "accreditation_misplaced" });
    expect(r.accreditation.level).toBe("unverified");
  });
});
