/**
 * Detail slots survive `buildChainedEvent` — the pass-through contract.
 *
 * `buildChainedEvent` re-lists every field it hands to `buildEvent`, and the caller's input is
 * assembled with spreads, which TypeScript does NOT excess-property-check. So a slot declared on
 * `BuildEventInput` but forgotten on `BuildChainedEventInput` compiles at every call site and is
 * silently dropped at build time. That is exactly what happened to `stepUp`: v0.3 §2.2 makes it a
 * MUST on a `VERIFICATION_APPROVED` that rested on a step-up, the platform was already forwarding
 * it (`credential.handler.ts`), and it reached none of the signed events.
 */
import { describe, it, expect, beforeAll } from "vitest";
import {
  generateEd25519Key,
  buildEvent,
  buildChainedEvent,
  buildIssuanceEvents,
  auditEventChain,
  walkEventChain,
  eventChainLink,
  buildLimitsOutcomeEvent,
  buildOtpGrantorBinding,
  RELEASE_1_FROM,
  SIGN_IN_RECORDED_FROM,
  eventFieldsIssue,
  DRAFT_LAPSED,
  REVOKE_REASONS,
  ACTOR_SUSPENDED_REASONS,
  KEY_REVOKED_REASONS,
  ACTOR_RETIRED_REASONS,
  ACTOR_ACCREDITED_REASONS,
  keyRevocationCascades,
  buildAccreditation,
  acceptedMandateEnd,
  ACCEPTED_MANDATE_LIFETIME_MS,
  signEvent,
  verifyEvent,
  type BuildEventInput,
  type BuildChainedEventInput,
  type Ed25519KeyPair,
} from "../src/index.js";

/**
 * Compile-time half: every `BuildEventInput` field must have a home on `BuildChainedEventInput`.
 * `previousEventDigest` is the one deliberate difference — the chained builder takes the prior SIGNED
 * event (`previous`) and computes the link itself.
 */
type Dropped = Exclude<keyof BuildEventInput, keyof BuildChainedEventInput | "previousEventDigest">;
const _everySlotHasAHome: Dropped extends never ? true : Dropped = true;

const SIGNER_DID = "did:web:humanos.tech";
const VM = "did:web:humanos.tech#key-1";
const URN = "urn:via:credential:0199a0d0-0000-7000-8000-000000000001";
/** A grantor's binding, which every `ACCEPT` carries (3.9; decided 2026-12-21, Q21). */
const BINDING = { grantor: "did:web:humanos.tech:user:ana", method: "otp", channel: "email", verifiedAt: "2026-12-21T10:00:00.000Z" } as const;

/** Who approved, and how: an `ACCEPT` is not built without it. */
const BOUND = buildOtpGrantorBinding("did:web:humanos.tech:user:ana", "email", "2026-12-01T00:00:00.000Z");

let platform: Ed25519KeyPair;
beforeAll(() => {
  platform = generateEd25519Key();
});

/** One value per detail slot, each distinguishable in the output. */
const DETAILS = {
  reason: "step_up_satisfied",
  evaluations: [{ rule: "amount_limit", result: "pass" as const }],
  targetVerifier: "did:web:verifier.example",
  agent: { keyId: "did:web:humanos.tech:agent:a#key-1", assurance: "hardware" as const, binding: "attested" as const },
  client: { declared: true, name: "Claude", version: "1" },
  revocationReason: "struck_off",
  operator: { organization: "did:web:acme.com" },
  accreditation: { level: "verified" },
  review: { id: "reys", version: "2026-09-14", verdict: "entailed" },
} satisfies Partial<BuildChainedEventInput>;

describe("buildChainedEvent detail pass-through", () => {
  it("carries every detail slot into credentialSubject", () => {
    const signed = buildChainedEvent({
      subject: URN,
      event: "VERIFICATION_APPROVED",
      previous: null,
      ...DETAILS,
      signer: { privateKey: platform.privateKey, verificationMethod: VM },
    });
    for (const [key, value] of Object.entries(DETAILS)) {
      expect(signed.credentialSubject[key as keyof typeof signed.credentialSubject]).toEqual(value);
    }
  });

  it("a detail is inside the signature, not beside it", async () => {
    const signed = buildChainedEvent({
      subject: URN,
      event: "VERIFICATION_APPROVED",
      previous: null,
      review: DETAILS.review,
      signer: { privateKey: platform.privateKey, verificationMethod: VM },
    });
    expect(signed.credentialSubject.review).toEqual(DETAILS.review);
    expect((await verifyEvent(signed, () => platform.publicKey)).valid).toBe(true);

    // Tampering with the detail breaks the proof.
    const forged = {
      ...signed,
      credentialSubject: { ...signed.credentialSubject, review: { ...DETAILS.review, verdict: "denied" } },
    };
    expect((await verifyEvent(forged, () => platform.publicKey)).valid).toBe(false);
  });

  // v0.3 §2 / §2.0: the signer is the issuer — by default whoever's key signs — and no `actor` is written.
  it("names the signer as issuer and writes no actor", () => {
    const signed = buildChainedEvent({
      subject: URN,
      event: "ISSUE",
      previous: null,
      signer: { privateKey: platform.privateKey, verificationMethod: VM },
    });
    expect(signed.issuer).toBe(SIGNER_DID);
    expect(signed.credentialSubject).not.toHaveProperty("actor");
  });

  // @refusal v0.3 §2: an event's `issuer` is its signer. `buildEvent` signs nothing, so it never
  // guesses one — it used to write Humanos, which a verifier refuses when another party signs.
  it("refuses to build an event with no issuer", () => {
    const input = { subject: URN, event: "ISSUE", previousEventDigest: null } as unknown as BuildEventInput;
    expect(() => buildEvent(input)).toThrow(/issuer/);
    expect(buildEvent({ ...input, issuer: "did:web:humanos.tech:user:ana" }).issuer).toBe("did:web:humanos.tech:user:ana");
  });

  // @refusal 4.1: an event's signer is its `issuer`; no event carries an `actor` or a `role`.
  it.each(["actor", "role"])("refuses to write %s", (name) => {
    expect(() =>
      buildChainedEvent({
        subject: URN,
        event: "ISSUE",
        previous: null,
        ...({ [name]: "x" } as object),
        signer: { privateKey: platform.privateKey, verificationMethod: VM },
      }),
    ).toThrow(/carries no/);
  });

  it("omits a slot that was not given (absence stays absence)", () => {
    const signed = buildChainedEvent({
      subject: URN,
      event: "ISSUE",
      previous: null,
      signer: { privateKey: platform.privateKey, verificationMethod: VM },
    });
    for (const key of Object.keys(DETAILS)) {
      expect(signed.credentialSubject).not.toHaveProperty(key);
    }
  });
});

// The audit row's `actor` is the signer — what the platform's API shows as "who asserted it".
describe("auditEventChain names each event's signer", () => {
  it("takes it from `issuer`", async () => {
    const signer = { privateKey: platform.privateKey, verificationMethod: VM };
    const issue = buildChainedEvent({ subject: URN, event: "ISSUE", previous: null, signer });
    const accept = buildChainedEvent({ subject: URN, event: "ACCEPT", grantorBinding: BOUND, previous: issue, signer });
    const audit = await auditEventChain(URN, [issue, accept], () => platform.publicKey);
    expect(audit.events.map((e) => e.actor)).toEqual([SIGNER_DID, SIGNER_DID]);
  });
});


// v0.4 §15.11 (2026-12-18) — a field with no value is absent, never `null`. `null` is read only on an event already
// signed with it: a first event's `previousEventDigest`.
describe("a first event's previousEventDigest (v0.4 §15.11)", () => {
  const signer = () => ({ privateKey: platform.privateKey, verificationMethod: VM });
  const key = () => platform.publicKey;

  it("is absent on an event marked 0.4, whether the caller passed null or nothing", () => {
    const base = { subject: URN, event: "VERIFICATION_APPROVED", issuer: SIGNER_DID, specVersion: "0.4" } as unknown as BuildEventInput;
    expect(buildEvent({ ...base, previousEventDigest: null }).credentialSubject).not.toHaveProperty("previousEventDigest");
    expect(buildEvent(base).credentialSubject).not.toHaveProperty("previousEventDigest");
    const chained = buildChainedEvent({ subject: URN, event: "VERIFICATION_APPROVED", specVersion: "0.4", previous: null, signer: signer() } as unknown as BuildChainedEventInput);
    expect(chained.specVersion).toBe("0.4");
    expect(chained.credentialSubject).not.toHaveProperty("previousEventDigest");
    // The outcome of a call decided under a v0.4 policy, first on its chain.
    const outcome = buildLimitsOutcomeEvent({ mandate: URN, outcome: "completed", viaEvent: "urn:via:event:d-1", issuer: SIGNER_DID }, signer());
    expect(outcome.specVersion).toBe("0.4");
    expect(outcome.credentialSubject).not.toHaveProperty("previousEventDigest");
  });

  it("is still written on a 0.4 event that has a predecessor", () => {
    const first = buildChainedEvent({ subject: URN, event: "VERIFICATION_APPROVED", specVersion: "0.4", previous: null, signer: signer() } as unknown as BuildChainedEventInput);
    const second = buildChainedEvent({ subject: URN, event: "CALL_COMPLETED", specVersion: "0.4", previous: first, signer: signer() } as unknown as BuildChainedEventInput);
    expect(second.credentialSubject.previousEventDigest).toBe(eventChainLink(first));
  });

  it("reads absent and null alike on a first event, and the link is over what was signed", async () => {
    const absent = buildChainedEvent({ subject: URN, event: "VERIFICATION_APPROVED", specVersion: "0.4", previous: null, signer: signer() } as unknown as BuildChainedEventInput);
    const nulled = buildChainedEvent({ subject: URN, event: "ISSUE", previous: null, signer: signer() });
    for (const first of [absent, nulled]) {
      const next = buildChainedEvent({ subject: URN, event: "ACCEPT", grantorBinding: BOUND, previous: first, signer: signer() });
      expect(await walkEventChain([first, next])).toEqual({ ok: true });
      const audit = await auditEventChain(URN, [first, next], key);
      expect(audit.ok).toBe(true);
      expect(audit.events.map((e) => e.chainLinkValid)).toEqual([true, true]);
    }
    // Absent stays absent: the signature and the next event's link are over the event as signed, so a copy given
    // a `null` it never carried is another document.
    expect((await verifyEvent(absent, key)).valid).toBe(true);
    const filled = { ...absent, credentialSubject: { ...absent.credentialSubject, previousEventDigest: null } };
    expect((await verifyEvent(filled, key)).valid).toBe(false);
    expect(eventChainLink(filled)).not.toBe(eventChainLink(absent));
  });

  // v0.4 §15.7 — a chain begun before the renames goes on after them: the old name is read where it was signed.
  it("walks a chain whose earlier events name their link `previousEvent`, as signed before the renames", async () => {
    const first = buildChainedEvent({ subject: URN, event: "ISSUE", previous: null, signer: signer() });
    const { proof: _proof, ...unsigned } = buildChainedEvent({ subject: URN, event: "ACCEPT", grantorBinding: BINDING, signer: signer() });
    const before = signEvent({ ...unsigned, credentialSubject: { ...unsigned.credentialSubject, previousEvent: eventChainLink(first) } } as never, signer());
    const after = buildChainedEvent({ subject: URN, event: "CALL_COMPLETED", specVersion: "0.4", previous: before, signer: signer() } as unknown as BuildChainedEventInput);

    expect(await walkEventChain([first, before, after])).toEqual({ ok: true });
    const audit = await auditEventChain(URN, [first, before, after], key);
    expect(audit.ok).toBe(true);
    expect(audit.events.map((e) => e.chainLinkValid)).toEqual([true, true, true]);
  });

  // @refusal an event naming its link twice names none: which one it meant is not for a reader to pick.
  it("refuses an event that names its link both ways", async () => {
    const first = buildChainedEvent({ subject: URN, event: "ISSUE", previous: null, signer: signer() });
    const { proof: _proof, ...unsigned } = buildChainedEvent({ subject: URN, event: "ACCEPT", grantorBinding: BINDING, previous: first, signer: signer() });
    const both = signEvent({ ...unsigned, credentialSubject: { ...unsigned.credentialSubject, previousEvent: eventChainLink(first) } } as never, signer());

    expect(await walkEventChain([first, both])).toEqual({ ok: false, reason: "previousEvent_mismatch_at_1" });
    expect((await auditEventChain(URN, [first, both], key)).events[1]!.chainLinkValid).toBe(false);
  });

  // @refusal after the first, absent and `null` are a broken link, as they always were.
  it("refuses a later event whose previousEventDigest is absent or null", async () => {
    const first = buildChainedEvent({ subject: URN, event: "ISSUE", previous: null, signer: signer() });
    for (const version of ["0.3", "0.4"] as const) {
      const unlinked = buildChainedEvent({ subject: URN, event: "ACCEPT", grantorBinding: BOUND, specVersion: version, signer: signer() } as unknown as BuildChainedEventInput);
      const nulled = buildChainedEvent({ subject: URN, event: "ACCEPT", grantorBinding: BOUND, specVersion: version, previous: null, signer: signer() } as unknown as BuildChainedEventInput);
      for (const later of [unlinked, nulled]) {
        expect(await walkEventChain([first, later])).toEqual({ ok: false, reason: "previousEvent_mismatch_at_1" });
        const audit = await auditEventChain(URN, [first, later], key);
        expect(audit.ok).toBe(false);
        expect(audit.events[1]!.chainLinkValid).toBe(false);
      }
    }
  });
});

describe("an event that ends or accepts a mandate says why, or who", () => {
  const input = (event: string, over: object = {}) => ({ subject: URN, event, issuer: SIGNER_DID, ...over }) as unknown as BuildEventInput;

  // v0.4 §15.8.1 (decided 2026-12-30, R1-4 with a code of its own): the issuer's CANCEL of a lapsed draft says
  // `draft_lapsed`, never `credential_expired`; an organization's says `withdrawn`.
  it("builds a REVOKE with each listed reason, a lapsed draft's CANCEL and an organization's", () => {
    for (const reason of REVOKE_REASONS) expect(buildEvent(input("REVOKE", { reason })).credentialSubject.reason).toBe(reason);
    expect(buildEvent(input("CANCEL", { reason: DRAFT_LAPSED })).credentialSubject.reason).toBe("draft_lapsed");
    expect(buildEvent(input("CANCEL", { reason: "withdrawn" })).credentialSubject.reason).toBe("withdrawn");
  });

  // @refusal
  it.each([
    ["a REVOKE with no reason", "REVOKE", {}],
    ["a REVOKE with a reason outside the list", "REVOKE", { reason: "changed my mind" }],
    ["a CANCEL with no reason", "CANCEL", {}],
    ["a CANCEL with a reason outside the list", "CANCEL", { reason: "credential_expired" }],
    ["an ACCEPT with no grantorBinding", "ACCEPT", {}],
    ["an ACTOR_SUSPENDED with no reason", "ACTOR_SUSPENDED", {}],
    ["an ACTOR_SUSPENDED with a reason outside the list", "ACTOR_SUSPENDED", { reason: "review" }],
  ])("does not build %s", (_case, event, over) => {
    expect(() => buildEvent(input(event, over))).toThrow();
  });

  // v0.4 §15.2 (decided 2026-12-14, placed 2026-12-30): the end of a mandate for an agent with none of its own is on the ACCEPT.
  it("writes a mandate's end on its ACCEPT only, in UTC with milliseconds", () => {
    const accept = buildEvent({ ...input("ACCEPT", { grantorBinding: { grantor: "did:web:humanos.tech:user:ana", method: "passkey", verifiedAt: "2026-12-30T09:00:00.000Z" } }), validUntil: "2026-12-31T10:00:00+01:00" } as never);
    expect(accept.credentialSubject).toMatchObject({ event: "ACCEPT", validUntil: "2026-12-31T09:00:00.000Z" });
    expect(() => buildEvent(input("REJECT", { validUntil: "2026-12-31T09:00:00.000Z" }))).toThrow(/only an ACCEPT/);
    expect(() => buildEvent(input("REVOKE", { reason: "requested", validUntil: "2026-12-31T09:00:00.000Z" }))).toThrow(/only an ACCEPT/);
  });

  it("ends a mandate for an agent with no end of its own 24 hours after the approval, and leaves any other alone", () => {
    const forAgent = { credentialSubject: { mandate: { authorizedAgents: [{ did: "did:web:humanos.tech:agent:a", keyId: "did:web:humanos.tech:agent:a#key-1" }] } } };
    expect(acceptedMandateEnd(forAgent, "2026-12-30T09:00:00.000Z")).toBe("2026-12-31T09:00:00.000Z");
    expect(ACCEPTED_MANDATE_LIFETIME_MS).toBe(86_400_000);
    expect(acceptedMandateEnd({ ...forAgent, validUntil: "2027-01-01T00:00:00.000Z" }, "2026-12-30T09:00:00.000Z")).toBeUndefined();
    expect(acceptedMandateEnd({ credentialSubject: { mandate: {} } }, "2026-12-30T09:00:00.000Z")).toBeUndefined();
  });

  it("writes that end on the ACCEPT when it issues one, and none on a REJECT", () => {
    const k = generateEd25519Key();
    const party = (actor: string, at: string) => ({ actor, verificationMethod: `${actor}#key-1`, privateKey: k.privateKey, at });
    const ana = "did:web:humanos.tech:user:ana";
    const binding = { grantor: ana, method: "passkey", verifiedAt: "2026-12-30T09:00:00.000Z" } as never;
    const mandate = { id: URN, credentialSubject: { id: "did:web:acme.example", mandate: { grantor: ana, authorizedAgents: [{ did: "did:web:humanos.tech:agent:a", keyId: "did:web:humanos.tech:agent:a#key-1" }] } } } as never;
    const stamp = { verificationMethod: VM, privateKey: k.privateKey };
    const accepted = buildIssuanceEvents({ mandate, issuer: party(SIGNER_DID, "2026-12-30T08:00:00.000Z"), grantors: [{ ...party(ana, "2026-12-30T09:00:00.000Z"), accepted: true, grantorBinding: binding }], stamp });
    expect(accepted.events[1]!.credentialSubject).toMatchObject({ event: "ACCEPT", validUntil: "2026-12-31T09:00:00.000Z" });
    const rejected = buildIssuanceEvents({ mandate, issuer: party(SIGNER_DID, "2026-12-30T08:00:00.000Z"), grantors: [{ ...party(ana, "2026-12-30T09:00:00.000Z"), accepted: false }], stamp });
    expect(rejected.events[1]!.credentialSubject).not.toHaveProperty("validUntil");
  });

  // @refusal v0.4 §15.8 (decided 2026-12-30, #588): a recovery's KEY_ROTATED names who made it.
  it("writes a recovery only with the admin who made it and their passkey's confirmation", () => {
    const confirmation = { cnf: { jkt: "pk" }, verifiedAt: "2026-12-30T09:00:00.000Z", termsDigest: "sha256-t", assertion: { authenticatorData: "a", clientDataJSON: "c", signature: "s" } };
    const rotation = { predecessorId: "did:web:humanos.tech:agent:a#key-1", keyId: "did:web:humanos.tech:agent:a#key-2", authorizedBy: "did:web:acme.example" };
    const ana = "did:web:humanos.tech:user:ana";
    expect(buildEvent(input("KEY_ROTATED", { ...rotation, recoveredBy: ana, confirmation })).credentialSubject).toMatchObject({ authorizedBy: "did:web:acme.example", recoveredBy: ana, confirmation });
    expect(() => buildEvent(input("KEY_ROTATED", { ...rotation, confirmation }))).toThrow(/recoveredBy/);
    expect(() => buildEvent(input("KEY_ROTATED", { ...rotation, recoveredBy: ana }))).toThrow(/confirmation/);
    // An agent's own rotation is no recovery, and names none of them: its `authorizedBy` is the key whose proof it was
    // (v0.3 §16.5), or it names none.
    const { authorizedBy: _by, ...own } = rotation;
    expect(buildEvent(input("KEY_ROTATED", own)).credentialSubject).not.toHaveProperty("recoveredBy");
    const selfService = { ...rotation, authorizedBy: rotation.predecessorId };
    expect(buildEvent(input("KEY_ROTATED", selfService)).credentialSubject).toMatchObject({ authorizedBy: rotation.predecessorId });
  });

  // v0.4 §15.8.1 (decided 2026-12-30): each `ACTOR_SUSPENDED` carries one of its kind's codes.
  it("builds an ACTOR_SUSPENDED with each listed reason", () => {
    expect([...ACTOR_SUSPENDED_REASONS]).toEqual(["fraud_suspected", "legal_hold", "key_compromised", "requested", "absorbed_suspended"]);
    for (const reason of ACTOR_SUSPENDED_REASONS) expect(buildEvent(input("ACTOR_SUSPENDED", { reason })).credentialSubject.reason).toBe(reason);
  });

  // v0.4 §15.8.1 (decided 2026-12-31): a `KEY_REVOKED` says why, as a code; an `ACTOR_RETIRED` and an
  // `ACTOR_ACCREDITED` may, and only with a listed one.
  it("builds a KEY_REVOKED with each listed reason, and a retirement and an accreditation with or without one", () => {
    expect([...KEY_REVOKED_REASONS]).toEqual(["key_compromised", "fork_detected", "rotation_ended", "passkey_deactivated", "actor_merged", "withdrawn"]);
    for (const reason of KEY_REVOKED_REASONS) expect(buildEvent(input("KEY_REVOKED", { keyId: "k1", reason })).credentialSubject.reason).toBe(reason);
    expect([...ACTOR_RETIRED_REASONS]).toEqual(["domain_changed", "requested"]);
    expect(buildEvent(input("ACTOR_RETIRED", { reason: "requested" })).credentialSubject.reason).toBe("requested");
    expect(buildEvent(input("ACTOR_RETIRED", { reason: "domain_changed", succeededBy: "did:web:acme-group.example" })).credentialSubject).toMatchObject({ reason: "domain_changed", succeededBy: "did:web:acme-group.example" });
    // A merge's retirement carries none: its `succeededBy` says why.
    expect(buildEvent(input("ACTOR_RETIRED", { succeededBy: "did:web:humanos.tech:user:ana", keySuccession: { k1: "k3" } })).credentialSubject).not.toHaveProperty("reason");
    expect(buildEvent(input("ACTOR_RETIRED")).credentialSubject).not.toHaveProperty("reason");
    expect([...ACTOR_ACCREDITED_REASONS]).toEqual(["renewed", "graduated", "domain_replaced", "domain_record_missing"]);
    const claim = { accreditation: { level: "domain", method: "dns", verifiedAt: "2026-12-31T09:00:00.000Z", validUntil: "2027-12-31T09:00:00.000Z" } };
    for (const reason of ACTOR_ACCREDITED_REASONS) expect(buildEvent(input("ACTOR_ACCREDITED", { ...claim, reason })).credentialSubject.reason).toBe(reason);
    expect(buildEvent(input("ACTOR_ACCREDITED", claim)).credentialSubject).not.toHaveProperty("reason");
  });

  // @refusal v0.4 §15.8.1 (decided 2026-12-31): a writer writes only a listed code, and a KEY_REVOKED always one.
  it.each([
    ["a KEY_REVOKED with no reason", "KEY_REVOKED", { keyId: "k1" }, /reason_required/],
    ["a KEY_REVOKED with free text", "KEY_REVOKED", { keyId: "k1", reason: "compromised: authorized by k0" }, /key_compromised/],
    ["an ACTOR_RETIRED with a reason outside the list", "ACTOR_RETIRED", { reason: "retired from the dashboard" }, /domain_changed, requested/],
    ["a merge's ACTOR_RETIRED that says `requested`", "ACTOR_RETIRED", { reason: "requested", succeededBy: "did:web:humanos.tech:user:ana" }, /succeededBy/],
    ["an ACTOR_ACCREDITED with a reason outside the list", "ACTOR_ACCREDITED", { reason: "renewal" }, /renewed, graduated/],
  ])("does not build %s", (_case, event, over, message) => {
    expect(() => buildEvent(input(event, over))).toThrow(message);
  });

  // v0.4 §15.8.1, v0.3 §16.5 (decided 2026-12-31): the cascade is read from the code, never from words.
  it("revokes what a key authorized only for `key_compromised` and `fork_detected`", () => {
    expect(KEY_REVOKED_REASONS.filter(keyRevocationCascades)).toEqual(["key_compromised", "fork_detected"]);
    for (const reason of [undefined, "", "compromised: authorized by k0", "fork_evidence: …", "a_later_code", 1]) expect(keyRevocationCascades(reason)).toBe(false);
  });

  it("writes an accreditation's reason through its builder, and refuses one outside the list", () => {
    const registrar = generateEd25519Key();
    const signer = { privateKey: registrar.privateKey, verificationMethod: `${SIGNER_DID}#key-1` };
    const at = { subject: "did:web:acme.example", level: "domain" as const, method: "dns", validUntil: "2027-12-31T09:00:00.000Z", registrarDid: SIGNER_DID };
    expect(buildAccreditation({ ...at, reason: "renewed" }, signer).credentialSubject.reason).toBe("renewed");
    expect(buildAccreditation(at, signer).credentialSubject).not.toHaveProperty("reason");
    expect(() => buildAccreditation({ ...at, reason: "renewal" as never }, signer)).toThrow(/renewed, graduated/);
  });

  // @refusal v0.4 §15.8.1 (decided 2026-12-30): `draft_lapsed` is the only CANCEL the mandate's issuer signs, and
  // an organization's never says it.
  it("writes `draft_lapsed` only on the issuer's CANCEL, and no other CANCEL by the issuer", () => {
    const mandate = { id: URN, issuer: SIGNER_DID, credentialSubject: { id: "did:web:acme.example" } };
    const ORG = "did:web:acme.example";
    expect(buildEvent(input("CANCEL", { reason: DRAFT_LAPSED, credential: mandate })).credentialSubject.reason).toBe("draft_lapsed");
    expect(buildEvent(input("CANCEL", { issuer: ORG, reason: "withdrawn", credential: mandate })).credentialSubject.reason).toBe("withdrawn");
    expect(() => buildEvent(input("CANCEL", { issuer: ORG, reason: DRAFT_LAPSED, credential: mandate }))).toThrow(/only the issuer's/);
    expect(() => buildEvent(input("CANCEL", { reason: "withdrawn", credential: mandate }))).toThrow(/only the issuer's/);
  });
});

// A kind's required fields: a writer refuses to build the event, a reader refuses it signed.
describe("a kind's required fields", () => {
  const signer = () => ({ privateKey: platform.privateKey, verificationMethod: VM });
  const key = () => platform.publicKey;
  /** Sign `e` with a field taken out after it was built: what another writer could have signed. */
  const signedWithout = (e: ReturnType<typeof buildEvent>, field: string) => {
    const { [field]: _gone, ...cs } = e.credentialSubject as unknown as Record<string, unknown>;
    return signEvent({ ...e, credentialSubject: cs } as unknown as ReturnType<typeof buildEvent>, signer());
  };

  // @refusal 4.6 (decided 2026-12-21, Q22): every early end of a mandate says why.
  // @refusal v0.4 §15.8.1, §15.8 (decided 2026-12-31): the code is `reason_required`, from the writer and the reader.
  it("refuses a REVOKE without a reason, and reads a code it does not know", async () => {
    const base = { subject: URN, event: "REVOKE", issuer: SIGNER_DID, previousEventDigest: null } as unknown as BuildEventInput;
    expect(() => buildEvent(base)).toThrow(/reason_required/);
    expect(() => buildEvent({ ...base, reason: "" })).toThrow(/reason_required/);
    const revoke = buildEvent({ ...base, reason: "withdrawn" });
    expect(revoke.credentialSubject.reason).toBe("withdrawn");
    expect(await verifyEvent(signEvent(revoke, signer()), key)).toEqual({ valid: true });
    // A code added later is still a reason: shown, not refused (4.5). A writer writes only a listed code (v0.4
    // §15.8.1), so the later code is signed as another writer would have signed it.
    const later = { ...revoke, credentialSubject: { ...revoke.credentialSubject, reason: "a_later_code" } } as ReturnType<typeof buildEvent>;
    expect(await verifyEvent(signEvent(later, signer()), key)).toEqual({ valid: true });
    expect(await verifyEvent(signedWithout(revoke, "reason"), key)).toEqual({ valid: false, reason: "reason_required" });
  });

  // @refusal v0.4 §15.8.1 (decided 2026-12-30): "a `CANCEL` without a reason is refused", as a REVOKE's is;
  // `reason_required` (decided 2026-12-31).
  it("refuses a CANCEL signed without a reason, and reads a code it does not know", async () => {
    const base = { subject: URN, event: "CANCEL", issuer: SIGNER_DID, previousEventDigest: null } as unknown as BuildEventInput;
    expect(() => buildEvent(base)).toThrow(/reason_required/);
    const cancel = buildEvent({ ...base, reason: "withdrawn" });
    expect(await verifyEvent(signEvent(cancel, signer()), key)).toEqual({ valid: true });
    expect(await verifyEvent(signedWithout(cancel, "reason"), key)).toEqual({ valid: false, reason: "reason_required" });
    const later = { ...cancel, credentialSubject: { ...cancel.credentialSubject, reason: "a_later_code" } } as ReturnType<typeof buildEvent>;
    expect(await verifyEvent(signEvent(later, signer()), key)).toEqual({ valid: true });
  });

  // @refusal v0.4 §15.8.1, §15.8 (decided 2026-12-31): "a `KEY_REVOKED` without one is refused `reason_required`".
  it("refuses a KEY_REVOKED signed without a reason, and reads a code it does not know", async () => {
    const base = { subject: "did:web:humanos.tech:agent:a", event: "KEY_REVOKED", issuer: SIGNER_DID, previousEventDigest: null, keyId: "did:web:humanos.tech:agent:a#key-1" } as unknown as BuildEventInput;
    expect(() => buildEvent(base)).toThrow(/reason_required/);
    const revoked = buildEvent({ ...base, reason: "rotation_ended" });
    expect(await verifyEvent(signEvent(revoked, signer()), key)).toEqual({ valid: true });
    expect(await verifyEvent(signedWithout(revoked, "reason"), key)).toEqual({ valid: false, reason: "reason_required" });
    const later = { ...revoked, credentialSubject: { ...revoked.credentialSubject, reason: "a_later_code" } } as ReturnType<typeof buildEvent>;
    expect(await verifyEvent(signEvent(later, signer()), key)).toEqual({ valid: true });
  });

  // v0.4 §15.8.1 — a reader shows a code it does not know and decides nothing from it: a retirement or an
  // accreditation signed with one still verifies.
  it("reads a retirement and an accreditation signed with a code it does not know", async () => {
    const retired = buildEvent({ subject: "did:web:acme.example", event: "ACTOR_RETIRED", issuer: SIGNER_DID, previousEventDigest: null, reason: "requested" } as unknown as BuildEventInput);
    const later = { ...retired, credentialSubject: { ...retired.credentialSubject, reason: "a_later_code" } } as ReturnType<typeof buildEvent>;
    expect(await verifyEvent(signEvent(later, signer()), key)).toEqual({ valid: true });
    const { reason: _r, ...none } = retired.credentialSubject as unknown as Record<string, unknown>;
    expect(await verifyEvent(signEvent({ ...retired, credentialSubject: none } as unknown as ReturnType<typeof buildEvent>, signer()), key)).toEqual({ valid: true });
  });

  // @refusal 1.8 (decided 2026-12-21, E6): an event without `proof` is refused as one whose signature does not verify.
  it("refuses an event with no proof as one whose signature does not verify", async () => {
    const revoke = buildEvent({ subject: URN, event: "REVOKE", issuer: SIGNER_DID, previousEventDigest: null, reason: "withdrawn" } as unknown as BuildEventInput);
    const signed = signEvent(revoke, signer());
    const forged = { ...signed, proof: { ...signed.proof!, proofValue: "z" + "1".repeat(80) } };
    expect(await verifyEvent(revoke, key)).toEqual({ valid: false, reason: "signature_invalid" });
    expect((await verifyEvent(forged as never, key)).reason).toBe("signature_invalid");
  });

  // @refusal 3.9 (decided 2026-12-21, Q21): every ACCEPT carries how and when the person authenticated.
  it("refuses an ACCEPT without a binding, or one with no method or verifiedAt", async () => {
    const base = { subject: URN, event: "ACCEPT", issuer: BINDING.grantor, previousEventDigest: null } as unknown as BuildEventInput;
    expect(() => buildEvent(base)).toThrow(/grantor_binding_required/);
    const { verifiedAt: _t, ...noTime } = BINDING;
    expect(() => buildEvent({ ...base, grantorBinding: noTime } as unknown as BuildEventInput)).toThrow(/grantor_binding_required/);
    const { method: _m, ...noMethod } = BINDING;
    expect(() => buildEvent({ ...base, grantorBinding: noMethod } as unknown as BuildEventInput)).toThrow(/grantor_binding_required/);
    const accept = buildEvent({ ...base, grantorBinding: BINDING } as unknown as BuildEventInput);
    expect(await verifyEvent(signEvent(accept, signer()), key)).toEqual({ valid: true });
    expect(await verifyEvent(signedWithout(accept, "grantorBinding"), key)).toEqual({ valid: false, reason: "grantor_binding_required" });
  });

  // 3.9 (decided 2026-12-23): before 2026-09-01 no sign-in was recorded, and every decision rested on a code.
  // v0.4 §15.2 (decided 2026-12-31, over a code at the answer's own time): one made since whose sign-in nothing kept is
  // rewritten the same way, and such a binding is accepted until release 1's date.
  it.each([
    ["before 2026-09-01", "2026-06-12T10:02:00.000Z"],
    ["since 2026-09-01, its sign-in kept nowhere", "2026-10-01T00:00:00.000Z"],
    ["the instant before release 1's date", new Date(Date.parse(RELEASE_1_FROM) - 1).toISOString()],
  ])("reads a code with no verifiedAt on an ACCEPT made %s", async (_case, validFrom) => {
    const code = { grantor: BINDING.grantor, method: "otp" };
    const base = { subject: URN, event: "ACCEPT", issuer: SIGNER_DID, previousEventDigest: null, grantorBinding: code } as unknown as BuildEventInput;
    const accept = buildEvent({ ...base, validFrom });
    expect(accept.credentialSubject.grantorBinding).toEqual(code);
    expect(eventFieldsIssue(accept.credentialSubject as never, validFrom)).toBeNull();
    expect(await verifyEvent(signEvent(accept, signer()), key)).toEqual({ valid: true });
  });

  it("bounds the undated code by release 1's date, a placeholder, and keeps the day the sign-in log began", () => {
    expect(RELEASE_1_FROM).toBe("2027-02-01T00:00:00.000Z");
    expect(SIGN_IN_RECORDED_FROM).toBe("2026-09-01T00:00:00.000Z");
  });

  // @refusal v0.4 §15.2 (decided 2026-12-23 and 2026-12-31): the exception is a code's, and only before release 1's date.
  it.each([
    ["a passkey before 2026-09-01", "passkey", "2026-06-12T10:02:00.000Z"],
    ["a passkey since 2026-09-01", "passkey", "2026-10-01T00:00:00.000Z"],
    ["a passkey on release 1's date", "passkey", RELEASE_1_FROM],
    ["a code on release 1's date", "otp", RELEASE_1_FROM],
    ["a code after release 1's date", "otp", "2027-03-05T10:02:00.000Z"],
    ["a code on an event with no date", "otp", undefined],
  ])("refuses a binding with no verifiedAt — %s", async (_case, method, validFrom) => {
    const base = { subject: URN, event: "ACCEPT", issuer: SIGNER_DID, previousEventDigest: null, validFrom } as unknown as BuildEventInput;
    expect(() => buildEvent({ ...base, grantorBinding: { grantor: BINDING.grantor, method } } as unknown as BuildEventInput)).toThrow(/grantor_binding_required/);
    const accept = buildEvent({ ...base, validFrom: validFrom ?? "2027-03-05T10:02:00.000Z", grantorBinding: BINDING } as unknown as BuildEventInput);
    const { verifiedAt: _t, ...noTime } = BINDING;
    const tampered = { ...accept, ...(validFrom ? {} : { validFrom: undefined }), credentialSubject: { ...accept.credentialSubject, grantorBinding: { ...noTime, method } } };
    expect(await verifyEvent(signEvent(tampered as unknown as ReturnType<typeof buildEvent>, signer()), key)).toEqual({ valid: false, reason: "grantor_binding_required" });
  });

  // @refusal Written to fail closed: an event whose date is no time is not from before release 1.
  it("refuses a code with no verifiedAt on an event whose date is no time", () => {
    expect(eventFieldsIssue({ event: "ACCEPT", grantorBinding: { grantor: BINDING.grantor, method: "otp" } }, "the first of October")).toBe("grantor_binding_required");
  });

  // @refusal v0.4 §15.11: a field with no value is absent, so an empty or null `verifiedAt` is no time, and no absence.
  it.each([
    ["empty", ""],
    ["null", null],
  ])("refuses a binding whose verifiedAt is %s, on a code before release 1 too", (_case, verifiedAt) => {
    const base = { subject: URN, event: "ACCEPT", issuer: SIGNER_DID, previousEventDigest: null, validFrom: "2026-10-01T00:00:00.000Z" } as unknown as BuildEventInput;
    for (const method of ["otp", "passkey"]) {
      expect(() => buildEvent({ ...base, grantorBinding: { grantor: BINDING.grantor, method, verifiedAt } } as unknown as BuildEventInput)).toThrow(/grantor_binding_required/);
    }
  });

  // 3.9: a decision on a session the person signed in to earlier carries that sign-in, with no terms signed.
  it("builds an ACCEPT whose binding is an earlier sign-in's, with no termsDigest or assertion", () => {
    const signIn = { grantor: BINDING.grantor, method: "passkey", cnf: { jkt: "j-1" }, verifiedAt: "2026-12-21T09:52:00.000Z" };
    const accept = buildEvent({ subject: URN, event: "ACCEPT", issuer: BINDING.grantor, previousEventDigest: null, grantorBinding: signIn } as unknown as BuildEventInput);
    expect(accept.credentialSubject.grantorBinding).toEqual(signIn);
  });
});
