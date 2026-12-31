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
  auditEventChain,
  walkEventChain,
  eventChainLink,
  buildLimitsOutcomeEvent,
  buildOtpGrantorBinding,
  SIGN_IN_RECORDED_FROM,
  eventFieldsIssue,
  DRAFT_LAPSED,
  REVOKE_REASONS,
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

  it("builds a REVOKE with each listed reason, and a lapsed draft's CANCEL", () => {
    for (const reason of REVOKE_REASONS) expect(buildEvent(input("REVOKE", { reason })).credentialSubject.reason).toBe(reason);
    expect(buildEvent(input("CANCEL", { reason: DRAFT_LAPSED })).credentialSubject.reason).toBe("draft_lapsed");
    expect(buildEvent(input("CANCEL")).credentialSubject).not.toHaveProperty("reason");
  });

  // @refusal
  it.each([
    ["a REVOKE with no reason", "REVOKE", {}],
    ["a REVOKE with a reason outside the list", "REVOKE", { reason: "changed my mind" }],
    ["a CANCEL with another reason", "CANCEL", { reason: "withdrawn" }],
    ["an ACCEPT with no grantorBinding", "ACCEPT", {}],
  ])("does not build %s", (_case, event, over) => {
    expect(() => buildEvent(input(event, over))).toThrow();
  });

  // Decided 2026-12-23 (§15.2): no sign-in was recorded before 2026-09-01, so its `ACCEPT` says a code and no time.
  it("takes an ACCEPT with no `verifiedAt` only by a code and only from before sign-ins were recorded", async () => {
    const { verifiedAt: _none, ...undated } = BOUND;
    const at = (validFrom: string, grantorBinding: object) => () => buildEvent(input("ACCEPT", { validFrom, grantorBinding }));
    expect(at("2026-08-31T23:59:59.999Z", undated)().credentialSubject.grantorBinding).toEqual(undated);
    expect(at(SIGN_IN_RECORDED_FROM, undated)).toThrow(/grantor_binding_required/);
    expect(at("2026-08-01T00:00:00.000Z", { ...undated, method: "passkey" })).toThrow(/grantor_binding_required/);
    expect(eventFieldsIssue({ event: "ACCEPT", grantorBinding: undated })).toBe("grantor_binding_required");
  });

  it("refuses a signed ACCEPT that does not say when its grantor signed in", async () => {
    const signer = { privateKey: platform.privateKey, verificationMethod: `${SIGNER_DID}#key-1` };
    const { verifiedAt: _none, ...undated } = BOUND;
    const old = buildEvent(input("ACCEPT", { validFrom: "2026-08-01T00:00:00.000Z", grantorBinding: undated }));
    const late = { ...old, validFrom: "2026-10-01T00:00:00.000Z" };
    expect(await verifyEvent(signEvent(old, signer), () => platform.publicKey)).toEqual({ valid: true });
    expect(await verifyEvent(signEvent(late, signer), () => platform.publicKey)).toEqual({ valid: false, reason: "grantor_binding_required" });
  });
});
