/**
 * §20 — the mandate description and its author.
 *
 * The rules under test are the ones that make the field worth signing: the party who wrote the words is
 * recorded, and text the requester wrote may narrow authority but never widen it.
 */
import { describe, it, expect, beforeAll } from "vitest";
import {
  DESCRIPTION_MAX_LENGTH,
  adoptDescription,
  buildConsentMandate,
  descriptionOf,
  generateEd25519Key,
  generateViaDID,
  mayWidenAuthority,
  stampMandate,
  validateDescription,
  verifyStamp,
  type Ed25519KeyPair,
  type MandateDescription,
} from "../src/index.js";

const AGENT = "did:web:humanos.tech:agent:2f8b6c41-9d37-4e5a-8b02-6c1d9e7a4f35";
const words = (over: Partial<MandateDescription> = {}): MandateDescription => ({
  text: "Draft replies in my inbox. Never send one without showing me first.",
  lang: "en",
  author: "grantor",
  ...over,
});

const consentInput = (over: Record<string, unknown> = {}) => ({
  subjectOrg: generateViaDID("org", { uuid: "o" }),
  grantor: generateViaDID("user", { uuid: "u" }),
  authorizedDids: ["did:web:verifier.example"],
  validFrom: "2026-09-22T00:00:00.000Z",
  description: words(),
  ...over,
});

describe("validateDescription (§20.1)", () => {
  it.each([
    ["empty text — %s", { text: "   " }, "description_empty"],
    ["no language — %s", { lang: "" }, "description_lang_missing"],
    ["an author outside the three — %s", { author: "platform" }, "description_author_invalid"],
    // v0.4 §15.2 (decided 2026-12-30): v0.3's `agent` is `requester` now, and no longer one of the three.
    ["v0.3's author `agent` — %s", { author: "agent" }, "description_author_invalid"],
    ["more words than the reader holds — %s", { text: "x".repeat(DESCRIPTION_MAX_LENGTH + 1) }, "description_too_long"],
  ])("refuses %s", (_case, over, reason) => {
    const r = validateDescription(words(over as Partial<MandateDescription>));
    expect(r).toEqual({ ok: false, reason });
  });

  // @invariant The bound is refused at issuance. Truncating at READ is the attack it exists for:
  // the decisive clause falls off the end while the signature stays valid.
  it("accepts a description exactly at the bound", () => {
    expect(validateDescription(words({ text: "x".repeat(DESCRIPTION_MAX_LENGTH) })).ok).toBe(true);
  });
});

describe("adoptDescription — the adoption bar (§20.2)", () => {
  const draft = { text: "Read #random once a day.", lang: "en" };

  // v0.4 §15.2 (decided 2026-12-30): `requester` in place of v0.3's `agent`.
  it("keeps words the agent drafted and the person accepted as the REQUESTER's", () => {
    const d = adoptDescription({ draft, proposedBy: AGENT, accepted: "Read #random once a day." });
    expect(d).toMatchObject({ author: "requester", proposedBy: { actor: AGENT, adopted: true } });
  });

  it("makes them the grantor's once the grantor edits them", () => {
    const d = adoptDescription({ draft, proposedBy: AGENT, accepted: "Read #random once a day, mornings only." });
    expect(d.author).toBe("grantor");
  });

  // @invariant Whitespace is not an edit. Treating it as one would hand an agent grantor-authorship
  // for the price of a trailing space in a textarea.
  it("does not count whitespace as an edit", () => {
    const d = adoptDescription({ draft, proposedBy: AGENT, accepted: "  Read #random once a day.  " });
    expect(d.author).toBe("requester");
  });
});

describe("mayWidenAuthority — the narrowing rule (§20.2)", () => {
  it.each([
    ["grantor", true],
    ["issuer", true],
    ["requester", false],
  ])("words written by the %s may widen: %s", (author, expected) => {
    expect(mayWidenAuthority(words({ author: author as MandateDescription["author"] }))).toBe(expected);
  });
});

describe("a consent's description (§20)", () => {
  let platform: Ed25519KeyPair;
  beforeAll(() => {
    platform = generateEd25519Key();
  });

  it("refuses words of the wrong shape before a person is asked to sign them", () => {
    expect(() => buildConsentMandate(consentInput({ description: words({ text: " " }) }))).toThrow(/description_empty/);
  });

  // v0.4 §15.9 (decided 2026-12-30): `initiator` is gone; `description.proposedBy` names who drafted the words.
  it("writes no initiator into the signed body", () => {
    const m = buildConsentMandate(consentInput({ initiator: { actor: AGENT, role: "execution", at: "2026-09-22T10:01:37.220Z" } } as never));
    expect(m.credentialSubject.mandate).not.toHaveProperty("initiator");
  });

  it("content-binds the words: editing one character invalidates the STAMP", async () => {
    const m = stampMandate(buildConsentMandate(consentInput()), {
      privateKey: platform.privateKey,
      verificationMethod: "did:web:humanos.tech#key-1",
    });
    expect((await verifyStamp(m, () => platform.publicKey)).valid).toBe(true);

    const tampered = structuredClone(m);
    tampered.credentialSubject.mandate.description!.text = "Draft replies in my inbox. Send them too.";
    expect((await verifyStamp(tampered, () => platform.publicKey)).valid).toBe(false);
    expect(descriptionOf(m)?.author).toBe("grantor");
  });
});
