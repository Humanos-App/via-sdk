// §20 — the mandate description: the words the person was shown and their author. Pure; the ceremony that
// collects an edit is the platform's (M7).
import type { MandateDescription, ViaMandateCredential } from "../types.js";

/**
 * §20.1 MUST 2 — the length bound, in characters.
 *
 * Chosen against the READER, not against a database column. `semantic` enforcement hands these
 * words to a model, and the attack the bound exists for is `scope_creep_by_enumeration`: write
 * more than the reader holds, so the decisive clause falls off the end while the signature stays
 * valid. A reviewer that reads ~131 tokens comfortably is roughly 500 characters of English, so
 * the bound sits there rather than at a number that merely feels tidy. Raise it only together
 * with a reader that demonstrably holds more.
 */
export const DESCRIPTION_MAX_LENGTH = 500;

/** A reason a description is refused. Refusal happens at ISSUANCE — never truncation at read. */
export type DescriptionProblem =
  | "description_empty"
  | "description_too_long"
  | "description_lang_missing"
  | "description_author_invalid";

/** v0.4 §15.2 (decided 2026-12-30): `requester` in place of `agent`, for an agent and an organization alike. */
const AUTHORS = new Set(["issuer", "requester", "grantor"]);

/** Validate one description object (§20.1): its shape. */
export function validateDescription(d: MandateDescription | undefined): { ok: true } | { ok: false; reason: DescriptionProblem } {
  if (!d || typeof d.text !== "string" || d.text.trim() === "") return { ok: false, reason: "description_empty" };
  if (d.text.length > DESCRIPTION_MAX_LENGTH) return { ok: false, reason: "description_too_long" };
  if (typeof d.lang !== "string" || d.lang.trim() === "") return { ok: false, reason: "description_lang_missing" };
  if (!AUTHORS.has(d.author)) return { ok: false, reason: "description_author_invalid" };
  return { ok: true };
}

/** The description of a mandate credential, if it carries one. */
export function descriptionOf(credential: ViaMandateCredential): MandateDescription | undefined {
  return credential.credentialSubject?.mandate?.description;
}

export interface AdoptInput {
  /** What the requester proposed. */
  draft: { text: string; lang: string };
  /** The agent that drafted it (§16.14). */
  proposedBy: string;
  /** What the grantor had in front of them when they decided. */
  accepted: string;
}

/**
 * §20.2 — the adoption bar.
 *
 * A click is consent to a grant; it is NOT authorship of a sentence. So text the grantor accepted
 * unchanged stays the REQUESTER's (`author: "requester"`, v0.4 §15.2; v0.3's `agent`), and becomes the grantor's
 * only when they edited it. The difference is what §20.2's narrowing rule keys on: requester-authored words
 * may deny or escalate a call, never allow one. Its `proposedBy { actor, adopted }` is v0.3's shape: a v0.4
 * mandate is written with {@link adoptLimitsDescription}.
 *
 * Comparison is on trimmed text: leading whitespace is not an edit, and treating it as one would
 * let a UI hand an agent grantor-authorship for free.
 */
export function adoptDescription(input: AdoptInput): MandateDescription {
  const edited = input.accepted.trim() !== input.draft.text.trim();
  return {
    text: input.accepted.trim(),
    lang: input.draft.lang,
    author: edited ? "grantor" : "requester",
    proposedBy: { actor: input.proposedBy, adopted: true },
  };
}

/**
 * §20.2's narrowing rule, as a predicate: may a reader ACT on these words to widen what the agent
 * may do? Only when a party other than the requester wrote them.
 *
 * The reader — §20.6's reviewer, a consent card, an RP — may always act on them to narrow: deny a
 * call, or escalate it. This answers the other direction, and it is the whole reason `author` is a
 * required field rather than a nice-to-have.
 */
export function mayWidenAuthority(d: MandateDescription | undefined): boolean {
  return d?.author === "grantor" || d?.author === "issuer";
}
