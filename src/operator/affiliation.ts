// Affiliation and accreditation (§18) — both ride the §0.5 `VIAEvent` primitive, so signing,
// chaining and one verify routine come for free. (A regulator's claim, `ACTOR_REGULATED`, is reserved
// in v0.3 and parked in v0.4 §P.10 — its builder lives in sdk-v04.)
//
// ACTOR_AFFILIATED is the ∧ half of operator inheritance: the registrar says "Acme is
// KYB-verified", and the ORG says "agent X operates for us". Without the org's own
// signature any agent could write `operator: acme` and inherit the green check — so
// the link must be unforgeable, not merely asserted.
import { buildEvent, signEvent, verifyEvent, type ACTOR_ACCREDITED_REASONS } from "../event/build.js";
import { didFromUrl, parseDidWeb } from "../did/web.js";
import type { ViaEvent } from "../types.js";
import { isSupportedSpecVersion } from "../version.js";
import { claimHasLegacyLapse, claimValidUntil } from "./types.js";
import type { AccreditationRevocationReason } from "./types.js";

export interface AffiliationSigner {
  /** Ed25519 private key of the ORG making the claim (never the registrar's). */
  privateKey: Uint8Array;
  verificationMethod: string;
  created?: string;
}

export interface BuildAffiliationInput {
  /** The agent it operates, by its DID. */
  subject: string;
  /** The organization asserting it (also the signer), by its DID. */
  organization: string;
  /** Affiliations decay too — a vendor relationship ends, staff leave. */
  validUntil?: string;
  /**
   * v0.4 §15.12 (decided 2026-12-30) — the organization changed its domain: the record of the retired operator, read
   * from its own chain. The event then carries `reason: "domain_changed"` and `operator.previousOrganization`, and
   * is written only when that operator is retired with `succeededBy` naming `organization`: the issuer checks the
   * retired chain when it writes, which a fold of the agent's chain alone cannot.
   */
  domainChangedFrom?: { id: string; actorType?: string; status?: string; succeededBy?: string };
  eventId?: string;
  validFrom?: string;
  previousEventDigest?: string | null;
}

/**
 * Build + sign an `ACTOR_AFFILIATED` event, signed by the org itself (its `issuer`, v0.3 §2). v0.4 §15.11 (decided
 * 2026-12-30): an affiliation is accepted only on an agent's chain, so one for any other actor is refused when written,
 * as the fold refuses it (`affiliation_invalid`). The subject is an agent by its DID, `did:web:<domain>:agent:<id>`
 * (§16.1).
 */
export function buildAffiliation(input: BuildAffiliationInput, signer: AffiliationSigner): ViaEvent {
  if (!isAgentDid(input.subject)) throw new Error(`affiliation_invalid: an affiliation is written only for an agent, and ${input.subject} is not one (v0.4 §15.11)`);
  const from = input.domainChangedFrom;
  if (from && (from.actorType !== "organization" || from.status !== "retired" || from.succeededBy !== input.organization || from.id === input.organization)) {
    throw new Error("affiliation_invalid: an agent's operator changes only from an organization retired into the one that signs (v0.4 §15.12)");
  }
  const ev = buildEvent({
    subject: input.subject,
    event: "ACTOR_AFFILIATED",
    issuer: input.organization,
    eventId: input.eventId,
    validFrom: input.validFrom,
    previousEventDigest: input.previousEventDigest ?? null,
    ...(from ? { reason: DOMAIN_CHANGED } : {}),
    operator: {
      organization: input.organization,
      ...(input.validUntil ? { validUntil: input.validUntil } : {}),
      ...(from ? { previousOrganization: from.id } : {}),
    },
  });
  return signEvent(ev, signer);
}

/** v0.4 §15.12 — the reason a domain change's events carry: `ACTOR_MERGED`, `ACTOR_RETIRED`, each agent's `ACTOR_AFFILIATED`. */
export const DOMAIN_CHANGED = "domain_changed";

/** An agent's DID, `did:web:<domain>:agent:<id>` (v0.3 §16.1). */
function isAgentDid(did: string): boolean {
  try {
    return parseDidWeb(did).actorType === "agent";
  } catch {
    return false;
  }
}

export interface BuildAccreditationInput {
  /** The organization or person being accredited — never an agent (§18.4). */
  subject: string;
  level: "unverified" | "domain" | "verified";
  /** Absent on the bottom rung, which no method earns (v0.3 §18.2). */
  method?: string;
  verifiedAt?: string;
  /** When the claim lapses (v0.3 §18.2). */
  validUntil?: string;
  /** Pointer to an EXTERNAL credential, when the accreditation came from outside. */
  credential?: { id: string; digestSRI?: string; location?: string };
  /**
   * A withdrawal for cause (v0.3 §18.2): `level` MUST be `unverified`, and O3 then denies with the
   * reason. (A published `status` entry is no longer written: actor status lists are parked in v0.4.)
   */
  withdrawal?: { reason: AccreditationRevocationReason };
  /**
   * v0.4 §15.8.1 (decided 2026-12-31) — why the registrar wrote it, when it says: one of `ACTOR_ACCREDITED_REASONS`.
   * The event's own `reason`, beside the claim. The copy a merge carries onto the survivor carries none.
   */
  reason?: (typeof ACTOR_ACCREDITED_REASONS)[number];
  previousEventDigest?: string | null;
  validFrom?: string;
}

/**
 * `ACCREDITED` (§18) — a registrar's claim that this actor's identity was verified to a level.
 *
 * A VIAEvent signed by the REGISTRAR, on the accredited actor's own chain — the same shape as
 * {@link buildAffiliation} (an org's claim about an agent) and {@link buildRegulatory} (a
 * regulator's claim about a licence). Third-party claims about an actor are events signed by their
 * author; that pattern already existed and this follows it.
 *
 * **There is deliberately no separate credential artifact.** An earlier draft had a
 * `VIAOperatorCredential`, which put the same claims in a second top-level type that nothing
 * issued. Folding the chain now reproduces the accreditation, which is the property the actor model
 * exists to give and a standalone credential could not provide. Where a FOREIGN registrar issues in
 * its own format, this event points at that credential rather than re-typing it as ours — evidence
 * by reference, exactly as `keys[].attestation` handles an attestation quote.
 */
export function buildAccreditation(
  input: BuildAccreditationInput & {
    /**
     * The registrar asserting it — Humanos today, a QTSP or registry later (§18.9). It SIGNS the
     * event, and that is how a reader learns who the registrar is (v0.3 §18.2): the claim does not
     * restate it.
     */
    registrarDid: string;
  },
  signer: AffiliationSigner,
): ViaEvent {
  if (input.withdrawal && input.level !== "unverified") {
    throw new Error("a withdrawal for cause is an ACCREDITED at level unverified (v0.3 §18.2)");
  }
  // v0.4 §15.11 (decided 2026-12-30) — a claim above `unverified` carries the registrar's period, so it cannot outlive
  // it: `verifiedAt` (the event's time when not given) and `validUntil`. A withdrawal carries neither.
  if (input.level !== "unverified" && !input.validUntil) {
    throw new Error(`accreditation_invalid: an accreditation above unverified carries its \`validUntil\` (v0.4 §15.11)`);
  }
  if (input.withdrawal && (input.verifiedAt !== undefined || input.validUntil !== undefined)) {
    throw new Error("accreditation_invalid: a withdrawal carries no `verifiedAt` and no `validUntil` (v0.4 §15.11)");
  }
  const at = input.validFrom ?? new Date().toISOString();
  const ev = buildEvent({
    subject: input.subject,
    event: "ACTOR_ACCREDITED",
    // The registrar asserts it and the registrar signs it: its `issuer` (v0.3 §2). Humanos is the
    // registrar today — the separation is what lets an external registrar take over without a shape
    // change, not a claim of independence today (§18.9).
    issuer: input.registrarDid,
    previousEventDigest: input.previousEventDigest ?? null,
    validFrom: at,
    ...(input.reason !== undefined ? { reason: input.reason } : {}),
    accreditation: {
      level: input.level,
      ...(input.method ? { method: input.method } : {}),
      ...(input.withdrawal ? {} : { verifiedAt: input.verifiedAt ?? at }),
      ...(input.validUntil ? { validUntil: input.validUntil } : {}),
      ...(input.credential ? { credential: input.credential } : {}),
      ...(input.withdrawal ? { withdrawal: { reason: input.withdrawal.reason } } : {}),
    },
  });
  return signEvent(ev, signer);
}

/**
 * **O2** — verify an affiliation: the signature must be valid AND the signer must be
 * the org the event names. An event claiming "agent X belongs to Acme" that Acme never
 * signed is exactly the spoof this catches.
 */
export async function verifyAffiliation(
  event: ViaEvent,
  resolvePublicKey: (vmId: string) => Uint8Array | Promise<Uint8Array>,
  expected: { subject: string; organization?: string; now?: Date },
): Promise<{ valid: boolean; reason?: string }> {
  const cs = event.credentialSubject;
  // Fail closed (chapter 11.2): an event of a version this SDK does not read is refused.
  if (!isSupportedSpecVersion(event.specVersion)) return { valid: false, reason: `spec_version_unsupported: ${String(event.specVersion ?? "none")}` };
  if (cs.event !== "ACTOR_AFFILIATED") return { valid: false, reason: "not an ACTOR_AFFILIATED event" };
  if (cs.id !== expected.subject) return { valid: false, reason: "affiliation subject mismatch" };

  // §18 puts the claim in `operator`.
  const op = (cs.operator ?? {}) as { organization?: string; validUntil?: string };
  if (!op.organization) return { valid: false, reason: "affiliation names no organization" };
  if (expected.organization && op.organization !== expected.organization) return { valid: false, reason: "affiliation organization mismatch" };

  // The org must have signed it ITSELF — this is what makes inheritance unforgeable.
  // Checking the `issuer` LABEL is not enough: anyone can write `issuer: acme`. The
  // SIGNING KEY must belong to the org, so bind the proof's verificationMethod to it
  // (same check §0.8 step 1 makes for the VP holder).
  if (event.issuer !== op.organization) return { valid: false, reason: "affiliation not signed by the named organization" };
  if (!event.proof) return { valid: false, reason: "affiliation has no proof" };
  if (didFromUrl(event.proof.verificationMethod) !== op.organization) {
    return { valid: false, reason: "affiliation signing key does not belong to the named organization" };
  }

  // The lapse, `validUntil`. Under its old name, `expiresAt`, it is refused, never read as no lapse.
  if (claimHasLegacyLapse(op)) return { valid: false, reason: "affiliation names its lapse `expiresAt`, which is not read" };
  const until = claimValidUntil(op);
  if (until && (expected.now ?? new Date()) > new Date(until)) {
    return { valid: false, reason: "affiliation expired" };
  }

  const v = await verifyEvent(event, resolvePublicKey);
  return v.valid ? { valid: true } : { valid: false, reason: v.reason ?? "affiliation signature invalid" };
}
