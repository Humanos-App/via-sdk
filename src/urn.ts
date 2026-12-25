import { randomUUID } from "node:crypto";

/** A VIA resource type that has a `urn:via:<type>:<uuid>` identifier (spec §0.4). */
/** `policy` (v0.3 §21.1): one URN for every version of an organization's `VIAPolicy`. */
/** `app` and `installation` (v0.4 §13.2): an app in every version, and one organization's installation of it. */
export type ViaUrnType = "credential" | "event" | "action" | "evidence" | "actor" | "signal" | "policy" | "app" | "installation";

/**
 * Mint a `urn:via:<type>:<uuid>` — the protocol URN scheme for mandates, events, actions, evidence,
 * actor snapshots and signals.
 *
 * For an actor snapshot the URN names ONE ISSUED COPY, never the actor (v0.3 §3.1): the actor is
 * named by its DID, which is that copy's `credentialSubject.id`. References BETWEEN snapshots are
 * content-addressed — `supersedes` carries the prior copy's digest — so nothing resolves by this
 * URN; it exists because a Verifiable Credential has an `id`.
 */
export function viaUrn(type: ViaUrnType): string {
  return `urn:via:${type}:${randomUUID()}`;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Is this a VIA identifier of this type: `urn:via:<type>:<uuid>`? */
export function isViaUrn(value: unknown, type: ViaUrnType): value is string {
  const prefix = `urn:via:${type}:`;
  return typeof value === "string" && value.startsWith(prefix) && UUID.test(value.slice(prefix.length));
}
