// v0.4 §13.2 — an app installed, updated or uninstalled by an organization, and given to an agent or taken from it:
// five kinds, each signed by the organization. Installing and assigning are grants, so they are signed, and these
// are the only record of both. The fold reads them into `ViaActorSubject.apps` and `.assignedApps`.
import { buildEvent, signEvent, type EventSigner } from "../event/build.js";
import type { Confirmation } from "../grantor/binding.js";
import type { ViaEvent } from "../types.js";

/** How a member confirmed, as for publishing a policy (v0.3 §21.2). */
export type MemberConfirmation = "webauthn" | "otp";
/** §13.2 — an update Humanos applied itself, under the policy's `autoUpdate` for that app. */
export const VETTED = "vetted";

interface AppEventBase {
  /** The organization: the signer, so the event's `issuer` (v0.3 §2). */
  org: string;
  /** The app's URN, `urn:via:app:…`. */
  app: string;
  /** The member who did it, by person DID. For an update Humanos applied: the platform's DID. */
  by: string;
  /** How they confirmed. `vetted` only on an update. */
  with: MemberConfirmation | typeof VETTED;
  /** The member's passkey result, when a passkey confirmed. */
  confirmation?: Confirmation;
  eventId?: string;
  validFrom?: string;
  previousEvent?: string | null;
}

export type BuildAppEventInput =
  | (AppEventBase & { event: "APP_INSTALLED"; publisher: string; version: number; digestSRI: string })
  | (AppEventBase & { event: "APP_UPDATED"; version: number; digestSRI: string })
  | (AppEventBase & { event: "APP_UNINSTALLED" })
  /** `agent`: the agent the app is given to or taken from; the event is on ITS chain. */
  | (AppEventBase & { event: "APP_ASSIGNED" | "APP_UNASSIGNED"; agent: string });

const VERB = { APP_INSTALLED: "installed", APP_UPDATED: "updated", APP_UNINSTALLED: "uninstalled", APP_ASSIGNED: "assigned", APP_UNASSIGNED: "unassigned" } as const;

/**
 * Build and sign one of the five `APP_` events, with the organization's key. What may not be signed is refused here,
 * as the fold refuses it on a chain: an app that is no app URN, nobody named, a confirmation that is neither a
 * passkey nor a code — `vetted` on an update alone — and a `confirmation` block beside anything but a passkey.
 */
export function buildAppEvent(input: BuildAppEventInput, signer: EventSigner): ViaEvent {
  if (typeof input.app !== "string" || !input.app.startsWith("urn:via:app:")) throw new TypeError("VIA: an app is named by its urn:via:app URN (v0.4 §13.2)");
  if (!input.by) throw new TypeError("VIA: an app's event names who did it (v0.4 §13.2)");
  const member = input.with === "webauthn" || input.with === "otp";
  if (!member && !(input.event === "APP_UPDATED" && input.with === VETTED)) {
    throw new TypeError("VIA: an app's event is confirmed with a passkey or a code; only an update is `vetted` (v0.4 §13.2)");
  }
  if (input.confirmation && input.with !== "webauthn") throw new TypeError("VIA: `confirmation` is a passkey's result: none beside a code or a vetted update (v0.4 §13.2)");
  const versioned = input.event === "APP_INSTALLED" || input.event === "APP_UPDATED";
  if (versioned && (!Number.isInteger(input.version) || input.version < 1 || !input.digestSRI)) {
    throw new TypeError("VIA: an install or an update names the manifest's version and its digest (v0.4 §13.2)");
  }
  if (input.event === "APP_INSTALLED" && !input.publisher) throw new TypeError("VIA: an install names the app's publisher (v0.4 §13.2)");
  const onAgent = input.event === "APP_ASSIGNED" || input.event === "APP_UNASSIGNED";
  if (onAgent && !input.agent) throw new TypeError("VIA: an assignment names the agent (v0.4 §13.2)");
  const verb = VERB[input.event];
  const ev = buildEvent({
    subject: onAgent ? input.agent : input.org,
    event: input.event,
    issuer: input.org,
    eventId: input.eventId,
    validFrom: input.validFrom,
    previousEvent: input.previousEvent ?? null,
    app: input.app,
    ...(input.event === "APP_INSTALLED" ? { publisher: input.publisher } : {}),
    ...(versioned ? { version: input.version, digestSRI: input.digestSRI } : {}),
    [`${verb}By`]: input.by,
    [`${verb}With`]: input.with,
    ...(input.confirmation ? { confirmation: input.confirmation } : {}),
  });
  return signEvent(ev, signer);
}
