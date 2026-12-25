// v0.4 §13.2 — an app installed, updated or uninstalled by an organization, and given to an agent or taken from it:
// five kinds, each signed by the organization. Installing and assigning are grants, so they are signed, and these
// are the only record of both. The fold reads them into `ViaActorSubject.apps` and `.assignedApps`.
import { buildEvent, signEvent, type EventSigner } from "../event/build.js";
import type { Confirmation } from "../grantor/binding.js";
import type { ViaEvent } from "../types.js";
import { APP_CREDENTIAL_MODES, APP_ENVIRONMENTS, isFamilyName, type AppCredentialMode, type AppEnvironment } from "./offers.js";

/** A list of feature names with no repeats; an update may switch every one off, an install names at least one. */
export const isFeatureList = (value: unknown, min: 0 | 1): value is string[] =>
  Array.isArray(value) && value.length >= min && value.every(isFamilyName) && new Set(value).size === value.length;

const INSTALLATION_URN = "urn:via:installation:";
/** Whether a value names an installation: `urn:via:installation:…`. */
export const isInstallationUrn = (value: unknown): value is string =>
  typeof value === "string" && value.startsWith(INSTALLATION_URN) && value.length > INSTALLATION_URN.length;

/** How a member confirmed, as for publishing a policy (v0.3 §21.2). */
export type MemberConfirmation = "passkey" | "otp";
/** The earlier name of `passkey` (v0.3 §17.2): accepted from a caller and on a chain, never written. */
export const DEPRECATED_PASSKEY_NAME = "webauthn";
/** §13.2 — an update Humanos applied itself, under the policy's `autoUpdate` for that app. */
export const VETTED = "vetted";

interface AppEventBase {
  /** The organization: the signer, so the event's `issuer` (v0.3 §2). */
  organization: string;
  /** The app's URN, `urn:via:app:…`. */
  app: string;
  /**
   * The installation's own URN, `urn:via:installation:…`: minted for `APP_INSTALLED` and named by every later
   * event, so two installations of one app (test and production) are never read as one.
   */
  installation: string;
  /** The member who did it, by person DID. For an update Humanos applied: the platform's DID. */
  by: string;
  /** How they confirmed. `vetted` only on an update. */
  with: MemberConfirmation | typeof VETTED | typeof DEPRECATED_PASSKEY_NAME;
  /** The member's passkey result, when a passkey confirmed. */
  confirmation?: Confirmation;
  eventId?: string;
  validFrom?: string;
  previousEventDigest?: string | null;
}

export type BuildAppEventInput =
  /** `environment` and `features`: where the installation is, for good, and the families switched on. */
  /** `credentials`: whose account at the provider the installation runs on, for good (decided 2026-12-14). */
  | (AppEventBase & { event: "APP_INSTALLED"; publisher: string; version: number; digestSRI: string; environment?: AppEnvironment; credentials?: AppCredentialMode; features?: string[] })
  /** `features`: the families on after it, any the installed version offers. With the installed version and digest, the event is that switch alone. */
  | (AppEventBase & { event: "APP_UPDATED"; version: number; digestSRI: string; features?: string[] })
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
  if (!isInstallationUrn(input.installation)) throw new TypeError("VIA: an app's event names the installation by its urn:via:installation URN (v0.4 §13.2)");
  if (!input.by) throw new TypeError("VIA: an app's event names who did it (v0.4 §13.2)");
  // v0.4 writes `passkey` and never `webauthn` (2026-12-17): a caller's earlier name is written as the new one.
  const how = input.with === DEPRECATED_PASSKEY_NAME ? "passkey" : input.with;
  const member = how === "passkey" || how === "otp";
  if (!member && !(input.event === "APP_UPDATED" && how === VETTED)) {
    throw new TypeError("VIA: an app's event is confirmed with a passkey or a code; only an update is `vetted` (v0.4 §13.2)");
  }
  if (input.confirmation && how !== "passkey") throw new TypeError("VIA: `confirmation` is a passkey's result: none beside a code or a vetted update (v0.4 §13.2)");
  const versioned = input.event === "APP_INSTALLED" || input.event === "APP_UPDATED";
  if (versioned && (!Number.isInteger(input.version) || input.version < 1 || !input.digestSRI)) {
    throw new TypeError("VIA: an install or an update names the manifest's version and its digest (v0.4 §13.2)");
  }
  if (input.event === "APP_INSTALLED" && !input.publisher) throw new TypeError("VIA: an install names the app's publisher (v0.4 §13.2)");
  if (input.event === "APP_INSTALLED" && input.environment !== undefined && !APP_ENVIRONMENTS.includes(input.environment)) {
    throw new TypeError("VIA: an install's environment is test or production (v0.4 §13.2)");
  }
  if (input.event === "APP_INSTALLED" && input.credentials !== undefined && !APP_CREDENTIAL_MODES.includes(input.credentials)) {
    throw new TypeError("VIA: an install's credentials are customer or humanos (v0.4 §13.2)");
  }
  if (versioned && input.features !== undefined && !isFeatureList(input.features, input.event === "APP_INSTALLED" ? 1 : 0)) {
    throw new TypeError("VIA: `features` lists capability families, each once; an install names at least one (v0.4 §13.2)");
  }
  // Only a member switches a feature: an update Humanos applied moves the tools' definitions and nothing else.
  if (input.event === "APP_UPDATED" && input.features !== undefined && input.with === VETTED) {
    throw new TypeError("VIA: a vetted update switches no feature (v0.4 §13.2)");
  }
  const onAgent = input.event === "APP_ASSIGNED" || input.event === "APP_UNASSIGNED";
  if (onAgent && !input.agent) throw new TypeError("VIA: an assignment names the agent (v0.4 §13.2)");
  const verb = VERB[input.event];
  const ev = buildEvent({
    subject: onAgent ? input.agent : input.organization,
    event: input.event,
    issuer: input.organization,
    eventId: input.eventId,
    validFrom: input.validFrom,
    previousEventDigest: input.previousEventDigest ?? null,
    installation: input.installation,
    app: input.app,
    ...(input.event === "APP_INSTALLED" ? { publisher: input.publisher } : {}),
    ...(versioned ? { version: input.version, digestSRI: input.digestSRI } : {}),
    ...(input.event === "APP_INSTALLED" && input.environment ? { environment: input.environment } : {}),
    ...(input.event === "APP_INSTALLED" && input.credentials ? { credentials: input.credentials } : {}),
    ...(versioned && input.features ? { features: input.features } : {}),
    [`${verb}By`]: input.by,
    [`${verb}With`]: how,
    ...(input.confirmation ? { confirmation: input.confirmation } : {}),
  });
  return signEvent(ev, signer);
}
