/**
 * v0.4 §13.2 — what an app offers, and where: its features by capability family, the provider's environments, what
 * the provider needs first, and what people read about it. Also what Humanos checks of a call before the decision
 * (§13.3, stage 4): whether an installed app serves it at all.
 */
import type { ViaApp } from "./manifest.js";

/** The provider's environments an app reaches. An installation is in one, for good. */
export type AppEnvironment = "test" | "production";
export const APP_ENVIRONMENTS: readonly AppEnvironment[] = ["test", "production"];

/**
 * Whose account at the provider an installation's calls run on: the organization's own key (`customer`), or
 * Humanos's own integration with the provider (`humanos`). Chosen at install, signed, and never moved.
 */
export type AppCredentialMode = "customer" | "humanos";
export const APP_CREDENTIAL_MODES: readonly AppCredentialMode[] = ["customer", "humanos"];

/** What a provider needs before a feature works. The first and the last are the organization's, met once. */
export type AppRequirement = "organization_profile" | "customer_identity" | "provider_activation";
export const APP_REQUIREMENTS: readonly AppRequirement[] = ["organization_profile", "customer_identity", "provider_activation"];

/** What an app offers for one capability family (`wallet`, `account`, `card`), and where. */
export interface AppOffer {
  /** Where an organization using it may operate: ISO 3166 alpha-2 codes, or `EU`. */
  regions: string[];
  /** Where a person it serves may live; absent when it serves no person. */
  customers?: string[];
  environments: AppEnvironment[];
  /** ISO 4217 codes, for a family that moves money in an account. */
  currencies?: string[];
  assets?: string[];
  /** CAIP-2 chains. */
  chains?: string[];
  /** Who can sign for a wallet: the modes offered, one per wallet. */
  custody?: string[];
  requires?: AppRequirement[];
}

/** A part of the provider's product on the customer's own screen: no agent calls it. */
export interface AppCustomerStep {
  step: string;
  regions?: string[];
  requires?: AppRequirement[];
}

/** The longest `listing.description`: a page of text, not a document. */
export const APP_DESCRIPTION_MAX = 4000;

/** What people read about an app. No rule reads it. */
export interface AppListing {
  summary: string;
  /** What the app does, at length, as its own page shows it: plain text, paragraphs parted by a blank line. */
  description?: string;
  /** The provider's own page of prices. A price itself is the platform's and is never in a manifest. */
  pricing?: string;
  moneyHeldBy?: { name: string; licence?: string; country?: string };
  settlement?: string;
  terms?: string;
  privacy?: string;
  support?: string;
  status?: string;
  /** Proposed (§13.2): the app's mark, the image itself as a `data:` address. Shown as an image only, never as markup. */
  icon?: string;
}

/** The longest `listing.icon`, in characters of the whole `data:` address. */
export const APP_ICON_MAX = 16_384;
const ICON = /^data:image\/(?:svg\+xml|png);base64,[A-Za-z0-9+/]+={0,2}$/;

const FAMILY = /^[a-z][a-z0-9_]*$/;
const REGION = /^[A-Z]{2}$/;
const CURRENCY = /^[A-Z]{3}$/;

/** A feature's name: the first part of a capability's name, or of a provider's own tool's. */
export const capabilityFamily = (name: string): string => name.split(".", 1)[0]!;
/** Whether a value can name a feature. */
export const isFamilyName = (name: unknown): name is string => typeof name === "string" && FAMILY.test(name);

const listOf = (value: unknown, each: (v: unknown) => boolean): value is string[] =>
  Array.isArray(value) && value.length > 0 && value.every(each) && new Set(value).size === value.length;
const isRegion = (v: unknown): boolean => typeof v === "string" && REGION.test(v);
const isText = (v: unknown): boolean => typeof v === "string" && v.length > 0;
const isRequirement = (v: unknown): boolean => APP_REQUIREMENTS.includes(v as AppRequirement);

function offerIssues(family: string, offer: AppOffer, environments: readonly string[]): string[] {
  const issues: string[] = [];
  const at = `offers.${family}`;
  if (!listOf(offer.regions, isRegion)) issues.push(`${at}: \`regions\` lists country codes, or EU`);
  if (offer.customers !== undefined && !listOf(offer.customers, isRegion)) issues.push(`${at}: \`customers\` lists country codes, or EU`);
  if (!listOf(offer.environments, (e) => environments.includes(e as string))) issues.push(`${at}: \`environments\` lists environments the service has`);
  if (offer.currencies !== undefined && !listOf(offer.currencies, (c) => typeof c === "string" && CURRENCY.test(c))) issues.push(`${at}: \`currencies\` lists ISO 4217 codes`);
  for (const field of ["assets", "chains", "custody"] as const) {
    if (offer[field] !== undefined && !listOf(offer[field], isText)) issues.push(`${at}: \`${field}\` is a list with no repeats`);
  }
  if (offer.requires !== undefined && !(Array.isArray(offer.requires) && offer.requires.every(isRequirement))) issues.push(`${at}: \`requires\` names ${APP_REQUIREMENTS.join(", ")}`);
  return issues;
}

/** Whether an https address is on one of the app's own sites. */
function onOwnSite(address: unknown, domains: readonly string[]): boolean {
  try {
    const url = new URL(String(address));
    return url.protocol === "https:" && domains.some((d) => url.hostname === d || url.hostname.endsWith(`.${d}`));
  } catch {
    return false;
  }
}

/**
 * §13.2 — what stops the offering part of a manifest being signed, in words. A feature is offered only by an app
 * that implements a tool of that family, and every family it implements states where and on what it is offered.
 */
export function appOfferIssues(app: ViaApp): string[] {
  const issues: string[] = [];
  const environments = Object.keys(app.service?.environments ?? {});
  const implemented = [...(app.tools?.implements ?? []).map((t) => t.capability), ...(app.tools?.own ?? []).map((t) => t.name)].filter((n) => typeof n === "string");
  const families = new Set(implemented.map(capabilityFamily));
  for (const family of families) if (!app.offers?.[family]) issues.push(`offers.${family}: an app that implements a ${family} tool says where it offers it`);
  for (const [family, offer] of Object.entries(app.offers ?? {})) {
    if (!isFamilyName(family) || !families.has(family)) issues.push(`offers.${family}: the app implements no ${family} tool`);
    else issues.push(...offerIssues(family, offer, environments));
  }
  for (const entry of app.tools?.implements ?? []) {
    const within = app.offers?.[capabilityFamily(String(entry.capability))]?.regions ?? [];
    if (entry.regions && !entry.regions.every((r) => within.includes(r))) issues.push(`${entry.capability}: its \`regions\` narrow its family's, never widen them`);
  }
  // 8.4 (decided 2026-12-21, Q9, as a start): an app that uses an account at the provider states `service.credentials`
  // with its `holders`, the modes the provider allows, and an install's mode is checked against them. One that uses
  // no account (a public data API, a check) carries none, and its APP_INSTALLED no `credentials`.
  const credentials = app.service?.credentials;
  if (credentials !== undefined) {
    if (!listOf(credentials.holders, (h) => APP_CREDENTIAL_MODES.includes(h as AppCredentialMode))) issues.push("`service.credentials.holders` names humanos, customer or both");
    if (credentials.per !== "organization" && credentials.per !== "agent") issues.push("`service.credentials.per` is organization or agent");
  }
  for (const [i, step] of (app.customerSteps ?? []).entries()) {
    if (!isFamilyName(step.step)) issues.push(`customerSteps, ${i + 1}: \`step\` is a name`);
    if (step.regions !== undefined && !listOf(step.regions, isRegion)) issues.push(`customerSteps, ${i + 1}: \`regions\` lists country codes, or EU`);
    if (step.requires !== undefined && !(Array.isArray(step.requires) && step.requires.every(isRequirement))) issues.push(`customerSteps, ${i + 1}: \`requires\` names ${APP_REQUIREMENTS.join(", ")}`);
  }
  if (app.listing) {
    if (!isText(app.listing.summary)) issues.push("`listing.summary` is missing");
    const { description } = app.listing;
    if (description !== undefined && !(isText(description) && description.length <= APP_DESCRIPTION_MAX)) issues.push(`\`listing.description\` is text of at most ${APP_DESCRIPTION_MAX} characters`);
    const { icon } = app.listing;
    // The image itself, never an address of one: what a member sees is what was vetted (§13.2).
    if (icon !== undefined && !(typeof icon === "string" && icon.length <= APP_ICON_MAX && ICON.test(icon))) issues.push(`\`listing.icon\` is an SVG or PNG image as a base64 \`data:\` address of at most ${APP_ICON_MAX} characters`);
    for (const link of ["terms", "privacy", "support", "status", "pricing"] as const) {
      // A link opens only the app's own site (§13.2, Where apps appear in Humanos).
      if (app.listing[link] !== undefined && !onOwnSite(app.listing[link], app.domains ?? [])) issues.push(`\`listing.${link}\` is not an https address under the app's \`domains\``);
    }
  }
  return issues;
}

/**
 * §13.2 — the features of a list that an app's version does not offer in an environment; empty when a member may
 * switch all of them on. The platform asks before it signs `APP_INSTALLED` or a switch: the chain cannot.
 */
export function featuresNotOffered(app: ViaApp, environment: AppEnvironment, features: readonly string[]): string[] {
  const reached = !!app.service?.environments?.[environment];
  return features.filter((family) => !reached || !app.offers?.[family]?.environments.includes(environment));
}

/** §13.2 — whether the provider allows an installation on this account: asked before `APP_INSTALLED` is signed. */
export function appAllowsCredentials(app: ViaApp, mode: AppCredentialMode): boolean {
  return app.service?.credentials?.holders.includes(mode) ?? false;
}

/** What a call asks of the app that serves it. Absent fields are not compared. */
export interface OfferedCall {
  capability: string;
  /** The installation's environment. */
  environment: AppEnvironment;
  /** The call's region: the organization's (§13.2, Regions). */
  region?: string;
  /** The person's country, only when Humanos knows it; unknown is left to the provider (decided 2026-12-14). */
  customer?: string;
  currency?: string;
  asset?: string;
  chain?: string;
}

/** Why an app does not serve a call: what `capability_not_offered` says. */
export type NotOffered = "capability" | "environment" | "region" | "customer" | "currency" | "asset" | "chain";

const covers = (list: readonly string[] | undefined, value: string | undefined): boolean => value === undefined || list === undefined || list.includes(value);

/**
 * §13.3, stage 4 — whether an app serves a call, before anything is decided: null when it does, else the first
 * thing it does not offer. A region or a customer's country is covered by its own code, and by `EU` only when the
 * caller passes `EU`: which countries `EU` means is the platform's list, not the SDK's.
 */
export function notOffered(app: ViaApp, call: OfferedCall): NotOffered | null {
  const entry = app.tools?.implements.find((t) => t.capability === call.capability);
  const own = app.tools?.own?.some((t) => t.name === call.capability);
  const offer = app.offers?.[capabilityFamily(call.capability)];
  if ((!entry && !own) || !offer) return "capability";
  if (!offer.environments.includes(call.environment) || !app.service?.environments?.[call.environment]) return "environment";
  if (!covers(entry?.regions ?? offer.regions, call.region)) return "region";
  if (!covers(offer.customers, call.customer)) return "customer";
  if (!covers(offer.currencies, call.currency)) return "currency";
  if (!covers(offer.assets, call.asset)) return "asset";
  if (!covers(offer.chains, call.chain)) return "chain";
  return null;
}
