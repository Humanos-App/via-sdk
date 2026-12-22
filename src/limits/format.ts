/**
 * v0.4 §15.11 — how a value is written: a period, a time, and a field with no value.
 */

const PERIOD = /^P(?!$)(?:(\d+)D)?(?:T(?=\d)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/;

/**
 * §15.11 — a period, read: ISO 8601 with days, hours, minutes and seconds only (`P1D`, `PT5M`, `PT15M`), as a
 * number of seconds. Null for anything else: a month, a year and a week are refused, a month's and a year's length
 * not being fixed, and so is a fraction. An app's `maxAge` (§13.2), a session's `validFor` (§15.5.2) and the context
 * layer's `retention` (§14.3) are written so.
 */
export function parsePeriod(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const m = PERIOD.exec(value);
  if (!m) return null;
  const [, days, hours, minutes, seconds] = m;
  const total = Number(days ?? 0) * 86_400 + Number(hours ?? 0) * 3600 + Number(minutes ?? 0) * 60 + Number(seconds ?? 0);
  return Number.isSafeInteger(total) ? total : null;
}

/**
 * §15.11 — a time as a v0.4 document or event writes it: RFC 3339 in UTC with milliseconds,
 * `2026-12-18T09:59:00.000Z`, never an offset. One written another way is rewritten to the same instant.
 * @throws when the value is no instant
 */
export function viaTime(at: string | number | Date): string {
  const date = at instanceof Date ? at : new Date(at);
  if (Number.isNaN(date.getTime())) throw new TypeError(`VIA: not a time: ${JSON.stringify(at)}`);
  return date.toISOString();
}

/** A time as a rule reads it (6.4; decided 2026-12-21, Q19): RFC 3339 text in UTC with milliseconds. A value that is no instant is left as it is. */
export function asRuleTime(at: unknown): unknown {
  if (typeof at !== "number" && typeof at !== "string" && !(at instanceof Date)) return at;
  try {
    return viaTime(at);
  } catch {
    return at;
  }
}

/** §15.11 — is this text a time as v0.4 writes one: UTC, with milliseconds? */
export function isViaTime(value: unknown): value is string {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) && !Number.isNaN(Date.parse(value));
}

/**
 * §15.11 — every place a document writes `null`, as a path (`tools.crm/search.rules`); empty when it writes none.
 * A field with no value is absent.
 */
export function nullFields(value: unknown, at = ""): string[] {
  if (value === null) return [at || "(the document)"];
  if (Array.isArray(value)) return value.flatMap((v, i) => nullFields(v, `${at}[${i}]`));
  if (!value || typeof value !== "object") return [];
  return Object.entries(value).flatMap(([key, v]) => nullFields(v, at ? `${at}.${key}` : key));
}

/**
 * §15.1, §15.11 — every one of the named switches a document writes as anything but `true`, by name; empty when
 * each is `true` or absent. A flag is never written `false`.
 */
export function flagIssues(holder: unknown, flags: readonly string[]): string[] {
  if (!holder || typeof holder !== "object") return [];
  const of = holder as Record<string, unknown>;
  return flags.filter((flag) => of[flag] !== undefined && of[flag] !== true).map((flag) => `\`${flag}\` is true, or absent`);
}
