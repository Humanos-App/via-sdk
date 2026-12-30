/**
 * Chapter 3.5 — `maxCalls`: how many approved calls a mandate is good for. The bound is signed in the mandate; the count
 * is the issuer's, since a signed document cannot carry a number that moves. All pure: the caller keeps the count and
 * writes it atomically. A verifier the issuer does not run sees the bound and never the count.
 */

/** The code of a mandate whose calls are used up. It accompanies `EXHAUST`, and refuses any later call. */
export const MAX_CALLS_REACHED = "max_calls_reached";

/** Is this a bound a mandate may carry: a whole number of at least 1? Zero would end it before anyone approved it. */
export function isMaxCalls(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

/** Refuse a bound no mandate may carry. Absent is accepted: a person's consent may have none. */
export function validateMaxCalls(value: number | undefined): void {
  if (value !== undefined && !isMaxCalls(value)) throw new Error(`maxCalls must be a safe integer ≥ 1 (got ${value})`);
}

/** The signed bound of a mandate; null for one that has none, or a malformed one: it never throws on what it reads. */
export function readMaxCalls(credential: { credentialSubject?: unknown } | null | undefined): number | null {
  const subject = credential?.credentialSubject as { mandate?: { maxCalls?: unknown } } | undefined;
  const bound = subject?.mandate?.maxCalls;
  return isMaxCalls(bound) ? bound : null;
}

/** The signed bound, and the issuer's count of the calls it let through. */
export interface CallsUsed {
  /** Absent or null: no bound. */
  maxCalls?: number | null;
  used: number;
}

export interface CallsLeft {
  bounded: boolean;
  used: number;
  /** `null` with no bound, never 0, which says the calls are used up. */
  remaining: number | null;
  exhausted: boolean;
}

/** Calls used and left. A count over the bound leaves none: it fails closed, never below zero. */
export function callsLeft(state: CallsUsed): CallsLeft {
  const used = Math.max(0, state.used ?? 0);
  if (state.maxCalls === undefined || state.maxCalls === null) return { bounded: false, used, remaining: null, exhausted: false };
  const remaining = Math.max(0, state.maxCalls - used);
  return { bounded: true, used, remaining, exhausted: remaining === 0 };
}

/** Would one more call be the last? The `EXHAUST` is written with that call, so the issuer asks first. */
export function isLastCall(state: CallsUsed): boolean {
  return callsLeft(state).remaining === 1;
}
