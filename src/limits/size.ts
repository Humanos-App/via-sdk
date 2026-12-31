/**
 * v0.4 §15.8, chapter 7.4 check 0 (#930) — how large a call may be. A call over the limit is refused before any other
 * check, its proof included, so no record holds inputs over it; the refusal's record carries no `params`, and no
 * `callDigest`: its proof was not checked.
 */
import { canonicalizeRFC8785 } from "../crypto/canonicalize.js";

/** The refusal's code. */
export const PARAMS_TOO_LARGE = "params_too_large";
/** The most bytes a call's `params` may hold, counted on their canonical form (JCS, UTF-8). */
export const PARAMS_MAX_BYTES = 100_000;

/** The size of a call's `params`: the bytes of their canonical form. */
export function paramsBytes(params: Record<string, unknown>): number {
  return new TextEncoder().encode(canonicalizeRFC8785(params)).length;
}

/** Is this call over the limit? */
export function paramsTooLarge(params: Record<string, unknown>): boolean {
  return paramsBytes(params) > PARAMS_MAX_BYTES;
}
