import { describe, expect, it } from "vitest";
import { callsLeft, isLastCall, isMaxCalls, readMaxCalls, validateMaxCalls } from "../src/index.js";

const mandate = (maxCalls?: unknown) => ({ credentialSubject: { mandate: { maxCalls } } });

describe("maxCalls (chapter 3.5)", () => {
  // @refusal zero, a fraction and text are no bound.
  it.each([0, -1, 1.5, "3", null, Number.MAX_SAFE_INTEGER + 1])("is not %s", (value) => {
    expect(isMaxCalls(value)).toBe(false);
    expect(() => validateMaxCalls(value as number)).toThrow(/maxCalls/);
    expect(readMaxCalls(mandate(value))).toBeNull();
  });

  it("is read from the signed mandate, and absent is no bound", () => {
    expect(readMaxCalls(mandate(3))).toBe(3);
    for (const none of [null, undefined, {}, mandate()]) expect(readMaxCalls(none)).toBeNull();
    expect(() => validateMaxCalls(undefined)).not.toThrow();
  });

  it("counts what is left, and says which call is the last", () => {
    expect(callsLeft({ maxCalls: 3, used: 1 })).toEqual({ bounded: true, used: 1, remaining: 2, exhausted: false });
    expect(isLastCall({ maxCalls: 3, used: 2 })).toBe(true);
    expect(isLastCall({ maxCalls: 3, used: 3 })).toBe(false);
  });

  // @invariant a count over the bound leaves none; no bound is never "none left".
  it("fails closed over the bound, and never ends an unbounded mandate", () => {
    expect(callsLeft({ maxCalls: 1, used: 5 })).toMatchObject({ remaining: 0, exhausted: true });
    expect(callsLeft({ maxCalls: null, used: 5 })).toEqual({ bounded: false, used: 5, remaining: null, exhausted: false });
    expect(isLastCall({ used: 0 })).toBe(false);
  });
});
