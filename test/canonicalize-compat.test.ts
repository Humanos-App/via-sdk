import { describe, it, expect } from "vitest";
import { canonicalizeRFC8785, createDataIntegrityProof, verifyDataIntegrityProof, type DataIntegrityProof } from "../src/index.js";
import fixture from "./canonicalize-v3.fixture.json" with { type: "json" };

const proof = fixture.proof as DataIntegrityProof;
const publicKey = Uint8Array.from(fixture.publicKey);

// Captured from the SDK on b33d7ccc1 with canonicalize 3.0.0. This fixture
// deliberately includes Unicode, number-formatting boundaries and nested keys.
// Regenerating it with the version under test would defeat the compatibility check.
describe('SDK JCS compatibility with previously issued credentials', () => {
  it('preserves the canonical bytes from canonicalize 3', () => {
    expect(canonicalizeRFC8785(fixture.document)).toBe(fixture.canonical);
  });

  it('verifies a credential signed before the canonicalize 4 upgrade', () => {
    expect(verifyDataIntegrityProof(fixture.document, proof, publicKey)).toBe(true);
  });

  it('produces the same signature for the same document, key and proof options', () => {
    // Public synthetic test seed, never a production key.
    const privateKey = Uint8Array.from({ length: 32 }, (_, i) => i);
    expect(createDataIntegrityProof({ ...proof, document: fixture.document, privateKey })).toEqual(
      proof,
    );
  });

  // @refusal
  it('rejects changes to the signed document or proof options', () => {
    expect(
      verifyDataIntegrityProof(
        { ...fixture.document, issuer: 'did:web:other.example' },
        proof,
        publicKey,
      ),
    ).toBe(false);
    expect(
      verifyDataIntegrityProof(
        fixture.document,
        { ...proof, created: '2026-09-09T00:00:00.000Z' },
        publicKey,
      ),
    ).toBe(false);
  });

  it.each(['\ud800', '\udfff', { value: '\ud800' }, { ['\udfff']: 'key' }])(
    'rejects malformed Unicode instead of signing non-RFC-8785 data (%#)',
    (value) => {
      expect(() => canonicalizeRFC8785(value)).toThrow(/Lone surrogate/);
      expect(() =>
        createDataIntegrityProof({
          ...proof,
          document: { ...fixture.document, malformed: value },
          privateKey: Uint8Array.from({ length: 32 }, (_, i) => i),
        }),
      ).toThrow(/Lone surrogate/);
    },
  );
});
