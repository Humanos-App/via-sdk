import { describe, it, expect } from "vitest";
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { signES256, verifyES256, type Jwk } from "../src/index.js";

const keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const privateJwk = keys.privateKey.export({ format: 'jwk' }) as Jwk;
const publicJwk = keys.publicKey.export({ format: 'jwk' }) as Jwk;
const message = Buffer.from('Public synthetic P-256 compatibility fixture');
const raw = sign('sha256', message, { key: keys.privateKey, dsaEncoding: 'ieee-p1363' });
const der = sign('sha256', message, keys.privateKey);

const inputs: [string, (bytes: Uint8Array) => Uint8Array][] = [
  ['plain array', (bytes) => new Uint8Array(bytes)],
  [
    'offset view',
    (bytes) => {
      const padded = new Uint8Array(bytes.length + 10).fill(255);
      padded.set(bytes, 5);
      return padded.subarray(5, 5 + bytes.length);
    },
  ],
  ['pooled Buffer', (bytes) => Buffer.from(bytes)],
  [
    'shared buffer',
    (bytes) => {
      const shared = new Uint8Array(new SharedArrayBuffer(bytes.length));
      shared.set(bytes);
      return shared;
    },
  ],
];

describe('P-256 over any byte view', () => {
  it.each(inputs)('signs exactly the supplied message view — %s', async (_label, view) => {
    const signature = await signES256(view(message), privateJwk);
    expect(signature).toHaveLength(64);
    expect(
      verify('sha256', message, { key: keys.publicKey, dsaEncoding: 'ieee-p1363' }, signature),
    ).toBe(true);
  });

  it.each(inputs)('verifies an externally produced raw signature — %s', async (_label, view) => {
    expect(await verifyES256(view(message), view(raw), publicJwk)).toBe(true);
  });

  it.each(inputs)('verifies an externally produced DER signature — %s', async (_label, view) => {
    expect(await verifyES256(view(message), view(der), publicJwk)).toBe(true);
  });

  // @invariant
  it.each(inputs)('rejects a signature for a changed message — %s', async (_label, view) => {
    const changed = Buffer.from(message);
    changed[0] = changed[0]! ^ 1;
    expect(await verifyES256(view(changed), view(raw), publicJwk)).toBe(false);
  });

  // @invariant
  it('rejects a signature from another key', async () => {
    const other = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    expect(await verifyES256(message, raw, other.publicKey.export({ format: 'jwk' }) as Jwk)).toBe(
      false,
    );
  });
});
