import { describe, it, expect } from "vitest";
import { generateDomainDID } from "../src/index.js";

// generateDomainDID defines the canonical domain → DID mapping, and that DID is the unique key
// (DID.did) graduation claims. Pin the normalization contract so a change to it is deliberate:
// a normalization drift would let two spellings of the same domain mint different DIDs (or the
// same DID for different inputs), undermining the uniqueness guard.
describe('generateDomainDID', () => {
  it('lowercases the host and builds the did:web id', () => {
    expect(generateDomainDID('ACME.Example')).toEqual({
      domain: 'acme.example',
      did: 'did:web:acme.example',
    });
  });

  it('strips the URL scheme', () => {
    expect(generateDomainDID('https://acme.example').domain).toBe('acme.example');
    expect(generateDomainDID('http://acme.example').domain).toBe('acme.example');
  });

  it('strips any path after the host', () => {
    expect(generateDomainDID('acme.example/foo/bar').domain).toBe('acme.example');
    expect(generateDomainDID('https://acme.example/.well-known/did.json').domain).toBe(
      'acme.example',
    );
  });

  it('strips a leading www. and a trailing FQDN dot', () => {
    expect(generateDomainDID('www.acme.example').domain).toBe('acme.example');
    expect(generateDomainDID('acme.example.').domain).toBe('acme.example');
  });

  it('trims surrounding whitespace', () => {
    expect(generateDomainDID('  acme.example  ').domain).toBe('acme.example');
  });

  it('applies every rule together', () => {
    expect(generateDomainDID('  HTTPS://WWW.Acme.Example/path/  ')).toEqual({
      domain: 'acme.example',
      did: 'did:web:acme.example',
    });
  });

  it('is idempotent on an already-normalized domain', () => {
    const once = generateDomainDID('acme.example');
    expect(generateDomainDID(once.domain)).toEqual(once);
  });

  it('handles null/empty input without throwing (→ empty domain)', () => {
    expect(generateDomainDID('')).toEqual({ domain: '', did: 'did:web:' });
    expect(generateDomainDID(null as unknown as string).domain).toBe('');
  });

  it('contract note: a port is NOT stripped (kept verbatim)', () => {
    // Only scheme/path/www/trailing-dot are stripped; the host segment keeps a ":port".
    // The did:web spec would expect %3A-encoding — documenting the current behavior.
    expect(generateDomainDID('acme.example:8443').domain).toBe('acme.example:8443');
  });
});
