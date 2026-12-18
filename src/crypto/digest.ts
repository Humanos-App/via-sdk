import { createHash } from 'node:crypto';
import { toBase64, utf8 } from './encoding.js';

function bytes(data: string | Uint8Array): Uint8Array {
  return typeof data === 'string' ? utf8(data) : data;
}

/** SHA-256 digest bytes. */
export function sha256(data: string | Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update(bytes(data)).digest());
}

/** Lowercase hex SHA-256. */
export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(bytes(data)).digest('hex');
}

/** Subresource-Integrity string `sha256-<standard base64>` (spec §0.5.3 / D-e/N5). */
export function computeSRI(content: string | Uint8Array): string {
  return `sha256-${toBase64(sha256(content))}`;
}

/** Verify `content` against an SRI string. */
export function verifySRI(content: string | Uint8Array, sri: string): boolean {
  return computeSRI(content) === sri;
}
