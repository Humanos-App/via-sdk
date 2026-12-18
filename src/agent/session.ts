// The session (v0.4 §15.5.1, §15.5.2) — who an agent's calls are made for. One compact JWS, `typ: via-session+jwt`,
// issued by Humanos when the organization's code opens a session as the agent: this agent, for this person, with
// this key where the client holds one, until this time. The agent key opens and ends a session; a call signs in
// with the session, so the process that runs the model never holds the key that can name any customer.
// The claims follow RFC 8693's layout of one party acting for another (`sub` the person, `act` the agent) and
// v0.3's `cnf: { jkt }`. With no `sub` it is an instance's certificate: an agent working for nobody.
import { randomUUID } from "node:crypto";
import { signRaw, verifyRaw } from "../crypto/ed25519.js";
import { toBase64Url, fromBase64Url } from "../crypto/encoding.js";
import { didFromUrl } from "../did/web.js";
import type { EventSigner } from "../event/build.js";
import type { ResolvePublicKey } from "../mandate/build.js";
import { parsePeriod } from "../limits/format.js";

/** The session's JWS `typ`. */
export const SESSION_TYP = "via-session+jwt";
/** The prefix of a session's id (`jti`). */
export const SESSION_URN_PREFIX = "urn:via:session:";
/** §15.5.2 — a session that names no key: its life by default and at most, in seconds. A copied one works until it ends. */
export const SESSION_LIFETIME = { default: 900, max: 3600 } as const;
/** §15.5.2 — a session that names a key: a copied one opens nothing without the key. */
export const SESSION_KEYED_LIFETIME = { default: 3600, max: 86_400 } as const;

/** The claims (§15.5.2). */
export interface SessionClaims {
  /** Humanos's DID: who issued it. */
  iss: string;
  /** The session's id: what each record names, and what ending it names. */
  jti: string;
  /** The person: their DID, or the keyed digest of their address while Humanos knows no DID for it. Absent: nobody. */
  sub?: string;
  /** The agent acting for them. */
  act: { sub: string };
  /** The thumbprint (RFC 7638) of the key each call is signed with, where the client holds one. */
  cnf?: { jkt: string };
  iat: number;
  exp: number;
}

/** Why a session is refused. Every one reaches the caller as `session_invalid`. */
export type SessionReason = "session_malformed" | "session_untrusted" | "session_signature_invalid" | "session_expired";

const te = new TextEncoder();

/**
 * Issue a session (§15.5.2), with the key that signs for `iss`. Its life is the one asked for, within the limit
 * for its kind: a session that names a key lives longer than one that names none.
 * @throws when the life asked for is no period or is outside the limit, or the key is not one of `iss`
 */
export function buildSession(
  input: {
    iss: string;
    /** The agent's DID. */
    agent: string;
    /** The person, as the record names them: a DID, or the keyed digest of the address. */
    person?: string;
    /** The thumbprint of the key the client signs each call with. */
    jkt?: string;
    /**
     * §15.5.2, §15.11 — how long it lives: a period, ISO 8601 with days, hours, minutes and seconds only (`PT15M`).
     * Defaults to, and may not exceed, the limit for its kind.
     */
    validFor?: string;
    iat?: number;
    jti?: string;
  },
  signer: EventSigner,
): string {
  const limit = input.jkt ? SESSION_KEYED_LIFETIME : SESSION_LIFETIME;
  const ttl = input.validFor === undefined ? limit.default : parsePeriod(input.validFor);
  if (ttl === null) throw new Error("a session's `validFor` is a period of days, hours, minutes and seconds, such as `PT15M` (v0.4 §15.11)");
  if (!(ttl > 0 && ttl <= limit.max)) throw new Error(`a session of this kind lives between 1 and ${limit.max} seconds`);
  if (didFromUrl(signer.verificationMethod) !== input.iss) throw new Error("the session's key must be a verification method of its iss");
  const iat = input.iat ?? Math.floor(Date.now() / 1000);
  const claims: SessionClaims = {
    iss: input.iss,
    jti: input.jti ?? `${SESSION_URN_PREFIX}${randomUUID()}`,
    ...(input.person ? { sub: input.person } : {}),
    act: { sub: input.agent },
    ...(input.jkt ? { cnf: { jkt: input.jkt } } : {}),
    iat,
    exp: iat + ttl,
  };
  const header = { alg: "EdDSA", typ: SESSION_TYP, kid: signer.verificationMethod };
  const signingInput = `${toBase64Url(te.encode(JSON.stringify(header)))}.${toBase64Url(te.encode(JSON.stringify(claims)))}`;
  return `${signingInput}.${toBase64Url(signRaw(te.encode(signingInput), signer.privateKey))}`;
}

/** Does this bearer credential look like a session? Its header says so; nothing is verified. */
export function looksLikeSession(token: unknown): boolean {
  if (typeof token !== "string") return false;
  const [head, , signature, extra] = token.split(".");
  if (!head || !signature || extra !== undefined) return false;
  try {
    return (JSON.parse(Buffer.from(head, "base64url").toString("utf8")) as { typ?: unknown }).typ === SESSION_TYP;
  } catch {
    return false;
  }
}

/**
 * The verifier's check (§15.5.2), in order: the shape and `typ`; an issuer it trusts, checked before its key is
 * fetched; the signature under the key `kid` names; a life within the limit for its kind, and `now` inside it.
 * Whether the session was ended early, and whether its agent may act, are the caller's to read from its own record.
 */
export async function verifySession(
  token: unknown,
  opts: { trustedIssuers: readonly string[]; resolvePublicKey: ResolvePublicKey; now?: Date; skewSeconds?: number },
): Promise<{ ok: true; claims: SessionClaims } | { ok: false; reason: SessionReason }> {
  const parsed = _parts(token);
  if (!parsed) return { ok: false, reason: "session_malformed" };
  const { claims } = parsed;
  if (!opts.trustedIssuers.includes(claims.iss)) return { ok: false, reason: "session_untrusted" };
  try {
    const key = await opts.resolvePublicKey(parsed.kid);
    if (!verifyRaw(te.encode(parsed.signingInput), parsed.signature, key)) return { ok: false, reason: "session_signature_invalid" };
  } catch {
    return { ok: false, reason: "session_signature_invalid" };
  }
  const now = Math.floor((opts.now ?? new Date()).getTime() / 1000);
  const skew = opts.skewSeconds ?? 0;
  if (!(claims.iat <= now + skew && now - skew < claims.exp)) return { ok: false, reason: "session_expired" };
  return { ok: true, claims };
}

function _parts(token: unknown): { kid: string; claims: SessionClaims; signingInput: string; signature: Uint8Array } | null {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8")) as { alg?: unknown; typ?: unknown; kid?: unknown };
    const c = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as Record<string, unknown> | null;
    if (header.typ !== SESSION_TYP || header.alg !== "EdDSA" || typeof header.kid !== "string") return null;
    if (!c || typeof c !== "object" || !_claims(c)) return null;
    const limit = c.cnf ? SESSION_KEYED_LIFETIME : SESSION_LIFETIME;
    if (!(c.exp > c.iat && c.exp - c.iat <= limit.max)) return null;
    if (didFromUrl(header.kid) !== c.iss) return null; // the key must be the issuer's
    return { kid: header.kid, claims: c, signingInput: `${parts[0]}.${parts[1]}`, signature: fromBase64Url(parts[2]!) };
  } catch {
    return null;
  }
}

function _claims(c: Record<string, unknown>): c is Record<string, unknown> & SessionClaims {
  const act = c.act as { sub?: unknown } | undefined;
  const cnf = c.cnf as { jkt?: unknown } | undefined;
  return (
    typeof c.iss === "string" &&
    typeof c.jti === "string" &&
    c.jti.startsWith(SESSION_URN_PREFIX) &&
    (c.sub === undefined || (typeof c.sub === "string" && c.sub.length > 0)) &&
    !!act && typeof act.sub === "string" && act.sub.length > 0 &&
    (c.cnf === undefined || (!!cnf && typeof cnf.jkt === "string" && cnf.jkt.length > 0)) &&
    Number.isInteger(c.iat) &&
    Number.isInteger(c.exp)
  );
}
