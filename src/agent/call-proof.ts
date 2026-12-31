// The call proof (§16.16) — the verifier's `allow`, shown to the party the agent calls, with the platform's word on
// the agent beside it. Two compact JWS signed when the decision is made, for the same call and receiver:
// - the decision token (`typ: via-call-proof+jwt`): its receiver (`aud`), the one call it covers (`callDigest`), a
//   life of at most five minutes and a single-use `jti`. The platform signs it with its own key when it verifies for
//   an organization, and names the organization in `verifier` (2026-11-01);
// - the record token (`typ: via-agent-record+jwt`): the agent's record as the verification resolved it, signed by
//   the platform and bound to the decision token by `sub`, `aud` and `jti` (2026-11-01).
// The receiver checks both offline against their signers' published keys. Redemption at Humanos is the platform's.
import { randomUUID } from "node:crypto";
import { signRaw, verifyRaw } from "../crypto/ed25519.js";
import { toBase64Url, fromBase64Url } from "../crypto/encoding.js";
import { didFromUrl } from "../did/web.js";
import type { EventSigner } from "../event/build.js";
import type { ResolvePublicKey } from "../mandate/build.js";
import type { AccreditationLevel, AccreditationMethod } from "../operator/types.js";
import type { Assurance, Binding } from "./types.js";
import { limitsCallDigest, limitsUnprovenCallDigest } from "./pop.js";

/** The call proof's JWS `typ`. Never `via-pop+jwt`: the agent's proof is not the verifier's. */
export const CALL_PROOF_TYP = "via-call-proof+jwt";
/** The HTTP header that carries it (§16.16). */
export const CALL_PROOF_HEADER = "Humanos-Call-Proof";
/** Where an MCP `tools/call` carries it: `params._meta["tech.humanos/call-proof"]` (§16.16). */
export const CALL_PROOF_META_KEY = "tech.humanos/call-proof";
/** `exp − iat` at most this many seconds (§16.16). */
export const CALL_PROOF_MAX_LIFETIME = 300;
/** The record token's JWS `typ` (§16.16). */
export const AGENT_RECORD_TYP = "via-agent-record+jwt";
/** The HTTP header that carries the record token, beside {@link CALL_PROOF_HEADER}. */
export const AGENT_RECORD_HEADER = "Humanos-Agent-Record";
/** Where an MCP `tools/call` carries the record token: `params._meta["tech.humanos/agent-record"]`. */
export const AGENT_RECORD_META_KEY = "tech.humanos/agent-record";

/** The claims (§16.16). Exactly one of `mandate` and `policy` (§21.4); `policyDigest` with `policy` only. */
export interface CallProofClaims {
  /** Who signs it: the platform's DID when the platform verifies for an organization, otherwise the verifier's. */
  iss: string;
  /** The organization the platform verified for — present only when `iss` is a platform DID. */
  verifier?: string;
  /** The agent's DID. */
  sub: string;
  /** The party the call goes to: its DID, or its origin. */
  aud: string;
  mandate?: string;
  policy?: string;
  /** With `policy`: the digest of the version that decided (§21.2) — one URN names every version. */
  policyDigest?: string;
  /** v0.4 §15.8 — the URN of the event that recorded the decision. */
  viaEvent?: string;
  /**
   * v0.4 §15.8 (decided 2026-12-30) — the tool the call was decided for, and the digest of the definition it was made
   * from (absent for a call that named none, §15.3). The receiver rebuilds `callDigest` from them, the token's
   * `mandate` or `policy`, and the `params` it received, by §15.3's formula: one formula for the agent and the receiver.
   * That formula's `tool` is the name as the call gave it, so `tool` here is the decision's `toolAsCalled` where its
   * record has one (decided 2026-12-31), else its `tool`: the token's `callDigest` is then the agent's proof's.
   */
  tool: string;
  toolDigest?: string;
  callDigest: string;
  iat: number;
  exp: number;
  jti: string;
}

/**
 * The call a proof covers: its tool, its arguments, and the definition it was made from. A receiver passes what it
 * received: `params` always; `tool`, the tool it is asked to run, which must be the token's; and, where it serves
 * a definition of its own, `toolDigest`, which must be the token's too. The digest is rebuilt from the token's `tool`
 * and `toolDigest` (v0.4 §15.8).
 */
export interface CallProofCall {
  /**
   * The tool's key as the call names it, or a capability's name (v0.4 §15.3; v0.3's `action`). Building a proof: the
   * name the agent's proof covers, `result.toolAsCalled ?? result.tool` of `verifyLimitsCall` (v0.4 §15.8,
   * decided 2026-12-31). A receiver passes the tool it was asked to run.
   */
  tool: string;
  params: Record<string, unknown>;
  /**
   * v0.4 §15.3 — for a call decided under a v0.4 policy: the digest of the tool's definition the call was made from.
   * `callDigest` then covers it, as the agent's own proof does ({@link limitsCallDigest}); the receiver, whose
   * tool it is, passes the digest of the definition it serves.
   */
  toolDigest?: string;
  /**
   * v0.4 §15.7.2 — `true` for a call decided under a v0.4 policy for an agent that proves no definition: `callDigest`
   * is then {@link limitsUnprovenCallDigest}'s, which names none, and the receiver checks it the same way.
   */
  toolUnproven?: true;
}

/** The key that made the call, as the decision's record names it (chapters 7.5, 7.7): nothing names a person. */
export interface AgentRecordSummary {
  keyId?: string;
  assurance: Assurance;
  binding: Binding;
  root?: string;
  /** When the key's evidence was checked. */
  verifiedAt?: string;
}

/** The operator's accreditation, as the decision's record writes it. */
export interface RecordAccreditation {
  level: AccreditationLevel;
  method?: AccreditationMethod;
  registrar?: string;
  /** v0.4 §15.8 (2026-12-21, Q15): a rule may read it, so the record, and this token with it, keeps it. */
  verifiedAt?: string;
}

/** The record token's claims (§16.16): `sub`, `aud`, `jti` are the decision token's own. */
export interface AgentRecordClaims {
  /** The platform's DID. */
  iss: string;
  sub: string;
  aud: string;
  jti: string;
  iat: number;
  exp: number;
  agent: AgentRecordSummary;
  /** v0.4 §15.8 — on a call decided under a v0.4 policy: the operator's accreditation, as the decision's record writes it. */
  accreditation?: RecordAccreditation;
  /**
   * v0.4 §15.8 (decided 2026-12-30) — whose agent it is: the organization of the affiliation the decision relied on.
   * Of v0.3's token, nothing else is kept: the rest equals the record.
   */
  operator: { organization: string };
}

/** What the record token states beside the agent's key (v0.4 §15.8): its operator, and the operator's accreditation. */
export interface AgentRecordStanding {
  operator: { organization: string };
  accreditation?: RecordAccreditation;
}

/** Why a receiver refused a call proof — one reason per check of §16.16, in order. */
export type CallProofReason =
  | "call_proof_invalid"
  | "signature_invalid"
  | "issuer_untrusted"
  | "aud_mismatch"
  | "call_proof_expired"
  | "call_digest_mismatch"
  | "call_proof_replayed"
  | "agent_record_missing"
  | "agent_record_invalid"
  | "agent_record_untrusted"
  | "agent_record_signature_invalid"
  | "agent_record_mismatch"
  | "agent_record_expired";

const te = new TextEncoder();
const ASSURANCES: readonly string[] = ["pop", "device", "hardware"];
const BINDINGS: readonly string[] = ["self", "custodial", "attested"];
const LEVELS: readonly string[] = ["unverified", "domain", "verified"];
const METHODS: readonly string[] = ["dns_challenge", "kyc_doc", "kyb_registry", "eidas_substantial", "eidas_high"];

/**
 * Sign a call proof for an `allow` (§16.16), with the key that signs for `iss` — the platform's when it verifies for
 * an organization, which `verifier` then names. `alg` is `EdDSA` and `kid` the key's verification method, which must
 * be under `iss`. `callDigest` is computed from `call`, bound to `mandate` or, with no mandate, `policy`, which comes
 * with the digest of the version that decided.
 */
export function buildCallProof(
  input: {
    iss: string;
    /** The organization the platform verified for; only with a platform `iss`. */
    verifier?: string;
    sub: string;
    aud: string;
    /** v0.4 §15.8 — the URN of the event that recorded the decision (`call.toolDigest` or `call.toolUnproven` set). */
    viaEvent?: string;
    call: CallProofCall;
    /** Seconds since the epoch; defaults to now. */
    iat?: number;
    /** Defaults to, and may not exceed, {@link CALL_PROOF_MAX_LIFETIME}. */
    ttlSeconds?: number;
    jti?: string;
  } & ({ mandate: string; policy?: never; policyDigest?: never } | { policy: string; policyDigest: string; mandate?: never }),
  signer: EventSigner,
): string {
  const ttl = input.ttlSeconds ?? CALL_PROOF_MAX_LIFETIME;
  if (!(ttl > 0 && ttl <= CALL_PROOF_MAX_LIFETIME)) {
    throw new Error(`a call proof lives between 1 and ${CALL_PROOF_MAX_LIFETIME} seconds`);
  }
  if (didFromUrl(signer.verificationMethod) !== input.iss) {
    throw new Error("the call proof's key must be a verification method of its iss");
  }
  // v0.4 §15.8 — a call proof covers a call decided under a v0.4 policy, and names the event that recorded it.
  if (!input.call.toolDigest && input.call.toolUnproven !== true) throw new Error("a call proof covers a call that names its tool's digest, or is unproven (v0.4 §15.3)");
  if (!input.viaEvent || "decision" in input) throw new Error("a call proof names `viaEvent`, and no `decision` (v0.4 §15.8)");
  const recorded = input.viaEvent;
  const iat = input.iat ?? Math.floor(Date.now() / 1000);
  const claims: CallProofClaims = {
    iss: input.iss,
    ...(input.verifier !== undefined ? { verifier: input.verifier } : {}),
    sub: input.sub,
    aud: input.aud,
    ...(input.mandate !== undefined ? { mandate: input.mandate } : { policy: input.policy, policyDigest: input.policyDigest }),
    viaEvent: recorded,
    tool: input.call.tool,
    ...(input.call.toolDigest ? { toolDigest: input.call.toolDigest } : {}),
    callDigest: _callDigest(input, input.call),
    iat,
    exp: iat + ttl,
    jti: input.jti ?? randomUUID(),
  };
  return _sign(CALL_PROOF_TYP, claims, signer);
}

/**
 * Sign the record token for a decision token just built (§16.16), with the platform's key: `iss` is the signer's
 * DID, and `sub`, `aud`, `jti`, `iat` and `exp` are the decision token's, so the record covers its call and lapses
 * with it. `agent` is the record the verification resolved; only its summary fields are signed, whatever else the
 * object carries. v0.4 §15.8 (decided 2026-12-30): it names the agent's operator, `operator.organization`, beside
 * the operator's accreditation.
 */
export function buildAgentRecord(decisionToken: string, agent: AgentRecordSummary, signer: EventSigner, standing: AgentRecordStanding): string {
  const decision = _decode(decisionToken);
  if (!decision) throw new Error("an agent record is built for a well-formed decision token");
  if (typeof standing?.operator?.organization !== "string" || !standing.operator.organization) throw new Error("an agent record names the agent's operator, `operator.organization` (v0.4 §15.8)");
  const accreditation = standing.accreditation;
  const { sub, aud, jti, iat, exp } = decision.claims;
  const claims: AgentRecordClaims = {
    iss: didFromUrl(signer.verificationMethod),
    sub,
    aud,
    jti,
    iat,
    exp,
    agent: _summaryOf(agent),
    ...(accreditation
      ? {
          accreditation: {
            level: accreditation.level,
            ...(accreditation.method !== undefined ? { method: accreditation.method } : {}),
            ...(accreditation.registrar !== undefined ? { registrar: accreditation.registrar } : {}),
            ...(accreditation.verifiedAt !== undefined ? { verifiedAt: accreditation.verifiedAt } : {}),
          },
        }
      : {}),
    operator: { organization: standing.operator.organization },
  };
  return _sign(AGENT_RECORD_TYP, claims, signer);
}

/**
 * The receiver's check (§16.16), in order; the first failure refuses the call: `typ`, an `iss` the receiver trusts —
 * checked before its key is fetched, so an unknown signer costs no lookup — and the signature under the key `kid`
 * names, resolved from `iss`'s DID document; `aud` is the receiver; `iat ≤ now ≤ exp` within `skewSeconds`; `callDigest` is the call received; `jti` not seen before. Then,
 * with a record token: its `typ`, a trusted platform `iss` and its signature; its `sub`, `aud` and `jti` the decision
 * token's, and its life within `now` and the decision token's.
 *
 * `consumeJti` records a `jti` until its `exp` and answers `true` the first time, `false` after.
 */
export async function verifyCallProof(
  token: unknown,
  opts: {
    /** The receiver: its DID or origin — several when it answers to more than one. */
    audience: string | readonly string[];
    resolvePublicKey: ResolvePublicKey;
    call: CallProofCall;
    consumeJti: (jti: string, exp: number) => boolean | Promise<boolean>;
    /**
     * The platform DIDs this receiver trusts. Every decision token and record token must be signed by one: a token
     * from any other signer proves nothing to this receiver, however well its signature verifies.
     */
    trustedPlatforms: readonly string[];
    /** The record token carried beside the decision token. */
    agentRecord?: unknown;
    /** Refuse a call that carries no record token — a receiver MAY require one. */
    requireAgentRecord?: boolean;
    now?: Date;
    /** Defaults to 30. */
    skewSeconds?: number;
  },
): Promise<{ ok: true; claims: CallProofClaims; agent?: AgentRecordSummary; accreditation?: RecordAccreditation; operator?: { organization: string } } | { ok: false; reason: CallProofReason }> {
  const decoded = _decode(token);
  if (!decoded) return { ok: false, reason: "call_proof_invalid" };
  const { claims } = decoded;
  const trusted = opts.trustedPlatforms;
  if (!trusted.includes(claims.iss)) return { ok: false, reason: "issuer_untrusted" };
  if (!(await _signed(decoded, opts.resolvePublicKey))) return { ok: false, reason: "signature_invalid" };

  const audiences: readonly string[] = typeof opts.audience === "string" ? [opts.audience] : opts.audience;
  if (!audiences.includes(claims.aud)) return { ok: false, reason: "aud_mismatch" };

  const now = Math.floor((opts.now ?? new Date()).getTime() / 1000);
  const skew = opts.skewSeconds ?? 30;
  if (!_live(claims, now, skew)) return { ok: false, reason: "call_proof_expired" };

  // v0.4 §15.8 — a proof names `viaEvent`; any other proof, one that names `decision` among them, is not read.
  if (claims.viaEvent === undefined || "decision" in claims) return { ok: false, reason: "call_proof_invalid" };
  // v0.4 §15.8 (decided 2026-12-30) — the receiver rebuilds `callDigest` from the token's `tool` and `toolDigest`, its
  // `mandate` or `policy`, and the params it received. The tool it was asked to run, and the definition it serves
  // where it names one, must be the token's.
  if (opts.call.tool !== claims.tool) return { ok: false, reason: "call_digest_mismatch" };
  if (opts.call.toolDigest !== undefined && opts.call.toolDigest !== claims.toolDigest) return { ok: false, reason: "call_digest_mismatch" };
  if (opts.call.toolUnproven === true && claims.toolDigest !== undefined) return { ok: false, reason: "call_digest_mismatch" };
  const rebuilt = { tool: claims.tool, params: opts.call.params, ...(claims.toolDigest ? { toolDigest: claims.toolDigest } : { toolUnproven: true as const }) };
  if (claims.callDigest !== _callDigest(claims, rebuilt)) return { ok: false, reason: "call_digest_mismatch" };

  if (!(await opts.consumeJti(claims.jti, claims.exp))) return { ok: false, reason: "call_proof_replayed" };

  if (opts.agentRecord === undefined) {
    return opts.requireAgentRecord ? { ok: false, reason: "agent_record_missing" } : { ok: true, claims };
  }
  const record = _decodeRecord(opts.agentRecord);
  if (!record) return { ok: false, reason: "agent_record_invalid" };
  if (!trusted.includes(record.claims.iss)) return { ok: false, reason: "agent_record_untrusted" };
  if (!(await _signed(record, opts.resolvePublicKey))) return { ok: false, reason: "agent_record_signature_invalid" };
  const r = record.claims;
  if (r.sub !== claims.sub || r.aud !== claims.aud || r.jti !== claims.jti || r.exp > claims.exp) {
    return { ok: false, reason: "agent_record_mismatch" };
  }
  if (!_live(r, now, skew)) return { ok: false, reason: "agent_record_expired" };
  return { ok: true, claims, agent: r.agent, ...(r.accreditation ? { accreditation: r.accreditation } : {}), operator: { organization: r.operator.organization } };
}

/**
 * A redeemer's read of a decision token (§16.16): its structure, the signature under the key `kid` names, and its life.
 * Not the receiver's `aud`, call or `jti`, which a redeemer need not hold: redemption is a lookup and spends nothing.
 */
export async function readCallProof(
  token: unknown,
  opts: { resolvePublicKey: ResolvePublicKey; now?: Date; skewSeconds?: number },
): Promise<{ ok: true; claims: CallProofClaims } | { ok: false; reason: "call_proof_invalid" | "signature_invalid" | "call_proof_expired" }> {
  const decoded = _decode(token);
  if (!decoded) return { ok: false, reason: "call_proof_invalid" };
  if (!(await _signed(decoded, opts.resolvePublicKey))) return { ok: false, reason: "signature_invalid" };
  const now = Math.floor((opts.now ?? new Date()).getTime() / 1000);
  if (!_live(decoded.claims, now, opts.skewSeconds ?? 30)) return { ok: false, reason: "call_proof_expired" };
  return { ok: true, claims: decoded.claims };
}

/**
 * `callDigest` as the agent's proof under a v0.4 policy is made over (v0.4 §15.3): the mandate as `mandate`, or the
 * policy; with the tool's `toolDigest`, or none for an unproven call.
 */
function _callDigest(authority: { mandate?: string; policy?: string }, call: CallProofCall): string {
  const bound = authority.mandate ? { mandate: authority.mandate } : { policy: authority.policy ?? "" };
  return call.toolDigest ? limitsCallDigest(bound, call.tool, call.params, call.toolDigest) : limitsUnprovenCallDigest(bound, call.tool, call.params);
}

/** A compact EdDSA JWS of `claims`, `kid` the signer's verification method. */
function _sign(typ: string, claims: CallProofClaims | AgentRecordClaims, signer: EventSigner): string {
  const header = { alg: "EdDSA", typ, kid: signer.verificationMethod };
  const signingInput = `${toBase64Url(te.encode(JSON.stringify(header)))}.${toBase64Url(te.encode(JSON.stringify(claims)))}`;
  return `${signingInput}.${toBase64Url(signRaw(te.encode(signingInput), signer.privateKey))}`;
}

/** The signature under the key `kid` names; an unresolvable key proves nothing. */
async function _signed(jws: { kid: string; signingInput: string; signature: Uint8Array }, resolve: ResolvePublicKey): Promise<boolean> {
  try {
    return verifyRaw(te.encode(jws.signingInput), jws.signature, await resolve(jws.kid));
  } catch {
    return false;
  }
}

function _live(c: { iat: number; exp: number }, now: number, skew: number): boolean {
  return c.iat <= now + skew && now - skew <= c.exp;
}

/** Only the summary's fields, so nothing else a caller passes — a person's DID — is ever signed. */
function _summaryOf(a: AgentRecordSummary): AgentRecordSummary {
  return {
    ...(a.keyId !== undefined ? { keyId: a.keyId } : {}),
    assurance: a.assurance,
    binding: a.binding,
    ...(a.root !== undefined ? { root: a.root } : {}),
    ...(a.verifiedAt !== undefined ? { verifiedAt: a.verifiedAt } : {}),
  };
}

/** A three-part EdDSA JWS of `typ`, with a `kid` under its claims' `iss`, and a life of at most five minutes. */
function _parts(token: unknown, typ: string): { kid: string; claims: Record<string, unknown>; signingInput: string; signature: Uint8Array } | null {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8")) as { alg?: unknown; typ?: unknown; kid?: unknown };
    const c = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as Record<string, unknown> | null;
    if (header.typ !== typ || header.alg !== "EdDSA" || typeof header.kid !== "string") return null;
    if (!c || typeof c !== "object") return null;
    if (!Number.isInteger(c.iat) || !Number.isInteger(c.exp)) return null;
    const iat = c.iat as number;
    const exp = c.exp as number;
    if (!(exp > iat && exp - iat <= CALL_PROOF_MAX_LIFETIME)) return null;
    if (didFromUrl(header.kid) !== c.iss) return null; // the key must be the signer's
    return { kid: header.kid, claims: c, signingInput: `${parts[0]}.${parts[1]}`, signature: fromBase64Url(parts[2]!) };
  } catch {
    return null;
  }
}

function _strings(c: Record<string, unknown>, keys: readonly string[]): boolean {
  return keys.every((k) => typeof c[k] === "string" && (c[k] as string).length > 0);
}

/** The structural half of check 1: `typ`, `EdDSA`, a `kid` under `iss`, well-formed claims. */
function _decode(token: unknown): { kid: string; claims: CallProofClaims; signingInput: string; signature: Uint8Array } | null {
  const p = _parts(token, CALL_PROOF_TYP);
  if (!p) return null;
  const c = p.claims;
  if (!_strings(c, ["iss", "sub", "aud", "tool", "callDigest", "jti"])) return null;
  if (c.toolDigest !== undefined && !_strings(c, ["toolDigest"])) return null;
  // §7.7 — the event that recorded the decision is `viaEvent`; `decision` is `allow` or `deny`, and no claim of it.
  if (!_strings(c, ["viaEvent"]) || "decision" in c) return null;
  if (c.verifier !== undefined && !_strings(c, ["verifier"])) return null;
  if ((typeof c.mandate === "string") === (typeof c.policy === "string")) return null; // exactly one
  if ((typeof c.policy === "string") !== _strings(c, ["policyDigest"])) return null; // a policy names its version
  return { ...p, claims: c as unknown as CallProofClaims };
}

/** Step 6's structural half: `typ`, `EdDSA`, a `kid` under `iss`, and a summary in the spec's vocabulary. */
function _decodeRecord(token: unknown): { kid: string; claims: AgentRecordClaims; signingInput: string; signature: Uint8Array } | null {
  const p = _parts(token, AGENT_RECORD_TYP);
  if (!p) return null;
  const c = p.claims;
  if (!_strings(c, ["iss", "sub", "aud", "jti"]) || !_isSummary(c.agent)) return null;
  if (c.accreditation !== undefined && !_isAccreditation(c.accreditation)) return null;
  const operator = c.operator as Record<string, unknown> | undefined;
  if (!operator || typeof operator !== "object" || !_strings(operator, ["organization"])) return null;
  return { ...p, claims: c as unknown as AgentRecordClaims };
}

const oneOf = (v: unknown, set: readonly string[], optional = false) => (v === undefined ? optional : typeof v === "string" && set.includes(v));
const textOrNone = (v: unknown) => v === undefined || typeof v === "string";

function _isSummary(a: unknown): a is AgentRecordSummary {
  if (!a || typeof a !== "object") return false;
  const s = a as Record<string, unknown>;
  return oneOf(s.assurance, ASSURANCES) && oneOf(s.binding, BINDINGS) && [s.keyId, s.root, s.verifiedAt].every(textOrNone);
}

function _isAccreditation(a: unknown): a is RecordAccreditation {
  if (!a || typeof a !== "object") return false;
  const s = a as Record<string, unknown>;
  return oneOf(s.level, LEVELS) && oneOf(s.method, METHODS, true) && textOrNone(s.registrar) && textOrNone(s.verifiedAt);
}
