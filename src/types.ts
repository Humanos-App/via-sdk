import type { DataIntegrityProof, EventType } from "./crypto/proof.js";
import type { EventFields } from "./event/build.js";
import type { BoundKey } from "./agent/types.js";
import type { GrantorBinding } from "./grantor/binding.js";
import type { LimitRule, MandateTool, Review } from "./limits/types.js";

export type { EventType } from "./crypto/proof.js";

export const VC_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2";
export const VIA_CONTEXT = "https://via.humanos.tech/ns/v1";
export const VIA_CONTEXTS = [VC_V2_CONTEXT, VIA_CONTEXT] as const;

/**
 * VIA spec/data-model version. Carried on every artifact as the signed `specVersion`
 * marker — distinct from the package version and the JSON-LD context version
 * ({@link VIA_CONTEXT_VERSION}). See `spec/VERSIONING.md`.
 */
export const VIA_SPEC_VERSION = "0.4";

/**
 * Spec versions this SDK issues / verifies natively: {@link VIA_SPEC_VERSION} alone. Any other marker, or none,
 * is refused as unsupported.
 */
export const SUPPORTED_SPEC_VERSIONS = ["0.4"] as const;

export type SpecVersion = (typeof SUPPORTED_SPEC_VERSIONS)[number];

/** JSON-LD context (term-definition) version — evolves independently of the spec version. */
export const VIA_CONTEXT_VERSION = "v1";

export const TYPE_VC = "VerifiableCredential";
export const TYPE_VIA_MANDATE = "VIAMandate";
export const TYPE_VIA_EVENT = "VIAEvent";
export const TYPE_VP = "VerifiablePresentation";

export const DEFAULT_SCOPE = "humanos.credential.request";
/**
 * @deprecated v0.4 §15.2 (2026-12-18) — a v0.4 mandate carries no `scope`. The label a pre-release build wrote on a
 * mandate that binds an agent; kept so such a document is still recognised, never written.
 */
export const AGENT_TOOLS_SCOPE = "humanos.agent.tools";

export type CredentialStatus = "DRAFT" | "ACTIVE" | "REJECTED" | "CANCELED" | "REVOKED" | "EXPIRED";

/** §20.1 — the words the person was shown, as a signed field of the mandate. */
export interface MandateDescription {
  /** The words. Exactly one normative text per mandate (§20.1). */
  text: string;
  /** BCP 47. REQUIRED — a reader's interpretation depends on it, and one reader is a machine. */
  lang: string;
  /** §20.2 — who WROTE these words. REQUIRED: text that travels without its author is guesswork. */
  author: DescriptionAuthor;
  /**
   * Who drafted them when that was not the author. v0.2 and v0.3: `{ actor, adopted }`, with whether the grantor
   * took them as shown. v0.4 §15.2: the proposer's DID alone — `author` already says whether the draft was kept.
   */
  proposedBy?: { actor: string; adopted?: boolean } | string;
}

/**
 * §20.2. `issuer` — derived from what governs.
 * `grantor` — the person wrote or edited them. `agent` — drafted by the requester and accepted as
 * shown, which under §20.2's narrowing rule may deny or escalate a call, never allow one.
 */
export type DescriptionAuthor = "issuer" | "agent" | "grantor";

/** §20.4 — who asked for the mandate, when that was not the grantor (§16.14). */
export interface MandateInitiator {
  actor: string;
  role?: "execution" | "grantor";
  at?: string;
}

/**
 * v0.4 §15.2 — an agent as a mandate of limits names it: the actor, and the key of it the mandate pins. No copy of
 * the key's facts (`cnf`, `assurance`, `binding`, `root`, `verifiedAt`): every call reads them from the agent's
 * record. Read a v0.4 mandate's entries with `agentRefsOf`: they sit in `mandate.authorizedAgents`, or, in one a
 * pre-release build signed, in `mandate.context.authorizedAgents`.
 */
export interface AgentRef {
  did: string;
  keyId?: string;
  /**
   * @deprecated v0.4 §15.11 (2026-12-18) — a v0.4 mandate carries no window: the issuer publishes one for every
   * key (`effectiveRung`). Read on a mandate a pre-release build signed, never written.
   */
  maxAttestationStaleness?: number;
}

/**
 * A mandate's body (v0.4 §15.2): `authorizedDIDs` and `authorizedAgents` sit directly in it. Read who may use a
 * mandate, and the agents it binds, with `authorizedDIDsOf` and `agentRefsOf`, which also read the `context` box a
 * pre-release v0.4 build wrote.
 */
export interface Mandate {
  grantor: string | string[];
  /** §17 — the passkey Humanos verified at issuance (optional; absent ⇒ OTP-authorized). */
  grantorBinding?: GrantorBinding;
  /** A label a pre-release v0.4 build wrote; absent from a v0.4 mandate (§15.2), where nothing is decided from one. */
  scope?: string;
  /**
   * Who may use the mandate, in the box a pre-release v0.4 build wrote; a v0.4 mandate has none (§15.2, §15.11).
   * `authorizedAgents` (§16) — when present, verification additionally requires a per-action PoP.
   */
  context?: { authorizedDIDs: string[]; authorizedAgents?: BoundKey[] };
  /** v0.4 §15.2 — who may use the mandate, directly in it. */
  authorizedDIDs?: string[];
  /** v0.4 §15.2 — the agents it binds, each by `did` and `keyId`, directly in it. */
  authorizedAgents?: AgentRef[];
  /** §20.1 — the words the person was shown. */
  description?: MandateDescription;
  /** §20.4 — who asked for this mandate (§16.14's agent-initiated request is the case that matters). */
  initiator?: MandateInitiator;
  /**
   * Bounded-Use extension (§19.5) — the grant is usable at most N times; absent ⇒ unbounded.
   * Positive safe integer ≥ 1. The count (`executionsUsed`) is issuer state, never in the
   * credential. When present, `"maxExecutions"` is listed in `extensions`.
   */
  maxExecutions?: number;
  /**
   * v0.4 §15.2 — in a mandate that binds an agent, marked `specVersion: "0.4"`: the tools it covers, each with the
   * digest of its definition and its rules, in place of `action`, `userParams` and `enforcement`.
   */
  tools?: Record<string, MandateTool>;
  /** v0.4 §15.2 — rules on every tool it covers: the agent and its accreditation. */
  rules?: LimitRule[];
  /** v0.4 §15.8 — what the reviewer did when the mandate was issued: `{ id, version, verdict }`. */
  review?: Review;
  /** §19.1 — presence manifest: the registered extensions this mandate uses, e.g. `["maxExecutions"]`. */
  extensions?: string[];
  /**
   * §19.2 — the extensions in use that a verifier MUST implement or deny (`extension_unsupported`).
   * Signed, a subset of `extensions`: a verifier that does not know an extension cannot tell it is
   * critical from its name, so the mandate says so.
   */
  criticalExtensions?: string[];
}

export interface BitstringStatusListCredential {
  "@context": string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  credentialSubject: {
    id: string;
    type: "BitstringStatusList";
    statusPurpose: "revocation" | "suspension";
    encodedList: string;
  };
}

export interface EvidenceEntry {
  id: string;
  type: string[];
  mediaType?: string;
  digestSRI: string;
  location: string;
}

export interface BitstringStatusListEntry {
  id: string;
  type: "BitstringStatusListEntry";
  statusPurpose: "revocation" | "suspension";
  statusListIndex: string;
  statusListCredential: string;
}

export interface ViaMandateCredential {
  "@context": string[];
  id: string;
  type: string[];
  /** Signed VIA spec-version marker. */
  specVersion?: SpecVersion;
  issuer: string;
  validFrom: string;
  validUntil?: string;
  credentialSubject: { id: string; mandate: Mandate };
  evidence?: EvidenceEntry[];
  credentialStatus?: BitstringStatusListEntry;
  /**
   * A **single** content-bound securing proof — the Humanos `STAMP` (its proof
   * object carries `event: "STAMP"`), spec §0.4.1/§0.5. Consents (`ISSUE`/`ACCEPT`/
   * `REJECT`) and operational facts are standalone {@link ViaEvent}s, not entries
   * here.
   */
  proof?: DataIntegrityProof;
}

/**
 * The unified `VIAEvent` primitive (spec §0.5) — a W3C VC carrying one Data Integrity
 * proof that asserts "actor A asserts event E about credential C". Consents, the
 * securing `STAMP`, and operational facts are all `VIAEvent`s. Content-bound events
 * carry `credentialDigest`; reference-bound events omit it. `previousEvent` links
 * the credential's ordered event chain (spec §0.5.4).
 */
export interface ViaEvent {
  "@context": string[];
  id: string;
  type: string[];
  /** Signed VIA spec-version marker. */
  specVersion?: SpecVersion;
  /** The signer: the DID whose key signs the event (v0.3 §2). */
  issuer: string;
  validFrom: string;
  /**
   * The core fields, then the kind's own fields directly beside them (v0.3 §2.0) — see
   * {@link EventFields} for every field a kind may carry. A reader ignores a field it does not know.
   */
  credentialSubject: EventFields & {
    /** What the event is about: a mandate's URN, or an actor's DID on an actor-scoped event. */
    id: string;
    /** The kind. */
    event: EventType;
    /** Present iff content-bound: `SRI(canonicalizeRFC8785(credential-without-proof))`. */
    credentialDigest?: string;
    /** SRI of the prior event in this chain, or null at its first event. */
    previousEvent?: string | null;
    /**
     * On a `"0.4"` decision (v0.4 §15.8): the key that made the call and how it was graded,
     * `{ keyId, assurance, binding, root, verifiedAt }`.
     */
    agent?: Record<string, unknown>;
    [field: string]: unknown;
  };
  proof?: DataIntegrityProof;
}

export interface VerifiablePresentation {
  "@context": string[];
  type: string[];
  holder: string;
  /** Single secured VC object (with its `proof`) — N18. */
  verifiableCredential: ViaMandateCredential;
  proof?: DataIntegrityProof;
}
