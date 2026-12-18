import type { DataIntegrityProof, EventType } from "./crypto/proof.js";
import type { EventFields } from "./event/build.js";
import type { WrappedUserParam } from "./action/execution-params.js";
import type { BoundKey } from "./agent/types.js";
import type { GrantorBinding } from "./grantor/binding.js";
import type { LimitRule, MandateTool, ReviewerPart } from "./limits/types.js";

export type { EventType } from "./crypto/proof.js";

export const VC_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2";
export const VIA_CONTEXT = "https://via.humanos.tech/ns/v1";
export const VIA_CONTEXTS = [VC_V2_CONTEXT, VIA_CONTEXT] as const;

/**
 * VIA spec/data-model version. Carried on every artifact as the signed `specVersion`
 * marker — distinct from the package version and the JSON-LD context version
 * ({@link VIA_CONTEXT_VERSION}). See `spec/VERSIONING.md`.
 */
export const VIA_SPEC_VERSION = "0.3";

/**
 * Spec versions this SDK issues / verifies natively: {@link VIA_SPEC_VERSION} alone. Any other marker, or none,
 * is refused as unsupported.
 */
export const SUPPORTED_SPEC_VERSIONS = ["0.3"] as const;

export type SpecVersion = (typeof SUPPORTED_SPEC_VERSIONS)[number];

/** JSON-LD context (term-definition) version — evolves independently of the spec version. */
export const VIA_CONTEXT_VERSION = "v1";

export const TYPE_VC = "VerifiableCredential";
export const TYPE_VIA_MANDATE = "VIAMandate";
export const TYPE_VIA_EVENT = "VIAEvent";
export const TYPE_VP = "VerifiablePresentation";

export const DEFAULT_SCOPE = "humanos.credential.request";
/** v0.4 §15.2 — the label Humanos writes on a mandate that binds an agent, whatever its request said. Nothing is decided from it. */
export const AGENT_TOOLS_SCOPE = "humanos.agent.tools";

export type CredentialStatus = "DRAFT" | "ACTIVE" | "REJECTED" | "CANCELED" | "REVOKED" | "EXPIRED";

export interface ActionReference {
  id: string;
  digestSRI: string;
  location: string;
  /**
   * §20.5 — WHICH published version is pinned, readable without resolving the catalog.
   * Informative: `digestSRI` is the pin, and a verifier MUST NOT rely on this.
   */
  version?: number;
}

/**
 * §20.1 — the words the person was shown, as a signed field of the mandate.
 *
 * On every mandate, both kinds of §16.4. What varies is its JOB, which {@link Mandate.enforcement}
 * names: on a `rules` mandate it is the human-readable version of what the pinned CEL allows; on a
 * `semantic` or `none` mandate it IS the grant.
 */
export interface MandateDescription {
  /** The words. Exactly one normative text per mandate (§20.1). */
  text: string;
  /** BCP 47. REQUIRED — a reader's interpretation depends on it, and one reader is a machine. */
  lang: string;
  /** §20.2 — who WROTE these words. REQUIRED: text that travels without its author is guesswork. */
  author: DescriptionAuthor;
  /** Who drafted them when that was not the author, and whether the grantor took them as shown. */
  proposedBy?: { actor: string; adopted?: boolean };
}

/**
 * §20.2. `issuer` — derived from what governs (the only author a `rules` mandate may carry).
 * `grantor` — the person wrote or edited them. `agent` — drafted by the requester and accepted as
 * shown, which under §20.2's narrowing rule may deny or escalate a call, never allow one.
 */
export type DescriptionAuthor = "issuer" | "agent" | "grantor";

/** §20.3 — which machinery governs this mandate. */
export type Enforcement = "rules" | "semantic" | "none";

/** §20.3, §21.3 — what governed a decision: a mandate's enforcement, or `policy` for a call with no mandate. */
export type DecisionEnforcement = Enforcement | "policy";

/** §17.4 — who may demand a fresh grantor co-sign for a call under this mandate. */
export type StepUpTrigger = "action" | "mandate" | "verifier" | "policy";

/**
 * §17.4 — the mandate's own step-up declaration. The ONLY way an action-less mandate can ask for a
 * co-sign, and what permits a verifier-side escalation (§20.6) to raise `rechallenge`.
 */
export interface MandateStepUp {
  triggers?: StepUpTrigger[];
  reasons?: string[];
}

/** §20.4 — who asked for the mandate, when that was not the grantor (§16.14). */
export interface MandateInitiator {
  actor: string;
  role?: "execution" | "grantor";
  at?: string;
}

/**
 * v0.4 §15.2 — an agent as a mandate of limits names it: the actor, and the key of it the mandate pins. No copy of
 * the key's facts (`cnf`, `assurance`, `binding`, `root`, `verifiedAt`): every call reads them from the agent's
 * record. The re-attest window is a term of the mandate, not a fact of the key, and stays. Read a v0.4 mandate's
 * entries as this (`agentRefsOf`): `Mandate.context.authorizedAgents` keeps v0.3's type, whose other fields such an
 * entry does not carry.
 */
export interface AgentRef {
  did: string;
  keyId?: string;
  maxAttestationStaleness?: number;
}

export interface Mandate {
  grantor: string | string[];
  /** §17 — the passkey Humanos verified at issuance (optional; absent ⇒ OTP-authorized). */
  grantorBinding?: GrantorBinding;
  scope: string;
  /** `authorizedAgents` (§16) — when present, verification additionally requires a per-action PoP. */
  context: { authorizedDIDs: string[]; authorizedAgents?: BoundKey[] };
  action?: ActionReference;
  userParams?: Record<string, WrappedUserParam>;
  /**
   * §20.1 — the words the person was shown. Optional on the TYPE because artifacts issued before
   * §20 exist and must keep verifying (§0.13); §20.3's validity rules are enforced by
   * `validateMandateDescription`, not by the type.
   */
  description?: MandateDescription;
  /**
   * §20.3 — which machinery governs. Absent on pre-§20 artifacts, where it is DERIVED
   * (`enforcementOf`): an action means `rules`, no action means `none`. A verifier returns it on
   * every decision so that `allow` stops meaning both "no rules ran" and "rules ran and matched
   * nothing".
   */
  enforcement?: Enforcement;
  /** §20.4 — who asked for this mandate (§16.14's agent-initiated request is the case that matters). */
  initiator?: MandateInitiator;
  /** §17.4 — the mandate's own step-up declaration. */
  stepUp?: MandateStepUp;
  /**
   * Bounded-Use extension (§19.5) — the grant is usable at most N times; absent ⇒ unbounded.
   * Positive safe integer ≥ 1. The count (`executionsUsed`) is issuer state, never in the
   * credential. When present, `"maxExecutions"` is listed in `extensions`.
   */
  maxExecutions?: number;
  /**
   * v0.4 §15.2 — in a mandate that binds an agent, marked `specVersion: "0.4"`: the tools it covers, each with the
   * hash of its definition and its rules, in place of `action`, `userParams` and `enforcement`.
   */
  tools?: Record<string, MandateTool>;
  /** v0.4 §15.2 — rules on every tool it covers: the agent and its accreditation. */
  rules?: LimitRule[];
  /** v0.4 §15.2, §15.8 — what the reviewer did when the mandate was issued. */
  reviewed?: ReviewerPart;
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
  /**
   * Signed VIA spec-version marker. `"0.4"` marks v0.4 §15.2's
   * mandate for an agent; it is no {@link SpecVersion}, so every v0.3 path refuses it as a version it does not know.
   */
  specVersion?: SpecVersion | "0.4";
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
