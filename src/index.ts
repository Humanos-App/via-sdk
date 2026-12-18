/**
 * VIA Protocol SDK — the VIA Protocol v0.3 (the v0.4 draft on the `v04` branch).
 *
 * Functions-only: W3C VC 2.0, `eddsa-jcs-2022`, Ed25519 and P-256. No HTTP, DB, or KMS — all I/O
 * is injected. See DESIGN.md.
 */

// Config & types
export * from "./types.js";
// Spec-version identity + detection (constants come via types.js; functions here)
export { detectSpecVersion, isSupportedSpecVersion, type DetectedSpecVersion } from "./version.js";

// Crypto
export {
  toBase64,
  fromBase64,
  toBase64Url,
  fromBase64Url,
  base58Encode,
  base58Decode,
  toMultibaseBase58,
  fromMultibaseBase58,
} from "./crypto/encoding.js";
export { canonicalizeRFC8785 } from "./crypto/canonicalize.js";
export { sha256, sha256Hex, computeSRI, verifySRI, actionVersionPinSRI } from "./crypto/digest.js";
export { viaUrn, type ViaUrnType } from "./urn.js";
export {
  generateEd25519Key,
  publicKeyFromPrivate,
  signRaw,
  signMultibase,
  verifyRaw,
  verifyMultibase,
  encodePublicKeyMultibase,
  decodePublicKeyMultibase,
  generateDIDKey,
  type Ed25519KeyPair,
  type DIDKeyPair,
} from "./crypto/ed25519.js";
export {
  generateP256Key,
  signES256,
  verifyES256,
  jwkThumbprint,
  cleanPublicJwk,
  type Jwk,
  type P256KeyPair,
} from "./crypto/p256.js";
export {
  createDataIntegrityProof,
  verifyDataIntegrityProof,
  type DataIntegrityProof,
  type ProofPurpose,
  EVENT_TYPES,
  EventTypeEnum,
  LEGACY_EVENT_NAMES,
  canonicalEventType,
  type EventType,
  type LegacyEventName,
  type LifecycleAction,
  type CreateProofParams,
} from "./crypto/proof.js";

// DID
export {
  ACTOR_TYPES,
  generateViaDID,
  generateDomainDID,
  normalizeDomain,
  didFromUrl,
  didWebToUrl,
  parseDidWeb,
  verificationMethodId,
  getKeyId,
  verifierDomainOf,
  VIA_PLATFORM_DID,
  VIA_PLATFORM_DOMAIN,
  type ActorType as DidActorSegment,
  type ParsedDidWeb,
} from "./did/web.js";
export {
  buildDidDocument,
  findVerificationMethod,
  isAuthorizedFor,
  resolveVerificationKey,
  resolveVerificationJwk,
  DID_CONTEXT,
  DID_JWK_CONTEXT,
  JWK_METHOD_TYPES,
  type DidDocument,
  type VerificationMethod,
  type MultikeyMethod,
  type JsonWebKeyMethod,
} from "./did/document.js";

// Action & CEL
export * from "./action/types.js";
export {
  validateParams,
  validateExecutionParams,
  validateUserParams,
  validateConstants,
  constantValues,
  wrapUserParamsWithAction,
  unwrapUserParamValues,
  type WrappedUserParam,
} from "./action/execution-params.js";
export { operatorsByType, buildTypeResolver, buildMapValueResolver, generateCelExpression, celRef, expressionMismatches } from "./action/cel.js";
export {
  buildActionVersion,
  actionPublishIssues,
  actionToolIssues,
  actionForIssues,
  mandateMayPin,
  policyMayName,
  actionDigestSRI,
  buildActionReference,
  verifyActionReference,
  type BuildActionVersionInput,
} from "./action/build.js";
export {
  evaluateRule,
  evaluateRules,
  executionParamsRead,
  constantsRead,
  readsUserParams,
  validateCelExpression,
  lowerTrim,
  CEL_EXPRESSION_MAX_LENGTH,
  type CelContext,
  type RuleEvaluation,
  type EvaluationResult,
} from "./cel/evaluate.js";
export { rewriteCelTimestamps } from "./cel/timestamps.js";

// Mandate
export {
  buildMandate,
  normalizeMandateStepUp,
  // §20 — the mandate description (spec §20.1–§20.3)
  buildEvidence,
  MEDIA_TYPE_PATTERN,
  stampMandate,
  verifyStamp,
  addProof,
  verifyMandateProofs,
  validateMaxExecutions,
  EXT_MAX_EXECUTIONS,
  EXT_SEMANTIC_REVIEW,
  unsupportedCriticalExtension,
  MAX_EXECUTIONS_REACHED,
  type BuildMandateInput,
  type BuildEvidenceInput,
  type StampSigner,
  type MandateSigner,
  type MandateProofCheck,
  type ResolvePublicKey,
} from "./mandate/build.js";
export type {
  DescriptionAuthor,
  Enforcement,
  MandateDescription,
  MandateInitiator,
  MandateStepUp,
  StepUpTrigger,
} from "./types.js";
export {
  DESCRIPTION_MAX_LENGTH,
  validateDescription,
  validateMandateDescription,
  enforcementOf,
  enforcementFitsShape,
  descriptionOf,
  adoptDescription,
  mayWidenAuthority,
  type DescriptionProblem,
  type AdoptInput,
} from "./mandate/description.js";

// Credential-level signer (§0.5.4) — the SDK owns HOW the securing STAMP is made.
export {
  signCredentialProof,
  type CredentialProof,
  type CredentialProofSigner,
} from "./credential/proof.js";

// Events — the unified VIAEvent primitive (spec §0.5)
export {
  buildEvent,
  signEvent,
  verifyEvent,
  walkEventChain,
  eventChainLink,
  auditEventChain,
  buildChainedEvent,
  buildIssuanceEvents,
  credentialDigestOf,
  signerOf,
  type BuildEventInput,
  type EventFields,
  type BindableCredential,
  type EventAudit,
  type ChainAudit,
  type EventSigner,
  type BuildChainedEventInput,
  type IssuanceParty,
  type IssuanceInput,
  type IssuanceResult,
} from "./event/build.js";

// Status
export {
  createBitstring,
  setBit,
  getBit,
  encodeList,
  decodeList,
  MINIMUM_LIST_LENGTH,
} from "./status/bitstring.js";
export {
  StatusList,
  buildCredentialStatusEntry,
  checkCredentialStatus,
  type StatusPurpose,
  type CredentialStatusCheck,
} from "./status/status.js";

// Presentation
export {
  buildPresentation,
  verifyPresentation,
  generateChallenge,
  domainMatches,
  type BuildPresentationInput,
  type VerifiedPresentation,
  type GenerateChallengeContext,
} from "./presentation/vp.js";

export {
  buildSdJwtMandate,
  presentSdJwt,
  verifySdJwtPresentation,
  VIA_VCT,
  SD_JWT_TYP,
  type BuildSdJwtMandateInput,
  type PresentSdJwtInput,
  type VerifiedSdJwt,
} from "./presentation/sd-jwt.js";
export {
  buildSdJwtSignal,
  redactSdJwtSignal,
  verifySdJwtSignal,
  VIA_SIGNAL_VCT,
} from "./signal/sd-jwt.js";
export type { ViaSignalBody, BuildSdJwtSignalInput, VerifiedSdJwtSignal } from "./signal/sd-jwt.js";

// Verify
export {
  verify,
  type VerifyDeps,
  type VerifyResult,
  type VerifyInput,
  type CredentialRecord,
} from "./verify/verify.js";


// Agent Binding (§16)
export {
  type Runtime,
  type RuntimeAttestation,
  type Assurance,
  type Binding,
  type Root,
  type AgentReasonCode,
  type CustodyRef,
  type BoundKey,
  boundKeyVerifiedAtMs,
  isAssurance,
  isBinding,
  BINDINGS,
  type ConfinementEvidence,
  type ConfinementResult,
  type NitroCa,
  ASSURANCE_RANK,
  assuranceRank,
  meets,
} from "./agent/types.js";
export {
  actionHash,
  policyActionHash,
  limitsActionHash,
  limitsUnprovenActionHash,
  limitsOutcomeActionHash,
  type LimitsAuthority,
  buildPoP,
  algForKey,
  allowedPopAlgs,
  decodePoP,
  verifyPoPSignature,
  type PopPayload,
  type DecodedPoP,
} from "./agent/pop.js";

// Agent Binding (§16) — registration/attestation (§16.5)
export {
  validateCustody,
  NO_ROOTS,
  type PinnedRoots,
  validateCoseAttestation,
  coseKeyToJwk,
  validateWebauthnAttestation,
  readAttestationNonce,
  type DescribeKey,
  type KeyDescription,
} from "./agent/attestation.js";
export {
  registerChallenge,
  registerAgentKey,
  createRegChallengeStore,
  type RegChallengeStore,
  type RegisterChallengeDeps,
  type RegisterChallenge,
  type RegisterAgentKeyInput,
  type RegisterAgentKeyDeps,
} from "./agent/registration.js";
export {
  REG_PROOF_TYP,
  buildRegistrationProof,
  verifyRegistrationProof,
  type RegProofPayload,
} from "./agent/registration-proof.js";

// Agent Binding (§16) — constraints (structured → CEL) + the verify path (A1–A8)
export {
  assertNoUnverifiedClientRefs,
  unverifiedClientRefs,
  UNVERIFIED_CLIENT_FIELDS,
  constraintToRule,
  constraintsToRules,
  agentReasonForRule,
  type Constraint,
} from "./agent/constraints.js";
export {
  verifyAgentBinding,
  verifyAgentDirect,
  verifyAgentCall,
  projectAccreditation,
  ACCREDITATION_ENV_FIELDS,
  type AgentEnv,
  type PopCheckInput,
  type PopCheckDeps,
  type PopCheckResult,
  type AgentDirectDeps,
  type AgentDirectResult,
  type AgentCallRequest,
  type AgentCallResult,
  type AgentCallDeps,
  type HeldMandate,
  type SemanticReviewInput,
  type SemanticReviewVerdict,
  type CredentialRecordLike,
} from "./agent/verify.js";

// Agent Binding (§16) — audit (§16.9, signed VIAEvents). `EventSigner` now lives in event/build.js.
export {
  buildVerificationEvent,
  buildLimitsVerificationEvent,
  buildOutcomeEvent,
  buildLimitsOutcomeEvent,
  outcomeParams,
  limitsOutcomeParams,
  ACTION_FAILED_REASONS,
  type AgentOutcomeKind,
} from "./agent/audit.js";

// Agent Binding (§16) — the call proof (§16.16), the decision shown to the party the agent calls
export {
  CALL_PROOF_TYP,
  CALL_PROOF_HEADER,
  CALL_PROOF_META_KEY,
  CALL_PROOF_MAX_LIFETIME,
  AGENT_RECORD_TYP,
  AGENT_RECORD_HEADER,
  AGENT_RECORD_META_KEY,
  buildCallProof,
  buildAgentRecord,
  readCallProof,
  verifyCallProof,
  type CallProofClaims,
  type CallProofCall,
  type CallProofReason,
  type AgentRecordClaims,
  type AgentRecordSummary,
  type RecordAccreditation,
} from "./agent/call-proof.js";
export { SESSION_TYP, SESSION_URN_PREFIX, SESSION_LIFETIME, SESSION_KEYED_LIFETIME, buildSession, looksLikeSession, verifySession } from "./agent/session.js";
export type { SessionClaims, SessionReason } from "./agent/session.js";

// Operator Verification (§18 proposal) — the identity axis
export {
  accreditationRank,
  meetsAccreditation,
  ACCREDITATION_RANK,
  ACCREDITATION_METHODS,
  claimValidUntil,
  WITHDRAWAL_REASONS,
  type AccreditationLevel,
  type AccreditationMethod,
  type SubjectType,
  type AffiliationRelation,
  type AccreditationReasonCode,
  type AccreditationRevocationReason,
  type AccreditationClaims,
  type AccreditationEnv,
} from "./operator/types.js";
export {
  type BuildAccreditationInput,
  buildAccreditation,
  buildAffiliation,
  verifyAffiliation,
  type AffiliationSigner,
  type BuildAffiliationInput,
} from "./operator/affiliation.js";
export {
  verifyAccreditation,
  type AccreditationVerifyInput,
  type AccreditationVerifyDeps,
  type AccreditationVerifyResult,
} from "./operator/verify.js";

// Grantor Binding (§17)
export {
  enrollGrantor,
  grantorBindingMethod,
  grantorTermsDigest,
  mandateBodyTermsDigest,
  verifyGrantorAssertion,
  buildGrantorBinding,
  buildOtpGrantorBinding,
  buildConfirmation,
  keptAssertion,
  verifyKeptAssertion,
  type Confirmation,
  type KeptAssertion,
  type GrantorBinding,
  type WebauthnGrantorBinding,
  type OtpGrantorBinding,
  type GrantorChannel,
  type GrantorCeremonyPage,
  type LegacyGrantorBinding,
  type GrantorReasonCode,
  type GrantorTerms,
  type WebauthnAssertion,
} from "./grantor/binding.js";
export { verifyWebauthnAssertion, type WebauthnAssertionInput } from "./crypto/webauthn.js";

// VIAActor — the actor axis (v0.3 §3–§5)
export {
  foldActorChain,
  actorSummaryFloor,
  ACCREDITATION_METHODS_BY_LEVEL,
  chooseSurvivor,
  ACTOR_FOLD_VERSION,
  resolveSuccession,
  resolvePinnedKeysAcrossMerge,
  resolvePinnedKeys,
  // v0.3 §3.6c — `MERGED`: build the claim from the absorbed actor, and check one against it.
  buildMergeClaim,
  checkMergeClaim,
  type MergeClaim,
  type MergedKey,
  foldActorRecord,
  auditActorRecord,
  projectAgentContext,
  ACTOR_EVENT_TYPES,
  // The authority for which subject class an event kind carries — a credential URN or an actor
  // DID. Consumers persisting events branch on this (the platform keys `credentialId` vs
  // `subjectDid` off it), so it has to be reachable as a VALUE, not just a type.
  EVENT_SCOPE,
  eventScopeOf,
  type EventScope,
  type ActorRecordResult,
  type ActorEventType,
  type ActorType,
  type ActorStatus,
  type ActorKeyStatus,
  type ActorKeyState,
  type AttestationRef,
  type BootstrapAnchor,
  type ViaActorSubject,
  type ViaActorRecord,
  type ActorChainPosition,
  type ActorFoldResult,
  type ActorAudit,
} from "./actor/model.js";

// The organization's policy (v0.3 §21)
export * from "./policy/types.js";
export { policyDefault, policyDigest, policyEntriesFor, policyPublishIssues, type GuardrailTools, type PolicyPublishContext } from "./policy/build.js";
export { evaluatePolicy, policyReadsAuthorization, toolsNotLeftToMandate, type PolicyCall, type PolicyEvaluation, type PolicyEvaluationDeps } from "./policy/evaluate.js";


// v0.4 §15 — limits per tool: the policy and the mandate without VIAAction. Not read by verify yet.
export * from "./limits/index.js";
export { verifyLimitsCall, effectiveRung, limitsAgentEnv, type LimitsCallRequest, type LimitsCallDeps, type LimitsCallResult } from "./agent/verify-limits.js";

// v0.4 §14 — the context layer's protocol parts: kinds, tokens, the policy's `context`, a tool's `fill`.
export * from "./datalayer/index.js";

// v0.4 §13 — capabilities and apps: the protocol parts of the connector router.
export * from "./apps/index.js";
