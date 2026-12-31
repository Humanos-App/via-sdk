/**
 * v0.4 §15.1 — the organization's policy without VIAAction: what stops a version being published, and the entry
 * that speaks for a tool.
 */
import { canonicalizeRFC8785 } from "../crypto/canonicalize.js";
import { computeSRI } from "../crypto/digest.js";
import { validateDescription } from "../mandate/description.js";
import { policyContextIssues, toolFillIssues } from "../datalayer/policy.js";
import { capabilityDefinition, capabilityDigest, capabilityFillIssues, isCapabilityName, type ViaCapability } from "../apps/capability.js";
import { agentConditionIssue, onlyForIssue, ruleAppliesTo, ruleExpression, ruleFailureCode, ruleIssues, signedConditions } from "./rule.js";
import { flagIssues, nullFields } from "./format.js";
import { nameOnlyDigest, parseToolKey, spellToolKey, toolDefinitionDigest, toolEntriesFor, toolKeysTwice, wholeServerKey } from "./tool.js";
import { TOOL_EFFECTS, type LimitCondition, type LimitRule, type LimitsPolicy, type MandateLimits, type PolicyTool, type ToolDefinition } from "./types.js";

/** The digest a `POLICY_PUBLISHED` names (chapter 5): the `digestSRI` of the version's JCS form. */
export function policyDigest(policy: LimitsPolicy): string {
  return computeSRI(canonicalizeRFC8785(policy));
}

/**
 * Is this policy version of v0.4's shape? A policy carries no marker (§15.7, 2026-12-10): one policy is in force and
 * Humanos alone reads it. What tells v0.4's from a v0.3 version kept from before the cut (§15.7.1) is what each
 * cannot be without: v0.4's has `tools`, v0.3's has `entries`, and neither is a field of the other.
 */
export function isLimitsPolicy(policy: unknown): policy is LimitsPolicy {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) return false;
  const { tools } = policy as { tools?: unknown };
  return !!tools && typeof tools === "object" && !Array.isArray(tools) && !("entries" in policy);
}

/** The entry a policy is read as for a tool it names twice with no `deny` among them: no call is allowed by it. */
const NAMED_TWICE: PolicyTool = Object.freeze({ effect: "deny" });

/**
 * §15.1 — what the policy says of a tool: its own entry, else its server's `server/*`, else nothing, and the
 * policy's `default` decides. A tool's own entry wins over its server's: `deny` on the server, one tool allowed.
 *
 * §15.3 (decided 2026-12-31) — a stored version that names the tool twice, two keys that are one tool once their
 * server is spelled the decided way, is never read by the order of its keys, for the tool's own key and a `server/*`
 * key alike: a `deny` among them is the entry (`tool_denied`); with none, `twice` names the keys and the entry is a
 * `deny` the policy did not write, so a caller that does not read `twice` allows nothing by it. `decideLimits`
 * refuses such a call `policy_invalid`.
 */
export function policyToolFor(policy: Pick<LimitsPolicy, "tools">, tool: string): { key: string; entry: PolicyTool; twice?: string[] } | null {
  // §15.3 (decided 2026-12-30) — the call's tool and each key are compared with their server spelled the decided way:
  // a call to `Stripe/create_refund` meets a `deny` on `stripe/create_refund`.
  const named = (key: string) => {
    const found = toolEntriesFor(policy.tools, key);
    if (found.length <= 1) return found[0] ?? null;
    return found.find((f) => f.entry?.effect === "deny") ?? { key: found[0]!.key, entry: NAMED_TWICE, twice: found.map((f) => f.key) };
  };
  const own = named(tool);
  if (own) return own;
  const server = wholeServerKey(spellToolKey(tool));
  return server ? named(server) : null;
}

/** Does a tool's entry leave a call to a person: its effect, or a rule whose failure a person settles (§15.6)? */
export const leavesToAPerson = (entry: PolicyTool) => entry.effect === "mandate" || !!entry.rules?.some((r) => r.otherwise === "mandate");

/** What the publish check needs beyond the policy: the platform's records, read beforehand. */
export interface LimitsPublishContext {
  /** The definition on record for a tool's key; null when there is none. A capability's is its approved version's. */
  definition: (tool: string) => ToolDefinition | null;
  /** Is this person a member of the organization, by Humanos's record (§15.5)? */
  isMember: (did: string) => boolean;
  /** §15.3 — was the definition on record cut when it was stored? One that was cannot be reviewed whole. */
  isCut?: (tool: string) => boolean;
  /** §13.1 — a published version of a capability; null when there is none. Needed when `tools` names one. */
  capability?: (name: string, version: number) => ViaCapability | null;
}

/** §15.3 — what a tool's key is pinned by: a server's tool by its definition, a capability by a version's digest. */
function pinnedFor(
  key: string,
  version: number | undefined,
  ctx: Pick<LimitsPublishContext, "definition" | "capability">,
): { definition: ToolDefinition | null; digest?: string; capability?: ViaCapability; issue?: string } {
  if (!isCapabilityName(key)) {
    const definition = ctx.definition(key);
    return { definition, ...(definition ? { digest: toolDefinitionDigest(definition) } : {}) };
  }
  if (!Number.isInteger(version)) return { definition: null, issue: "a capability names the `version` a member approved" };
  const capability = ctx.capability?.(key, version!) ?? null;
  if (!capability) return { definition: null };
  return { definition: capabilityDefinition(capability), digest: capabilityDigest(capability), capability };
}

/** v0.3's fields a v0.4 policy does not carry (§15.9). */
const GONE = ["entries", "everyCall", "approvers", "authorizations"] as const;

/**
 * §15.1, §15.5, §15.6 — what stops a policy version being published, in words; empty when it may be. The issuer's
 * check before `POLICY_PUBLISHED` is written; a verifier reads a published version as written.
 */
export function limitsPolicyPublishIssues(policy: LimitsPolicy, ctx: LimitsPublishContext): string[] {
  const issues: string[] = [];
  if (policy.type !== "VIAPolicy") issues.push("`type` is not VIAPolicy");
  if (typeof policy.$id !== "string" || !policy.$id.startsWith("urn:via:policy:")) issues.push("`$id` is not a urn:via:policy URN");
  if (!Number.isInteger(policy.version) || policy.version < 1) issues.push("`version` is not a whole number of at least 1");
  // §15.1 — required: what happens to a tool `tools` does not name is said, never left to an omission.
  if (policy.default !== "allow" && policy.default !== "deny" && policy.default !== "mandate") {
    issues.push("`default` is `allow`, `deny` or `mandate`, and is required: it says what happens to a tool `tools` does not name");
  }
  // 5.2, 5.4 (decided 2026-12-21, Q24) — under `default: "mandate"` the policy says who approves a tool it does not
  // name: exactly one of `defaultConsent` and `defaultApprovers`, each with a tool's meanings. Neither otherwise.
  const { defaultConsent, defaultApprovers } = policy;
  if (policy.default === "mandate") {
    if (defaultConsent === undefined && defaultApprovers === undefined) issues.push('`default` is `"mandate"` and the policy says neither `defaultConsent` nor `defaultApprovers`: who approves a tool `tools` does not name');
    else if (defaultConsent !== undefined && defaultApprovers !== undefined) issues.push("it carries `defaultConsent` and `defaultApprovers`; a policy carries one of them");
    else if (defaultConsent !== undefined && defaultConsent !== "session" && defaultConsent !== "person") issues.push('`defaultConsent` is `"session"` or `"person"`');
    else if (defaultApprovers !== undefined && (!Array.isArray(defaultApprovers) || defaultApprovers.length === 0 || defaultApprovers.some((did) => typeof did !== "string"))) issues.push("`defaultApprovers` is a list of DIDs");
    else for (const did of defaultApprovers ?? []) if (!ctx.isMember(did)) issues.push(`\`defaultApprovers\`: ${did} is not a member of the organization`);
  } else if (defaultConsent !== undefined || defaultApprovers !== undefined) {
    issues.push('`defaultConsent` and `defaultApprovers` are for `default: "mandate"`');
  }
  // §15.3 (decided 2026-12-30, 2026-12-31) — two keys that are one tool once their server is spelled the decided way
  // leave a call to it with two answers: refused where the policy is made, `policy_invalid`.
  for (const [first, ...rest] of toolKeysTwice(policy.tools)) {
    for (const key of rest) issues.push(`\`${key}\` and \`${first}\` are one tool: a key's server is spelled one way (§15.3)`);
  }
  // §15.11 — a field with no value is absent, never `null`.
  for (const at of nullFields(policy)) issues.push(`\`${at}\` is null: a field with no value is absent`);
  for (const field of GONE) if (field in policy) issues.push(`\`${field}\` is not in a v0.4 policy`);
  // §15.7 — a policy carries no marker. One stored before 2026-12-10 is still read (`limitsPolicyUnknownFields`); none is published.
  if ("specVersion" in policy) issues.push("`specVersion` is not a field of a v0.4 policy: a policy carries no marker");
  // §15.7.3 — a field no verifier knows is not published: read by older code, a new kind of limit would be skipped.
  for (const field of limitsPolicyUnknownFields(policy)) {
    if (!(GONE as readonly string[]).includes(field)) issues.push(`\`${field}\` is not a field of a v0.4 policy`);
  }

  for (const [i, rule] of (policy.rules ?? []).entries()) {
    for (const issue of ruleIssues(rule, { document: "policy", root: true })) issues.push(`rule ${i + 1}: ${issue}`);
    if (rule.otherwise) issues.push(`rule ${i + 1}: a root rule's failure is not left to a person: it names no tool to grant`);
  }

  if (policy.context !== undefined) issues.push(...policyContextIssues(policy.context));
  for (const [i, app] of (Array.isArray(policy.apps) ? policy.apps : []).entries()) {
    // §15.11 — a flag is `true` or absent, never `false`.
    for (const issue of flagIssues(app, ["autoUpdate"])) issues.push(`app ${i + 1}: ${issue}`);
  }

  if (!policy.tools || typeof policy.tools !== "object" || Array.isArray(policy.tools)) return [...issues, "`tools` is missing"];
  for (const [key, entry] of Object.entries(policy.tools)) {
    const at = `tool ${key}`;
    const parsed = parseToolKey(key);
    if (!parsed) {
      issues.push(`${at}: its key is none of \`server/name\`, \`server/*\` and a capability's name`);
      continue;
    }
    if (!TOOL_EFFECTS.includes(entry.effect)) {
      issues.push(`${at}: its effect is none of allow, mandate and deny`);
      continue;
    }
    if (parsed.wholeServer) {
      if (entry.effect !== "deny" || Object.keys(entry).length > 1) issues.push(`${at}: a whole server takes \`deny\` and nothing else`);
      continue;
    }
    // §15.7.2 — a tool pins one definition (2026-12-18): `earlier` is gone, and the agent's SDK recovers from `tool_changed`.
    if ("earlier" in entry) issues.push(`${at}: \`earlier\` is not a field of a v0.4 policy: a tool pins one definition`);
    // §15.1, §15.11 — a switch is written `true`, or is absent: never `false`.
    for (const issue of flagIssues(entry, TOOL_FLAGS)) issues.push(`${at}: ${issue}`);
    const personNeeded = leavesToAPerson(entry);
    if (entry.effect === "deny") {
      if (entry.digest !== undefined || entry.rules?.length || entry.consent !== undefined || entry.approvers !== undefined || entry.oneCall !== undefined || entry.reviewerRequired !== undefined || entry.fill !== undefined || entry.proofRequired !== undefined || entry.selfCall !== undefined || entry.nameOnly !== undefined) {
        issues.push(`${at}: a denied tool carries no \`digest\`, rules, \`consent\`, \`approvers\`, \`oneCall\`, \`reviewerRequired\`, \`fill\`, \`proofRequired\`, \`selfCall\` or \`nameOnly\``);
      }
      continue;
    }
    // §13.0 — a tool known by name only is pinned by its name: no definition to hash, no input to limit or fill.
    const pinned = entry.nameOnly ? { definition: { name: parsed.name }, digest: nameOnlyDigest(key) ?? undefined } : pinnedFor(key, entry.version, ctx);
    const definition = pinned.definition;
    if (entry.nameOnly && entry.fill !== undefined) issues.push(`${at}: a tool known by name only takes no \`fill\`: its inputs are not declared`);
    if ("issue" in pinned && pinned.issue) issues.push(`${at}: ${pinned.issue}`);
    else if (typeof entry.digest !== "string") issues.push(`${at}: it has no \`digest\`: a tool is pinned by the definition a member reviewed`);
    else if (!definition) issues.push(`${at}: no definition is on record for it`);
    else if (pinned.digest !== entry.digest) issues.push(`${at}: its \`digest\` is not its definition's`);
    if (entry.fill !== undefined && "capability" in pinned && pinned.capability) for (const issue of capabilityFillIssues(entry.fill, pinned.capability)) issues.push(`${at}: ${issue}`);
    if (ctx.isCut?.(key)) issues.push(`${at}: its definition was cut when it was stored, so nobody reviewed it whole`);
    for (const [i, rule] of (entry.rules ?? []).entries()) {
      for (const issue of ruleIssues(rule, { document: "policy", root: false, inputs: definition?.inputSchema })) issues.push(`${at}, rule ${i + 1}: ${issue}`);
    }
    if (personNeeded) {
      // §15.5.3 — the end user's consent or the organization's permission: exactly one, written out.
      const { consent, approvers } = entry;
      if (consent === undefined && approvers === undefined) issues.push(`${at}: it leaves calls to a person and says neither \`consent\` nor \`approvers\``);
      else if (consent !== undefined && approvers !== undefined) issues.push(`${at}: it carries \`consent\` and \`approvers\`; a tool carries one of them`);
      else if (consent !== undefined && consent !== "session" && consent !== "person") issues.push(`${at}: \`consent\` is \`"session"\` or \`"person"\``);
      else if (approvers !== undefined && (!Array.isArray(approvers) || approvers.length === 0 || approvers.some((did) => typeof did !== "string"))) issues.push(`${at}: \`approvers\` is a list of DIDs`);
      else for (const did of approvers ?? []) if (!ctx.isMember(did)) issues.push(`${at}: approver ${did} is not a member of the organization`);
    } else if (entry.consent !== undefined || entry.approvers !== undefined || entry.oneCall !== undefined || entry.reviewerRequired !== undefined) {
      issues.push(`${at}: \`consent\`, \`approvers\`, \`oneCall\` and \`reviewerRequired\` are for a tool that leaves calls to a person`);
    }
    if (entry.fill !== undefined) for (const issue of toolFillIssues(entry.fill, definition?.inputSchema, policy.context)) issues.push(`${at}: ${issue}`);
    if (entry.nameOnly && entry.proofRequired !== undefined) issues.push(`${at}: a tool known by name only has no definition: it takes no \`proofRequired\``);
  }
  return issues;
}

/** §15.1, §15.11 — a tool's switches: each `true`, or absent. */
const TOOL_FLAGS = ["oneCall", "selfCall", "nameOnly", "reviewerRequired", "proofRequired"] as const;

/** §15.7.3 — the fields a v0.4 policy has, at each level: the closed lists a verifier reads. */
const POLICY_FIELDS = ["$id", "type", "version", "default", "defaultConsent", "defaultApprovers", "rules", "tools", "apps", "context"];
/** §15.7.3 — the fields of a rule this verifier knows. `onlyFor` since 2026-11-20: a verifier before it refuses a version that carries one. */
export const LIMITS_RULE_FIELDS: readonly string[] = ["conditions", "expression", "otherwise", "onlyFor"];
const CONDITION_FIELDS = ["left", "op", "value", "right", "measure"];
// `hash` (renamed `digest`) and `earlier` (removed) left on 2026-12-18: a version that carries one decides no call.
const TOOL_FIELDS = ["effect", "digest", "version", "nameOnly", "rules", "consent", "approvers", "oneCall", "reviewerRequired", "fill", "proofRequired", "selfCall"];
const APP_FIELDS = ["app", "publisher", "version", "digestSRI", "autoUpdate"];
const CONTEXT_FIELDS = ["tokens", "hints", "kinds", "remove", "unscanned", "retention", "modules"];
const KIND_FIELDS = ["pattern"];

const isRecord = (value: unknown): value is Record<string, unknown> => !!value && typeof value === "object" && !Array.isArray(value);
const strangers = (value: unknown, known: readonly string[], at: string): string[] =>
  isRecord(value) ? Object.keys(value).filter((k) => !known.includes(k)).map((k) => `${at}${k}`) : [];

function unknownInRules(rules: unknown, at: string, known: readonly string[]): string[] {
  if (!Array.isArray(rules)) return [];
  return rules.flatMap((rule, i) => [
    ...strangers(rule, known, `${at}[${i}].`),
    ...(isRecord(rule) && Array.isArray(rule.conditions) ? rule.conditions.flatMap((c, j) => strangers(c, CONDITION_FIELDS, `${at}[${i}].conditions[${j}].`)) : []),
  ]);
}

/**
 * §15.7.3 — every field of a policy version its verifier does not know, as a path (`tools.crm/search.ceiling`,
 * `rules[0].conditions[1].unless`); empty when it knows them all. Such a version is not published, and a verifier
 * decides no call under one (`policy_invalid`): a new kind of limit read by older code would be skipped in silence.
 * A `fill`'s parameters, a context's `hints`, `kinds` and `modules` are named by the organization, never fields.
 */
export function limitsPolicyUnknownFields(policy: unknown, known: { rule?: readonly string[] } = {}): string[] {
  if (!isRecord(policy)) return [];
  const { rules, tools, apps, context } = policy;
  // `known.rule`: the fields of a rule as another verifier knows them — how a test reads a version as an older one would.
  const ruleFields = known.rule ?? LIMITS_RULE_FIELDS;
  return [
    // A version stored before 2026-12-10 carries the marker a policy then had. It is read, and ignored: its digest is
    // signed in its `POLICY_PUBLISHED`, so it cannot be rewritten. No version is published with one.
    ...strangers(policy, POLICY_FIELDS, "").filter((field) => !(field === "specVersion" && policy.specVersion === "0.4")),
    ...unknownInRules(rules, "rules", ruleFields),
    ...(isRecord(tools)
      ? Object.entries(tools).flatMap(([key, entry]) => [
          ...strangers(entry, TOOL_FIELDS, `tools.${key}.`),
          ...(isRecord(entry) ? unknownInRules(entry.rules, `tools.${key}.rules`, ruleFields) : []),
        ])
      : []),
    ...(Array.isArray(apps) ? apps.flatMap((app, i) => strangers(app, APP_FIELDS, `apps[${i}].`)) : []),
    ...strangers(context, CONTEXT_FIELDS, "context."),
    ...(isRecord(context) && isRecord(context.kinds) ? Object.entries(context.kinds).flatMap(([kind, def]) => strangers(def, KIND_FIELDS, `context.kinds.${kind}.`)) : []),
  ];
}

/** §15.2 — the fields of a mandate for an agent this verifier knows, at the levels that limit. */
const MANDATE_FIELDS = ["grantor", "authorizedDids", "authorizedAgents", "description", "maxCalls", "review", "rules", "tools"];
// `lifts` since 2026-12-31 (§15.6): a verifier before it refuses a mandate that carries one, never lifts in silence.
const MANDATE_TOOL_FIELDS = ["digest", "version", "rules", "lifts"];
const AGENT_ENTRY_FIELDS = ["did", "keyId"];

/**
 * §15.7.3 (decided 2026-12-31) — every field of a mandate for an agent (`credentialSubject.mandate`) its verifier does
 * not know, at a level that limits, as a path (`ceiling`, `tools.stripe/create_refund.ceiling`,
 * `tools.stripe/create_refund.rules[0].conditions[0].unit`); empty when it knows them all. A verifier refuses such a
 * mandate `consent_invalid`, for the reason it refuses such a policy (`policy_invalid`): a limit read by older code
 * would be skipped in silence. The levels that limit: the mandate itself, each `authorizedAgents` entry, each `tools`
 * entry, and every rule and its conditions, at the root and on a tool, a rule's fields being a policy's
 * ({@link LIMITS_RULE_FIELDS}). What describes keeps an unknown field, ignored: inside `description` (the words) and
 * inside `review` (what the reviewer did).
 */
export function limitsMandateUnknownFields(mandate: unknown): string[] {
  if (!isRecord(mandate)) return [];
  const { authorizedAgents, rules, tools } = mandate;
  return [
    ...strangers(mandate, MANDATE_FIELDS, ""),
    ...(Array.isArray(authorizedAgents) ? authorizedAgents.flatMap((entry, i) => strangers(entry, AGENT_ENTRY_FIELDS, `authorizedAgents[${i}].`)) : []),
    ...unknownInRules(rules, "rules", LIMITS_RULE_FIELDS),
    ...(isRecord(tools)
      ? Object.entries(tools).flatMap(([key, entry]) => [
          ...strangers(entry, MANDATE_TOOL_FIELDS, `tools.${key}.`),
          ...(isRecord(entry) ? unknownInRules(entry.rules, `tools.${key}.rules`, LIMITS_RULE_FIELDS) : []),
        ])
      : []),
  ];
}

/** §15.2 (decided 2026-12-31) — the fields this specification writes around a mandate's body, and in its subject. */
const ENVELOPE_FIELDS = ["@context", "type", "id", "specVersion", "issuer", "validFrom", "validUntil", "credentialSubject", "evidence", "proof"];
const SUBJECT_FIELDS = ["id", "mandate"];

/**
 * §15.2, §15.8 (decided 2026-12-31) — every field around a mandate's body this specification does not write, as a
 * path (`termsOfUse`, `credentialSubject.role`); empty when there is none. A mandate carries `@context`, `type`, `id`,
 * `specVersion`, `issuer`, `validFrom`, `validUntil`, `credentialSubject` (its `id` and `mandate`), `evidence` and
 * `proof`, and a consent (one that binds no agent) `credentialStatus` too. Any other, one W3C defines (`termsOfUse`)
 * included, is refused `consent_invalid`: only the issuer writes them, but a reader that skipped a condition there
 * would skip it in silence (§15.7.3). It reads the credential, never a presentation's own wrapping (a VP's `holder`
 * and proof, an SD-JWT's `iss`, `vct`, `iat` and `cnf`). A key whose value is `undefined` is not carried.
 */
export function mandateEnvelopeUnknownFields(credential: unknown): string[] {
  if (!isRecord(credential)) return [];
  const carried = (value: Record<string, unknown>) => Object.keys(value).filter((k) => value[k] !== undefined);
  const subject = credential.credentialSubject;
  const body = isRecord(subject) ? subject.mandate : undefined;
  const consent = !isRecord(body) || body.authorizedAgents === undefined;
  return [
    ...carried(credential).filter((k) => !ENVELOPE_FIELDS.includes(k) && !(consent && k === "credentialStatus")),
    ...(isRecord(subject) ? carried(subject).filter((k) => !SUBJECT_FIELDS.includes(k)).map((k) => `credentialSubject.${k}`) : []),
  ];
}

/**
 * §15.4 — every condition on `agent.did` in a policy version that would give an exception to agents it does not
 * name, as a path and why; empty when there is none. Publishing refuses such a rule (`ruleIssues`); a verifier
 * decides no call under a stored version that carries one (`policy_invalid`), since its rule would let agents
 * registered later through.
 */
export function limitsPolicyAgentRuleIssues(policy: unknown): string[] {
  if (!isRecord(policy)) return [];
  const inRules = (rules: unknown, at: string): string[] =>
    !Array.isArray(rules)
      ? []
      : rules.flatMap((rule, i) => {
          const conditions: unknown = isRecord(rule) ? rule.conditions : undefined;
          if (!Array.isArray(conditions)) return [];
          // §15.4 — nor a rule whose `onlyFor` no version may carry: who it applies to cannot be read.
          const scoped = onlyForIssue(rule as unknown as LimitRule);
          if (scoped) return [`${at}[${i}]: ${scoped}`];
          return conditions.flatMap((c, j) => {
            const issue = isRecord(c) ? agentConditionIssue(c as unknown as LimitCondition, conditions.length) : null;
            return issue ? [`${at}[${i}].conditions[${j}]: ${issue}`] : [];
          });
        });
  const { rules, tools } = policy;
  return [...inRules(rules, "rules"), ...(isRecord(tools) ? Object.entries(tools).flatMap(([key, entry]) => (isRecord(entry) ? inRules(entry.rules, `tools.${key}.rules`) : [])) : [])];
}

/** What the request check needs beyond the mandate. */
export interface MandateLimitsContext {
  /** The definition on record for a tool's key, as the person will be shown it; null when there is none. */
  definition: (tool: string) => ToolDefinition | null;
  /** §15.3 — was the definition on record cut when it was stored? */
  isCut?: (tool: string) => boolean;
  /** §13.1 — a published version of a capability; null when there is none. */
  capability?: (name: string, version: number) => ViaCapability | null;
}

/**
 * §15.2 — what stops a mandate's limits being signed, in words; empty when they may be. The mandate itself, before
 * the policy is read: its words, its number of calls, its tools and their rules, none carrying a field a verifier
 * does not know (§15.7.3).
 */
export function mandateLimitsIssues(limits: MandateLimits, ctx: MandateLimitsContext): string[] {
  const issues: string[] = [];
  const words = validateDescription(limits.description);
  if (!words.ok) issues.push(`its description is refused: ${words.reason}`);
  if (!Number.isInteger(limits.maxCalls) || limits.maxCalls < 1) {
    issues.push("`maxCalls` is missing: a mandate states how many calls it is good for");
  }
  // §15.7.3 (decided 2026-12-31) — a field no verifier knows is not signed: a verifier refuses the mandate `consent_invalid`.
  for (const field of limitsMandateUnknownFields({ rules: limits.rules, tools: limits.tools })) issues.push(`\`${field}\` is not a field of a v0.4 mandate`);
  for (const [i, rule] of (limits.rules ?? []).entries()) {
    for (const issue of ruleIssues(rule, { document: "mandate", root: true })) issues.push(`rule ${i + 1}: ${issue}`);
  }
  const tools = limits.tools && typeof limits.tools === "object" && !Array.isArray(limits.tools) ? Object.entries(limits.tools) : [];
  if (tools.length === 0) issues.push("it lists no tool: a plain authorization is not issued in v0.4");
  for (const [key, tool] of tools) {
    const at = `tool ${key}`;
    const parsed = parseToolKey(key);
    if (!parsed || parsed.wholeServer) {
      issues.push(`${at}: a mandate names each tool, never a whole server`);
      continue;
    }
    const pinned = pinnedFor(key, tool.version, ctx);
    const definition = pinned.definition;
    if (pinned.issue) issues.push(`${at}: ${pinned.issue}`);
    else if (!definition) issues.push(`${at}: no definition is on record for it`);
    else if (pinned.digest !== tool.digest) issues.push(`${at}: its \`digest\` is not its definition's`);
    if (ctx.isCut?.(key)) issues.push(`${at}: its definition was cut when it was stored, so the person cannot be shown it whole`);
    // §15.6 (decided 2026-12-31) — the rules it lifts, each by its digest as the policy wrote it (`ruleDigest`).
    const lifts: unknown = tool.lifts;
    if (lifts !== undefined && !(Array.isArray(lifts) && lifts.every((d) => typeof d === "string" && /^sha256-[A-Za-z0-9+/]+=*$/.test(d)))) {
      issues.push(`${at}: \`lifts\` is a list of the policy's rule digests, each \`sha256-…\``);
    }
    if (!Array.isArray(tool.rules)) {
      issues.push(`${at}: \`rules\` is missing; a tool with no limits carries an empty list`);
      continue;
    }
    for (const [i, rule] of tool.rules.entries()) {
      for (const issue of ruleIssues(rule, { document: "mandate", root: false, inputs: definition?.inputSchema })) issues.push(`${at}, rule ${i + 1}: ${issue}`);
    }
  }
  return issues;
}

/** §15.4 — a rule as a request carries one: its conditions. An `expression` beside them is not read. */
export interface RequestedRule {
  conditions: LimitCondition[];
  expression?: unknown;
}

/** §15.2 — a mandate's limits as a requester writes them: every rule by its conditions alone. */
export interface MandateLimitsRequest extends Omit<MandateLimits, "rules" | "tools"> {
  rules?: RequestedRule[];
  tools: Record<string, { digest: string; version?: number; rules: RequestedRule[] }>;
}

/**
 * §15.4 (2026-12-10) — the issuer builds a requested mandate's rules: each rule's `expression` is generated here from
 * its conditions as the issuer signs them (`signedConditions`: `in` with one value is `==`, §15.11), by
 * `ruleExpression`, and whatever expression the request carried is dropped. The requester decides
 * the limit; how a limit becomes CEL lives with the issuer, and changes without a release of any agent's SDK.
 *
 * Total: conditions no expression can be generated from are kept with an empty one, which `mandateLimitsIssues`
 * then refuses in words. So the order is `limitsFromRequest`, then `mandateLimitsIssues`, then the policy.
 *
 * A tool's `lifts` (§15.6, 2026-12-31) is not taken from a request: Humanos writes it from the refused decision the
 * request names, the policy's rules the person is shown (`ruleDigest`), onto the limits this returns.
 */
export function limitsFromRequest(request: MandateLimitsRequest, ctx: Pick<MandateLimitsContext, "definition" | "capability">): MandateLimits {
  const built = (rule: RequestedRule, inputs?: ToolDefinition["inputSchema"]): LimitRule => {
    let conditions = Array.isArray(rule?.conditions) ? rule.conditions : [];
    try {
      conditions = signedConditions(conditions);
      return { conditions, expression: ruleExpression(conditions, inputs) };
    } catch {
      return { conditions, expression: "" };
    }
  };
  const tools: MandateLimits["tools"] = {};
  for (const [key, tool] of Object.entries(request.tools ?? {})) {
    const inputs = parseToolKey(key) ? pinnedFor(key, tool?.version, ctx).definition?.inputSchema : undefined;
    tools[key] = {
      ...(tool?.version !== undefined ? { version: tool.version } : {}),
      digest: tool?.digest,
      // Not a list: left as it came, for `mandateLimitsIssues` to refuse ("`rules` is missing").
      rules: Array.isArray(tool?.rules) ? tool.rules.map((r) => built(r, inputs)) : (tool?.rules as never),
    };
  }
  return {
    description: request.description,
    maxCalls: request.maxCalls,
    ...(request.rules ? { rules: request.rules.map((r) => built(r)) } : {}),
    tools,
  };
}

/**
 * One reason a request is refused under the policy, with §15.8's code. A request for one exact call, naming a refused
 * decision (§15.6, decided 2026-12-31), has three of its own, which the issuer's check of the decision it names
 * writes and {@link mandateRequestRefusals} never does: `decision_not_found` (no refusal of that agent's, for this
 * organization, has the id, or none a person can settle: `mandate_required` from a rule written `otherwise:
 * "mandate"`, or `exact_call_required`), `call_digest_mismatch` (other inputs than the refused call's) and
 * `tool_changed` (the tool's definition changed since the refusal, or the refusal recorded none).
 */
export interface RequestRefusal {
  tool: string;
  reason: "tool_not_covered" | "tool_denied" | "mandate_not_needed" | "tool_changed" | "grantor_not_allowed" | "session_required" | "person_required" | "one_call_required" | "decision_not_found" | "call_digest_mismatch" | "consent_invalid" | "policy_invalid" | ReturnType<typeof ruleFailureCode>;
  detail: string;
}

const UPPER = new Set(["<", "<="]);
const LOWER = new Set([">", ">="]);

/**
 * §15.2 — is one of the mandate's limits looser than a policy limit on the same input, where the two compare: a
 * bound against a bound, a list against a list? Only a policy rule of one condition is compared; an exception
 * joined by OR is left to verify.
 */
function looserThan(asked: { op: string; value?: unknown }, bound: { op: string; value?: unknown }): boolean {
  const a = asked.value;
  const b = bound.value;
  if (UPPER.has(bound.op) && typeof b === "number") {
    if ((UPPER.has(asked.op) || asked.op === "==") && typeof a === "number") return a > b || (a === b && bound.op === "<" && asked.op !== "<");
    if (asked.op === "in" && Array.isArray(a)) return a.some((v) => typeof v === "number" && (v > b || (v === b && bound.op === "<")));
  }
  if (LOWER.has(bound.op) && typeof b === "number") {
    if ((LOWER.has(asked.op) || asked.op === "==") && typeof a === "number") return a < b || (a === b && bound.op === ">" && asked.op !== ">");
    if (asked.op === "in" && Array.isArray(a)) return a.some((v) => typeof v === "number" && (v < b || (v === b && bound.op === ">")));
  }
  if (bound.op === "in" && Array.isArray(b)) {
    if (asked.op === "in" && Array.isArray(a)) return a.some((v) => !b.includes(v));
    if (asked.op === "==") return !b.includes(a);
  }
  if (bound.op === "not_in" && Array.isArray(b)) {
    if (asked.op === "in" && Array.isArray(a)) return a.some((v) => b.includes(v));
    if (asked.op === "==") return b.includes(a);
  }
  return false;
}

/**
 * §15.2, §15.5, §15.6 — why a request for this mandate is refused under the policy as it stands, before the person
 * sees it; empty when it is not. A tool the policy does not leave to a person, a definition the policy pins
 * differently, a grantor the policy does not allow, more than one call where one is required, and a limit looser
 * than the policy's where the two compare. The rest is left to verify, where the policy is read live.
 *
 * §15.3 (decided 2026-12-31) — a request that lists one tool twice, two keys that are one tool once their server is
 * spelled the decided way, is refused `consent_invalid` for each key after the first, so a person is never shown two
 * lines for one tool; and a tool a stored policy names twice with no `deny` among them, `policy_invalid`.
 */
export function mandateRequestRefusals(policy: LimitsPolicy, request: { grantor: string; limits: MandateLimits; agents?: string[]; session?: boolean; person?: boolean }): RequestRefusal[] {
  const refusals: RequestRefusal[] = [];
  // §15.4 — a rule that names its agents (`onlyFor`) binds a request only for an agent it names: `agents` are the
  // ones the mandate would bind. A request that names none is bound by no such rule here; verify reads it live.
  const binds = (rule: LimitRule) => rule.onlyFor === undefined || (request.agents ?? []).some((did) => ruleAppliesTo(rule, did));
  for (const [first, ...rest] of toolKeysTwice(request.limits.tools)) {
    for (const tool of rest) refusals.push({ tool, reason: "consent_invalid", detail: `\`${tool}\` and \`${first}\` are one tool: the request lists it twice (§15.3)` });
  }
  for (const [tool, asked] of Object.entries(request.limits.tools ?? {})) {
    const found = policyToolFor(policy, tool);
    if (found?.twice) {
      refusals.push({ tool, reason: "policy_invalid", detail: `the policy names this tool twice, ${found.twice.map((k) => `\`${k}\``).join(" and ")}, with no \`deny\` among them` });
      continue;
    }
    const entry = found?.entry;
    if (entry?.effect === "deny") {
      refusals.push({ tool, reason: "tool_denied", detail: "the policy denies this tool" });
      continue;
    }
    // 5.2 (decided 2026-12-21, Q24) — under `default: "mandate"` a request for a tool `tools` does not name is
    // accepted, granted as the policy's `defaultConsent` or `defaultApprovers` say. Under `deny` a member names it
    // first (`tool_not_covered`). §15.5 (decided 2026-12-30): a tool whose call is allowed with no rule written
    // `otherwise: "mandate"` — its entry's `allow`, or `default: "allow"` — has no mandate read for it: the agent
    // calls it under the policy, and the request is refused `mandate_not_needed`.
    const byDefault = !entry && policy.default === "mandate";
    if (!byDefault && (!entry || !leavesToAPerson(entry))) {
      const allowed = entry ? entry.effect === "allow" : policy.default === "allow";
      if (allowed) refusals.push({ tool, reason: "mandate_not_needed", detail: "the policy allows this tool without a mandate: the agent calls it under the policy" });
      else refusals.push({ tool, reason: "tool_not_covered", detail: entry ? "the policy never reads a mandate for this tool" : "the policy does not name this tool" });
      continue;
    }
    // §15.7.2 — a policy's tool pins one definition: a mandate names that one.
    if (entry?.digest !== undefined && entry.digest !== asked.digest) {
      refusals.push({ tool, reason: "tool_changed", detail: "the policy pins another definition of this tool" });
    }
    const consent = byDefault ? policy.defaultConsent : entry?.consent;
    const approvers = byDefault ? policy.defaultApprovers : entry?.approvers;
    // §15.5.1 — a tool only the session's person may grant: the request is made in a session, and goes to its person.
    if (consent === "session") {
      if (!request.session) refusals.push({ tool, reason: "session_required", detail: "only the person the agent is working for may grant it: the request is made in a session" });
    } else if (consent === "person") {
      // §15.5.1 — the person the agent works for grants it: a member signed in, or a session's person. For nobody, the agent would choose.
      if (!request.person && !request.session) refusals.push({ tool, reason: "person_required", detail: "the person the agent is working for grants it, and this request is made for nobody: name the members who may approve in the policy" });
    } else if (!approvers?.includes(request.grantor)) {
      refusals.push({ tool, reason: "grantor_not_allowed", detail: "the policy does not let this person grant it" });
    }
    const oneCall = entry?.oneCall === true || (entry?.effect !== "mandate" && !!entry?.rules?.some((r) => r.otherwise === "mandate" && binds(r)));
    if (oneCall && request.limits.maxCalls !== 1) {
      refusals.push({ tool, reason: "one_call_required", detail: "this tool takes one call per approval" });
    }
    for (const rule of entry?.rules ?? []) {
      if (rule.conditions.length !== 1 || rule.otherwise || !binds(rule)) continue;
      const bound = rule.conditions[0]!;
      if (bound.right !== undefined || bound.measure) continue;
      for (const mine of asked.rules ?? []) {
        const c = mine.conditions[0];
        if (c && c.left === bound.left && !c.measure && looserThan(c, bound)) {
          refusals.push({ tool, reason: ruleFailureCode(rule), detail: `its limit on ${c.left} asks more than the policy allows` });
        }
      }
    }
  }
  return refusals;
}
