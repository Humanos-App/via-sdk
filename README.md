<p align="center"><img src="https://cdn.jsdelivr.net/npm/@humanos-ai/via-sdk/assets/via-blueprint.svg" width="100%"
  alt="VIA Protocol SDK: a person's mandate names an agent; the agent signs a proof of possession on every call; the verifier checks the policy, the mandate, the agent and its proof before the tool runs; every decision is a signed, hash-chained event."></p>

# @humanos-ai/via-sdk

The TypeScript SDK for the **VIA Protocol v0.4**, its first version: an organization's policy says what its agents may
do with each tool, a person's mandate lets an agent do more within limits, and every call is checked before the tool
runs, with a signed record of each decision. It is a functions-only library with no network, database or key store:
you supply the keys and every lookup.

Mandates and events are W3C Verifiable Credentials 2.0 signed with Ed25519 (`eddsa-jcs-2022`, RFC 8785 JCS). Agents
prove possession of their own key on each call; a limit is a rule on a tool's inputs. Section numbers are the spec's
chapters (`viaprotocol`).

## Install

```bash
npm install @humanos-ai/via-sdk@next
```

ESM and CommonJS builds with type declarations; runtime dependencies are bundled. It runs on Node.js (it uses
`node:crypto`) and is tested on Node 22 and 24.

## Quickstart

One refund under a person's mandate (`test/readme-quickstart.test.ts` runs this code):

```ts
import {
  acceptedMandateEnd, buildLimitsMandate, buildPoP, buildRule, generateEd25519Key, generateP256Key, jwkThumbprint, limitsCallDigest,
  policyDigest, stampMandate, toolDefinitionDigest, verifyLimitsCall, type BoundKey, type LimitsPolicy, type ToolDefinition,
} from "@humanos-ai/via-sdk";

const humanos = generateEd25519Key(); // the issuer's signing key; yours to keep
const agentKey = await generateP256Key(); // the agent's own key
const ORG = "did:web:acme.example";
const AGENT = "did:web:humanos.tech:agent:support";
const ANA = "did:web:humanos.tech:user:ana"; // the person who may grant it
const REFUND: ToolDefinition = {
  name: "create_refund",
  inputSchema: { type: "object", properties: { amount: { type: "number" } } },
};
const TOOL = "stripe/create_refund";
const amountUpTo = (n: number) => buildRule([{ left: "amount", op: "<=", value: n }], REFUND.inputSchema);

// 1. The organization's policy: the tool needs a mandate from Ana, within 5000.
const policy: LimitsPolicy = {
  $id: "urn:via:policy:acme", type: "VIAPolicy", version: 1, default: "deny",
  tools: { [TOOL]: { effect: "mandate", digest: toolDefinitionDigest(REFUND), rules: [amountUpTo(5000)], approvers: [ANA] } },
};

// 2. A person's mandate for that agent: one refund of up to 120, signed by the issuer.
const key: BoundKey = { did: AGENT, keyId: `${AGENT}#key-1`, cnf: { jwk: agentKey.publicJwk }, assurance: "device", binding: "self", verifiedAt: Date.now() };
const mandate = stampMandate(
  buildLimitsMandate(
    {
      subjectOrg: ORG, grantor: ANA, authorizedDids: [ORG], authorizedAgents: [key],
      limits: {
        description: { text: "Refund order 1182, up to 120 EUR", lang: "en", author: "requester" },
        maxCalls: 1,
        tools: { [TOOL]: { digest: toolDefinitionDigest(REFUND), rules: [amountUpTo(120)] } },
      },
      review: { verdict: "unavailable" },
      validFrom: new Date().toISOString(),
    },
    { definition: (tool) => (tool === TOOL ? REFUND : null) },
  ),
  { privateKey: humanos.privateKey, verificationMethod: "did:web:humanos.tech#key-1" },
);

// It names no end of its own: it ends 24 hours after Ana approves, on her ACCEPT entry.
const acceptValidUntil = acceptedMandateEnd(mandate, new Date());

// 3. The agent proves its key over this exact call.
const params = { amount: 100 };
const toolDigest = toolDefinitionDigest(REFUND);
const pop = await buildPoP(
  { cnf: { jkt: jwkThumbprint(agentKey.publicJwk) }, aud: ORG, nonce: "n-1", iat: Math.floor(Date.now() / 1000),
    callDigest: limitsCallDigest({ mandate: mandate.id }, TOOL, params, toolDigest) },
  agentKey.privateJwk,
);

// 4. The verifier decides, from its own records.
const result = await verifyLimitsCall(
  { agentDid: AGENT, mandate: mandate.id, pop, tool: TOOL, params, toolDigest },
  {
    verifier: { did: ORG },
    resolvePublicKey: () => humanos.publicKey,
    candidates: [key], // the agent's usable keys, from its current record
    operator: { organization: ORG, affiliationEventDigest: "sha256-…" }, // the agent's affiliation, from its record
    policy: { content: policy, policyDigest: policyDigest(policy as never) },
    validateNonce: () => "ok", // your single-use nonce store
    toolDefinition: (tool) => (tool === TOOL ? REFUND : null),
    isMember: () => true,
    isSuspended: () => false, // is the person who granted it suspended, by their chain
    loadMandate: (id) => (id === mandate.id ? { mandate, record: { status: "ACTIVE" }, candidates: [key], acceptValidUntil } : null),
  },
);
// result.decision === "allow"; over 120 it is "deny" with reason "rule_failed"
```

## Main entry points

| Job | Functions |
|---|---|
| A call | `verifyLimitsCall`, `buildPoP`, `limitsCallDigest`, `toolDefinitionDigest` |
| The policy | `policyDigest`, `limitsPolicyPublishIssues`, `buildRule`, `ruleDigest` |
| Mandates | `buildLimitsMandate`, `buildConsentMandate`, `stampMandate`, `reviewMandateRequest` |
| The record | `buildLimitsVerificationEvent`, `buildLimitsOutcomeEvent`, `buildEvent`, `signEvent`, `verifyEvent`, `auditEventChain` |
| Actors | `foldActorChain`, `buildAccreditation`, `buildAffiliation` |

A verifier wired without a nonce check (`validateNonce`) throws instead of verifying. Every reader refuses an
artefact not marked `"0.4"` (`spec_version_unsupported`).

## Branches and releases

| Branch | Implements | npm dist-tag | Versions |
|---|---|---|---|
| `v04` | VIA v0.4 | `next` | `1.0.0-v04.N` |

`v04`'s `package.json` sets `publishConfig.tag` to `next`. Packages are published from a GitHub release, after CI
(typecheck and tests) passes; a push or a tag alone publishes nothing. The SDK has **not been independently audited**.

## Development

```bash
npm test           # builds dist/, then runs the vitest suite
npm run typecheck  # tsc --noEmit
npm run build      # tsup: ESM + CJS + d.ts, runtime dependencies bundled
```

Maintainers: release steps and the pre-change checks are in `CONTRIBUTING.md` in the repository.

## License

[Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0). The `LICENSE` file ships in the package.
