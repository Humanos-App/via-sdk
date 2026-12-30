import { it, expect } from "vitest";
import {
  acceptedMandateEnd, buildLimitsMandate, buildPoP, buildRule, generateEd25519Key, generateP256Key, jwkThumbprint, limitsCallDigest,
  policyDigest, stampMandate, toolDefinitionDigest, verifyLimitsCall, type BoundKey, type LimitsPolicy, type ToolDefinition,
} from "../src/index.js";

it("the README's quickstart runs", async () => {
  // --- README START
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
  // --- README END
  expect(result).toMatchObject({ decision: "allow" });
  const over = { amount: 150 };
  const pop2 = await buildPoP({ cnf: { jkt: jwkThumbprint(agentKey.publicJwk) }, aud: ORG, nonce: "n-2", iat: Math.floor(Date.now() / 1000), callDigest: limitsCallDigest({ mandate: mandate.id }, TOOL, over, toolDigest) }, agentKey.privateJwk);
  const denied = await verifyLimitsCall({ agentDid: AGENT, mandate: mandate.id, pop: pop2, tool: TOOL, params: over, toolDigest }, { verifier: { did: ORG }, resolvePublicKey: () => humanos.publicKey, candidates: [key], operator: { organization: ORG, affiliationEventDigest: "sha256-…" }, policy: { content: policy, policyDigest: policyDigest(policy as never) }, validateNonce: () => "ok", toolDefinition: (t) => (t === TOOL ? REFUND : null), isMember: () => true, isSuspended: () => false, loadMandate: () => ({ mandate, record: { status: "ACTIVE" }, candidates: [key], acceptValidUntil }) });
  expect(denied).toMatchObject({ decision: "deny", reason: "rule_failed" });
});
