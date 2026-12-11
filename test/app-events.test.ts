// v0.4 §13.2 — the five events of an app: built and signed by the organization, and read by the fold.
import { describe, expect, it } from "vitest";
import { ACTOR_FOLD_VERSION, EVENT_SCOPE, buildAppEvent, eventChainLink, foldActorChain, generateEd25519Key, verifyEvent, type ViaEvent } from "../src/index.js";

const ORG = "did:web:acme.example";
const OTHER_ORG = "did:web:other.example";
const AGENT = "did:web:humanos.tech:agent:support";
const ANA = "did:web:humanos.tech:user:ana";
const HUMANOS = "did:web:humanos.tech";
const APP = "urn:via:app:wallets";

type Step = [event: string, fields: Record<string, unknown>, issuer: string];
function chain(subject: string, steps: Step[]): ViaEvent[] {
  const out: ViaEvent[] = [];
  steps.forEach(([event, fields, issuer], i) => {
    const prev = out[out.length - 1];
    out.push({
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://via.humanos.tech/ns/v1"],
      id: `urn:via:event:app-${i}`,
      type: ["VerifiableCredential", "VIAEvent"],
      specVersion: "0.3",
      issuer,
      validFrom: `2026-12-${String(i + 10)}T00:00:00.000Z`,
      credentialSubject: { id: subject, event, previousEvent: prev ? eventChainLink(prev) : null, ...fields },
    } as unknown as ViaEvent);
  });
  return out;
}
const genesis = (actorType: string, subject: string): Step => ["ACTOR_REGISTERED", { actorType, keyId: `${subject}#key-1`, publicKeyMultibase: "z6MkAcme", bootstrapAnchor: "manual" }, HUMANOS];
const installed = (over: Record<string, unknown> = {}, issuer = ORG): Step => ["APP_INSTALLED", { app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", installedBy: ANA, installedWith: "webauthn", ...over }, issuer];
const updated = (over: Record<string, unknown> = {}): Step => ["APP_UPDATED", { app: APP, version: 4, digestSRI: "sha256-v4", updatedBy: ANA, updatedWith: "webauthn", ...over }, ORG];
const uninstalled = (over: Record<string, unknown> = {}): Step => ["APP_UNINSTALLED", { app: APP, uninstalledBy: ANA, uninstalledWith: "otp", ...over }, ORG];
const assigned = (over: Record<string, unknown> = {}, issuer = ORG): Step => ["APP_ASSIGNED", { app: APP, assignedBy: ANA, assignedWith: "webauthn", ...over }, issuer];
const unassigned = (over: Record<string, unknown> = {}): Step => ["APP_UNASSIGNED", { app: APP, unassignedBy: ANA, unassignedWith: "webauthn", ...over }, ORG];
const org = (...steps: Step[]) => foldActorChain(chain(ORG, [genesis("organization", ORG), ...steps]));
const agent = (...steps: Step[]) => foldActorChain(chain(AGENT, [genesis("agent", AGENT), ["ACTOR_AFFILIATED", { operator: { org: ORG, relation: "operates" } }, ORG], ...steps]));
const refused = (r: ReturnType<typeof foldActorChain>) => (r.ok ? "folded" : r.reason);

describe("an app on an organization's chain (§13.2)", () => {
  it("are actor events, read from this fold on", () => {
    for (const kind of ["APP_INSTALLED", "APP_UPDATED", "APP_UNINSTALLED", "APP_ASSIGNED", "APP_UNASSIGNED"] as const) expect(EVENT_SCOPE[kind]).toBe("actor");
    expect(ACTOR_FOLD_VERSION).toBeGreaterThanOrEqual(19);
  });

  it("records the version installed, who took it and how", () => {
    const r = org(installed());
    expect(r.ok && r.subject.apps).toEqual({ [APP]: { publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", by: ANA, with: "webauthn", event: expect.any(String) } });
  });

  it("follows an update by a member, then one Humanos applied, and says which", () => {
    const r = org(installed(), updated(), updated({ version: 5, digestSRI: "sha256-v5", updatedBy: HUMANOS, updatedWith: "vetted" }));
    expect(r.ok && r.subject.apps?.[APP]).toMatchObject({ publisher: HUMANOS, version: 5, digestSRI: "sha256-v5", by: HUMANOS, with: "vetted" });
  });

  it("forgets an uninstalled app, which may be installed again", () => {
    const gone = org(installed(), uninstalled());
    expect(gone.ok && gone.subject.apps).toEqual({});
    expect(org(installed(), uninstalled(), installed()).ok).toBe(true);
  });

  // @refusal
  it.each([
    ["an app on an agent's chain", () => agent(installed()), "app_on_non_organization"],
    ["an install signed by another organization", () => org(installed({}, OTHER_ORG)), "app_invalid"],
    ["an install of an app already installed", () => org(installed(), installed()), "app_invalid"],
    ["an install that is `vetted`: a member installs", () => org(installed({ installedWith: "vetted" })), "app_invalid"],
    ["an install that names no member", () => org(installed({ installedBy: "" })), "app_invalid"],
    ["an install that names no digest", () => org(installed({ digestSRI: undefined })), "app_invalid"],
    ["an app that is no app URN", () => org(installed({ app: "wallets" })), "app_invalid"],
    ["an update of an app not installed", () => org(updated()), "app_invalid"],
    ["an update to the same version, or an earlier one", () => org(installed(), updated({ version: 3 })), "app_invalid"],
    ["an uninstall of an app not installed", () => org(uninstalled()), "app_invalid"],
    ["an uninstall that is `vetted`", () => org(installed(), uninstalled({ uninstalledWith: "vetted" })), "app_invalid"],
  ])("refuses %s", (_case, fold, reason) => {
    expect(refused(fold())).toBe(reason);
  });
});

describe("an app given to an agent (§13.2)", () => {
  it("records the app and who gave it, and names no version: the version is the one installed", () => {
    const r = agent(assigned());
    expect(r.ok && r.subject.assignedApps).toEqual({ [APP]: { assignedBy: ANA, event: expect.any(String) } });
  });

  it("forgets an app taken back, which may be given again", () => {
    const r = agent(assigned(), unassigned());
    expect(r.ok && r.subject.assignedApps).toEqual({});
    expect(agent(assigned(), unassigned(), assigned()).ok).toBe(true);
  });

  // @refusal
  it.each([
    ["an assignment on an organization's chain", () => org(assigned()), "app_on_non_agent"],
    ["an assignment by an organization the agent does not act for", () => agent(assigned({}, OTHER_ORG)), "app_invalid"],
    ["an assignment to an agent no organization operates", () => foldActorChain(chain(AGENT, [genesis("agent", AGENT), assigned()])), "app_invalid"],
    ["an app given twice", () => agent(assigned(), assigned()), "app_invalid"],
    ["an app taken back that was never given", () => agent(unassigned()), "app_invalid"],
    ["an assignment that is `vetted`: a member assigns", () => agent(assigned({ assignedWith: "vetted" })), "app_invalid"],
  ])("refuses %s", (_case, fold, reason) => {
    expect(refused(fold())).toBe(reason);
  });
});

describe("buildAppEvent", () => {
  const key = generateEd25519Key();
  const signer = { privateKey: key.privateKey, verificationMethod: `${ORG}#key-1` };
  const confirmation = { cnf: { jkt: "jkt-1" }, verifiedAt: "2026-12-10T10:00:00.000Z", termsDigest: "sha256-t", assertion: { authenticatorData: "a", clientDataJSON: "c", signature: "s" } };

  it("signs an install as the organization, with the member's passkey result, and the fold reads what it built", async () => {
    const first = chain(ORG, [genesis("organization", ORG)]);
    const ev = buildAppEvent({ event: "APP_INSTALLED", org: ORG, app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", by: ANA, with: "webauthn", confirmation, previousEvent: eventChainLink(first[0]!) }, signer);
    expect((await verifyEvent(ev, async () => key.publicKey)).valid).toBe(true);
    expect(ev.issuer).toBe(ORG);
    expect(ev.credentialSubject).toMatchObject({ id: ORG, event: "APP_INSTALLED", app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", installedBy: ANA, installedWith: "webauthn", confirmation });
    const r = foldActorChain([...first, ev]);
    expect(r.ok && r.subject.apps?.[APP]?.version).toBe(3);
  });

  it("writes an assignment on the agent's chain, signed by the organization", () => {
    const ev = buildAppEvent({ event: "APP_ASSIGNED", org: ORG, agent: AGENT, app: APP, by: ANA, with: "otp" }, signer);
    expect(ev.issuer).toBe(ORG);
    expect(ev.credentialSubject).toMatchObject({ id: AGENT, event: "APP_ASSIGNED", app: APP, assignedBy: ANA, assignedWith: "otp" });
    expect(ev.credentialSubject).not.toHaveProperty("version");
    expect(ev.credentialSubject).not.toHaveProperty("confirmation");
  });

  it("writes an update Humanos applied as `vetted`, by the platform", () => {
    const ev = buildAppEvent({ event: "APP_UPDATED", org: ORG, app: APP, version: 5, digestSRI: "sha256-v5", by: HUMANOS, with: "vetted" }, signer);
    expect(ev.credentialSubject).toMatchObject({ event: "APP_UPDATED", updatedBy: HUMANOS, updatedWith: "vetted" });
  });

  // @refusal
  it("refuses what the fold would refuse, before anything is signed", () => {
    const base = { org: ORG, app: APP, by: ANA, with: "webauthn" as const };
    expect(() => buildAppEvent({ ...base, event: "APP_UNINSTALLED", app: "wallets" }, signer)).toThrow(/urn:via:app/);
    expect(() => buildAppEvent({ ...base, event: "APP_UNINSTALLED", by: "" }, signer)).toThrow(/names who did it/);
    expect(() => buildAppEvent({ ...base, event: "APP_INSTALLED", publisher: HUMANOS, version: 1, digestSRI: "sha256-a", with: "vetted" }, signer)).toThrow(/only an update is `vetted`/);
    expect(() => buildAppEvent({ ...base, event: "APP_UPDATED", version: 0, digestSRI: "sha256-a" }, signer)).toThrow(/version and its digest/);
    expect(() => buildAppEvent({ ...base, event: "APP_INSTALLED", publisher: "", version: 1, digestSRI: "sha256-a" }, signer)).toThrow(/publisher/);
    expect(() => buildAppEvent({ ...base, event: "APP_ASSIGNED", agent: "" }, signer)).toThrow(/names the agent/);
    expect(() => buildAppEvent({ ...base, event: "APP_UNINSTALLED", with: "otp", confirmation }, signer)).toThrow(/passkey's result/);
  });
});
