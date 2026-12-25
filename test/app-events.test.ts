// v0.4 §13.2 — the five events of an app: built and signed by the organization, and read by the fold.
import { describe, expect, it } from "vitest";
import { ACTOR_FOLD_VERSION, EVENT_SCOPE, VIA_SPEC_VERSION, buildAppEvent, eventChainLink, foldActorChain, generateEd25519Key, verifyEvent, type ViaEvent } from "../src/index.js";

const ORG = "did:web:acme.example";
const OTHER_ORG = "did:web:other.example";
const AGENT = "did:web:humanos.tech:agent:support";
const ANA = "did:web:humanos.tech:user:ana";
const HUMANOS = "did:web:humanos.tech";
const APP = "urn:via:app:wallets";
const INST = "urn:via:installation:acme-wallets-test";
const INST_LIVE = "urn:via:installation:acme-wallets-live";

type Step = [event: string, fields: Record<string, unknown>, issuer: string];
function chain(subject: string, steps: Step[]): ViaEvent[] {
  const out: ViaEvent[] = [];
  steps.forEach(([event, fields, issuer], i) => {
    const prev = out[out.length - 1];
    out.push({
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://via.humanos.tech/ns/v1"],
      id: `urn:via:event:app-${i}`,
      type: ["VerifiableCredential", "VIAEvent"],
      specVersion: VIA_SPEC_VERSION,
      issuer,
      validFrom: `2026-12-${String(i + 10)}T00:00:00.000Z`,
      credentialSubject: { id: subject, event, previousEventDigest: prev ? eventChainLink(prev) : null, ...fields },
    } as unknown as ViaEvent);
  });
  return out;
}
const genesis = (actorType: string, subject: string): Step => ["ACTOR_REGISTERED", { actorType, keyId: `${subject}#key-1`, publicKeyMultibase: "z6MkAcme", bootstrapAnchor: "manual" }, HUMANOS];
const installed = (over: Record<string, unknown> = {}, issuer = ORG): Step => ["APP_INSTALLED", { installation: INST, app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", installedBy: ANA, installedWith: "passkey", ...over }, issuer];
const updated = (over: Record<string, unknown> = {}): Step => ["APP_UPDATED", { installation: INST, app: APP, version: 4, digestSRI: "sha256-v4", updatedBy: ANA, updatedWith: "passkey", ...over }, ORG];
const uninstalled = (over: Record<string, unknown> = {}): Step => ["APP_UNINSTALLED", { installation: INST, app: APP, uninstalledBy: ANA, uninstalledWith: "otp", ...over }, ORG];
const assigned = (over: Record<string, unknown> = {}, issuer = ORG): Step => ["APP_ASSIGNED", { installation: INST, app: APP, assignedBy: ANA, assignedWith: "passkey", ...over }, issuer];
const unassigned = (over: Record<string, unknown> = {}): Step => ["APP_UNASSIGNED", { installation: INST, app: APP, unassignedBy: ANA, unassignedWith: "passkey", ...over }, ORG];
const org = (...steps: Step[]) => foldActorChain(chain(ORG, [genesis("organization", ORG), ...steps]));
const agent = (...steps: Step[]) => foldActorChain(chain(AGENT, [genesis("agent", AGENT), ["ACTOR_AFFILIATED", { operator: { organization: ORG } }, ORG], ...steps]));
const refused = (r: ReturnType<typeof foldActorChain>) => (r.ok ? "folded" : r.reason);

describe("an app on an organization's chain (§13.2)", () => {
  it("are actor events, read from this fold on", () => {
    for (const kind of ["APP_INSTALLED", "APP_UPDATED", "APP_UNINSTALLED", "APP_ASSIGNED", "APP_UNASSIGNED"] as const) expect(EVENT_SCOPE[kind]).toBe("actor");
    expect(ACTOR_FOLD_VERSION).toBeGreaterThanOrEqual(19);
  });

  it("records the version installed, who took it and how", () => {
    const r = org(installed());
    expect(r.ok && r.subject.apps).toEqual({ [INST]: { app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", by: ANA, with: "passkey", eventDigest: expect.any(String) } });
  });

  it("reads an install signed with `webauthn`, the earlier name, as `passkey`", () => {
    const r = org(installed({ installedWith: "webauthn" }));
    expect(r.ok && r.subject.apps?.[INST]?.with).toBe("passkey");
  });

  it("follows an update by a member, then one Humanos applied, and says which", () => {
    const r = org(installed(), updated(), updated({ version: 5, digestSRI: "sha256-v5", updatedBy: HUMANOS, updatedWith: "vetted" }));
    expect(r.ok && r.subject.apps?.[INST]).toMatchObject({ publisher: HUMANOS, version: 5, digestSRI: "sha256-v5", by: HUMANOS, with: "vetted" });
  });

  it("forgets an uninstalled app, which may be installed again", () => {
    const gone = org(installed(), uninstalled());
    expect(gone.ok && gone.subject.apps).toEqual({});
    expect(org(installed(), uninstalled(), installed()).ok).toBe(true);
  });

  // v0.4 §13.2 (decided 2026-12-14): each installation has its own identifier, so production is a second one.
  it("holds two installations of one app, in test and in production, each moved by its own events", () => {
    const test = { environment: "test", credentials: "customer", features: ["wallet"] };
    const live = { installation: INST_LIVE, environment: "production", credentials: "customer", features: ["wallet"] };
    const both = org(installed(test), installed(live), updated({ installation: INST_LIVE }));
    expect(both.ok && both.subject.apps?.[INST]).toMatchObject({ app: APP, environment: "test", version: 3 });
    expect(both.ok && both.subject.apps?.[INST_LIVE]).toMatchObject({ app: APP, environment: "production", version: 4 });
    const one = org(installed(test), installed(live), uninstalled());
    expect(one.ok && Object.keys(one.subject.apps ?? {})).toEqual([INST_LIVE]);
  });

  // v0.4 §13.2, Installed, then active (2026-12-14): the install names the features, a member's switch is signed.
  const withFeatures = { environment: "test", credentials: "customer", features: ["wallet", "card"] };
  const switched = (features: string[], over: Record<string, unknown> = {}): Step => updated({ version: 3, digestSRI: "sha256-v3", features, ...over });

  it("records the environment and the features switched on", () => {
    const r = org(installed(withFeatures));
    expect(r.ok && r.subject.apps?.[INST]).toMatchObject({ environment: "test", features: ["wallet", "card"] });
  });

  it("follows a member switching a feature off and on again, on the installed version", () => {
    const off = org(installed(withFeatures), switched(["wallet"]));
    expect(off.ok && off.subject.apps?.[INST]).toMatchObject({ version: 3, environment: "test", features: ["wallet"] });
    const back = org(installed(withFeatures), switched(["wallet"]), switched(["card", "wallet"]));
    expect(back.ok && back.subject.apps?.[INST]?.features).toEqual(["card", "wallet"]);
    // A newer version keeps what was switched on, and where the installation is.
    const newer = org(installed(withFeatures), switched([]), updated());
    expect(newer.ok && newer.subject.apps?.[INST]).toMatchObject({ version: 4, features: [], environment: "test", credentials: "customer" });
  });

  // v0.4 §13.2, one list (decided 2026-12-14): a feature is added later by the same switch, with no uninstall.
  it("lets a member switch on a feature the install did not name", () => {
    const added = org(installed(withFeatures), switched(["wallet", "card", "account"]));
    expect(added.ok && added.subject.apps?.[INST]?.features).toEqual(["wallet", "card", "account"]);
    // A member may name the features together with a newer version.
    const both = org(installed(withFeatures), updated({ features: ["wallet"] }));
    expect(both.ok && both.subject.apps?.[INST]).toMatchObject({ version: 4, features: ["wallet"] });
  });

  // @refusal
  it.each([
    ["a switch Humanos applied: only a member switches", () => org(installed(withFeatures), switched(["wallet"], { updatedBy: HUMANOS, updatedWith: "vetted" })), "app_invalid"],
    ["a newer version Humanos applied that also switches a feature", () => org(installed(withFeatures), updated({ updatedBy: HUMANOS, updatedWith: "vetted", features: ["wallet", "card", "account"] })), "app_invalid"],
    ["an install on an account that is neither the customer's nor Humanos's", () => org(installed({ ...withFeatures, credentials: "partner" })), "app_invalid"],
    ["an update that moves whose account the installation runs on", () => org(installed(withFeatures), updated({ credentials: "humanos" })), "app_invalid"],
    ["an update that moves the installation's environment", () => org(installed(withFeatures), updated({ environment: "production" })), "app_invalid"],
    ["a switch that names something that is no feature", () => org(installed(withFeatures), switched(["Wallet.Send"])), "app_invalid"],
    ["a switch that changes nothing", () => org(installed(withFeatures), switched(["card", "wallet"])), "app_invalid"],
    ["a switch that names another digest for the same version", () => org(installed(withFeatures), switched(["wallet"], { digestSRI: "sha256-other" })), "app_invalid"],
    ["an install in an environment that is neither test nor production", () => org(installed({ environment: "staging", features: ["wallet"] })), "app_invalid"],
    ["an install that consents to no feature", () => org(installed({ environment: "test", features: [] })), "app_invalid"],
  ])("refuses %s", (_case, fold, reason) => {
    expect(refused(fold())).toBe(reason);
  });

  // @refusal
  it.each([
    ["an app on an agent's chain", () => agent(installed()), "app_misplaced"],
    ["an install signed by another organization", () => org(installed({}, OTHER_ORG)), "app_invalid"],
    ["an install that names an installation already held", () => org(installed(), installed()), "app_invalid"],
    ["a second installation of an app in the same environment on the same account", () => org(installed(withFeatures), installed({ ...withFeatures, installation: INST_LIVE })), "app_invalid"],
    ["an event that names no installation", () => org(installed({ installation: undefined })), "app_invalid"],
    ["an installation that is no installation URN", () => org(installed({ installation: APP })), "app_invalid"],
    ["an update that names an installation of another app", () => org(installed(), updated({ app: "urn:via:app:other" })), "app_invalid"],
    ["an install that is `vetted`: a member installs", () => org(installed({ installedWith: "vetted" })), "app_invalid"],
    ["an install that names no member", () => org(installed({ installedBy: "" })), "app_invalid"],
    ["an install that names no digest", () => org(installed({ digestSRI: undefined })), "app_invalid"],
    ["an app that is no app URN", () => org(installed({ app: "wallets" })), "app_invalid"],
    ["an update of an app not installed", () => org(updated()), "app_invalid"],
    ["an update to the same version that switches nothing, or to an earlier one", () => org(installed(), updated({ version: 3, digestSRI: "sha256-v3" })), "app_invalid"],
    ["an update to an earlier version", () => org(installed(), updated({ version: 2 })), "app_invalid"],
    ["an uninstall of an app not installed", () => org(uninstalled()), "app_invalid"],
    ["an uninstall that is `vetted`", () => org(installed(), uninstalled({ uninstalledWith: "vetted" })), "app_invalid"],
  ])("refuses %s", (_case, fold, reason) => {
    expect(refused(fold())).toBe(reason);
  });
});

describe("an app given to an agent (§13.2)", () => {
  it("records the app and who gave it, and names no version: the version is the one installed", () => {
    const r = agent(assigned());
    expect(r.ok && r.subject.assignedApps).toEqual({ [INST]: { app: APP, assignedBy: ANA, eventDigest: expect.any(String) } });
  });

  it("holds the test and the production installation of one app as two", () => {
    const r = agent(assigned(), assigned({ installation: INST_LIVE }), unassigned());
    expect(r.ok && Object.keys(r.subject.assignedApps ?? {})).toEqual([INST_LIVE]);
  });

  it("forgets an app taken back, which may be given again", () => {
    const r = agent(assigned(), unassigned());
    expect(r.ok && r.subject.assignedApps).toEqual({});
    expect(agent(assigned(), unassigned(), assigned()).ok).toBe(true);
  });

  // @refusal
  it.each([
    ["an assignment on an organization's chain", () => org(assigned()), "app_misplaced"],
    ["an assignment by an organization the agent does not act for", () => agent(assigned({}, OTHER_ORG)), "app_invalid"],
    ["an assignment to an agent no organization operates", () => foldActorChain(chain(AGENT, [genesis("agent", AGENT), assigned()])), "app_invalid"],
    ["an installation given twice", () => agent(assigned(), assigned()), "app_invalid"],
    ["an assignment that names no installation", () => agent(assigned({ installation: undefined })), "app_invalid"],
    // @invariant holding the test installation is never holding the production one.
    ["the production installation taken back from an agent given only the test one", () => agent(assigned(), unassigned({ installation: INST_LIVE })), "app_invalid"],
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
    const ev = buildAppEvent({ event: "APP_INSTALLED", organization: ORG, installation: INST, app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", by: ANA, with: "passkey", confirmation, previousEventDigest: eventChainLink(first[0]!) }, signer);
    expect((await verifyEvent(ev, async () => key.publicKey)).valid).toBe(true);
    expect(ev.issuer).toBe(ORG);
    expect(ev.credentialSubject).toMatchObject({ id: ORG, event: "APP_INSTALLED", installation: INST, app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", installedBy: ANA, installedWith: "passkey", confirmation });
    const r = foldActorChain([...first, ev]);
    expect(r.ok && r.subject.apps?.[INST]?.version).toBe(3);
  });

  it("writes `passkey` when a caller still says `webauthn`, the earlier name", () => {
    const ev = buildAppEvent({ event: "APP_INSTALLED", organization: ORG, installation: INST, app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", by: ANA, with: "webauthn", confirmation }, signer);
    expect(ev.credentialSubject).toMatchObject({ installedWith: "passkey", confirmation });
  });

  it("writes an assignment on the agent's chain, signed by the organization", () => {
    const ev = buildAppEvent({ event: "APP_ASSIGNED", organization: ORG, agent: AGENT, installation: INST, app: APP, by: ANA, with: "otp" }, signer);
    expect(ev.issuer).toBe(ORG);
    expect(ev.credentialSubject).toMatchObject({ id: AGENT, event: "APP_ASSIGNED", installation: INST, app: APP, assignedBy: ANA, assignedWith: "otp" });
    expect(ev.credentialSubject).not.toHaveProperty("version");
    expect(ev.credentialSubject).not.toHaveProperty("confirmation");
  });

  it("writes an update Humanos applied as `vetted`, by the platform", () => {
    const ev = buildAppEvent({ event: "APP_UPDATED", organization: ORG, installation: INST, app: APP, version: 5, digestSRI: "sha256-v5", by: HUMANOS, with: "vetted" }, signer);
    expect(ev.credentialSubject).toMatchObject({ event: "APP_UPDATED", updatedBy: HUMANOS, updatedWith: "vetted" });
  });

  // @refusal
  // v0.4 §13.2, 2026-12-14 — a member's switch is an update on the installed version, carrying the features left on.
  it("signs an install's environment and features, and a member's switch", () => {
    const install = buildAppEvent({ event: "APP_INSTALLED", organization: ORG, installation: INST, app: APP, publisher: HUMANOS, version: 3, digestSRI: "sha256-v3", by: ANA, with: "otp", environment: "test", features: ["wallet"] }, signer);
    expect(install.credentialSubject).toMatchObject({ environment: "test", features: ["wallet"] });
    const off = buildAppEvent({ event: "APP_UPDATED", organization: ORG, installation: INST, app: APP, version: 3, digestSRI: "sha256-v3", by: ANA, with: "otp", features: [] }, signer);
    expect(off.credentialSubject).toMatchObject({ event: "APP_UPDATED", version: 3, features: [] });
    const base = { organization: ORG, installation: INST, app: APP, version: 3, digestSRI: "sha256-v3", by: ANA, with: "otp" as const };
    expect(() => buildAppEvent({ ...base, event: "APP_INSTALLED", publisher: HUMANOS, environment: "staging" as never }, signer)).toThrow(/test or production/);
    expect(() => buildAppEvent({ ...base, event: "APP_INSTALLED", publisher: HUMANOS, features: [] }, signer)).toThrow(/an install names at least one/);
    expect(() => buildAppEvent({ ...base, event: "APP_UPDATED", by: HUMANOS, with: "vetted", features: ["wallet"] }, signer)).toThrow(/a vetted update switches no feature/);
  });

  it("refuses what the fold would refuse, before anything is signed", () => {
    const base = { organization: ORG, installation: INST, app: APP, by: ANA, with: "passkey" as const };
    expect(() => buildAppEvent({ ...base, event: "APP_UNINSTALLED", app: "wallets" }, signer)).toThrow(/urn:via:app/);
    expect(() => buildAppEvent({ ...base, event: "APP_UNINSTALLED", by: "" }, signer)).toThrow(/names who did it/);
    expect(() => buildAppEvent({ ...base, event: "APP_INSTALLED", publisher: HUMANOS, version: 1, digestSRI: "sha256-a", with: "vetted" }, signer)).toThrow(/only an update is `vetted`/);
    expect(() => buildAppEvent({ ...base, event: "APP_UPDATED", version: 0, digestSRI: "sha256-a" }, signer)).toThrow(/version and its digest/);
    expect(() => buildAppEvent({ ...base, event: "APP_INSTALLED", publisher: "", version: 1, digestSRI: "sha256-a" }, signer)).toThrow(/publisher/);
    expect(() => buildAppEvent({ ...base, event: "APP_ASSIGNED", agent: "" }, signer)).toThrow(/names the agent/);
    expect(() => buildAppEvent({ ...base, event: "APP_UNINSTALLED", with: "otp", confirmation }, signer)).toThrow(/passkey's result/);
  });
});
