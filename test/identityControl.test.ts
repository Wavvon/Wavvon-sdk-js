import { describe, expect, it } from "vitest";
import {
  ControlChainError,
  ControlRollbackError,
  IdentityConflictError,
  IdentityKeys,
  NotMasterError,
  RecoveryAttempt,
  RecoveryPhrase,
  RecoveryPolicyError,
  acceptGuardianRole,
  anchorRecoveryPolicy,
  approveAsFriend,
  buildRecoveryRecord,
  buildTransferRecord,
  cancelRecovery,
  checkPin,
  compareChains,
  controlRecordHash,
  controllerCandidates,
  friendFactor,
  friendGuardian,
  generateSubkeySeed,
  homeHubListHash,
  offerToBecomeMaster,
  pinOf,
  preferredChain,
  publicKeyOfSeed,
  publishHomeHubs,
  publishRecoveryPolicy,
  putRecoveryPolicy,
  getRecoveryPolicy,
  readControlChain,
  recoveryEvidenceHash,
  recoveryPolicies,
  recoveryPolicyHash,
  recoveryPolicyWarnings,
  recoveryRequestHash,
  recoveryVouchSigningBytes,
  refreshControl,
  seedSigner,
  startRecovery,
  totpFactor,
  transferControl,
  validateRecoveryPolicy,
  verifyControlChain,
  type ControlChain,
  type ControlRecord,
  type ControllerCandidate,
  type EarlierRecoveryPolicy,
  type FactorProof,
  type HomeHubList,
  type RecoveryCancel,
  type RecoveryPolicy,
  type RecoveryRequest,
  type RecoveryVouch,
  type SubkeyCert,
} from "../src/index.js";
import { bytesToHex } from "../src/bytes.js";

const fast = { baseDelayMs: 1, maxDelayMs: 1, maxAttempts: 1 };

async function linked(master: IdentityKeys, label = "phone"): Promise<IdentityKeys> {
  const seed = generateSubkeySeed();
  const cert = master.issueCert(publicKeyOfSeed(seed), label);
  return IdentityKeys.fromPairing({ subkeySeed: seed, cert, control: master.controlChain, deviceLabel: label, blobKey: master.blobKey });
}

describe("IdentityKeys", () => {
  it("creates an identity whose id is the genesis key, with this device as master and nothing chosen", async () => {
    const keys = await IdentityKeys.create({ deviceLabel: "laptop" });
    expect(keys.controlChain).toHaveLength(1);
    expect(keys.identityId).toBe(keys.controlChain[0]!.identity_id);
    expect(keys.isMaster).toBe(true);
    expect(keys.chain.masterSubkey).toBe(keys.publicKey);
    expect(keys.chain.verifyCert(keys.subkeyCert)).toBe(true);
    expect(keys.subkeyCert).toMatchObject({ identity_id: keys.identityId, control_seq: 0, device_label: "laptop" });
    const file = keys.toJSON();
    expect(Object.keys(file)).not.toContain("genesis_seed_hex");
    expect(JSON.stringify(file)).not.toContain("home");
    const loaded = await IdentityKeys.load(JSON.stringify(file));
    expect(loaded.publicKey).toBe(keys.publicKey);
    expect(loaded.isMaster).toBe(true);
    expect(loaded.blobKey).toEqual(keys.blobKey);
  });

  it("refuses a key file whose cert does not link its subkey", async () => {
    const keys = await IdentityKeys.create();
    const other = await IdentityKeys.create();
    await expect(IdentityKeys.load({ ...keys.toJSON(), cert: other.subkeyCert })).rejects.toBeInstanceOf(ControlChainError);
  });

  it("a linked device signs nothing the master signs", async () => {
    const master = await IdentityKeys.create();
    const phone = await linked(master);
    expect(phone.isMaster).toBe(false);
    expect(() => phone.signHomeHubList(["https://h"], 1)).toThrow(NotMasterError);
    expect(() => phone.signRevocation(master.publicKey)).toThrow(NotMasterError);
    expect(() => phone.issueCert("ab".repeat(32), "x")).toThrow(NotMasterError);
    expect(() => phone.signIdlePolicy("ab".repeat(16), 30, 1)).toThrow(NotMasterError);
    expect(() => phone.signRecoveryCancel("ab".repeat(32))).toThrow(NotMasterError);
    expect(() => phone.signRetirement("ab".repeat(16), "master")).toThrow(NotMasterError);
    expect(phone.signRetirement("ab".repeat(16), "self").signer_pubkey).toBe(phone.publicKey);
  });

  it("a program identity is a one-device master: no linking, no recovery", async () => {
    const program = await IdentityKeys.createProgram();
    expect(program.isMaster).toBe(true);
    expect(program.isProgram).toBe(true);
    expect(program.blobKey).toBeUndefined();
    expect(() => program.issueCert("ab".repeat(32), "x")).toThrow(/program identity/);
    expect(() => program.signRecoveryPolicy({} as never)).toThrow(/program identity/);
    expect(program.signHomeHubList(["https://operator.example"], 1).hubs).toEqual(["https://operator.example"]);
    expect((await IdentityKeys.load(program.toJSON())).isProgram).toBe(true);
  });
});

describe("transfer", () => {
  it("moves the master role: the old master drops its key, the new one takes it, nothing else changes", async () => {
    const master = await IdentityKeys.create();
    const phone = await linked(master);
    const candidate = phone.offerControllerCandidate();
    const record = master.signTransfer(candidate, [phone.publicKey], []);
    const chain = [...master.controlChain, record];
    const before = master.subkeyCert;
    expect(await master.adoptChain(chain)).toMatchObject({ verdict: "advances", transfer: true, lostMaster: true });
    expect(master.isMaster).toBe(false);
    expect(master.chain.verifyCert(before)).toBe(true);
    expect(await phone.adoptChain(chain)).toMatchObject({ verdict: "advances", transfer: true, becameMaster: true });
    expect(phone.isMaster).toBe(true);
    expect(phone.chain.headController).toBe(candidate.candidate_pubkey);
    expect(phone.chain.verifyCert(phone.subkeyCert)).toBe(true);
    expect(() => phone.signHomeHubList(["https://h"], 1)).not.toThrow();
    // A persisted slave that took the role keeps it after a reload.
    expect((await IdentityKeys.load(phone.toJSON())).isMaster).toBe(true);
  });

  it("a device the transfer left out still opens its keys, and the chain says it is cut off", async () => {
    const master = await IdentityKeys.create();
    const phone = await linked(master);
    const tablet = await linked(master, "tablet");
    const record = master.signTransfer(phone.offerControllerCandidate(), [phone.publicKey], []);
    await tablet.adoptChain([...master.controlChain, record]);
    const reopened = await IdentityKeys.load(JSON.stringify(tablet.toJSON()));
    expect(reopened.chain.sequence).toBe(1);
    expect(reopened.chain.verifyCert(reopened.subkeyCert)).toBe(false);
  });

  it("refuses a candidate made against another head, and a chain that goes back", async () => {
    const master = await IdentityKeys.create();
    const phone = await linked(master);
    const tablet = await linked(master, "tablet");
    const candidate = phone.offerControllerCandidate();
    const record = master.signTransfer(candidate, [phone.publicKey, tablet.publicKey], []);
    await master.adoptChain([...master.controlChain, record]);
    await phone.adoptChain(master.controlChain);
    const stale = tablet.offerControllerCandidate();
    expect(() => phone.signTransfer({ ...stale, head_hash: "00".repeat(32) } as ControllerCandidate, [], [])).toThrow(ControlChainError);
    await expect(master.adoptChain(master.controlChain.slice(0, 1))).rejects.toBeInstanceOf(ControlRollbackError);
  });

  it("two transfers from one head are an identity conflict", async () => {
    const master = await IdentityKeys.create();
    const p1 = await linked(master, "p1");
    const p2 = await linked(master, "p2");
    const t1 = master.signTransfer(p1.offerControllerCandidate(), [p1.publicKey], []);
    const t2 = master.signTransfer(p2.offerControllerCandidate(), [p2.publicKey], []);
    const a = await verifyControlChain(master.identityId, [...master.controlChain, t1]);
    const b = await verifyControlChain(master.identityId, [...master.controlChain, t2]);
    expect(() => compareChains(a, b)).toThrow(IdentityConflictError);
    await p1.adoptChain(a.records);
    await expect(p1.adoptChain(b.records)).rejects.toBeInstanceOf(IdentityConflictError);
  });
});

// ---- recovery ----

const HUB_A = "https://a.example";
const HUB_B = "https://b.example";
const hubA = seedSigner("a1".repeat(32));
const hubB = seedSigner("b1".repeat(32));

function policyBody(phrases: RecoveryPhrase[], threshold = 2): Omit<RecoveryPolicy, "identity_id" | "control_seq" | "signature" | "sequence" | "issued_at"> {
  return {
    threshold,
    wait_seconds: 86400,
    home_hubs: [
      { url: HUB_A, hub_pubkey: hubA.publicKey },
      { url: HUB_B, hub_pubkey: hubB.publicKey },
    ],
    factors: phrases.map((p, i) => p.factor(`f-phrase-${i}`)),
  };
}

describe("recovery policy rules", () => {
  const base = { identity_id: "aa".repeat(32), control_seq: 0, sequence: 1, issued_at: 1 };
  const two = () => policyBody([RecoveryPhrase.generate(), RecoveryPhrase.generate()]);

  it("needs a guardian, 1 <= K <= guardians, a day's wait", () => {
    expect(() => validateRecoveryPolicy({ ...base, ...two() })).not.toThrow();
    const one = policyBody([RecoveryPhrase.generate()], 1);
    expect(() => validateRecoveryPolicy({ ...base, ...one })).not.toThrow();
    expect(() => validateRecoveryPolicy({ ...base, ...one, factors: [] })).toThrow(RecoveryPolicyError);
    expect(() => validateRecoveryPolicy({ ...base, ...two(), threshold: 3 })).toThrow(/threshold/);
    expect(() => validateRecoveryPolicy({ ...base, ...two(), threshold: 0 })).toThrow(/threshold/);
    expect(() => validateRecoveryPolicy({ ...base, ...two(), wait_seconds: 3600 })).toThrow(/one day/);
  });

  it("allows a policy one home hub could satisfy alone, and warns", () => {
    const p = { ...base, ...two() };
    const totpAndAdmin = { ...p, factors: [totpFactor("t1"), { factor_id: "adm", kind: "admin" as const, admin_hub: hubA.publicKey, public_data: [] }] };
    expect(() => validateRecoveryPolicy(totpAndAdmin)).not.toThrow();
    expect(recoveryPolicyWarnings(totpAndAdmin)).toEqual([{ kind: "hub_alone", hub: p.home_hubs[0] }, { kind: "never_locks" }]);
    const twoTotp = { ...p, factors: [totpFactor("t1"), totpFactor("t2")] };
    expect(recoveryPolicyWarnings(twoTotp)).toEqual([{ kind: "hub_alone", hub: p.home_hubs[0] }, { kind: "never_locks" }]);
    const lone = { ...p, threshold: 1, factors: [RecoveryPhrase.generate().factor("ph")] };
    expect(recoveryPolicyWarnings(lone)).toEqual([{ kind: "single_guardian" }, { kind: "never_locks" }]);
    const mixed = { ...p, factors: [totpFactor("t1"), RecoveryPhrase.generate().factor("ph")] };
    expect(recoveryPolicyWarnings(mixed)).toEqual([{ kind: "every_guardian_needed" }]);
  });

  it("warns, without blocking, about factors kept together and about K equal to the guardians", () => {
    const p = two();
    expect(recoveryPolicyWarnings(p, { "f-phrase-0": "Bitwarden", "f-phrase-1": " bitwarden " })).toEqual([
      { kind: "same_place", factorIds: ["f-phrase-0", "f-phrase-1"], place: "bitwarden" },
      { kind: "every_guardian_needed" },
    ]);
    expect(recoveryPolicyWarnings({ ...p, factors: [...p.factors, totpFactor("t")] })).toEqual([]);
  });
});

/**
 * Two home hubs that share one state, enough for a recovery: the chain, the
 * home hub list, the policy, requests with their proofs, the vouch once the
 * test says the wait is over, cancels, and the master's lock rule.
 */
function recoveryHubs() {
  const chain: ControlRecord[] = [];
  let list: HomeHubList | undefined;
  let policy: RecoveryPolicy | undefined;
  const earlier: EarlierRecoveryPolicy[] = [];
  const requests = new Map<string, { request: RecoveryRequest; proofs: FactorProof[]; state: string; vouch?: RecoveryVouch }>();
  const cancels: RecoveryCancel[] = [];
  const keyOf = (host: string) => (host === HUB_A ? hubA : hubB);
  const view = (r: { request: RecoveryRequest; proofs: FactorProof[]; state: string; vouch?: RecoveryVouch }) => ({
    request: r.request,
    request_hash: recoveryRequestHash(r.request),
    state: r.state,
    locked: false,
    threshold: policy!.threshold,
    factor_count: policy!.factors.length,
    wait_seconds: policy!.wait_seconds,
    proven_factor_ids: r.proofs.map((p) => (p.kind === "totp" || p.kind === "admin" ? p.attestation.factor_id : p.factor_id)),
    webauthn_challenge: "",
    vouch: r.vouch ?? null,
    proofs: r.vouch ? r.proofs : null,
  });
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const host = url.origin;
    const path = url.pathname;
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    if (path === "/info") return Response.json({ public_key: keyOf(host).publicKey });
    if (path.endsWith("/control") && method === "GET") return chain.length ? Response.json(chain) : new Response("none", { status: 404 });
    if (path.endsWith("/devices") || path.endsWith("/revocations")) return Response.json([]);
    if (path.endsWith("/recovery/earlier")) return Response.json(earlier);
    if (path.endsWith("/control")) {
      const recs = body as ControlRecord[];
      // The two hubs share one chain: a record the other hub already took is a no-op.
      const next = [...chain.slice(0, recs[0]!.sequence), ...recs];
      if (next.length <= chain.length && next.every((r, i) => controlRecordHash(r) === controlRecordHash(chain[i]!)))
        return Response.json({ sequence: chain.length - 1, head_hash: controlRecordHash(chain.at(-1)!), outcome: "unchanged" });
      const sent = await verifyControlChain(next[0]!.identity_id, next);
      const held = chain.length ? await verifyControlChain(sent.identityId, chain) : sent;
      if (preferredChain(held, sent) === sent) {
        if (policy && list && chain.length && held.anchorsPolicy(recoveryPolicyHash(policy))) earlier.unshift({ based_on_seq: held.sequence, policy, home_hubs: list, until: 2_000_000_000 });
        chain.splice(0, chain.length, ...next);
      }
      return Response.json({ sequence: chain.length - 1, head_hash: controlRecordHash(chain.at(-1)!), outcome: "advanced" });
    }
    if (path.endsWith("/designation") && method === "GET") return list ? Response.json(list) : new Response("none", { status: 404 });
    if (path.endsWith("/designation")) {
      list = body;
      return new Response(null, { status: 200 });
    }
    if (path.endsWith("/recovery-policy") && method === "GET") return policy ? Response.json(policy) : new Response("none", { status: 404 });
    if (path.endsWith("/recovery-policy")) {
      if (!chain.at(-1)?.carried_records?.includes(recoveryPolicyHash(body))) return new Response("not carried", { status: 422 });
      policy = body;
      return new Response(null, { status: 200 });
    }
    if (path.endsWith("/recovery/requests") && method === "POST") {
      const req = body as RecoveryRequest;
      if (req.running_hub !== keyOf(host).publicKey) return new Response("running_hub", { status: 400 });
      const cancelled = cancels.some((c) => c.request_hash === recoveryRequestHash(req));
      const r = { request: req, proofs: [], state: cancelled ? "cancelled" : "open" };
      requests.set(req.request_id, r);
      return Response.json(view(r));
    }
    const one = path.match(/\/recovery\/requests\/([^/]+)(\/proofs)?$/);
    if (one) {
      const r = requests.get(decodeURIComponent(one[1]!));
      if (!r) return new Response("none", { status: 404 });
      if (one[2]) {
        if (r.state !== "open") return new Response("not open", { status: 409 });
        r.proofs.push(body);
      }
      return Response.json(view(r));
    }
    if (path.endsWith("/recovery/cancel")) {
      const c = body as RecoveryCancel;
      cancels.push(c);
      for (const r of requests.values()) if (recoveryRequestHash(r.request) === c.request_hash) r.state = "cancelled";
      return Response.json({ outcome: "stored" });
    }
    return new Response("?", { status: 404 });
  }) as typeof fetch;
  /** The running hub vouches: the wait is over and K factors are proven. */
  const vouch = (requestId: string) => {
    const r = requests.get(requestId)!;
    const body = {
      hub_pubkey: hubA.publicKey,
      request_hash: recoveryRequestHash(r.request),
      factor_ids: r.proofs.map((p) => (p.kind === "phrase" || p.kind === "passkey" || p.kind === "friend" ? p.factor_id : p.attestation.factor_id)),
      opened_at: r.request.opened_at,
      vouched_at: r.request.opened_at + policy!.wait_seconds,
    };
    r.vouch = { ...body, signature: bytesToHex(hubA.sign(recoveryVouchSigningBytes(body))) };
  };
  return { fetchImpl, chain, requests, cancels, vouch, policy: () => policy };
}

async function guardedIdentity(hubs: ReturnType<typeof recoveryHubs>) {
  const keys = await IdentityKeys.create({ deviceLabel: "laptop" });
  const phrases = [RecoveryPhrase.generate(), RecoveryPhrase.generate()];
  await publishHomeHubs(keys, [HUB_A, HUB_B], { fetch: hubs.fetchImpl, retry: fast });
  const { policy } = await publishRecoveryPolicy(keys, policyBody(phrases), { fetch: hubs.fetchImpl, retry: fast });
  return { keys, phrases, policy };
}

describe("recovery by guardians", () => {
  it("a policy signed here is stored on the hub chosen", async () => {
    const hubs = recoveryHubs();
    const { keys, policy } = await guardedIdentity(hubs);
    const next = keys.signRecoveryPolicy({ ...policy, sequence: policy.sequence + 1, issued_at: policy.issued_at + 1 });
    const before = keys.toJSON();
    await expect(putRecoveryPolicy(HUB_A, next, { fetch: hubs.fetchImpl, retry: fast })).rejects.toMatchObject({ status: 422 });
    const saved: string[] = [];
    keys.onChange((k) => saved.push(k.toJSON().candidate_seed_hex ?? ""));
    const { change } = await anchorRecoveryPolicy(keys, next, [HUB_A], { fetch: hubs.fetchImpl, retry: fast });
    // Same device, new controller key, written down before it was sent.
    expect(change).toMatchObject({ transfer: true });
    expect(change.becameMaster).toBeUndefined();
    expect(keys.isMaster).toBe(true);
    expect(keys.toJSON().controller_seed_hex).toBe(saved[0]);
    expect(keys.toJSON().controller_seed_hex).not.toBe(before.controller_seed_hex);
    expect(keys.chain.masterSubkey).toBe(keys.publicKey);
    expect(keys.chain.verifyCert(keys.subkeyCert)).toBe(true);
    await putRecoveryPolicy(HUB_A, next, { fetch: hubs.fetchImpl, retry: fast });
    expect(await getRecoveryPolicy(HUB_A, keys.identityId, { fetch: hubs.fetchImpl, retry: fast })).toEqual(next);
  });

  it("two copies of one key file both stay the master when either saves the guardians", async () => {
    const hubs = recoveryHubs();
    const http = { fetch: hubs.fetchImpl, retry: fast };
    const { keys, policy } = await guardedIdentity(hubs);
    let file = keys.toJSON();
    const other = await IdentityKeys.load(file);
    for (const copy of [keys, other]) {
      copy.onChange(async (k) => {
        await Promise.resolve();
        file = k.toJSON();
      });
      copy.shareStored(async () => file);
    }
    const next = keys.signRecoveryPolicy({ ...policy, sequence: policy.sequence + 1, issued_at: policy.issued_at + 1 });
    await anchorRecoveryPolicy(keys, next, [HUB_A], http);
    const change = await other.adoptChain(hubs.chain);
    expect(change.lostMaster).toBeUndefined();
    expect(other.isMaster).toBe(true);
    await other.saved();
    expect(file.controller_seed_hex).toBe(keys.toJSON().controller_seed_hex);
    // Without the shared file the same news takes the role away.
    const alone = await IdentityKeys.load({ ...file, control: file.control.slice(0, 1), controller_seed_hex: undefined });
    expect((await alone.adoptChain(hubs.chain)).becameMaster).toBeUndefined();
    expect(alone.isMaster).toBe(false);
  });

  it("nothing is sent when the new key could not be saved", async () => {
    const hubs = recoveryHubs();
    const { keys, policy } = await guardedIdentity(hubs);
    const length = hubs.chain.length;
    keys.onChange(() => Promise.reject(new Error("disk full")));
    const next = keys.signRecoveryPolicy({ ...policy, sequence: policy.sequence + 1, issued_at: policy.issued_at + 1 });
    await expect(anchorRecoveryPolicy(keys, next, [HUB_A], { fetch: hubs.fetchImpl, retry: fast })).rejects.toThrow("disk full");
    expect(hubs.chain.length).toBe(length);
  });

  it("a second try after a lost answer keeps the master role", async () => {
    const hubs = recoveryHubs();
    const { keys, policy } = await guardedIdentity(hubs);
    let lose = true;
    const flaky = (async (url: string, init?: RequestInit) => {
      const res = await hubs.fetchImpl(url, init);
      if (lose && init?.method === "POST" && String(url).endsWith("/control")) throw new TypeError("connection reset");
      return res;
    }) as typeof fetch;
    const opts = { fetch: flaky, retry: fast };
    const sign = () => keys.signRecoveryPolicy({ ...policy, sequence: policy.sequence + 1, issued_at: policy.issued_at + 1 });
    const length = hubs.chain.length;
    await expect(anchorRecoveryPolicy(keys, sign(), [HUB_A], opts)).rejects.toThrow();
    expect(hubs.chain.length).toBe(length + 1);
    lose = false;
    await expect(anchorRecoveryPolicy(keys, sign(), [HUB_A], opts)).rejects.toThrow(/sign the policy again/);
    expect(keys.isMaster).toBe(true);
    await anchorRecoveryPolicy(keys, sign(), [HUB_A], opts);
    expect(keys.isMaster).toBe(true);
    expect(hubs.chain.length).toBe(length + 2);
  });

  it("runs on the hub the user went to, not the first of the policy", async () => {
    const hubs = recoveryHubs();
    const http = { fetch: hubs.fetchImpl, retry: fast };
    const { keys } = await guardedIdentity(hubs);
    expect((await startRecovery(keys.identityId, [HUB_B], http)).state.running_hub_url).toBe(HUB_B);
    expect((await startRecovery(keys.identityId, [HUB_A], http)).state.running_hub_url).toBe(HUB_A);
    // Typed by hand: the case of scheme and host does not matter.
    expect((await startRecovery(keys.identityId, [HUB_B.toUpperCase() + "/"], http)).state.running_hub_url).toBe(HUB_B);
  });

  it("opens at the time of the hub that runs it, not this device's", async () => {
    const hubs = recoveryHubs();
    const { keys } = await guardedIdentity(hubs);
    const clocks = (async (input: string, init?: RequestInit) => {
      const res = await hubs.fetchImpl(input, init);
      if (!String(input).endsWith("/info")) return res;
      return Response.json({ ...(await res.json()), now: String(input).startsWith(HUB_B) ? 7_000 : 5_000 });
    }) as typeof fetch;
    const attempt = await startRecovery(keys.identityId, [HUB_B], { fetch: clocks, retry: fast });
    expect(attempt.state.request.opened_at).toBe(7_000);
  });

  it("an attempt that replaces another is signed by the same keys", async () => {
    const hubs = recoveryHubs();
    const http = { fetch: hubs.fetchImpl, retry: fast };
    const { keys } = await guardedIdentity(hubs);
    const first = await startRecovery(keys.identityId, [HUB_A], { ...http, now: 10 });
    const second = await startRecovery(keys.identityId, [HUB_A], { ...http, now: 10, replaces: first });
    expect(second.newController).toBe(first.newController);
    expect(second.requestId).not.toBe(first.requestId);
    expect(second.state.request.opened_at).toBe(11);
  });

  it("a new device proves K guardians, waits for the vouch, and becomes the master; every old device is unlinked", async () => {
    const hubs = recoveryHubs();
    const { keys, phrases, policy } = await guardedIdentity(hubs);
    const phone = await linked(keys);
    expect(policy.sequence).toBe(1);

    const attempt = await startRecovery(keys.identityId, [HUB_A], { fetch: hubs.fetchImpl, retry: fast, deviceLabel: "new laptop", now: 1_000 });
    expect(attempt.state.request).toMatchObject({ running_hub: hubA.publicKey, based_on_seq: 1, policy_hash: recoveryPolicyHash(policy), device_label: "new laptop" });
    const saved = RecoveryAttempt.fromJSON(JSON.stringify(attempt.toJSON()));
    await saved.provePhrase(phrases[0]!, { fetch: hubs.fetchImpl });
    await expect(saved.complete({ fetch: hubs.fetchImpl })).rejects.toThrow(/not vouched/);
    await saved.provePhrase(phrases[1]!, { fetch: hubs.fetchImpl });
    hubs.vouch(saved.requestId);

    const done = await saved.complete({ fetch: hubs.fetchImpl, now: 1_000 + 86_400 });
    expect(done.accepted).toEqual([HUB_A, HUB_B]);
    expect(done.record.kind).toBe("recovery");
    expect(done.record.evidence_hash).toBe(recoveryEvidenceHash(done.record.evidence!));
    expect(done.keys.isMaster).toBe(true);
    expect(done.keys.identityId).toBe(keys.identityId);
    expect(done.keys.chain.verifyCert(done.keys.subkeyCert)).toBe(true);
    expect(done.keys.subkeyCert.control_seq).toBe(2);

    // The old master and the old slave learn it from the hubs: both are unlinked.
    const old = await keys.adoptChain(hubs.chain);
    expect(old).toMatchObject({ recovery: true, lostMaster: true, unlinked: true });
    expect(keys.isMaster).toBe(false);
    expect(() => keys.assertLinked()).toThrow();
    expect((await phone.adoptChain(hubs.chain)).unlinked).toBe(true);
  });

  it("only the master cancels; a cancelled request cannot be proven any more", async () => {
    const hubs = recoveryHubs();
    const { keys, phrases } = await guardedIdentity(hubs);
    const phone = await linked(keys);
    const attempt = await startRecovery(keys.identityId, [HUB_B], { fetch: hubs.fetchImpl, retry: fast });
    await expect(cancelRecovery(phone, attempt.requestHash, [HUB_A, HUB_B], { fetch: hubs.fetchImpl })).rejects.toBeInstanceOf(NotMasterError);
    const out = await cancelRecovery(keys, attempt.requestHash, [HUB_A, HUB_B], { fetch: hubs.fetchImpl, retry: fast });
    expect(out.accepted).toEqual([HUB_A, HUB_B]);
    await expect(attempt.provePhrase(phrases[0]!, { fetch: hubs.fetchImpl, retry: fast })).rejects.toMatchObject({ status: 409 });
  });

  it("a policy replaced meanwhile still recovers, by the guardian the user has, with every guardian", async () => {
    const hubs = recoveryHubs();
    const http = { fetch: hubs.fetchImpl, retry: fast };
    const { keys, phrases, policy } = await guardedIdentity(hubs);
    const later = [RecoveryPhrase.generate(), RecoveryPhrase.generate()];
    await publishRecoveryPolicy(keys, policyBody(later), http);
    const starts = await recoveryPolicies(keys.identityId, [HUB_A], http);
    expect(starts.map((s) => [s.policy.sequence, s.chain.sequence, s.until !== undefined])).toEqual([
      [2, 2, false],
      [1, 1, true],
    ]);
    const under = async (p: RecoveryPhrase) => (await recoveryPolicies(keys.identityId, [HUB_A], http)).find((s) => s.policy.factors.some((f) => f.public_data[0] === p.publicKey));
    expect((await startRecovery(keys.identityId, [HUB_A], { ...http, from: await under(later[0]!) })).state.request.based_on_seq).toBe(2);

    const attempt = await startRecovery(keys.identityId, [HUB_A], { ...http, from: await under(phrases[0]!), now: 1_000 });
    expect(attempt.state.request).toMatchObject({ based_on_seq: 1, policy_hash: recoveryPolicyHash(policy) });
    expect(attempt.guardiansNeeded).toBe(policy.factors.length);
    for (const p of phrases) await attempt.provePhrase(p, http);
    hubs.vouch(attempt.requestId);
    const done = await attempt.complete({ ...http, now: 1_000 + 86_400 });
    expect(done.accepted).toEqual([HUB_A, HUB_B]);
    expect(done.record.sequence).toBe(2);
    // The device that saved the later guardians is on the branch that lost.
    expect(await keys.adoptChain(hubs.chain)).toMatchObject({ verdict: "replaced", recovery: true, lostMaster: true, unlinked: true });
  });

  it("a recovery replaces a transfer where they part, whatever the lengths and whichever hub answers first", async () => {
    const hubs = recoveryHubs();
    const { keys, phrases } = await guardedIdentity(hubs);
    const attempt = await startRecovery(keys.identityId, [HUB_A], { fetch: hubs.fetchImpl, retry: fast, now: 10 });
    for (const p of phrases) await attempt.provePhrase(p, { fetch: hubs.fetchImpl });
    hubs.vouch(attempt.requestId);
    const view = await attempt.status({ fetch: hubs.fetchImpl });
    const prev = await verifyControlChain(keys.identityId, hubs.chain);
    const record = buildRecoveryRecord({
      prev: prev.head,
      incoming: seedSigner(attempt.state.controller_seed_hex),
      newSubkey: attempt.state.request.new_subkey,
      evidence: { request: attempt.state.request, policy: attempt.state.policy, proofs: view.proofs!, vouch: view.vouch! },
      evidenceHash: recoveryEvidenceHash({ request: attempt.state.request, policy: attempt.state.policy, proofs: view.proofs!, vouch: view.vouch! }),
      issuedAt: 10 + 86_400,
    });
    const recovered = await verifyControlChain(keys.identityId, [...prev.records, record]);
    const phone = await linked(keys);
    const transfer = keys.signTransfer(phone.offerControllerCandidate(), [phone.publicKey], [homeHubListHash((await hubsList(hubs))!), recoveryPolicyHash(hubs.policy()!)]);
    const transferred = await verifyControlChain(keys.identityId, [...prev.records, transfer]);
    const other = await verifyControlChain(keys.identityId, [...prev.records, keys.signPolicyTransfer([], [])]);
    const longer = other.clone();
    const k = keys.toJSON();
    await longer.push(
      buildTransferRecord({ prev: other.head, outgoing: seedSigner(k.candidate_seed_hex!), newControllerPubkey: "ab".repeat(32), newSubkey: keys.publicKey, carriedSubkeys: [keys.publicKey], carriedRecords: [], issuedAt: 1 }),
    );
    for (const t of [transferred, longer]) {
      expect(compareChains(t, recovered)).toMatchObject({ verdict: "replaced", at: 2 });
      expect(compareChains(recovered, t)).toMatchObject({ verdict: "loses", at: 2 });
      expect(preferredChain(t, recovered)).toBe(recovered);
      expect(preferredChain(recovered, t)).toBe(recovered);
    }
    expect(checkPin(pinOf(longer), recovered)).toBe("fork");
    expect(() => checkPin(pinOf(longer), transferred)).toThrow(ControlRollbackError);
    // Two transfers conflict, unless some hub holds the recovery that ended both.
    const serve = (...chains: ControlChain[]) =>
      readControlChain(chains.map((_, i) => `https://h${i}.test`), keys.identityId, {
        fetch: (async (url: RequestInfo | URL) => Response.json(chains[Number(/h(\d)/.exec(String(url))![1])]!.records)) as typeof fetch,
      });
    await expect(serve(transferred, longer)).rejects.toThrow(IdentityConflictError);
    for (const order of [[transferred, longer, recovered], [recovered, longer, transferred], [longer, recovered, transferred]]) {
      const read = await serve(...order);
      expect(read.chain!.headHash).toBe(recovered.headHash);
      expect(read.sources.filter((s) => s.behind).length).toBe(2);
    }

    // The same evidence on a record that does not carry the policy proves nothing.
    const bare = await verifyControlChain(keys.identityId, hubs.chain.slice(0, 1));
    expect(bare.anchorsPolicy(recoveryPolicyHash(hubs.policy()!))).toBe(false);
  });

  it("a friend accepts, is named by commitment, and approves through their own identity", async () => {
    const hubs = recoveryHubs();
    const keys = await IdentityKeys.create();
    const friend = await IdentityKeys.create();
    const acceptance = acceptGuardianRole(friend, keys.identityId, 5);
    const guardian = await friendGuardian(keys.identityId, acceptance);
    const factor = friendFactor("f-friend", guardian);
    expect(factor.public_data).toHaveLength(1);
    expect(JSON.stringify(factor)).not.toContain(friend.identityId);
    await expect(friendGuardian(keys.identityId, { ...acceptance, accepted_at: 6 })).rejects.toThrow(/does not verify/);

    const phrase = RecoveryPhrase.generate();
    await publishHomeHubs(keys, [HUB_A, HUB_B], { fetch: hubs.fetchImpl, retry: fast });
    await publishRecoveryPolicy(keys, { ...policyBody([phrase]), factors: [phrase.factor("f-phrase"), factor] }, { fetch: hubs.fetchImpl, retry: fast });
    const attempt = await startRecovery(keys.identityId, [HUB_A], { fetch: hubs.fetchImpl, retry: fast, now: 50 });
    await attempt.provePhrase(phrase, { fetch: hubs.fetchImpl });
    const { approval } = await approveAsFriend(
      friend,
      { identity_id: keys.identityId, request_id: attempt.requestId, request_hash: attempt.requestHash, factor_id: "f-friend", salt: guardian.salt, running_hub_url: HUB_A },
      { fetch: hubs.fetchImpl, now: 60 },
    );
    expect(approval.signer_cert.identity_id).toBe(friend.identityId);
    hubs.vouch(attempt.requestId);
    const done = await attempt.complete({ fetch: hubs.fetchImpl, now: 50 + 86_400 });
    expect(done.keys.isMaster).toBe(true);
  });

  it("transfer through the home hubs: the slave offers, the master confirms, both see the new head", async () => {
    const hubs = recoveryHubs();
    const { keys } = await guardedIdentity(hubs);
    const phone = await linked(keys);
    const certsFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input)).pathname;
      if (path.endsWith("/controller-candidates") && (init?.method ?? "GET") === "POST") {
        candidates.push(JSON.parse(String(init!.body)));
        return new Response(null, { status: 200 });
      }
      if (path.endsWith("/controller-candidates")) return Response.json(candidates);
      if (path.endsWith("/devices")) return Response.json([keys.subkeyCert, phone.subkeyCert] as SubkeyCert[]);
      if (path.endsWith("/revocations")) return Response.json([]);
      if (path.endsWith("/device-keys")) return Response.json({ control: hubs.chain, devices: [], retirements: [], detached: [] });
      return hubs.fetchImpl(input, init);
    }) as typeof fetch;
    const candidates: ControllerCandidate[] = [];
    const offered = await offerToBecomeMaster(phone, [HUB_A, HUB_B], { fetch: certsFetch });
    expect(offered.accepted).toHaveLength(2);
    const waiting = await controllerCandidates(keys, [HUB_A], { fetch: certsFetch });
    expect(waiting.map((c) => c.candidate_pubkey)).toEqual([offered.candidate.candidate_pubkey]);
    const out = await transferControl(keys, waiting[0]!, [HUB_A, HUB_B], { fetch: certsFetch });
    expect(out.change).toMatchObject({ transfer: true, lostMaster: true });
    expect(keys.isMaster).toBe(false);
    // The transfer carried the home hub list and the policy: no re-signing.
    expect(hubs.chain.at(-1)!.carried_records.sort()).toEqual([homeHubListHash((await hubsList(hubs))!), recoveryPolicyHash(hubs.policy()!)].sort());
    const refreshed = await refreshControl(phone, [HUB_A, HUB_B], { fetch: certsFetch });
    expect(refreshed.change).toMatchObject({ becameMaster: true });
    expect(phone.isMaster).toBe(true);
  });
});

async function hubsList(hubs: ReturnType<typeof recoveryHubs>): Promise<HomeHubList | undefined> {
  const res = await hubs.fetchImpl(`${HUB_A}/identity/x/designation`);
  return res.ok ? ((await res.json()) as HomeHubList) : undefined;
}
