import { describe, expect, it } from "vitest";
import {
  IdentityKeys,
  NoHomeHubError,
  NotMasterError,
  PairingError,
  approvePairing,
  refusePairing,
  awaitPairingClaim,
  awaitPairingComplete,
  claimPairing,
  createPairingOffer,
  generateSubkeySeed,
  parsePairingCode,
  publicKeyOfSeed,
  revokeDevice,
  verifyControlChain,
  verifyRevocation,
  verifySubkeyCert,
  type ControlRecord,
  type PairingStatus,
  type SubkeyCert,
} from "../src/index.js";

const noWait = { sleep: async () => {}, intervalMs: 0 };
const HUB = "https://hub.example";
/** Far from this machine's clock, as a device with a wrong one sees it. */
const HUB_NOW = 5_000;

function fakeHub() {
  const state = {
    offer: undefined as { pairing_token: string; expires_at: number } | undefined,
    claim: undefined as { subkey_pubkey: string; device_label: string } | undefined,
    complete: undefined as { cert: SubkeyCert; wrapped_blob_key_hex: string; wrapped_history_key_hex?: string; history_sha256?: string } | undefined,
    history: new Map<string, Uint8Array>(),
    tamper: false,
    refused: false,
    /** The hub no longer holds the offer. */
    lapsed: false,
    revocations: [] as unknown[],
    posted: [] as { path: string; body: unknown }[],
    chains: new Map<string, ControlRecord[]>(),
  };
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);
    const path = url.pathname;
    const hist = path.match(/^\/identity\/pairing\/history\/(.+)$/);
    if (hist && req.method === "POST") {
      const bytes = new Uint8Array(await req.arrayBuffer());
      if (state.tamper) bytes[bytes.length - 1]! ^= 1;
      state.history.set(hist[1]!, bytes);
      return new Response(null, { status: 204 });
    }
    if (hist) {
      const bytes = state.history.get(hist[1]!);
      state.history.delete(hist[1]!);
      return bytes ? new Response(bytes as Uint8Array<ArrayBuffer>, { headers: { "Content-Type": "application/octet-stream" } }) : new Response("gone", { status: 404 });
    }
    const raw = input instanceof Request ? await req.clone().text() : init?.body;
    const body = raw ? JSON.parse(String(raw)) : undefined;
    init = { method: req.method };
    if (init?.method === "POST") state.posted.push({ path, body });
    if (path === "/info") return Response.json({ public_key: "aa", now: HUB_NOW });
    if (path === "/identity/pairing/offer") {
      state.offer = body;
      return new Response(null, { status: 204 });
    }
    if (path === "/identity/pairing/claim") {
      if (state.lapsed) return new Response("Unknown or expired token", { status: 404 });
      state.claim = body;
      return new Response(null, { status: 204 });
    }
    if (path === "/identity/pairing/complete") {
      state.complete = body;
      return new Response(null, { status: 204 });
    }
    if (path === "/identity/pairing/refuse") {
      state.refused = body.pairing_token === state.offer?.pairing_token;
      return new Response(null, { status: state.refused ? 200 : 404 });
    }
    if (path.startsWith("/identity/pairing/status/")) {
      const s: PairingStatus = state.refused ? { state: "refused" } : state.complete
        ? { state: "complete", ...state.complete }
        : state.claim
          ? { state: "claimed", subkey_pubkey: state.claim.subkey_pubkey, device_label: state.claim.device_label }
          : { state: "pending" };
      return Response.json(s);
    }
    const control = path.match(/^\/identity\/([0-9a-f]+)\/control$/);
    if (control) {
      const c = state.chains.get(control[1]!);
      return c ? Response.json(c) : new Response("none", { status: 404 });
    }
    if (path.endsWith("/revocations")) {
      state.revocations.push(body);
      return new Response(null, { status: 204 });
    }
    return new Response("Not Found", { status: 404 });
  }) as typeof fetch;
  return { state, fetchImpl };
}

async function master(hub: ReturnType<typeof fakeHub>): Promise<IdentityKeys> {
  const keys = await IdentityKeys.create({ deviceLabel: "laptop" });
  hub.state.chains.set(keys.identityId, [...keys.controlChain]);
  return keys;
}

describe("pairing, both sides", () => {
  it.each([false, true])("transfers the message history, checked against its hash (tampered: %s)", async (tamper) => {
    const hub = fakeHub();
    const { state, fetchImpl } = hub;
    state.tamper = tamper;
    const keys = await master(hub);
    const host = await createPairingOffer(keys, [HUB], { fetch: fetchImpl });
    const claimed = await claimPairing(parsePairingCode(host.code), "phone", { fetch: fetchImpl });
    const seen = await awaitPairingClaim(host, { ...noWait, fetch: fetchImpl });
    const history = [
      { conv_id: "c1", message_id: "m1", sender: "aa", created_at: 1, content: "hello" },
      { conv_id: "c1", message_id: "m2", sender: "bb", created_at: 2, content: "with file", attachments: [{ name: "f.txt", mime: "text/plain", data_b64: "eA==" }] },
    ];
    await approvePairing(host, keys, seen, { fetch: fetchImpl, history, includeAttachments: false });
    expect(state.complete?.history_sha256).toMatch(/^[0-9a-f]{64}$/);
    const paired = await awaitPairingComplete(claimed, { ...noWait, fetch: fetchImpl });
    expect(state.history.size).toBe(0);
    if (tamper) {
      expect(paired.history).toBeUndefined();
      expect(paired.historyError?.message).toMatch(/hash/);
    } else {
      expect(paired.history).toEqual([history[0], { ...history[1], attachments: undefined }].map((m) => JSON.parse(JSON.stringify(m))));
    }
  });

  it("hands a new device a cert the controller signed, the chain, and the blob key", async () => {
    const hub = fakeHub();
    const { state, fetchImpl } = hub;
    const keys = await master(hub);

    const host = await createPairingOffer(keys, [HUB], { fetch: fetchImpl });
    const offer = parsePairingCode(host.code);
    expect(offer).toMatchObject({ identity_id: keys.identityId, control_seq: 0, head_hash: keys.chain.headHash, home_hubs: [HUB] });

    const claimed = await claimPairing(offer, "phone", { fetch: fetchImpl });
    const seen = await awaitPairingClaim(host, { ...noWait, fetch: fetchImpl });
    expect(seen.fingerprint).toBe(claimed.fingerprint);
    expect(seen.deviceLabel).toBe("phone");

    await approvePairing(host, keys, seen, { fetch: fetchImpl });
    const paired = await awaitPairingComplete(claimed, { ...noWait, fetch: fetchImpl });

    expect(verifySubkeyCert(paired.cert, await verifyControlChain(keys.identityId, keys.controlChain))).toBe(true);
    expect(paired.cert).toMatchObject({ identity_id: keys.identityId, control_seq: 0, subkey_pubkey: claimed.subkeyPubkey });
    expect(paired.blobKey).toEqual(keys.blobKey);
    expect(paired.keys.identityId).toBe(keys.identityId);
    expect(paired.keys.isMaster).toBe(false);
    expect(paired.keys.publicKey).toBe(claimed.subkeyPubkey);
    expect(paired.keys.subkeyCert).toEqual(paired.cert);
    expect((await IdentityKeys.load(JSON.parse(JSON.stringify(paired.keys.toJSON())))).publicKey).toBe(claimed.subkeyPubkey);
    expect(state.posted.map((p) => p.path)).toEqual(["/identity/pairing/offer", "/identity/pairing/claim", "/identity/pairing/complete"]);
  });

  it("tells a device the master turned down", async () => {
    const hub = fakeHub();
    const { fetchImpl } = hub;
    const host = await createPairingOffer(await master(hub), [HUB], { fetch: fetchImpl });
    const claimed = await claimPairing(parsePairingCode(host.code), "phone", { fetch: fetchImpl });
    await awaitPairingClaim(host, { ...noWait, fetch: fetchImpl });
    await refusePairing(host, { fetch: fetchImpl });
    await expect(awaitPairingComplete(claimed, { ...noWait, fetch: fetchImpl })).rejects.toMatchObject({ kind: "refused" });
  });

  it("only the master links, never a program identity, and never without a home hub", async () => {
    const hub = fakeHub();
    const keys = await master(hub);
    await expect(createPairingOffer(keys, [], { fetch: hub.fetchImpl })).rejects.toBeInstanceOf(NoHomeHubError);
    const seed = generateSubkeySeed();
    const linked = await IdentityKeys.fromPairing({ subkeySeed: seed, cert: keys.issueCert(publicKeyOfSeed(seed), "phone"), control: keys.controlChain, deviceLabel: "phone" });
    await expect(createPairingOffer(linked, [HUB], { fetch: hub.fetchImpl })).rejects.toBeInstanceOf(NotMasterError);
    const program = await IdentityKeys.createProgram();
    await expect(createPairingOffer(program, [HUB], { fetch: hub.fetchImpl })).rejects.toThrow(/program identity/);
  });

  it("refuses a cert for another identity, a forged code, and an offer made against an old head", async () => {
    const hub = fakeHub();
    const { fetchImpl } = hub;
    const keys = await master(hub);
    const host = await createPairingOffer(keys, [HUB], { fetch: fetchImpl });
    const claimed = await claimPairing(parsePairingCode(host.code), "phone", { fetch: fetchImpl });
    const seen = await awaitPairingClaim(host, { ...noWait, fetch: fetchImpl });
    const other = await master(hub);
    await approvePairing(host, other, seen, { fetch: fetchImpl });
    await expect(awaitPairingComplete(claimed, { ...noWait, fetch: fetchImpl })).rejects.toMatchObject({ kind: "wrong_identity" });

    const forged = JSON.parse(host.code);
    forged.pairing_token = "stolen";
    await expect(claimPairing(parsePairingCode(JSON.stringify(forged)), "x", { fetch: fetchImpl })).rejects.toMatchObject({ kind: "wrong_identity" });
    expect(() => parsePairingCode("nope")).toThrow(PairingError);

    const stale = JSON.parse(host.code);
    hub.state.chains.set(keys.identityId, [...keys.controlChain, { ...keys.controlChain[0]!, sequence: 1 }]);
    await expect(claimPairing(parsePairingCode(JSON.stringify(stale)), "x", { fetch: fetchImpl })).rejects.toBeInstanceOf(PairingError);
  });

  it("calls a code out of date once the master saved its guardians", async () => {
    const hub = fakeHub();
    const { fetchImpl } = hub;
    const keys = await master(hub);
    const host = await createPairingOffer(keys, [HUB], { fetch: fetchImpl });
    const next = keys.signPolicyTransfer([], []);
    hub.state.chains.set(keys.identityId, [...keys.controlChain, next]);
    await expect(claimPairing(parsePairingCode(host.code), "x", { fetch: fetchImpl })).rejects.toMatchObject({ kind: "expired" });
    const forged = { ...parsePairingCode(host.code), pairing_token: "stolen" };
    await expect(claimPairing(forged, "x", { fetch: fetchImpl })).rejects.toMatchObject({ kind: "wrong_identity" });
  });

  it("calls a code out of date when only one home hub has the newer chain", async () => {
    const behind = "https://behind.example";
    for (const hubs of [[HUB, behind], [behind, HUB]]) {
      const hub = fakeHub();
      const keys = await master(hub);
      const old = [...keys.controlChain];
      let newer = old;
      const both = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        hub.state.chains.set(keys.identityId, url.startsWith(behind) ? old : newer);
        return hub.fetchImpl(url.replace(behind, HUB), init);
      }) as typeof fetch;
      const host = await createPairingOffer(keys, hubs, { fetch: both });
      newer = [...old, keys.signPolicyTransfer([], [])];
      await expect(claimPairing(parsePairingCode(host.code), "x", { fetch: both })).rejects.toMatchObject({ kind: "expired" });
    }
  });

  it("links a device approved after the master saved its guardians", async () => {
    const hub = fakeHub();
    const { fetchImpl } = hub;
    const keys = await master(hub);
    const host = await createPairingOffer(keys, [HUB], { fetch: fetchImpl });
    const claimed = await claimPairing(parsePairingCode(host.code), "phone", { fetch: fetchImpl });
    const seen = await awaitPairingClaim(host, { ...noWait, fetch: fetchImpl });
    await keys.adoptChain([...keys.controlChain, keys.signPolicyTransfer([], [])]);
    hub.state.chains.set(keys.identityId, [...keys.controlChain]);
    await approvePairing(host, keys, seen, { fetch: fetchImpl });
    const paired = await awaitPairingComplete(claimed, { ...noWait, fetch: fetchImpl });
    expect(paired.keys.chain.sequence).toBe(1);
    expect(paired.keys.isMaster).toBe(false);
  });

  it("dates the offer by the hub's clock, and only the hub says it expired", async () => {
    const hub = fakeHub();
    const host = await createPairingOffer(await master(hub), [HUB], { fetch: hub.fetchImpl });
    expect(host.offer).toMatchObject({ issued_at: HUB_NOW, expires_at: HUB_NOW + 300 });
    await expect(claimPairing(parsePairingCode(host.code), "phone", { fetch: hub.fetchImpl })).resolves.toMatchObject({ hubUrl: HUB });
  });

  it("refuses an expired code and reports an unreachable hub", async () => {
    const hub = fakeHub();
    const keys = await master(hub);
    const host = await createPairingOffer(keys, [HUB], { fetch: hub.fetchImpl });
    const offer = parsePairingCode(host.code);
    hub.state.lapsed = true;
    await expect(claimPairing(offer, "x", { fetch: hub.fetchImpl })).rejects.toMatchObject({ kind: "expired" });
    const down = (async () => new Response("no", { status: 503 })) as typeof fetch;
    await expect(claimPairing(offer, "x", { fetch: down, retry: { maxAttempts: 1 } })).rejects.toMatchObject({ kind: "unreachable" });
  });

  it("keeps polling through a hub that is busy, and times out", async () => {
    let n = 0;
    const flaky = (async () => (++n < 3 ? new Response("busy", { status: 503 }) : Response.json({ state: "pending" }))) as typeof fetch;
    const host = { hubUrl: HUB, hubs: [HUB], code: "", offer: { pairing_token: "t" } as never };
    await expect(
      awaitPairingClaim(host, { ...noWait, fetch: flaky, retry: { maxAttempts: 1 }, timeoutMs: 0 }),
    ).rejects.toMatchObject({ kind: "timeout" });
    expect(n).toBeGreaterThan(0);
  });

  it("generates a 32-byte subkey seed", () => {
    expect(generateSubkeySeed()).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("unlinking", () => {
  it("the master signs a revocation in the head's era and posts it to every hub given", async () => {
    const hub = fakeHub();
    const keys = await master(hub);
    const out = await revokeDevice(keys, "ab".repeat(32), [HUB], { fetch: hub.fetchImpl, now: 5 });
    expect(verifyRevocation(out.entry, keys.chain)).toBe(true);
    expect(out.accepted).toEqual([HUB]);
    expect(hub.state.revocations).toEqual([out.entry]);
  });
});
