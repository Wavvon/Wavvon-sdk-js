import { describe, expect, it } from "vitest";
import {
  PairingError,
  approvePairing,
  attestRotationRequest,
  awaitPairingClaim,
  awaitPairingComplete,
  claimPairing,
  createPairingOffer,
  derivePrefsBlobKey,
  ensureSelfDeviceCert,
  generateSubkeySeed,
  identityFromSeed,
  listDeviceCerts,
  masterPublicKey,
  masterSeedFromEntropy,
  openRotationRequest,
  parsePairingCode,
  revokeDevice,
  verifyRevocation,
  verifySubkeyCert,
  vouchHubKey,
  type PairingStatus,
  type SubkeyCert,
  WavvonClient,
} from "../src/index.js";

const noWait = { sleep: async () => {}, intervalMs: 0 };
const HUB = "https://hub.example";

function fakeHub() {
  const state = {
    offer: undefined as { pairing_token: string; expires_at: number } | undefined,
    claim: undefined as { subkey_pubkey: string; device_label: string } | undefined,
    complete: undefined as { cert: SubkeyCert; wrapped_blob_key_hex: string; wrapped_history_key_hex?: string; history_sha256?: string } | undefined,
    history: new Map<string, Uint8Array>(),
    tamper: false,
    certs: [] as SubkeyCert[],
    sessionKey: "",
    revocations: [] as unknown[],
    posted: [] as { path: string; body: unknown }[],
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
    if (path === "/auth/challenge") return Response.json({ challenge: "00".repeat(32), scheme: "tagged-v1" });
    if (path === "/auth/verify") {
      state.sessionKey = body.public_key;
      return Response.json({ token: "tok", scope: "member", canonical_pubkey: body.public_key });
    }
    if (init?.method === "POST") state.posted.push({ path, body });
    if (path === "/identity/pairing/offer") {
      state.offer = body;
      return new Response(null, { status: 204 });
    }
    if (path === "/identity/pairing/claim") {
      state.claim = body;
      return new Response(null, { status: 204 });
    }
    if (path === "/identity/pairing/complete") {
      state.complete = body;
      return new Response(null, { status: 204 });
    }
    if (path.startsWith("/identity/pairing/status/")) {
      const s: PairingStatus = state.complete
        ? { state: "complete", ...state.complete }
        : state.claim
          ? { state: "claimed", subkey_pubkey: state.claim.subkey_pubkey, device_label: state.claim.device_label }
          : { state: "pending" };
      return Response.json(s);
    }
    if (path.endsWith("/devices")) {
      if (init?.method === "POST") {
        if (req.headers.get("authorization") !== "Bearer tok") return new Response("Missing Authorization header", { status: 401 });
        if (body.subkey_pubkey !== state.sessionKey) return new Response("Can only register a device cert for your own key", { status: 403 });
        state.certs.push(body);
      }
      return init?.method === "POST" ? new Response(null, { status: 204 }) : Response.json(state.certs);
    }
    if (path.endsWith("/revocations")) {
      state.revocations.push(body);
      return new Response(null, { status: 204 });
    }
    if (path === "/info") return Response.json({ public_key: "hubkey" });
    if (path === "/recovery/rotate-key") return Response.json({ id: "r1" });
    if (path === "/recovery/rotation-request/r1/attest") return new Response(null, { status: 204 });
    if (path === "/recovery/rotation-request/r1") {
      return Response.json({ id: "r1", hub_pubkey: "hubkey", old_pubkey: "old", new_pubkey: "new", nonce: "n1", status: "pending", attestation_count: 0, threshold: 1 });
    }
    return new Response("Not Found", { status: 404 });
  }) as typeof fetch;
  return { state, fetchImpl };
}

describe("pairing, both sides", () => {
  it.each([false, true])("transfers the message history, checked against its hash (tampered: %s)", async (tamper) => {
    const { state, fetchImpl } = fakeHub();
    state.tamper = tamper;
    const entropy = "12".repeat(32);
    const host = await createPairingOffer(HUB, entropy, { fetch: fetchImpl });
    const claimed = await claimPairing(parsePairingCode(host.code), "phone", { fetch: fetchImpl });
    const seen = await awaitPairingClaim(host, { ...noWait, fetch: fetchImpl });
    const history = [
      { conv_id: "c1", message_id: "m1", sender: "aa", created_at: 1, content: "hello" },
      { conv_id: "c1", message_id: "m2", sender: "bb", created_at: 2, content: "with file", attachments: [{ name: "f.txt", mime: "text/plain", data_b64: "eA==" }] },
    ];
    await approvePairing(host, entropy, seen, { fetch: fetchImpl, blobKey: new Uint8Array(32), history, includeAttachments: false });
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

  it("hands a new device the master's cert and the canonical DH scalar", async () => {
    const { state, fetchImpl } = fakeHub();
    const entropy = "11".repeat(32);
    const blobKey = derivePrefsBlobKey(masterSeedFromEntropy(entropy));

    const host = await createPairingOffer(HUB, entropy, { fetch: fetchImpl });
    const offer = parsePairingCode(host.code);
    expect(offer.master_pubkey).toBe(masterPublicKey(entropy));

    const claimed = await claimPairing(offer, "phone", { fetch: fetchImpl });
    const seen = await awaitPairingClaim(host, { ...noWait, fetch: fetchImpl });
    expect(seen.fingerprint).toBe(claimed.fingerprint);
    expect(seen.deviceLabel).toBe("phone");

    await approvePairing(host, entropy, seen, { fetch: fetchImpl, blobKey });
    const paired = await awaitPairingComplete(claimed, { ...noWait, fetch: fetchImpl });

    expect(verifySubkeyCert(paired.cert)).toBe(true);
    expect(paired.cert.master_pubkey).toBe(masterPublicKey(entropy));
    expect(paired.cert.subkey_pubkey).toBe(claimed.subkeyPubkey);
    expect(paired.blobKey).toEqual(blobKey);
    const id = paired.identity();
    expect(id.subkeyCert).toBe(paired.cert);
    expect(id.publicKey).toBe(claimed.subkeyPubkey);
    expect(state.posted.map((p) => p.path)).toEqual([
      "/identity/pairing/offer",
      "/identity/pairing/claim",
      "/identity/pairing/complete",
    ]);
  });

  it("refuses a cert for another master, and a forged code", async () => {
    const { fetchImpl } = fakeHub();
    const host = await createPairingOffer(HUB, "11".repeat(32), { fetch: fetchImpl });
    const claimed = await claimPairing(parsePairingCode(host.code), "phone", { fetch: fetchImpl });
    const seen = await awaitPairingClaim(host, { ...noWait, fetch: fetchImpl });
    await approvePairing(host, "22".repeat(32), seen, { fetch: fetchImpl });
    await expect(awaitPairingComplete(claimed, { ...noWait, fetch: fetchImpl })).rejects.toMatchObject({ kind: "wrong_identity" });

    const forged = JSON.parse(host.code);
    forged.home_hubs = ["https://evil.example"];
    expect(() => parsePairingCode(JSON.stringify(forged))).toThrow(PairingError);
    expect(() => parsePairingCode("nope")).toThrow(PairingError);
  });

  it("refuses an expired code and reports an unreachable hub", async () => {
    const { fetchImpl } = fakeHub();
    const host = await createPairingOffer(HUB, "11".repeat(32), { fetch: fetchImpl, now: 1000 });
    expect(() => parsePairingCode(host.code)).toThrowError(expect.objectContaining({ kind: "expired" }));
    const offer = parsePairingCode(host.code, 0);
    const down = (async () => new Response("no", { status: 404 })) as typeof fetch;
    await expect(claimPairing(offer, "x", { fetch: down })).rejects.toMatchObject({ kind: "unreachable" });
  });

  it("keeps polling through a hub that is busy, and times out", async () => {
    let n = 0;
    const flaky = (async () => (++n < 3 ? new Response("busy", { status: 503 }) : Response.json({ state: "pending" }))) as typeof fetch;
    const host = { hubUrl: HUB, code: "", offer: { pairing_token: "t" } as never };
    await expect(
      awaitPairingClaim(host, { ...noWait, fetch: flaky, retry: { maxAttempts: 1 }, timeoutMs: 0 }),
    ).rejects.toMatchObject({ kind: "timeout" });
    expect(n).toBeGreaterThan(0);
  });

  it("generates a 32-byte subkey seed", () => {
    expect(generateSubkeySeed()).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("device certs", () => {
  it("issues the self cert once, persisting before registering", async () => {
    const { state, fetchImpl } = fakeHub();
    const order: string[] = [];
    const entropy = "33".repeat(32);
    const client = new WavvonClient({ hubUrl: HUB, seed: entropy, fetch: fetchImpl });
    const cert = await ensureSelfDeviceCert(client, entropy, {
      deviceLabel: " laptop ",
      persist: () => order.push(state.certs.length === 0 ? "persist-first" : "late"),
    });
    expect(order).toEqual(["persist-first"]);
    expect(cert.device_label).toBe("laptop");
    expect(cert.subkey_pubkey).toBe(identityFromSeed(entropy).publicKey);
    expect(cert.fallback_hubs).toEqual([HUB]);
    expect(verifySubkeyCert(cert)).toBe(true);
    expect(await listDeviceCerts(HUB, cert.master_pubkey, { fetch: fetchImpl })).toEqual([cert]);

    expect(await ensureSelfDeviceCert(client, entropy, { existing: cert })).toBe(cert);
    expect(state.certs).toHaveLength(1);
  });

  it("registers the cert with the client's session, and the hub refuses another key's cert", async () => {
    const { state, fetchImpl } = fakeHub();
    const other = new WavvonClient({ hubUrl: HUB, seed: "44".repeat(32), fetch: fetchImpl });
    await expect(ensureSelfDeviceCert(other, "55".repeat(32))).rejects.toMatchObject({ status: 403 });
    expect(state.certs).toHaveLength(0);
    await expect(ensureSelfDeviceCert(other, "44".repeat(32))).resolves.toBeDefined();
    expect(state.certs).toHaveLength(1);
  });

  it("signs and posts a revocation", async () => {
    const { state, fetchImpl } = fakeHub();
    const entry = await revokeDevice(HUB, "33".repeat(32), "ab".repeat(32), { fetch: fetchImpl, now: 5 });
    expect(verifyRevocation(entry)).toBe(true);
    expect(state.revocations).toEqual([entry]);
  });
});

describe("recovery requests", () => {
  it("opens a request as the new key and returns the bundle", async () => {
    const { state, fetchImpl } = fakeHub();
    const bundle = await openRotationRequest(HUB, "44".repeat(32), "old", "lost it", { fetch: fetchImpl });
    expect(bundle.nonce).toBe("n1");
    const sent = state.posted.find((p) => p.path === "/recovery/rotate-key")!.body as Record<string, string>;
    expect(sent.new_pubkey).toBe(identityFromSeed("44".repeat(32)).publicKey);
    expect(sent.new_key_signature).toMatch(/^[0-9a-f]{128}$/);
  });

  it("vouches only with the hub's own key", async () => {
    const { state, fetchImpl } = fakeHub();
    const bundle = await openRotationRequest(HUB, "44".repeat(32), "old", undefined, { fetch: fetchImpl });
    await attestRotationRequest(HUB, "55".repeat(32), "hubkey", bundle, { fetch: fetchImpl });
    const sent = state.posted.find((p) => p.path.endsWith("/attest"))!.body as Record<string, string>;
    expect(sent.attester).toBe(identityFromSeed("55".repeat(32)).publicKey);
    await expect(attestRotationRequest(HUB, "55".repeat(32), "otherhub", bundle, { fetch: fetchImpl })).rejects.toThrow(/different hub/);
    expect(() => vouchHubKey(undefined, "x")).toThrow(/not connected/);
  });
});
