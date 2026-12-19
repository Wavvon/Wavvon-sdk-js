import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes } from "../src/bytes.js";
import {
  HubError,
  HubUnavailableError,
  PrefsBlobSync,
  buildHomeHubList,
  buildPrefsBlob,
  decryptPrefsBlob,
  derivePrefsBlobKey,
  encryptPrefsBlob,
  ensureHomeHubDesignation,
  getHomeHubDesignation,
  homeHubListSigningBytes,
  masterPublicKey,
  masterSeedFromEntropy,
  prefsBlobSigningBytes,
  resolvePrefsTargets,
  verifyHomeHubList,
  verifyPrefsBlob,
  type HomeHubList,
  type SignedPrefsBlob,
} from "../src/index.js";
import { vector, vectorsPresent } from "./vectors.js";

describe.runIf(vectorsPresent)("home hub and prefs vectors (wire-vectors.json)", () => {
  it("home_hub_list", () => {
    const v = vector("home_hub_list");
    const list = buildHomeHubList(v.inputs.signer_seed, v.inputs.hubs, v.inputs.issued_at, v.inputs.sequence);
    expect(list.master_pubkey).toBe(v.inputs.master_pubkey);
    expect(bytesToHex(homeHubListSigningBytes(list.master_pubkey, list.hubs, list.issued_at, list.sequence))).toBe(v.signing_bytes);
    expect(list.signature).toBe(v.signature);
    expect(verifyHomeHubList(list)).toBe(true);
    expect(verifyHomeHubList({ ...list, sequence: 2 })).toBe(false);
  });

  it("prefs_blob", () => {
    const v = vector("prefs_blob");
    const blob = buildPrefsBlob(v.inputs.signer_seed, v.inputs.blob_version, v.inputs.ciphertext);
    expect(bytesToHex(prefsBlobSigningBytes(blob.master_pubkey, blob.blob_version, hexToBytes(v.inputs.ciphertext)))).toBe(v.signing_bytes);
    expect(blob.signature).toBe(v.signature);
    expect(verifyPrefsBlob(blob)).toBe(true);
    expect(verifyPrefsBlob({ ...blob, blob_version: 2 })).toBe(false);
  });
});

describe("prefs blob encryption", () => {
  const ENTROPY = Array.from({ length: 32 }, (_, i) => (i + 1).toString(16).padStart(2, "0")).join("");
  const CIPHERTEXT =
    "00000000000000000000000065338dfb57de69d2d7dee5cbd93fefba9e93f9e4f966cf6909f30bd96b29b6ee9b597cc02040ccfab8729f3cc8a3d906c91007fb07cbbf2660413dfc7256156cf27e73b271f16acf6b8ce6472e28141800ecdc62";

  it("opens what the desktop's encrypt_prefs wrote", () => {
    const key = derivePrefsBlobKey(masterSeedFromEntropy(ENTROPY));
    expect(decryptPrefsBlob(CIPHERTEXT, key)).toEqual({ blocked_users: ["abc123"], voice_settings: { vad_threshold: 0.05 } });
    expect(() => decryptPrefsBlob("00", key)).toThrow();
  });

  it("round-trips and keeps fields it does not manage", () => {
    const key = derivePrefsBlobKey(masterSeedFromEntropy(ENTROPY));
    const contents = { blocked_users: ["a"], voice_settings: {}, settings: { k: "v" }, hide_birthdays: true };
    expect(decryptPrefsBlob(encryptPrefsBlob(contents, key), key)).toEqual(contents);
  });
});

function fakeHubs(urls: string[]) {
  const blobs = new Map<string, SignedPrefsBlob>();
  const designations = new Map<string, HomeHubList>();
  const down = new Set<string>();
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const host = url.origin;
    if (!urls.includes(host)) throw new TypeError("no route");
    if (down.has(host)) return new Response("down", { status: 404 });
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    if (url.pathname.endsWith("/designation")) {
      if (init?.method === "POST") {
        designations.set(host, body);
        return new Response(null, { status: 204 });
      }
      const d = designations.get(host);
      return d ? Response.json(d) : new Response("none", { status: 404 });
    }
    if (url.pathname.endsWith("/prefs")) {
      if (init?.method === "PUT") {
        const held = blobs.get(host);
        if (held && body.blob_version <= held.blob_version) return new Response("stale", { status: 409 });
        blobs.set(host, body);
        return new Response(null, { status: 204 });
      }
      const b = blobs.get(host);
      return b ? Response.json(b) : new Response("none", { status: 404 });
    }
    return new Response("Not Found", { status: 404 });
  }) as typeof fetch;
  return { blobs, designations, down, fetchImpl };
}

describe("home hub designation", () => {
  it("publishes once and never overrides", async () => {
    const A = "https://a.example";
    const { designations, fetchImpl } = fakeHubs([A]);
    const entropy = "09".repeat(32);
    const list = await ensureHomeHubDesignation(`${A}/`, entropy, { fetch: fetchImpl, now: 10 });
    expect(list?.hubs).toEqual([A]);
    expect(list?.sequence).toBe(1);
    expect(await ensureHomeHubDesignation(A, entropy, { fetch: fetchImpl })).toBeUndefined();
    expect(designations.size).toBe(1);
    expect(await getHomeHubDesignation(A, masterPublicKey(entropy), { fetch: fetchImpl })).toEqual(list);
  });

  it("refuses a designation the master did not sign", async () => {
    const A = "https://a.example";
    const { designations, fetchImpl } = fakeHubs([A]);
    const forged = buildHomeHubList("01".repeat(32), ["https://evil.example"], 1, 1);
    designations.set(A, forged);
    await expect(getHomeHubDesignation(A, masterPublicKey("09".repeat(32)), { fetch: fetchImpl })).rejects.toBeInstanceOf(HubError);
  });
});

describe("PrefsBlobSync", () => {
  const A = "https://a.example";
  const B = "https://b.example";
  const entropy = "0a".repeat(32);

  it("resolves home hubs, else falls back, preferred first", async () => {
    const { fetchImpl } = fakeHubs([A, B]);
    const master = masterPublicKey(entropy);
    expect(await resolvePrefsTargets(A, master, { fetch: fetchImpl, fallbackHubs: [A, B], preferred: B })).toEqual([B, A]);
    await ensureHomeHubDesignation(A, entropy, { fetch: fetchImpl });
    expect(await resolvePrefsTargets(A, master, { fetch: fetchImpl, fallbackHubs: [B] })).toEqual([A]);
  });

  it("pushes to every hub, and a second device pulls the highest version", async () => {
    const { blobs, down, fetchImpl } = fakeHubs([A, B]);
    const one = new PrefsBlobSync({ entropy, targets: [A, B], fetch: fetchImpl });
    expect(await one.pull()).toBeNull();
    expect(await one.push({ settings: { theme: "dark" } })).toBe(true);
    down.add(B);
    expect(await one.push({ settings: { theme: "light" }, blocked_users: ["x"] })).toBe(true);
    expect(blobs.get(A)!.blob_version).toBe(2);
    expect(blobs.get(B)!.blob_version).toBe(1);
    down.delete(B);

    const two = new PrefsBlobSync({ entropy, targets: [B, A], fetch: fetchImpl });
    const got = await two.pull();
    expect(got?.version).toBe(2);
    expect(got?.contents).toEqual({ blocked_users: ["x"], voice_settings: {}, settings: { theme: "light" } });
  });

  it("recovers from a lost version race and merges what it did not manage", async () => {
    const { blobs, fetchImpl } = fakeHubs([A]);
    const stale = new PrefsBlobSync({ entropy, targets: [A], fetch: fetchImpl });
    await stale.pull();
    const other = new PrefsBlobSync({ entropy, targets: [A], fetch: fetchImpl });
    await other.push({ voice_settings: { vad: 1 } });
    await other.push({ voice_settings: { vad: 2 } });
    expect(await stale.push({ settings: { a: "b" } })).toBe(false);
    expect(await stale.push({ settings: { a: "b" } })).toBe(true);
    expect(blobs.get(A)!.blob_version).toBe(3);
    expect(stale.contents.voice_settings).toEqual({ vad: 2 });
  });

  it("skips a blob signed by another master and one the hub tampered with", async () => {
    const { blobs, fetchImpl } = fakeHubs([A]);
    const sync = new PrefsBlobSync({ entropy, targets: [A], fetch: fetchImpl });
    const key = derivePrefsBlobKey(masterSeedFromEntropy(entropy));
    blobs.set(A, buildPrefsBlob("01".repeat(32), 5, encryptPrefsBlob({ blocked_users: [], voice_settings: {} }, key)));
    expect(await sync.pull()).toBeNull();
    const good = buildPrefsBlob(masterSeedFromEntropy(entropy), 5, encryptPrefsBlob({ blocked_users: [], voice_settings: {} }, key));
    const lastByte = parseInt(good.ciphertext_hex.slice(-2), 16) ^ 0xff;
    blobs.set(A, { ...good, ciphertext_hex: good.ciphertext_hex.slice(0, -2) + lastByte.toString(16).padStart(2, "0") });
    expect(await sync.pull()).toBeNull();
  });

  it("throws when no target answered, instead of reporting no blob", async () => {
    const { fetchImpl } = fakeHubs([A]);
    const unreachable = "https://gone.example";
    const sync = new PrefsBlobSync({ entropy, targets: [unreachable], fetch: fetchImpl, retry: { maxAttempts: 1 } });
    await expect(sync.pull()).rejects.toBeInstanceOf(HubUnavailableError);
  });

  it("returns null when one target answered 404 and the others were unreachable", async () => {
    const { fetchImpl } = fakeHubs([A]);
    const sync = new PrefsBlobSync({ entropy, targets: ["https://gone.example", A], fetch: fetchImpl, retry: { maxAttempts: 1 } });
    expect(await sync.pull()).toBeNull();
  });

  it("push still reports false, not a throw, when every target is unreachable", async () => {
    const { fetchImpl } = fakeHubs([A]);
    const sync = new PrefsBlobSync({ entropy, targets: ["https://gone.example"], fetch: fetchImpl, retry: { maxAttempts: 1 } });
    expect(await sync.push({})).toBe(false);
  });

  it("a read-only device cannot write", async () => {
    const { fetchImpl } = fakeHubs([A]);
    const ro = new PrefsBlobSync({
      masterPubkey: masterPublicKey(entropy),
      blobKey: derivePrefsBlobKey(masterSeedFromEntropy(entropy)),
      targets: [A],
      fetch: fetchImpl,
    });
    await expect(ro.push({})).rejects.toThrow(TypeError);
  });
});
