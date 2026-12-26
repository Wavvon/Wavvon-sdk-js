import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes } from "../src/bytes.js";
import {
  HubError,
  HubUnavailableError,
  IdentityKeys,
  PrefsBlobSync,
  buildHomeHubList,
  buildPrefsBlob,
  buildSubkeyCert,
  decryptPrefsBlob,
  encryptPrefsBlob,
  buildTransferRecord,
  generateSubkeySeed,
  getHomeHubDesignation,
  homeHubListSigningBytes,
  prefsBlobSigningBytes,
  publicKeyOfSeed,
  publishHomeHubs,
  seedSigner,
  verifyControlChain,
  verifyHomeHubList,
  verifyPrefsBlob,
  type ControlRecord,
  type HomeHubList,
  type SignedPrefsBlob,
} from "../src/index.js";
import { vectorChain } from "./controlVectors.js";
import { vector, vectorsPresent } from "./vectors.js";

describe.runIf(vectorsPresent)("home hub and prefs vectors (wire-vectors.json)", () => {
  it("home_hub_list: signed in era 1, live there and carried by the recovery", async () => {
    const v = vector("home_hub_list");
    const i = v.inputs;
    const list = buildHomeHubList(seedSigner(i.signer_seed), { identity_id: i.identity_id, control_seq: i.control_seq, hubs: i.hubs, issued_at: i.issued_at, sequence: i.sequence });
    expect(bytesToHex(homeHubListSigningBytes(list))).toBe(v.signing_bytes);
    expect(list.signature).toBe(v.signature);
    const [g, t, r] = vectorChain();
    expect(verifyHomeHubList(list, await verifyControlChain(i.identity_id, [g!, t!]))).toBe(true);
    expect(verifyHomeHubList(list, await verifyControlChain(i.identity_id, [g!, t!, r!]))).toBe(true);
    expect(verifyHomeHubList({ ...list, sequence: 2 }, await verifyControlChain(i.identity_id, [g!, t!]))).toBe(false);
    expect(verifyHomeHubList(list, await verifyControlChain(i.identity_id, [g!]))).toBe(false);
  });

  it("prefs_blob: signed by a linked device's subkey, its cert checked against the chain", async () => {
    const v = vector("prefs_blob");
    const i = v.inputs;
    const c = vector("subkey_cert");
    const cert = buildSubkeyCert({ controller: seedSigner(c.inputs.signer_seed), identityId: c.inputs.identity_id, controlSeq: 0, subkeyPubkey: c.inputs.subkey_pubkey, deviceLabel: c.inputs.device_label, issuedAt: c.inputs.issued_at });
    const blob = buildPrefsBlob(seedSigner(i.signer_seed), cert, i.blob_version, i.ciphertext);
    expect(bytesToHex(prefsBlobSigningBytes(i.identity_id, i.blob_version, hexToBytes(i.ciphertext), i.signer_pubkey))).toBe(v.signing_bytes);
    expect(blob.signature).toBe(v.signature);
    const [g, t, r] = vectorChain();
    expect(verifyPrefsBlob(blob, await verifyControlChain(i.identity_id, [g!, t!]))).toBe(true);
    expect(verifyPrefsBlob({ ...blob, blob_version: 2 }, await verifyControlChain(i.identity_id, [g!, t!]))).toBe(false);
    expect(verifyPrefsBlob(blob, await verifyControlChain(i.identity_id, [g!, t!, r!]))).toBe(false);
  });
});

describe("prefs blob encryption", () => {
  const key = hexToBytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
  const CIPHERTEXT =
    "00000000000000000000000065338dfb57de69d2d7dee5cbd93fefba9e93f9e4f966cf6909f30bd96b29b6ee9b597cc02040ccfab8729f3cc8a3d906c91007fb07cbbf2660413dfc7256156cf27e73b271f16acf6b8ce6472e28141800ecdc62";

  it("round-trips and keeps fields it does not manage", () => {
    const contents = { blocked_users: ["a"], voice_settings: {}, settings: { k: "v" }, hide_birthdays: true };
    expect(decryptPrefsBlob(encryptPrefsBlob(contents, key), key)).toEqual(contents);
    expect(() => decryptPrefsBlob("00", key)).toThrow();
    expect(() => decryptPrefsBlob(CIPHERTEXT, key)).toThrow();
  });
});

function fakeHubs(urls: string[]) {
  const blobs = new Map<string, SignedPrefsBlob>();
  const designations = new Map<string, HomeHubList>();
  const chains = new Map<string, ControlRecord[]>();
  const down = new Set<string>();
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const host = url.origin;
    if (!urls.includes(host)) throw new TypeError("no route");
    if (down.has(host)) return new Response("down", { status: 404 });
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    if (url.pathname.endsWith("/control")) {
      if (init?.method === "POST") {
        chains.set(host, body);
        return Response.json({ sequence: body.length - 1, head_hash: "", outcome: "advanced" });
      }
      const c = chains.get(host);
      return c ? Response.json(c) : new Response("none", { status: 404 });
    }
    if (url.pathname.endsWith("/designation")) {
      if (init?.method === "POST") {
        if (!chains.has(host)) return new Response("no chain", { status: 409 });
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
  return { blobs, designations, chains, down, fetchImpl };
}

describe("home hubs", () => {
  it("are chosen and published by the master only, with the chain first, and never by themselves", async () => {
    const A = "https://a.example";
    const B = "https://b.example";
    const { designations, chains, fetchImpl } = fakeHubs([A, B]);
    const keys = await IdentityKeys.create();
    expect(await getHomeHubDesignation(A, keys.identityId, { fetch: fetchImpl, chain: keys.chain })).toBeNull();
    const out = await publishHomeHubs(keys, [`${A}/`, B], { fetch: fetchImpl, now: 10 });
    expect(out.accepted).toEqual([A, B]);
    expect(out.list).toMatchObject({ identity_id: keys.identityId, control_seq: 0, hubs: [A, B], sequence: 1 });
    expect(chains.get(A)).toEqual(keys.controlChain);
    expect(await getHomeHubDesignation(A, keys.identityId, { fetch: fetchImpl })).toEqual(out.list);
    const again = await publishHomeHubs(keys, [B], { fetch: fetchImpl, previous: [A] });
    expect(again.list.sequence).toBe(2);
    expect(designations.get(A)?.sequence).toBe(1);

    const seed = generateSubkeySeed();
    const linked = await IdentityKeys.fromPairing({ subkeySeed: seed, cert: keys.issueCert(publicKeyOfSeed(seed), "phone"), control: keys.controlChain, deviceLabel: "phone" });
    await expect(publishHomeHubs(linked, [A], { fetch: fetchImpl })).rejects.toThrow(/only the master/);
  });

  it("refuses a list the identity's controller did not sign", async () => {
    const A = "https://a.example";
    const { designations, fetchImpl } = fakeHubs([A]);
    const keys = await IdentityKeys.create();
    const other = await IdentityKeys.create();
    designations.set(A, { ...other.signHomeHubList(["https://evil.example"], 1, 1), identity_id: keys.identityId });
    await expect(getHomeHubDesignation(A, keys.identityId, { fetch: fetchImpl, chain: keys.chain })).rejects.toBeInstanceOf(HubError);
  });
});

describe("PrefsBlobSync", () => {
  const A = "https://a.example";
  const B = "https://b.example";
  const account = async () => {
    const keys = await IdentityKeys.create();
    const seed = generateSubkeySeed();
    const phone = await IdentityKeys.fromPairing({ subkeySeed: seed, cert: keys.issueCert(publicKeyOfSeed(seed), "phone"), control: keys.controlChain, deviceLabel: "phone", blobKey: keys.blobKey });
    return { keys, phone };
  };

  it("any linked device pushes to every hub, and another device pulls the highest version", async () => {
    const { blobs, down, fetchImpl } = fakeHubs([A, B]);
    const { keys, phone } = await account();
    const one = new PrefsBlobSync({ keys, targets: [A, B], fetch: fetchImpl });
    expect(await one.pull()).toBeNull();
    expect(await one.push({ settings: { theme: "dark" } })).toBe(true);
    down.add(B);
    expect(await one.push({ settings: { theme: "light" }, blocked_users: ["x"] })).toBe(true);
    expect(blobs.get(A)!.blob_version).toBe(2);
    expect(blobs.get(B)!.blob_version).toBe(1);
    down.delete(B);

    const two = new PrefsBlobSync({ keys: phone, targets: [B, A], fetch: fetchImpl });
    const got = await two.pull();
    expect(got?.version).toBe(2);
    expect(got?.contents).toEqual({ blocked_users: ["x"], voice_settings: {}, settings: { theme: "light" } });
    expect(await two.push({ hide_birthdays: true })).toBe(true);
    expect(blobs.get(A)!.signer_pubkey).toBe(phone.publicKey);
    expect((await one.pull())?.contents.hide_birthdays).toBe(true);
  });

  it("recovers from a lost version race and merges what it did not manage", async () => {
    const { blobs, fetchImpl } = fakeHubs([A]);
    const { keys, phone } = await account();
    const stale = new PrefsBlobSync({ keys, targets: [A], fetch: fetchImpl });
    await stale.pull();
    const other = new PrefsBlobSync({ keys: phone, targets: [A], fetch: fetchImpl });
    await other.push({ voice_settings: { vad: 1 } });
    await other.push({ voice_settings: { vad: 2 } });
    expect(await stale.push({ settings: { a: "b" } })).toBe(false);
    expect(await stale.push({ settings: { a: "b" } })).toBe(true);
    expect(blobs.get(A)!.blob_version).toBe(3);
    expect(stale.contents.voice_settings).toEqual({ vad: 2 });
  });

  it("writes above a blob of an ended era, keeping its contents only when its key still opens it", async () => {
    const { blobs, fetchImpl } = fakeHubs([A]);
    const { keys, phone } = await account();
    const old = new PrefsBlobSync({ keys: phone, targets: [A], fetch: fetchImpl });
    for (const theme of ["a", "b", "c"]) await old.push({ settings: { theme } });
    const stored = blobs.get(A)!;
    const controllerSeed = generateSubkeySeed();
    const subkeySeed = generateSubkeySeed();
    const subkey = publicKeyOfSeed(subkeySeed);
    const head = buildTransferRecord({
      prev: keys.chain.head,
      outgoing: seedSigner(keys.toJSON().controller_seed_hex!),
      newControllerPubkey: publicKeyOfSeed(controllerSeed),
      newSubkey: subkey,
      carriedSubkeys: [keys.publicKey, subkey],
      carriedRecords: [],
      issuedAt: 5,
    });
    const next = await IdentityKeys.fromRecovery({ controllerSeed, subkeySeed, control: [...keys.controlChain, head], deviceLabel: "new" });
    expect(verifyPrefsBlob(stored, next.chain)).toBe(false);

    const fresh = new PrefsBlobSync({ keys: next, targets: [A], fetch: fetchImpl });
    expect(await fresh.pull()).toBeNull();
    expect(await fresh.push({ settings: { theme: "new" } })).toBe(true);
    expect(blobs.get(A)!.blob_version).toBe(4);
    expect((await fresh.pull())?.contents.settings).toEqual({ theme: "new" });

    blobs.set(A, stored);
    const sameKey = new PrefsBlobSync({ keys: next, blobKey: keys.blobKey!, targets: [A], fetch: fetchImpl });
    expect((await sameKey.pull())?.contents.settings).toEqual({ theme: "c" });

    // A version nobody signed must not push the counter up.
    blobs.set(A, { ...stored, blob_version: 900 });
    const forged = new PrefsBlobSync({ keys: next, targets: [A], fetch: fetchImpl });
    expect(await forged.pull()).toBeNull();
    blobs.delete(A);
    expect(await forged.push({})).toBe(true);
    expect(blobs.get(A)!.blob_version).toBe(1);
  });

  it("skips a blob signed by a device of another identity and one the hub tampered with", async () => {
    const { blobs, fetchImpl } = fakeHubs([A]);
    const { keys } = await account();
    const sync = new PrefsBlobSync({ keys, targets: [A], fetch: fetchImpl });
    const stranger = await IdentityKeys.create();
    const foreign = buildPrefsBlob(stranger.deviceSigner, stranger.subkeyCert, 5, encryptPrefsBlob({ blocked_users: [], voice_settings: {} }, keys.blobKey!));
    blobs.set(A, { ...foreign, identity_id: keys.identityId } as SignedPrefsBlob);
    expect(await sync.pull()).toBeNull();
    const good = buildPrefsBlob(keys.deviceSigner, keys.subkeyCert, 5, encryptPrefsBlob({ blocked_users: [], voice_settings: {} }, keys.blobKey!));
    const lastByte = parseInt(good.ciphertext_hex.slice(-2), 16) ^ 0xff;
    blobs.set(A, { ...good, ciphertext_hex: good.ciphertext_hex.slice(0, -2) + lastByte.toString(16).padStart(2, "0") });
    expect(await sync.pull()).toBeNull();
  });

  it("throws when no target answered, instead of reporting no blob", async () => {
    const { fetchImpl } = fakeHubs([A]);
    const { keys } = await account();
    const sync = new PrefsBlobSync({ keys, targets: ["https://gone.example"], fetch: fetchImpl, retry: { maxAttempts: 1 } });
    await expect(sync.pull()).rejects.toBeInstanceOf(HubUnavailableError);
  });

  it("returns null when one target answered 404 and the others were unreachable", async () => {
    const { fetchImpl } = fakeHubs([A]);
    const { keys } = await account();
    const sync = new PrefsBlobSync({ keys, targets: ["https://gone.example", A], fetch: fetchImpl, retry: { maxAttempts: 1 } });
    expect(await sync.pull()).toBeNull();
  });

  it("push still reports false, not a throw, when every target is unreachable", async () => {
    const { fetchImpl } = fakeHubs([A]);
    const { keys } = await account();
    const sync = new PrefsBlobSync({ keys, targets: ["https://gone.example"], fetch: fetchImpl, retry: { maxAttempts: 1 } });
    expect(await sync.push({})).toBe(false);
  });

  it("needs the blob key and at least one home hub", async () => {
    const program = await IdentityKeys.createProgram();
    expect(() => new PrefsBlobSync({ keys: program, targets: [A] })).toThrow(/blob key/);
    const { keys } = await account();
    expect(() => new PrefsBlobSync({ keys, targets: [] })).toThrow(/home hubs/);
  });
});
