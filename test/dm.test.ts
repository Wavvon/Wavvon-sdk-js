import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex } from "../src/bytes.js";
import {
  DeviceDetachedError,
  DmError,
  MasterChangedError,
  RecipientHasNoDevicesError,
  WavvonClient,
  buildSubkeyCert,
  deviceIdentity,
  identityFromSeed,
  masterSeedFromEntropy,
  verifyDeviceKeyRecord,
  type DeviceEvent,
  type DeviceKeyRecord,
  type DeviceKeyRetirement,
  type DeviceIdlePolicy,
  type DmEnvelopeV3,
  type Identity,
  type SubkeyCert,
} from "../src/index.js";

const fast = { baseDelayMs: 1, maxDelayMs: 1, maxAttempts: 2 };
const CAPS = ["dms.devices", "voice.devicekeys"];

interface Stored {
  id: string;
  conversation_id: string;
  sender: string;
  sender_name: null;
  content: string | null;
  created_at: number;
  attachments: [];
  delivery_failed: false;
  is_encrypted: boolean;
  encrypted_envelope: unknown;
}

interface DevRow {
  record: DeviceKeyRecord;
  idle_policy?: DeviceIdlePolicy;
  detached_at?: number;
  last_seen_at: number;
}

/**
 * Enough of a hub for multi-device DMs: auth seating a paired device as its
 * account, certs, designations, device keys resolved from a roster key, the
 * slot coverage check with its 409, and conversation rows.
 */
function fakeHub(caps: string[] = CAPS) {
  const messages: Stored[] = [];
  const tokens = new Map<string, { canonical: string; key: string }>();
  const certs = new Map<string, SubkeyCert>(); // subkey -> cert
  const accounts = new Map<string, string>(); // master -> canonical
  const devices = new Map<string, Map<string, DevRow>>(); // master -> id -> row
  const retirements = new Map<string, DeviceKeyRetirement[]>();
  const posted: unknown[] = [];
  const failNext = { listOf: "" };
  let n = 0;
  let members: string[] = [];
  const conv = () => ({ id: "c1", conv_type: "dm", members });
  const masterOf = (key: string) => (devices.has(key) || [...certs.values()].some((c) => c.master_pubkey === key) ? key : certs.get(key)?.master_pubkey);
  const list = (master: string) => {
    const rows = [...(devices.get(master)?.values() ?? [])];
    return {
      devices: rows.filter((r) => r.detached_at === undefined).map((r) => ({ record: r.record, idle_policy: r.idle_policy, last_seen_at: r.last_seen_at })),
      retirements: retirements.get(master) ?? [],
      detached: rows.filter((r) => r.detached_at !== undefined).map((r) => ({ record: r.record, idle_policy: r.idle_policy, detached_at: r.detached_at! })),
    };
  };
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);
    const path = url.pathname;
    if (path === "/info") return Response.json({ public_key: "aa", capabilities: caps });
    if (path === "/auth/challenge") return Response.json({ challenge: "00".repeat(32), scheme: "tagged-v1" });
    if (path === "/auth/verify") {
      const body = (await req.json()) as { public_key: string; subkey_cert?: SubkeyCert };
      const m = body.subkey_cert?.master_pubkey;
      const canonical = (m && accounts.get(m)) ?? body.public_key;
      const token = `t${++n}`;
      tokens.set(token, { canonical, key: body.public_key });
      return Response.json({ token, scope: "member", canonical_pubkey: canonical });
    }
    const id = path.match(/^\/identity\/([0-9a-f]+)\/(designation|devices|device-keys|revocations)$/);
    if (id && req.method === "GET" && id[2] === "designation") return new Response("none", { status: 404 });
    if (id && req.method === "POST" && id[2] === "designation") return new Response(null, { status: 200 });
    if (id && id[2] === "device-keys" && req.method === "GET") {
      if (failNext.listOf === id[1]) return new Response(null, { status: 503 });
      const master = masterOf(id[1]!);
      if (!master) return new Response("unknown", { status: 404 });
      return Response.json(list(master));
    }
    if (id && id[2] === "device-keys" && req.method === "PUT") {
      const b = (await req.json()) as { record: DeviceKeyRecord; idle_policy?: DeviceIdlePolicy };
      if (!verifyDeviceKeyRecord(b.record)) return new Response("bad", { status: 400 });
      const map = devices.get(b.record.master_pubkey) ?? new Map<string, DevRow>();
      devices.set(b.record.master_pubkey, map);
      const prev = map.get(b.record.device_id);
      if (prev?.detached_at !== undefined) return new Response("device_detached", { status: 409 });
      if (prev && prev.record.dh_pubkey_hex !== b.record.dh_pubkey_hex) return new Response("device_key_changed", { status: 409 });
      map.set(b.record.device_id, { record: b.record, idle_policy: b.idle_policy ?? prev?.idle_policy, last_seen_at: 1 });
      return new Response(null, { status: 200 });
    }
    const retire = path.match(/^\/identity\/([0-9a-f]+)\/device-keys\/([0-9a-f]+)\/retire$/);
    if (retire) {
      const r = (await req.json()) as DeviceKeyRetirement;
      retirements.set(r.master_pubkey, [...(retirements.get(r.master_pubkey) ?? []), r]);
      devices.get(r.master_pubkey)?.delete(r.device_id);
      return new Response(null, { status: 200 });
    }
    const idle = path.match(/^\/identity\/([0-9a-f]+)\/device-keys\/([0-9a-f]+)\/idle-policy$/);
    if (idle) {
      const p = (await req.json()) as DeviceIdlePolicy;
      const row = devices.get(p.master_pubkey)?.get(p.device_id);
      if (!row) return new Response(null, { status: 404 });
      row.idle_policy = p;
      return new Response(null, { status: 200 });
    }
    const who = tokens.get((req.headers.get("authorization") ?? "").replace("Bearer ", ""));
    if (!who) return new Response("no", { status: 401 });
    if (id && id[2] === "devices" && req.method === "POST") {
      const c = (await req.json()) as SubkeyCert;
      certs.set(c.subkey_pubkey, c);
      if (!accounts.has(c.master_pubkey)) accounts.set(c.master_pubkey, who.canonical);
      return new Response("ok", { status: 200 });
    }
    if (id && id[2] === "devices") return Response.json([...certs.values()].filter((c) => c.master_pubkey === id[1]));
    const seen = path.match(/^\/identity\/([0-9a-f]+)\/device-keys\/([0-9a-f]+)\/seen$/);
    if (seen) {
      const row = devices.get(seen[1]!)?.get(seen[2]!);
      if (!row) return new Response("Unknown device", { status: 404 });
      if (row.record.signer_pubkey !== who.key) return new Response("not yours", { status: 403 });
      if (row.detached_at !== undefined) return new Response("device_detached", { status: 409 });
      row.last_seen_at = 2;
      return new Response(null, { status: 200 });
    }
    if (path === "/conversations" && req.method === "POST") {
      const b = (await req.json()) as { members: string[] };
      members = [who.canonical, ...b.members];
      return Response.json(conv(), { status: 201 });
    }
    if (path === "/conversations") return Response.json([conv(), { id: "g", conv_type: "group", members: ["a", "b", "c"] }]);
    if (path === "/conversations/c1") return Response.json(conv());
    if (path === "/conversations/c1/messages" && req.method === "POST") {
      const b = (await req.json()) as { encrypted_envelope?: DmEnvelopeV3; content?: string; left_out_devices?: string[] };
      posted.push(b);
      const env = b.encrypted_envelope;
      if (env) {
        if (messages.some((m) => m.id === env.message_id)) return new Response("message_id_taken", { status: 409 });
        const senderMaster = env.signer_cert?.master_pubkey ?? masterOf(who.canonical);
        const masters = new Set<string>();
        if (senderMaster) masters.add(senderMaster);
        for (const m of members) if (m !== who.canonical && masterOf(m)) masters.add(masterOf(m)!);
        const out: Record<string, unknown> = {};
        let missing = false;
        const leftOut = b.left_out_devices ?? [];
        const live = new Set<string>();
        for (const m of masters) {
          const l = list(m);
          out[m] = l;
          for (const d of l.devices) {
            live.add(d.record.device_id);
            if (d.record.device_id === env.sender_device_id) continue;
            if (!env.slots.some((s) => s.device_id === d.record.device_id) && !leftOut.includes(d.record.device_id)) missing = true;
          }
        }
        if (leftOut.some((id) => !live.has(id) || env.slots.some((s) => s.device_id === id))) return new Response("left_out_devices", { status: 400 });
        if (missing) return Response.json({ error: "devices_changed", masters: out }, { status: 409 });
      }
      const m: Stored = {
        id: env?.message_id ?? `p${messages.length + 1}`,
        conversation_id: "c1",
        sender: who.canonical,
        sender_name: null,
        content: env ? "[encrypted]" : (b.content ?? ""),
        created_at: 100 + messages.length,
        attachments: [],
        delivery_failed: false,
        is_encrypted: !!env,
        encrypted_envelope: env ?? null,
      };
      messages.push(m);
      return Response.json(m, { status: 201 });
    }
    if (path === "/conversations/c1/messages") return Response.json(messages);
    return new Response("?", { status: 404 });
  }) as typeof fetch;
  return { fetchImpl, messages, posted, devices, failNext };
}

type Hub = ReturnType<typeof fakeHub>;

function party(hub: Hub, identity: Identity, store = new Map<string, string>()) {
  const client = new WavvonClient({ hubUrl: "http://hub", identity, fetch: hub.fetchImpl, retry: fast, keyStore: store });
  const events: DeviceEvent[] = [];
  client.devices().onEvent((e) => events.push(e));
  return { client, store, dms: client.dms(), events, identity };
}

/** A device paired to the account behind `entropy`: its own subkey and a master-signed cert. */
function paired(entropy: string, subkeySeed: string): Identity {
  const subkey = bytesToHex(ed25519.getPublicKey(Uint8Array.from(Buffer.from(subkeySeed, "hex"))));
  const cert = buildSubkeyCert({ masterSeed: masterSeedFromEntropy(entropy), subkeyPubkey: subkey, deviceLabel: "phone", issuedAt: 1, fallbackHubs: [] });
  return deviceIdentity({ seed: subkeySeed, subkeyCert: cert });
}

const A_SEED = "0a".repeat(32);
const A = identityFromSeed(A_SEED);
const B = identityFromSeed("0b".repeat(32));

async function setup() {
  const hub = fakeHub();
  const alice = party(hub, A);
  const bob = party(hub, B);
  await alice.client.devices().start();
  await bob.client.devices().start();
  await alice.dms.createConversation(B.publicKey);
  return { hub, alice, bob };
}

const texts = (ms: { content: { content: string } | null }[]) => ms.map((m) => m.content?.content ?? null);

describe("Dms (envelope v3)", () => {
  it("round trips both ways and across a DH-ratchet step, out of order", async () => {
    const { hub, alice, bob } = await setup();
    await alice.dms.sendText("c1", "one");
    await alice.dms.sendText("c1", "two");
    const [m1, m2] = [hub.messages[0]!, hub.messages[1]!];
    hub.messages.length = 0;
    hub.messages.push(m2, m1);
    expect(texts(await bob.dms.messages("c1"))).toEqual(["two", "one"]);
    await bob.dms.sendText("c1", "reply");
    await alice.dms.sendText("c1", "again");
    expect(texts(await alice.dms.messages("c1"))).toEqual(["two", "one", "reply", "again"]);
    expect(texts(await bob.dms.messages("c1"))).toEqual(["two", "one", "reply", "again"]);
    const env = hub.messages[0]!.encrypted_envelope as DmEnvelopeV3;
    expect(env.v).toBe(3);
    expect(env.slots).toHaveLength(1);
    expect(env.signer_cert?.master_pubkey).toBe(A.master!.publicKey);
  });

  it("every device of both users reads and writes: a paired device joins the fan-out", async () => {
    const { hub, alice, bob } = await setup();
    await alice.dms.sendText("c1", "first");
    const phone = party(hub, paired(A_SEED, "0c".repeat(32)));
    await phone.client.devices().start();
    const bobPhone = party(hub, paired("0b".repeat(32), "0d".repeat(32)));
    await bobPhone.client.devices().start();
    alice.client.devices().invalidate(A.master!.publicKey);
    alice.client.devices().invalidate(B.master!.publicKey);

    await alice.dms.sendText("c1", "from laptop");
    await bob.dms.sendText("c1", "from bob");
    await phone.dms.sendText("c1", "from phone");
    await bobPhone.dms.sendText("c1", "from bob's phone");
    const all = ["from laptop", "from bob", "from phone", "from bob's phone"];
    for (const p of [alice, bob]) expect(texts(await p.dms.messages("c1"))).toEqual(["first", ...all]);
    for (const p of [phone, bobPhone]) expect(texts(await p.dms.messages("c1"))).toEqual([null, ...all]);
    // Laptop to its peer's two devices and its own phone.
    expect((hub.messages[1]!.encrypted_envelope as DmEnvelopeV3).slots).toHaveLength(3);
    expect(alice.events.some((e) => e.type === "device_added" && e.own)).toBe(true);
    expect(alice.events.some((e) => e.type === "device_added" && !e.own)).toBe(true);
  });

  it("refreshes and seals again when the hub answers devices_changed", async () => {
    const { hub, alice, bob } = await setup();
    await alice.dms.sendText("c1", "before");
    // Bob links a phone; Alice's cached list does not have it yet.
    const bobPhone = party(hub, paired("0b".repeat(32), "0d".repeat(32)));
    await bobPhone.client.devices().start();
    const sent = await alice.dms.sendText("c1", "after");
    expect(sent.devices).toBe(2);
    expect(hub.posted.filter((p) => (p as { encrypted_envelope?: { message_id: string } }).encrypted_envelope?.message_id === sent.id)).toHaveLength(2);
    expect(texts(await bobPhone.dms.messages("c1"))).toEqual([null, "after"]);
    expect(((await bobPhone.dms.messages("c1"))[0]!.error as DmError).kind).toBe("not_for_this_device");
    expect(texts(await bob.dms.messages("c1"))).toEqual(["before", "after"]);
    expect(alice.events.some((e) => e.type === "devices_changed")).toBe(true);
  });

  it("reads its own sent messages from the stash, and says when this device has no copy", async () => {
    const { alice } = await setup();
    await alice.dms.send("c1", { content: "mine" });
    expect(texts(await alice.dms.messages("c1"))).toEqual(["mine"]);
    for (const k of [...alice.store.keys()]) if (k.startsWith("own/")) alice.store.delete(k);
    const fresh = party({ ...fakeHub(), fetchImpl: alice.client["opts"].fetch! } as Hub, A, alice.store);
    const after = (await fresh.dms.messages("c1"))[0]!;
    expect((after.error as DmError).kind).toBe("not_for_this_device");
  });

  it("history handed over at pairing renders the rows sealed before the device was linked", async () => {
    const { hub, alice, bob } = await setup();
    await bob.dms.sendText("c1", "old news");
    const phone = party(hub, paired(A_SEED, "0c".repeat(32)));
    await phone.client.devices().start();
    expect(((await phone.dms.messages("c1"))[0]!.error as DmError).kind).toBe("not_for_this_device");
    const history = await alice.dms.exportHistory();
    expect(history.map((h) => h.content)).toEqual(["old news"]);
    expect(await phone.dms.importHistory(history)).toBe(1);
    expect(texts(await phone.dms.messages("c1"))).toEqual(["old news"]);
  });

  it("both devices starting at once keep reading each other", async () => {
    const { alice, bob } = await setup();
    await alice.dms.sendText("c1", "a1");
    await bob.dms.sendText("c1", "b1");
    expect(texts(await alice.dms.messages("c1"))).toEqual(["a1", "b1"]);
    expect(texts(await bob.dms.messages("c1"))).toEqual(["a1", "b1"]);
    await alice.dms.sendText("c1", "a2");
    await bob.dms.sendText("c1", "b2");
    await alice.dms.sendText("c1", "a3");
    expect(texts(await bob.dms.messages("c1"))).toEqual(["a1", "b1", "a2", "b2", "a3"]);
    expect(texts(await alice.dms.messages("c1"))).toEqual(["a1", "b1", "a2", "b2", "a3"]);
  });

  it("refuses to send when the recipient has no device, and never in the clear", async () => {
    const hub = fakeHub();
    const alice = party(hub, A);
    await alice.client.devices().start();
    await alice.dms.createConversation(B.publicKey);
    await expect(alice.dms.sendText("c1", "secret")).rejects.toBeInstanceOf(RecipientHasNoDevicesError);
    expect(hub.posted).toEqual([]);
  });

  it("a transient list failure is the call's error, never read as no devices", async () => {
    const { hub, alice } = await setup();
    hub.failNext.listOf = B.publicKey;
    await expect(alice.dms.sendText("c1", "x")).rejects.not.toBeInstanceOf(RecipientHasNoDevicesError);
    expect(hub.posted).toEqual([]);
  });

  it("leaves out a known device whose key changed until the user accepts it", async () => {
    const { hub, alice, bob } = await setup();
    await alice.dms.sendText("c1", "hello");
    const bobMaster = B.master!.publicKey;
    const [row] = [...hub.devices.get(bobMaster)!.values()];
    // The hub serves another key under Bob's device id (it cannot sign one, so Bob's subkey does here).
    const forged = { ...row!.record, dh_pubkey_hex: "11".repeat(32) };
    const { buildDeviceKeyRecord } = await import("../src/deviceWire.js");
    row!.record = buildDeviceKeyRecord({ signer: B, cert: forged.signer_cert, deviceId: forged.device_id, dhPubkeyHex: forged.dh_pubkey_hex, label: forged.label, issuedAt: forged.issued_at });
    alice.client.devices().invalidate(bobMaster);
    await expect(alice.dms.sendText("c1", "x")).rejects.toBeInstanceOf(RecipientHasNoDevicesError);
    const changed = alice.events.find((e) => e.type === "device_key_changed");
    expect(changed).toMatchObject({ master: bobMaster, deviceId: row!.record.device_id });
    await alice.dms.acceptDeviceKey(bobMaster, row!.record.device_id);
    await expect(alice.dms.sendText("c1", "y")).resolves.toMatchObject({ devices: 1 });
    void bob;
  });

  it("a blocked device of two is left out and named, and the other still gets the message", async () => {
    const { hub, alice, bob } = await setup();
    const bobPhone = party(hub, paired("0b".repeat(32), "0d".repeat(32)));
    await bobPhone.client.devices().start();
    await alice.dms.sendText("c1", "hello");
    const bobMaster = B.master!.publicKey;
    const row = [...hub.devices.get(bobMaster)!.values()].find((r) => r.record.signer_pubkey === B.publicKey)!;
    const forged = { ...row.record, dh_pubkey_hex: "11".repeat(32) };
    const { buildDeviceKeyRecord } = await import("../src/deviceWire.js");
    row.record = buildDeviceKeyRecord({ signer: B, cert: forged.signer_cert, deviceId: forged.device_id, dhPubkeyHex: forged.dh_pubkey_hex, label: forged.label, issuedAt: forged.issued_at });
    alice.client.devices().invalidate(bobMaster);
    await expect(alice.dms.sendText("c1", "to the phone")).resolves.toMatchObject({ devices: 1 });
    const body = hub.posted.at(-1) as { encrypted_envelope: DmEnvelopeV3; left_out_devices: string[] };
    expect(body.left_out_devices).toEqual([row.record.device_id]);
    expect(body.encrypted_envelope.slots.map((s) => s.device_id)).not.toContain(row.record.device_id);
    expect(texts(await bobPhone.dms.messages("c1"))).toEqual(["hello", "to the phone"]);
    void bob;
  });

  it("blocks the conversation when the peer's devices name another master", async () => {
    const { hub, alice } = await setup();
    await alice.dms.sendText("c1", "hello");
    const pinned = alice.store.get(`master/${B.publicKey}`)!;
    alice.store.set(`master/${B.publicKey}`, "ff".repeat(32));
    alice.client.devices().invalidate(pinned);
    await expect(alice.dms.sendText("c1", "x")).rejects.toBeInstanceOf(MasterChangedError);
    expect(alice.events.some((e) => e.type === "master_changed")).toBe(true);
    expect(await alice.dms.peerMasterChanged({ id: "c1", conv_type: "dm", members: [A.publicKey, B.publicKey] })).toBeInstanceOf(MasterChangedError);
    await alice.dms.acceptMaster(B.publicKey);
    await expect(alice.dms.sendText("c1", "y")).resolves.toBeTruthy();
    expect(hub.posted.length).toBe(2);
  });

  it("rejects an envelope the named sender did not sign", async () => {
    const { hub, alice, bob } = await setup();
    await alice.dms.sendText("c1", "hello");
    const env = hub.messages[0]!.encrypted_envelope as DmEnvelopeV3;
    hub.messages[0]!.encrypted_envelope = { ...env, body_ct_hex: env.body_ct_hex.replace(/^../, "00") };
    expect(((await bob.dms.messages("c1"))[0]!.error as DmError).kind).toBe("not_signed_by_sender");
  });

  it("lists only direct conversations", async () => {
    const { alice } = await setup();
    expect((await alice.dms.conversations()).map((c) => c.id)).toEqual(["c1"]);
  });

  it("sends the explicit plaintext DM signed, and send never does", async () => {
    const hub = fakeHub([...CAPS, "dms.plaintext.v2"]);
    const alice = party(hub, A);
    await alice.dms.createConversation(B.publicKey);
    await alice.dms.sendPlaintext("c1", "hi");
    const body = hub.posted[0] as { plaintext_signature: string; message_id: string };
    expect(body.plaintext_signature).toHaveLength(128);
    expect(body.message_id).toBeTruthy();
  });
});

describe("Devices", () => {
  it("follows dm_devices_changed: the list is read again and the change is announced", async () => {
    const { hub, alice } = await setup();
    await alice.dms.sendText("c1", "hi");
    let handler: ((ev: { type: "dm_devices_changed"; master: string }) => void) | undefined;
    const stream = { on: (_t: string, fn: typeof handler) => ((handler = fn), () => {}) } as never;
    await alice.client.devices().start(stream);
    const bobPhone = party(hub, paired("0b".repeat(32), "0d".repeat(32)));
    await bobPhone.client.devices().start();
    handler!({ type: "dm_devices_changed", master: B.master!.publicKey });
    for (let i = 0; i < 50 && !alice.events.some((e) => e.type === "device_added"); i++) await new Promise((r) => setTimeout(r, 5));
    expect(alice.events.some((e) => e.type === "devices_changed")).toBe(true);
    expect(alice.events.find((e) => e.type === "device_added")).toMatchObject({ master: B.master!.publicKey, own: false });
    alice.client.devices().stop();
  });

  it("publishes with the default 90-day idle setting and changes it", async () => {
    const { hub, alice } = await setup();
    const devices = alice.client.devices();
    const own = await devices.ownKey();
    const row = hub.devices.get(A.master!.publicKey)!.get(own.deviceId)!;
    expect(row.idle_policy?.max_idle_days).toBe(90);
    expect(row.last_seen_at).toBe(2);
    expect(await devices.idleDays()).toBe(90);
    await devices.setIdleDays(30);
    expect(row.idle_policy?.max_idle_days).toBe(30);
    expect(row.idle_policy?.sequence).toBe(2);
    expect(await devices.idleDays()).toBe(30);
  });

  it("a detached device gives itself up, deletes its key and, holding the phrase, comes back as a new device", async () => {
    const { hub, alice } = await setup();
    const devices = alice.client.devices();
    const before = await devices.ownKey();
    hub.devices.get(A.master!.publicKey)!.get(before.deviceId)!.detached_at = 5;
    await expect(devices.seen()).rejects.toBeInstanceOf(DeviceDetachedError);
    expect(alice.events.find((e) => e.type === "device_detached")).toMatchObject({ deviceId: before.deviceId, mustRelink: false });
    expect(alice.store.get("device/self")).toBeUndefined();
    await devices.ensurePublished();
    expect((await devices.ownKey()).deviceId).not.toBe(before.deviceId);
  });

  it("a detached paired device must be linked again", async () => {
    const hub = fakeHub();
    const laptop = party(hub, A);
    await laptop.client.devices().start();
    const phone = party(hub, paired(A_SEED, "0c".repeat(32)));
    await phone.client.devices().start();
    const id = (await phone.client.devices().ownKey()).deviceId;
    hub.devices.get(A.master!.publicKey)!.get(id)!.detached_at = 5;
    const err = await phone.client.devices().seen().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceDetachedError);
    expect((err as DeviceDetachedError).mustRelink).toBe(true);
  });

  it("retires one of the user's devices with the phrase, and the others see it go", async () => {
    const { hub, alice } = await setup();
    const phone = party(hub, paired(A_SEED, "0c".repeat(32)));
    await phone.client.devices().start();
    const phoneId = (await phone.client.devices().ownKey()).deviceId;
    await alice.client.devices().list(A.master!.publicKey, { fresh: true });
    await alice.client.devices().retire(phoneId);
    const list = await alice.client.devices().list(A.master!.publicKey, { fresh: true });
    expect(list.devices.map((d) => d.record.device_id)).not.toContain(phoneId);
    expect(list.retired).toContain(phoneId);
    await expect(phone.client.devices().retire(await alice.client.devices().ownKey().then((k) => k.deviceId))).rejects.toThrow(TypeError);
  });
});
