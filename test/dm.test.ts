import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  DeviceDetachedError,
  DmError,
  IdentityConflictError,
  IdentityKeys,
  NoHomeHubError,
  RecipientHasNoDevicesError,
  WavvonClient,
  acceptGuardianRole,
  decodeDmPlaintext,
  friendGuardian,
  generateSubkeySeed,
  publicKeyOfSeed,
  publishHomeHubs,
  verifyControlChain,
  verifyDeviceKeyRecord,
  type ControlRecord,
  type DeviceEvent,
  type DeviceKeyRecord,
  type DeviceKeyRetirement,
  type DeviceIdlePolicy,
  type DmEnvelopeV3,
  type HomeHubList,
  type SubkeyCert,
} from "../src/index.js";

const fast = { baseDelayMs: 1, maxDelayMs: 1, maxAttempts: 2 };
const CAPS = ["dms.devices", "voice.devicekeys", "identity.control"];
const HUB = "http://hub";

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
 * Enough of a hub for multi-device DMs under identity control: auth seating
 * a device as its identity, the control chain, designations, device keys
 * checked against the chain, the slot coverage check with its 409, and
 * conversation rows.
 */
function fakeHub(caps: string[] = CAPS) {
  const messages: Stored[] = [];
  const tokens = new Map<string, { canonical: string; key: string }>();
  const chains = new Map<string, ControlRecord[]>();
  const designations = new Map<string, HomeHubList>();
  const devices = new Map<string, Map<string, DevRow>>(); // identity -> device id -> row
  const retirements = new Map<string, DeviceKeyRetirement[]>();
  const posted: unknown[] = [];
  const revoked: unknown[] = [];
  const failNext = { listOf: "", send: false, answer: false };
  let n = 0;
  let members: string[] = [];
  const conv = () => ({ id: "c1", conv_type: "dm", members });
  const list = (id: string) => {
    const rows = [...(devices.get(id)?.values() ?? [])];
    return {
      control: chains.get(id) ?? [],
      devices: rows.filter((r) => r.detached_at === undefined).map((r) => ({ record: r.record, idle_policy: r.idle_policy, last_seen_at: r.last_seen_at })),
      retirements: retirements.get(id) ?? [],
      detached: rows.filter((r) => r.detached_at !== undefined).map((r) => ({ record: r.record, idle_policy: r.idle_policy, detached_at: r.detached_at! })),
    };
  };
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);
    const path = url.pathname;
    if (path === "/info") return Response.json({ public_key: "aa".repeat(32), capabilities: caps, now: 5_000 });
    if (path === "/auth/challenge") return Response.json({ challenge: "00".repeat(32), scheme: "tagged-v1" });
    if (path === "/auth/verify") {
      const body = (await req.json()) as { public_key: string; subkey_cert?: SubkeyCert; control_chain?: ControlRecord[] };
      const id = body.subkey_cert?.identity_id;
      if (id && body.control_chain && (chains.get(id)?.length ?? 0) < body.control_chain.length) chains.set(id, body.control_chain);
      const canonical = id ?? body.public_key;
      const token = `t${++n}`;
      tokens.set(token, { canonical, key: body.public_key });
      return Response.json({ token, scope: "member", canonical_pubkey: canonical });
    }
    const id = path.match(/^\/identity\/([0-9a-f]+)\/(designation|control|device-keys)$/);
    if (id && id[2] === "control" && req.method === "GET") {
      const c = chains.get(id[1]!);
      return c ? Response.json(c) : new Response("none", { status: 404 });
    }
    if (id && id[2] === "control" && req.method === "POST") {
      const recs = (await req.json()) as ControlRecord[];
      const held = chains.get(id[1]!) ?? [];
      const next = recs[0]?.sequence === 0 ? recs : [...held, ...recs];
      await verifyControlChain(id[1]!, next);
      if (next.length > held.length) chains.set(id[1]!, next);
      const c = chains.get(id[1]!)!;
      return Response.json({ sequence: c.length - 1, head_hash: "", outcome: next.length > held.length ? "advanced" : "unchanged" });
    }
    if (id && req.method === "GET" && id[2] === "designation") {
      const d = designations.get(id[1]!);
      return d ? Response.json(d) : new Response("none", { status: 404 });
    }
    if (id && req.method === "POST" && id[2] === "designation") {
      if (!chains.has(id[1]!)) return new Response("no chain", { status: 409 });
      designations.set(id[1]!, (await req.json()) as HomeHubList);
      return new Response(null, { status: 200 });
    }
    if (id && id[2] === "device-keys" && req.method === "GET") {
      if (failNext.listOf === id[1]) return new Response(null, { status: 503 });
      if (!devices.has(id[1]!) && !chains.has(id[1]!)) return new Response("unknown", { status: 404 });
      return Response.json(list(id[1]!));
    }
    if (id && id[2] === "device-keys" && req.method === "PUT") {
      const b = (await req.json()) as { record: DeviceKeyRecord; idle_policy?: DeviceIdlePolicy };
      const chain = await verifyControlChain(b.record.identity_id, chains.get(b.record.identity_id) ?? []);
      if (!verifyDeviceKeyRecord(b.record, chain)) return new Response("bad", { status: 400 });
      const map = devices.get(b.record.identity_id) ?? new Map<string, DevRow>();
      devices.set(b.record.identity_id, map);
      const prev = map.get(b.record.device_id);
      if (prev?.detached_at !== undefined) return new Response("device_detached", { status: 409 });
      if (prev && prev.record.dh_pubkey_hex !== b.record.dh_pubkey_hex) return new Response("device_key_changed", { status: 409 });
      map.set(b.record.device_id, { record: b.record, idle_policy: b.idle_policy ?? prev?.idle_policy, last_seen_at: 1 });
      return new Response(null, { status: 200 });
    }
    const revoke = path.match(/^\/identity\/([0-9a-f]+)\/revocations$/);
    if (revoke && req.method === "POST") {
      revoked.push(await req.json());
      return new Response(null, { status: 200 });
    }
    const retire = path.match(/^\/identity\/([0-9a-f]+)\/device-keys\/([0-9a-f]+)\/retire$/);
    if (retire) {
      const r = (await req.json()) as DeviceKeyRetirement;
      retirements.set(r.identity_id, [...(retirements.get(r.identity_id) ?? []), r]);
      devices.get(r.identity_id)?.delete(r.device_id);
      return new Response(null, { status: 200 });
    }
    const idle = path.match(/^\/identity\/([0-9a-f]+)\/device-keys\/([0-9a-f]+)\/idle-policy$/);
    if (idle) {
      const p = (await req.json()) as DeviceIdlePolicy;
      const row = devices.get(p.identity_id)?.get(p.device_id);
      if (!row) return new Response(null, { status: 404 });
      row.idle_policy = p;
      return new Response(null, { status: 200 });
    }
    const who = tokens.get((req.headers.get("authorization") ?? "").replace("Bearer ", ""));
    if (!who) return new Response("no", { status: 401 });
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
      if (failNext.send) return new Response(null, { status: 409 });
      const env = b.encrypted_envelope;
      if (env) {
        const stored = messages.find((m) => m.id === env.message_id);
        if (stored && stored.sender !== who.canonical) return new Response("id_taken", { status: 409 });
        if (stored) return Response.json(stored, { status: 201 });
        const ids = new Set<string>([who.canonical, ...members.filter((m) => devices.has(m))]);
        const out: Record<string, unknown> = {};
        let missing = false;
        const leftOut = b.left_out_devices ?? [];
        const live = new Set<string>();
        for (const m of ids) {
          const l = list(m);
          out[m] = l;
          for (const d of l.devices) {
            live.add(d.record.device_id);
            if (d.record.device_id === env.sender_device_id) continue;
            if (!env.slots.some((s) => s.device_id === d.record.device_id) && !leftOut.includes(d.record.device_id)) missing = true;
          }
        }
        if (leftOut.some((x) => !live.has(x) || env.slots.some((s) => s.device_id === x))) return new Response("left_out_devices", { status: 400 });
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
      if (failNext.answer) return new Response(null, { status: 502 });
      return Response.json(m, { status: 201 });
    }
    if (path === "/conversations/c1/messages") return Response.json(messages);
    return new Response("?", { status: 404 });
  }) as typeof fetch;
  return { fetchImpl, messages, posted, devices, chains, designations, revoked, failNext };
}

type Hub = ReturnType<typeof fakeHub>;

function party(hub: Hub, keys: IdentityKeys, store = new Map<string, string>()) {
  const client = new WavvonClient({ hubUrl: HUB, identity: keys, fetch: hub.fetchImpl, retry: fast, keyStore: store });
  const events: DeviceEvent[] = [];
  client.devices().onEvent((e) => events.push(e));
  return { client, store, dms: client.dms(), events, keys };
}

/** A fresh identity on this device, its chain on the hub and the hub chosen as its home hub. */
async function account(hub: Hub, label = "laptop"): Promise<IdentityKeys> {
  const keys = await IdentityKeys.create({ deviceLabel: label });
  hub.chains.set(keys.identityId, [...keys.controlChain]);
  await publishHomeHubs(keys, [HUB], { fetch: hub.fetchImpl, retry: fast });
  return keys;
}

/** A device linked by `master`: its own subkey and a cert the controller signed. */
async function link(master: IdentityKeys, label = "phone"): Promise<IdentityKeys> {
  const seed = generateSubkeySeed();
  const cert = master.issueCert(publicKeyOfSeed(seed), label, { issuedAt: 1 });
  return IdentityKeys.fromPairing({ subkeySeed: seed, cert, control: master.controlChain, deviceLabel: label, blobKey: master.blobKey });
}

async function setup() {
  const hub = fakeHub();
  const A = await account(hub);
  const B = await account(hub);
  const alice = party(hub, A);
  const bob = party(hub, B);
  await alice.client.devices().start();
  await bob.client.devices().start();
  await alice.dms.createConversation(B.identityId);
  return { hub, alice, bob, A, B };
}

const texts = (ms: { content: { content: string } | null }[]) => ms.map((m) => m.content?.content ?? null);

describe("Dms (envelope v3)", () => {
  it("round trips both ways and across a DH-ratchet step, out of order", async () => {
    const { hub, alice, bob, A } = await setup();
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
    expect(env.sender_pubkey).toBe(A.identityId);
    expect(env.signer_cert?.identity_id).toBe(A.identityId);
  });

  it("sent again under the caller's id, a message is stored once; an id that is someone else's is refused", async () => {
    const { hub, alice, bob } = await setup();
    const id = crypto.randomUUID();
    const first = await alice.dms.sendText("c1", "one", { id });
    const again = await alice.dms.sendText("c1", "one", { id });
    expect(first.id).toBe(id);
    expect(again).toMatchObject({ id, createdAt: first.createdAt });
    expect(hub.messages).toHaveLength(1);
    expect(texts(await bob.dms.messages("c1"))).toEqual(["one"]);
    await alice.dms.sendText("c1", "two");
    expect(texts(await bob.dms.messages("c1"))).toEqual(["one", "two"]);
    await expect(bob.dms.sendText("c1", "mine", { id })).rejects.toMatchObject({ status: 409 });
  });

  it("a refusal with an empty body is the hub's refusal, not a crash", async () => {
    const { hub, alice } = await setup();
    hub.failNext.send = true;
    await expect(alice.dms.sendText("c1", "one")).rejects.toMatchObject({ status: 409 });
  });

  it("a message read twice at the same moment opens both times", async () => {
    const { alice, bob } = await setup();
    await alice.dms.sendText("c1", "one");
    await alice.dms.sendText("c1", "two");
    // Two handles on one store, as an app that opens a conversation while it counts what is unread.
    const other = bob.client.dms();
    const reads = await Promise.all([bob.dms.messages("c1"), other.messages("c1"), bob.dms.messages("c1")]);
    for (const read of reads) expect(texts(read)).toEqual(["one", "two"]);
  });

  it("every device of both users reads and writes: a linked device joins the fan-out", async () => {
    const { hub, alice, bob, A, B } = await setup();
    await alice.dms.sendText("c1", "first");
    const phone = party(hub, await link(A));
    await phone.client.devices().start();
    const bobPhone = party(hub, await link(B));
    await bobPhone.client.devices().start();
    alice.client.devices().invalidate(A.identityId);
    alice.client.devices().invalidate(B.identityId);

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
    const { hub, alice, bob, B } = await setup();
    await alice.dms.sendText("c1", "before");
    // Bob links a phone; Alice's cached list does not have it yet.
    const bobPhone = party(hub, await link(B));
    await bobPhone.client.devices().start();
    const sent = await alice.dms.sendText("c1", "after");
    expect(sent.devices).toBe(2);
    expect(hub.posted.filter((p) => (p as { encrypted_envelope?: { message_id: string } }).encrypted_envelope?.message_id === sent.id)).toHaveLength(2);
    expect(texts(await bobPhone.dms.messages("c1"))).toEqual([null, "after"]);
    expect(((await bobPhone.dms.messages("c1"))[0]!.error as DmError).kind).toBe("not_for_this_device");
    expect(texts(await bob.dms.messages("c1"))).toEqual(["before", "after"]);
    expect(alice.events.some((e) => e.type === "devices_changed")).toBe(true);
  });

  it("does not keep an empty list: the first device is seen at once", async () => {
    const hub = fakeHub();
    const [alice, bob] = [party(hub, await account(hub)), party(hub, await account(hub))];
    await alice.client.devices().start();
    const { identityId } = bob.keys;
    expect((await alice.client.devices().list(identityId)).devices).toHaveLength(0);
    await bob.client.devices().start();
    expect((await alice.client.devices().list(identityId)).devices).toHaveLength(1);
  });

  it("carries a guardian invitation and its acceptance both ways, and drops a guardian object it does not know", async () => {
    const { alice, bob, A, B } = await setup();
    await alice.dms.send("c1", { content: "Will you be my recovery guardian?", guardian: { type: "invitation", identity_id: A.identityId } });
    const acceptance = acceptGuardianRole(B, A.identityId, 7);
    await bob.dms.send("c1", { content: "Accepted", guardian: { type: "acceptance", acceptance } });
    const seenByBob = await bob.dms.messages("c1");
    expect(seenByBob[0]!.content?.guardian).toEqual({ type: "invitation", identity_id: A.identityId });
    const seenByAlice = await alice.dms.messages("c1");
    expect(seenByAlice[0]!.content?.guardian).toEqual({ type: "invitation", identity_id: A.identityId });
    expect(seenByAlice[1]!.content?.guardian).toEqual({ type: "acceptance", acceptance });
    expect((await friendGuardian(A.identityId, acceptance)).friend_id).toBe(B.identityId);
    const odd = decodeDmPlaintext(new TextEncoder().encode(JSON.stringify({ content: "x", guardian: { type: "invitation", identity_id: "not hex" } })));
    expect(odd).toEqual({ content: "x" });
  });

  it("carries a poll, a vote, an event and an answer, and drops one that does not have the shape", async () => {
    const { alice, bob } = await setup();
    const poll = { type: "poll" as const, id: "p1", question: "Sabato?", options: [{ id: "0", text: "Sì" }, { id: "1", text: "No" }], max_choices: 1 };
    await alice.dms.send("c1", { content: "Poll: Sabato?", poll });
    await bob.dms.send("c1", { content: "Voted", poll: { type: "vote", poll_id: "p1", option_ids: ["0"] } });
    const event = { type: "event" as const, id: "e1", title: "Cena", starts_at: 4_000_000_000, location: "Da Mario" };
    await alice.dms.send("c1", { content: "Event: Cena", event });
    await bob.dms.send("c1", { content: "Going", event: { type: "rsvp", event_id: "e1", status: "going" } });
    const seen = await alice.dms.messages("c1");
    expect(seen.map((m) => m.content?.poll ?? m.content?.event)).toEqual([
      poll,
      { type: "vote", poll_id: "p1", option_ids: ["0"] },
      event,
      { type: "rsvp", event_id: "e1", status: "going" },
    ]);
    const odd = (body: object) => decodeDmPlaintext(new TextEncoder().encode(JSON.stringify({ content: "x", ...body })));
    expect(odd({ poll: { ...poll, options: [{ id: "0", text: "solo" }] } })).toEqual({ content: "x" });
    expect(odd({ poll: { ...poll, options: [{ id: "0", text: "a" }, { id: "0", text: "b" }] } })).toEqual({ content: "x" });
    expect(odd({ poll: { ...poll, max_choices: 0 } })).toEqual({ content: "x" });
    expect(odd({ event: { type: "rsvp", event_id: "e1", status: "forse" } })).toEqual({ content: "x" });
    expect(odd({ event: { type: "event", id: "e1", title: "t" } })).toEqual({ content: "x" });
    expect(odd({ poll: { type: "something_new" } })).toEqual({ content: "x" });
  });

  it("names the messages a device could not open, and drops a wrong shape", async () => {
    const { alice, bob } = await setup();
    await alice.dms.send("c1", { content: "I could not open a message", unreadable: ["m1", "m2"] });
    expect((await bob.dms.messages("c1"))[0]!.content?.unreadable).toEqual(["m1", "m2"]);
    const read = (unreadable: unknown) => decodeDmPlaintext(new TextEncoder().encode(JSON.stringify({ content: "x", unreadable })));
    for (const odd of [[], [7], [""], "m1", Array(51).fill("m")]) expect(read(odd)).toEqual({ content: "x" });
  });

  it("carries a sticker with its bytes, and drops one whose hash or shape is wrong", async () => {
    const { alice } = await setup();
    const bytes = new Uint8Array([82, 73, 70, 70, 1, 2, 3, 4]);
    const sticker = {
      name: "wave", mime: "image/webp", data_b64: btoa(String.fromCharCode(...bytes)),
      sha256: bytesToHex(sha256(bytes)), origin_hub_url: "https://hub.example", origin_hub_name: "Hub",
    };
    await alice.dms.send("c1", { content: "Sticker: wave", sticker });
    expect((await alice.dms.messages("c1"))[0]!.content?.sticker).toEqual(sticker);
    const odd = (body: object) => decodeDmPlaintext(new TextEncoder().encode(JSON.stringify({ content: "x", ...body })));
    expect(odd({ sticker: { ...sticker, sha256: "0".repeat(64) } })).toEqual({ content: "x" });
    expect(odd({ sticker: { ...sticker, mime: "text/html" } })).toEqual({ content: "x" });
    expect(odd({ sticker: { ...sticker, origin_hub_url: "javascript:alert(1)" } })).toEqual({ content: "x" });
    expect(odd({ sticker: { ...sticker, origin_hub_name: undefined } })).toEqual({ content: "x" });
  });

  it("reads its own sent messages from the stash, and says when this device has no copy", async () => {
    const { alice, A } = await setup();
    await alice.dms.send("c1", { content: "mine" });
    expect(texts(await alice.dms.messages("c1"))).toEqual(["mine"]);
    for (const k of [...alice.store.keys()]) if (k.startsWith("own/")) alice.store.delete(k);
    const fresh = party({ ...fakeHub(), fetchImpl: alice.client["opts"].fetch! } as Hub, A, alice.store);
    const after = (await fresh.dms.messages("c1"))[0]!;
    expect((after.error as DmError).kind).toBe("not_for_this_device");
  });

  it("a message whose answer was lost is still readable by the one who sent it", async () => {
    const { hub, alice, bob } = await setup();
    hub.failNext.answer = true;
    await expect(alice.dms.send("c1", { content: "did it go?" })).rejects.toThrow();
    hub.failNext.answer = false;
    expect(texts(await alice.dms.messages("c1"))).toEqual(["did it go?"]);
    // An id that belongs to somebody else's message does not show ours there.
    const theirs = await bob.dms.sendText("c1", "from bob");
    await expect(alice.dms.sendText("c1", "mine", { id: theirs.id })).rejects.toThrow();
    expect(texts(await alice.dms.messages("c1"))).toEqual(["did it go?", "from bob"]);
  });

  it("history handed over at pairing renders the rows sealed before the device was linked", async () => {
    const { hub, alice, bob, A } = await setup();
    await bob.dms.sendText("c1", "old news");
    const phone = party(hub, await link(A));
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
    const alice = party(hub, await account(hub));
    const B = await account(hub);
    await alice.client.devices().start();
    await alice.dms.createConversation(B.identityId);
    await expect(alice.dms.sendText("c1", "secret")).rejects.toBeInstanceOf(RecipientHasNoDevicesError);
    expect(hub.posted).toEqual([]);
  });

  it("a transient list failure is the call's error, never read as no devices", async () => {
    const { hub, alice, B } = await setup();
    hub.failNext.listOf = B.identityId;
    await expect(alice.dms.sendText("c1", "x")).rejects.not.toBeInstanceOf(RecipientHasNoDevicesError);
    expect(hub.posted).toEqual([]);
  });

  it("leaves out a known device whose key changed until the user accepts it", async () => {
    const { hub, alice, B } = await setup();
    await alice.dms.sendText("c1", "hello");
    const [row] = [...hub.devices.get(B.identityId)!.values()];
    // The hub serves another key under Bob's device id (it cannot sign one, so Bob's subkey does here).
    const { buildDeviceKeyRecord } = await import("../src/deviceWire.js");
    row!.record = buildDeviceKeyRecord({ signer: B, cert: row!.record.signer_cert, deviceId: row!.record.device_id, dhPubkeyHex: "11".repeat(32), label: row!.record.label, issuedAt: row!.record.issued_at });
    alice.client.devices().invalidate(B.identityId);
    await expect(alice.dms.sendText("c1", "x")).rejects.toBeInstanceOf(RecipientHasNoDevicesError);
    const changed = alice.events.find((e) => e.type === "device_key_changed");
    expect(changed).toMatchObject({ identityId: B.identityId, deviceId: row!.record.device_id });
    await alice.dms.acceptDeviceKey(B.identityId, row!.record.device_id);
    await expect(alice.dms.sendText("c1", "y")).resolves.toMatchObject({ devices: 1 });
  });

  it("a blocked device of two is left out and named, and the other still gets the message", async () => {
    const { hub, alice, B } = await setup();
    const bobPhone = party(hub, await link(B));
    await bobPhone.client.devices().start();
    await alice.dms.sendText("c1", "hello");
    const row = [...hub.devices.get(B.identityId)!.values()].find((r) => r.record.signer_pubkey === B.publicKey)!;
    const { buildDeviceKeyRecord } = await import("../src/deviceWire.js");
    row.record = buildDeviceKeyRecord({ signer: B, cert: row.record.signer_cert, deviceId: row.record.device_id, dhPubkeyHex: "11".repeat(32), label: row.record.label, issuedAt: row.record.issued_at });
    alice.client.devices().invalidate(B.identityId);
    await expect(alice.dms.sendText("c1", "to the phone")).resolves.toMatchObject({ devices: 1 });
    const body = hub.posted.at(-1) as { encrypted_envelope: DmEnvelopeV3; left_out_devices: string[] };
    expect(body.left_out_devices).toEqual([row.record.device_id]);
    expect(body.encrypted_envelope.slots.map((s) => s.device_id)).not.toContain(row.record.device_id);
    expect(texts(await bobPhone.dms.messages("c1"))).toEqual(["hello", "to the phone"]);
  });

  it("refuses a device whose cert is not signed by the identity's controller, so a hub cannot add one", async () => {
    const { hub, alice, B } = await setup();
    await alice.dms.sendText("c1", "hello");
    const stranger = await IdentityKeys.create();
    const forgedCert = stranger.issueCert(publicKeyOfSeed(generateSubkeySeed()), "evil", { issuedAt: 1 });
    const [row] = [...hub.devices.get(B.identityId)!.values()];
    hub.devices.get(B.identityId)!.set("ff".repeat(16), { record: { ...row!.record, device_id: "ff".repeat(16), signer_cert: { ...forgedCert, identity_id: B.identityId } }, last_seen_at: 1 });
    alice.client.devices().invalidate(B.identityId);
    const sent = await alice.dms.sendText("c1", "x").catch((e: unknown) => e);
    expect((hub.posted.at(-1) as { encrypted_envelope: DmEnvelopeV3 }).encrypted_envelope.slots.map((s) => s.device_id)).not.toContain("ff".repeat(16));
    void sent;
  });

  it("an identity conflict (two transfers from one head) blocks the conversation until the user accepts a head", async () => {
    const { hub, alice, B } = await setup();
    const p1 = await link(B, "p1");
    const p2 = await link(B, "p2");
    const t1 = B.signTransfer(p1.offerControllerCandidate(), [p1.publicKey], [], 2);
    const t2 = B.signTransfer(p2.offerControllerCandidate(), [p2.publicKey], [], 2);
    const genesis = hub.chains.get(B.identityId)![0]!;
    hub.chains.set(B.identityId, [genesis, t1]);
    await alice.dms.sendText("c1", "hello");
    alice.client.devices().invalidate(B.identityId);
    hub.chains.set(B.identityId, [genesis, t2]);
    await expect(alice.dms.sendText("c1", "x")).rejects.toBeInstanceOf(IdentityConflictError);
    expect(alice.events.some((e) => e.type === "identity_conflict")).toBe(true);
    expect(await alice.dms.peerIdentityConflict({ id: "c1", conv_type: "dm", members: [alice.keys.identityId, B.identityId] } as never)).toBeInstanceOf(IdentityConflictError);
    await alice.dms.acceptIdentityHead(B.identityId);
    await expect(alice.dms.sendText("c1", "y")).resolves.toBeTruthy();
  });

  it("refuses a chain below the pin and flags the hub as behind", async () => {
    const { hub, alice, B } = await setup();
    const p1 = await link(B, "p1");
    const genesis = hub.chains.get(B.identityId)![0]!;
    const t1 = B.signTransfer(p1.offerControllerCandidate(), [p1.publicKey], [], 2);
    await alice.dms.sendText("c1", "hello");
    hub.chains.set(B.identityId, [genesis, t1]);
    alice.client.devices().invalidate(B.identityId);
    await alice.dms.sendText("c1", "after the transfer");
    alice.client.devices().invalidate(B.identityId);
    hub.chains.set(B.identityId, [genesis]);
    const list = await alice.client.devices().list(B.identityId, { fresh: true });
    expect(list.chain.sequence).toBe(1);
    expect(alice.events.find((e) => e.type === "control_behind")).toMatchObject({ identityId: B.identityId, pinnedSequence: 1, servedSequence: 0 });
    expect(alice.events.some((e) => e.type === "identity_changed" && e.kind === "transfer")).toBe(true);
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
    const hub = fakeHub([...CAPS, "dms.plaintext.v2", "dms.plaintext.signercert"]);
    const A = await account(hub);
    const B = await account(hub);
    const alice = party(hub, A);
    await alice.dms.createConversation(B.identityId);
    await alice.dms.sendPlaintext("c1", "hi");
    const body = hub.posted[0] as { plaintext_signature?: string; plaintext_signer_cert?: SubkeyCert; created_at?: number };
    expect(body.plaintext_signature).toBeTruthy();
    // The hub's clock, not this device's.
    expect(body.created_at).toBe(5_000);
  });
});

describe("Devices", () => {
  it("publishes nothing and designates no home hub by itself: no home hub is NoHomeHubError", async () => {
    const hub = fakeHub();
    const keys = await IdentityKeys.create();
    const alice = party(hub, keys);
    await expect(alice.client.devices().start()).rejects.toBeInstanceOf(NoHomeHubError);
    expect(hub.designations.size).toBe(0);
    expect(hub.devices.size).toBe(0);
  });

  it("gives voice a signed record with no home hub, publishing and designating nothing", async () => {
    const hub = fakeHub();
    const keys = await IdentityKeys.create();
    hub.chains.set(keys.identityId, [...keys.controlChain]);
    const alice = party(hub, keys);
    const record = await alice.client.devices().voiceRecord();
    expect(record.identity_id).toBe(keys.identityId);
    expect(record.device_id).toBe((await alice.client.devices().ownKey()).deviceId);
    expect(hub.designations.size).toBe(0);
    expect(hub.devices.size).toBe(0);
  });

  it("gives voice the published record once a home hub exists", async () => {
    const { hub, alice, A } = await setup();
    const record = await alice.client.devices().voiceRecord();
    expect(hub.devices.get(A.identityId)!.has(record.device_id)).toBe(true);
  });

  it("follows dm_devices_changed: the list is read again and the change is announced", async () => {
    const { hub, alice, B } = await setup();
    await alice.dms.sendText("c1", "hi");
    const handlers = new Map<string, (ev: never) => void>();
    const stream = { on: (t: string, fn: (ev: never) => void) => (handlers.set(t, fn), () => {}) } as never;
    await alice.client.devices().start(stream);
    const bobPhone = party(hub, await link(B));
    await bobPhone.client.devices().start();
    handlers.get("dm_devices_changed")!({ type: "dm_devices_changed", master: B.identityId } as never);
    for (let i = 0; i < 50 && !alice.events.some((e) => e.type === "device_added"); i++) await new Promise((r) => setTimeout(r, 5));
    expect(alice.events.some((e) => e.type === "devices_changed")).toBe(true);
    expect(alice.events.find((e) => e.type === "device_added")).toMatchObject({ identityId: B.identityId, own: false });
    expect(handlers.has("identity_control_changed")).toBe(true);
    alice.client.devices().stop();
  });

  it("signs an idle limit only when asked: reading the list signs nothing", async () => {
    const { hub, alice, A } = await setup();
    const phone = party(hub, await link(A));
    await phone.client.devices().start();
    const phoneId = (await phone.client.devices().ownKey()).deviceId;
    await alice.client.devices().list(A.identityId, { fresh: true });
    const row = hub.devices.get(A.identityId)!.get(phoneId)!;
    expect(row.idle_policy).toBeUndefined();
    expect(await alice.client.devices().idleDays(phoneId)).toBe(0);
    await alice.client.devices().setIdleDays(phoneId, 90);
    expect(row.idle_policy?.max_idle_days).toBe(90);
    await alice.client.devices().setIdleDays(phoneId, 30);
    expect(row.idle_policy?.max_idle_days).toBe(30);
    expect(row.idle_policy?.sequence).toBe(2);
    // The master device itself is never detached for being idle, and a linked device cannot set limits.
    const own = (await alice.client.devices().ownKey()).deviceId;
    await expect(alice.client.devices().setIdleDays(own, 7)).rejects.toThrow(/never detached/);
    await expect(phone.client.devices().setIdleDays(phoneId, 7)).rejects.toThrow(/only the master/);
  });

  it("a detached linked device is told so and keeps its key until the program retires it", async () => {
    const { hub, A } = await setup();
    const phone = party(hub, await link(A));
    await phone.client.devices().start();
    const before = await phone.client.devices().ownKey();
    hub.devices.get(A.identityId)!.get(before.deviceId)!.detached_at = 5;
    const err = await phone.client.devices().seen().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceDetachedError);
    expect((err as DeviceDetachedError).mustRelink).toBe(true);
    expect(phone.events.find((e) => e.type === "device_detached")).toMatchObject({ deviceId: before.deviceId, mustRelink: true });
    expect(phone.store.get("device/self")).toBeDefined();
    expect(hub.revoked).toEqual([]);
  });

  it("the master revokes nothing on its own: a device its hubs detached stays in list.detached", async () => {
    const { hub, alice, A } = await setup();
    const phone = party(hub, await link(A));
    await phone.client.devices().start();
    const phoneId = (await phone.client.devices().ownKey()).deviceId;
    hub.devices.get(A.identityId)!.get(phoneId)!.detached_at = 5;
    const list = await alice.client.devices().list(A.identityId, { fresh: true });
    expect(list.detached.map((d) => d.record.device_id)).toContain(phoneId);
    expect(hub.revoked).toEqual([]);
  });

  it("a device that retired itself is in list.retired for the master that had seen it, though the hub dropped its record", async () => {
    const { hub, alice, A } = await setup();
    const phone = party(hub, await link(A));
    await phone.client.devices().start();
    const phoneId = (await phone.client.devices().ownKey()).deviceId;
    await alice.client.devices().list(A.identityId, { fresh: true });
    await phone.client.devices().retire();
    const list = await alice.client.devices().list(A.identityId, { fresh: true });
    expect(list.devices.map((d) => d.record.device_id)).not.toContain(phoneId);
    expect(list.retired).toContain(phoneId);
    // One that never saw the record cannot check the device's own signature.
    const stranger = party(hub, A);
    const theirs = await stranger.client.devices().list(A.identityId, { fresh: true });
    expect(theirs.retired).not.toContain(phoneId);
  });

  it("the master unlinks a device: its DM key is retired and its subkey revoked; a linked device may only remove itself", async () => {
    const { hub, alice, A } = await setup();
    const phone = party(hub, await link(A));
    await phone.client.devices().start();
    const phoneId = (await phone.client.devices().ownKey()).deviceId;
    await alice.client.devices().list(A.identityId, { fresh: true });
    await alice.client.devices().unlink(phone.keys.publicKey);
    const list = await alice.client.devices().list(A.identityId, { fresh: true });
    expect(list.devices.map((d) => d.record.device_id)).not.toContain(phoneId);
    expect(list.retired).toContain(phoneId);
    expect(hub.revoked).toMatchObject([{ identity_id: A.identityId, control_seq: 0, subkey_pubkey: phone.keys.publicKey }]);
    expect(list.devices.find((d) => d.record.signer_pubkey === A.publicKey)?.isMaster).toBe(true);
    const tablet = party(hub, await link(A, "tablet"));
    await tablet.client.devices().start();
    const ownId = (await alice.client.devices().ownKey()).deviceId;
    await expect(tablet.client.devices().retire(ownId)).rejects.toThrow(/only the master/);
    await expect(tablet.client.devices().retire()).resolves.toMatchObject({ signer_pubkey: tablet.keys.publicKey });
    expect(tablet.store.get("device/self")).toBeUndefined();
  });
});
