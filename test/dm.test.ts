import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex as bytesToHexForTest } from "../src/bytes.js";
import {
  buildSubkeyCert,
  masterSeedFromEntropy,
  DhKeyChangedError,
  DmError,
  Dms,
  RecipientHasNoKeyError,
  WavvonClient,
  deviceIdentity,
  dhKeySigningBytes,
  identityFromSeed,
  subkeyCertSigningBytes,
  verifyDmEnvelope,
  type Identity,
} from "../src/index.js";

const fast = { baseDelayMs: 1, maxDelayMs: 1, maxAttempts: 2 };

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

function fakeHub(caps: string[] = [], canonicalOf = new Map<string, string>()) {
  const dhKeys = new Map<string, unknown>();
  const messages: Stored[] = [];
  const tokens = new Map<string, string>();
  const posted: unknown[] = [];
  let n = 0;
  const conv = (members: string[]) => ({ id: "c1", conv_type: "dm", members });
  let members: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);
    const path = url.pathname;
    if (path === "/info") return Response.json({ public_key: "aa", capabilities: caps });
    if (path === "/auth/challenge") return Response.json({ challenge: "00".repeat(32), scheme: "tagged-v1" });
    if (path === "/auth/verify") {
      const body = (await req.json()) as { public_key: string; subkey_cert?: { master_pubkey: string } };
      const canonical = canonicalOf.get(body.public_key) ?? body.subkey_cert?.master_pubkey ?? body.public_key;
      const token = `t${++n}`;
      tokens.set(token, canonical);
      return Response.json({ token, scope: "member", canonical_pubkey: canonical });
    }
    const who = tokens.get((req.headers.get("authorization") ?? "").replace("Bearer ", ""));
    if (!who) return new Response("no", { status: 401 });
    const dh = path.match(/^\/identity\/([0-9a-f]+)\/dh-key$/);
    if (dh) {
      if (req.method === "PUT") {
        dhKeys.set(dh[1]!, await req.json());
        return new Response(null, { status: 200 });
      }
      const rec = dhKeys.get(dh[1]!);
      return rec ? Response.json(rec) : new Response(null, { status: 404 });
    }
    if (path === "/conversations" && req.method === "POST") {
      const b = (await req.json()) as { members: string[] };
      members = [who, ...b.members];
      return Response.json(conv(members), { status: 201 });
    }
    if (path === "/conversations") return Response.json([conv(members), { id: "g", conv_type: "group", members: ["a", "b", "c"] }]);
    if (path === "/conversations/c1") return Response.json(conv(members));
    if (path === "/conversations/c1/messages" && req.method === "POST") {
      const b = (await req.json()) as { encrypted_envelope?: unknown; content?: string };
      posted.push(b);
      const m: Stored = {
        id: `m${messages.length + 1}`,
        conversation_id: "c1",
        sender: who,
        sender_name: null,
        content: b.encrypted_envelope ? "[encrypted]" : (b.content ?? ""),
        created_at: 100 + messages.length,
        attachments: [],
        delivery_failed: false,
        is_encrypted: !!b.encrypted_envelope,
        encrypted_envelope: b.encrypted_envelope ?? null,
      };
      messages.push(m);
      return Response.json(m, { status: 201 });
    }
    if (path === "/conversations/c1/messages") return Response.json(messages);
    return new Response("?", { status: 404 });
  }) as typeof fetch;
  return { fetchImpl, dhKeys, messages, posted };
}

function party(hub: ReturnType<typeof fakeHub>, identity: Identity, store = new Map<string, string>()) {
  const client = new WavvonClient({ hubUrl: "http://hub", identity, fetch: hub.fetchImpl, retry: fast });
  return { client, store, dms: new Dms(client, { store }) };
}

const A = identityFromSeed("0a".repeat(32));
const B = identityFromSeed("0b".repeat(32));

async function twoParties() {
  const hub = fakeHub();
  const alice = party(hub, A);
  const bob = party(hub, B);
  await alice.client.publishDhKey();
  await bob.client.publishDhKey();
  await alice.dms.createConversation(B.publicKey);
  return { hub, alice, bob };
}

describe("Dms", () => {
  it("round trips both ways and across a DH ratchet step, out of order", async () => {
    const { hub, alice, bob } = await twoParties();
    await alice.dms.sendText("c1", "one");
    await alice.dms.sendText("c1", "two");
    const [m1, m2] = [hub.messages[0]!, hub.messages[1]!];
    hub.messages.length = 0;
    hub.messages.push(m2, m1);
    const read = await bob.dms.messages("c1");
    expect(read.map((m) => m.content?.content)).toEqual(["two", "one"]);
    await bob.dms.sendText("c1", "reply");
    await alice.dms.sendText("c1", "again");
    const seenByAlice = await alice.dms.messages("c1");
    const reply = seenByAlice.find((m) => m.sender === B.publicKey)!;
    expect(reply.content?.content).toBe("reply");
    const bobRead = await bob.dms.messages("c1");
    expect(bobRead.find((m) => m.id === "m4")?.content?.content).toBe("again");
  });

  it("reads its own sent messages from the stash and says so when there is none", async () => {
    const { alice } = await twoParties();
    await alice.dms.send("c1", { content: "mine" });
    expect((await alice.dms.messages("c1"))[0]!.content?.content).toBe("mine");
    alice.store.clear();
    const after = (await alice.dms.messages("c1"))[0]!;
    expect(after.error).toBeInstanceOf(DmError);
    expect((after.error as DmError).kind).toBe("own_message");
  });

  it("reads the same message twice (the plaintext is kept)", async () => {
    const { alice, bob } = await twoParties();
    await alice.dms.sendText("c1", "x");
    expect((await bob.dms.messages("c1"))[0]!.content?.content).toBe("x");
    expect((await bob.dms.messages("c1"))[0]!.content?.content).toBe("x");
  });

  it("poll hands out each message once; skipExisting drops the backlog", async () => {
    const { alice, bob } = await twoParties();
    await alice.dms.sendText("c1", "old");
    await bob.dms.skipExisting("c1");
    await alice.dms.sendText("c1", "new");
    expect((await bob.dms.poll("c1")).map((m) => m.content?.content)).toEqual(["new"]);
    expect(await bob.dms.poll("c1")).toEqual([]);
  });

  it("refuses to send when the recipient has no key, and never in the clear", async () => {
    const hub = fakeHub();
    const alice = party(hub, A);
    await alice.client.publishDhKey();
    await alice.dms.createConversation(B.publicKey);
    await expect(alice.dms.sendText("c1", "secret")).rejects.toBeInstanceOf(RecipientHasNoKeyError);
    expect(hub.posted).toEqual([]);
  });

  it("refuses a transient key lookup failure rather than reading it as no key", async () => {
    const { hub, alice } = await twoParties();
    const flaky = party({ ...hub, fetchImpl: (async (i: RequestInfo | URL, init?: RequestInit) => {
      const req = i instanceof Request ? i : new Request(String(i), init);
      if (new URL(req.url).pathname.includes("/dh-key") && req.method === "GET") return new Response(null, { status: 503 });
      return hub.fetchImpl(i, init);
    }) as typeof fetch }, A);
    void alice;
    await expect(flaky.dms.sendText("c1", "x")).rejects.not.toBeInstanceOf(RecipientHasNoKeyError);
    expect(hub.posted).toEqual([]);
  });

  it("refuses a changed DH key until it is accepted", async () => {
    const { hub, alice } = await twoParties();
    await alice.dms.sendText("c1", "first");
    const other = identityFromSeed("0c".repeat(32));
    const dh = other.dhPublicKey!;
    const rec = {
      dh_pubkey_hex: dh,
      signature_hex: bytesToHexForTest(B.sign(dhBytes(B.publicKey, dh))),
    };
    hub.dhKeys.set(B.publicKey, rec);
    await expect(alice.dms.peerKeyChanged({ id: "c1", conv_type: "dm", members: [A.publicKey, B.publicKey] })).resolves.toBe(B.publicKey);
    alice.store.delete("dr/c1");
    await expect(alice.dms.sendText("c1", "second")).rejects.toBeInstanceOf(DhKeyChangedError);
    await alice.dms.acceptDhKey(B.publicKey);
    await expect(alice.dms.sendText("c1", "second")).resolves.toBeDefined();
  });

  it("refuses a changed DH key on a conversation that already has a session", async () => {
    const { hub, alice } = await twoParties();
    await alice.dms.sendText("c1", "first");
    expect(alice.store.has("dr/c1")).toBe(true);
    const other = identityFromSeed("0c".repeat(32));
    const dh = other.dhPublicKey!;
    hub.dhKeys.set(B.publicKey, { dh_pubkey_hex: dh, signature_hex: bytesToHexForTest(B.sign(dhBytes(B.publicKey, dh))) });
    await expect(alice.dms.sendText("c1", "second")).rejects.toBeInstanceOf(DhKeyChangedError);
    expect(hub.posted).toHaveLength(1);
    await alice.dms.acceptDhKey(B.publicKey);
    await expect(alice.dms.sendText("c1", "second")).resolves.toBeDefined();
    expect(hub.posted).toHaveLength(2);
  });

  it("keeps sending on its session when the peer's key record is gone", async () => {
    const { hub, alice } = await twoParties();
    await alice.dms.sendText("c1", "first");
    hub.dhKeys.delete(B.publicKey);
    await expect(alice.dms.sendText("c1", "second")).resolves.toBeDefined();
  });

  it("rejects an envelope the named sender did not sign, without touching the ratchet", async () => {
    const { hub, alice, bob } = await twoParties();
    await alice.dms.sendText("c1", "x");
    const env = hub.messages[0]!.encrypted_envelope as { signature_hex: string };
    env.signature_hex = "00".repeat(64);
    const m = (await bob.dms.messages("c1"))[0]!;
    expect((m.error as DmError).kind).toBe("not_signed_by_sender");
    expect(bob.store.has("dr/c1")).toBe(false);
  });

  it("lists only direct conversations", async () => {
    const { alice } = await twoParties();
    expect((await alice.dms.conversations()).map((c) => c.id)).toEqual(["c1"]);
  });

  it("lists with the capabilities the client already holds, without reading /info", async () => {
    const hub = fakeHub(["list.cursor.lists"]);
    const infoReads = { n: 0 };
    const counting = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (new URL(url).pathname === "/info") infoReads.n++;
      return hub.fetchImpl(input, init);
    }) as typeof fetch;
    const login = await new WavvonClient({ hubUrl: "http://hub", identity: A, fetch: hub.fetchImpl, retry: fast }).login();
    const client = new WavvonClient({
      hubUrl: "http://hub",
      identity: A,
      session: login,
      capabilities: ["list.cursor.lists"],
      fetch: counting,
      retry: fast,
    });
    await new Dms(client).conversations();
    expect(infoReads.n).toBe(0);
  });

  it("re-reads capabilities after hub_updated, and only then", async () => {
    const hub = fakeHub(["list.cursor.lists"]);
    const infoReads = { n: 0 };
    const counting = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (new URL(url).pathname === "/info") infoReads.n++;
      return hub.fetchImpl(input, init);
    }) as typeof fetch;
    const sockets: { onmessage: ((ev: { data: unknown }) => void) | null }[] = [];
    class Socket {
      readyState = 1;
      onopen = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onclose = null;
      onerror = null;
      constructor(readonly url: string) {
        sockets.push(this);
      }
      send() {}
      close() {}
    }
    const client = new WavvonClient({ hubUrl: "http://hub", identity: A, fetch: counting, retry: fast, WebSocket: Socket });
    const dms = new Dms(client);
    await dms.conversations();
    expect(infoReads.n).toBe(1);
    await dms.conversations();
    expect(infoReads.n).toBe(1);

    const stream = client.connect();
    await new Promise((r) => setTimeout(r, 15));
    const frame = (o: unknown) => sockets[0]!.onmessage?.({ data: JSON.stringify(o) });
    frame({ type: "hello", live_seq: 0 });
    frame({ type: "hub_updated" });
    stream.close();
    await dms.conversations();
    expect(infoReads.n).toBe(2);
    await dms.conversations();
    expect(infoReads.n).toBe(2);
  });

  it("sends the explicit plaintext DM signed, and send never does", async () => {
    const hub = fakeHub(["dms.plaintext.v2"]);
    const alice = party(hub, A);
    await alice.dms.createConversation(B.publicKey);
    await alice.dms.sendPlaintext("c1", "hi");
    const body = hub.posted[0] as { plaintext_signature: string; message_id: string; created_at: number };
    expect(body.plaintext_signature).toHaveLength(128);
    expect(body.message_id).toBeTruthy();
  });

  describe("a paired device", () => {
    const masterSeed = "0d".repeat(32);
    const master = identityFromSeed(masterSeed);
    const deviceSeed = "0e".repeat(32);
    const devPub = identityFromSeed(deviceSeed).publicKey;
    const unsigned = {
      master_pubkey: master.publicKey,
      subkey_pubkey: devPub,
      device_label: "phone",
      issued_at: 1,
      not_after: null,
      fallback_hubs: [] as string[],
    };
    const cert = { ...unsigned, signature: bytesToHexForTest(ed25519.sign(subkeyCertSigningBytes(unsigned), hexOf(masterSeed))) };

    it("sends under the canonical key with its cert, and the peer verifies and reads it", async () => {
      const hub = fakeHub();
      const dev = deviceIdentity({ seed: deviceSeed, subkeyCert: cert, dhScalar: scalarOf(masterSeed) });
      const phone = party(hub, dev);
      const bob = party(hub, B);
      await bob.client.publishDhKey();
      await phone.client.publishDhKey({ as: master_signer(masterSeed) });
      await phone.dms.createConversation(B.publicKey);
      await phone.dms.sendText("c1", "from the phone");
      const env = hub.posted.length && (hub.messages[0]!.encrypted_envelope as { sender_pubkey: string; signer_cert?: unknown });
      expect(env).toMatchObject({ sender_pubkey: master.publicKey });
      expect((env as { signer_cert?: unknown }).signer_cert).toBeDefined();
      expect((await bob.dms.messages("c1"))[0]!.content?.content).toBe("from the phone");
      expect(hub.dhKeys.has(master.publicKey)).toBe(true);
    });

    describe("whose canonical key is not the master", () => {
      const entropy = "1a".repeat(32);
      const account = identityFromSeed(entropy);
      const sub = identityFromSeed("1b".repeat(32));
      const mkCert = (e: string) =>
        buildSubkeyCert({
          masterSeed: masterSeedFromEntropy(e),
          subkeyPubkey: sub.publicKey,
          deviceLabel: "phone",
          issuedAt: 1,
          notAfter: null,
        });

      async function setup(certOf = mkCert(entropy)) {
        const hub = fakeHub([], new Map([[sub.publicKey, account.publicKey]]));
        const phone = party(hub, deviceIdentity({ seed: "1b".repeat(32), subkeyCert: certOf, dhScalar: scalarOf(entropy) }));
        const bob = party(hub, B);
        await bob.client.publishDhKey();
        await phone.client.publishDhKey({ as: account });
        await phone.dms.createConversation(B.publicKey);
        await phone.dms.sendText("c1", "from the phone");
        return { hub, bob };
      }

      it("reads a message whose cert master is not the sender, and pins that master", async () => {
        const { hub, bob } = await setup();
        const env = hub.messages[0]!.encrypted_envelope as { sender_pubkey: string; signer_cert: { master_pubkey: string } };
        expect(env.sender_pubkey).toBe(account.publicKey);
        expect(env.signer_cert.master_pubkey).not.toBe(account.publicKey);
        expect((await bob.dms.messages("c1"))[0]!.content?.content).toBe("from the phone");
        expect(bob.store.get(`master/${account.publicKey}`)).toBe(env.signer_cert.master_pubkey);
      });

      it("refuses a different master once one is pinned for that sender", async () => {
        const { hub, bob } = await setup();
        bob.store.set(`master/${account.publicKey}`, "ee".repeat(32));
        expect((await bob.dms.messages("c1"))[0]!.error).toMatchObject({ kind: "not_signed_by_sender" });
        void hub;
      });

      describe("linked after the conversation started", () => {
        async function people(bobStarts: boolean) {
          const hub = fakeHub([], new Map([[sub.publicKey, account.publicKey]]));
          const laptop = party(hub, account);
          const bob = party(hub, B);
          await bob.client.publishDhKey();
          await laptop.client.publishDhKey();
          if (bobStarts) await bob.dms.createConversation(account.publicKey);
          else await laptop.dms.createConversation(B.publicKey);
          const first = bobStarts ? bob : laptop;
          const second = bobStarts ? laptop : bob;
          await first.dms.sendText("c1", "hello");
          await second.dms.messages("c1");
          await second.dms.sendText("c1", "hi back");
          await first.dms.messages("c1");
          await first.dms.sendText("c1", "how are you");
          await second.dms.messages("c1");
          // Linked now: a store of its own, the same static DH key.
          const phone = party(hub, deviceIdentity({ seed: "1b".repeat(32), subkeyCert: mkCert(entropy), dhScalar: scalarOf(entropy) }));
          return { hub, laptop, bob, phone };
        }

        const text = async (p: { dms: Dms }, id: string) =>
          (await p.dms.messages("c1")).find((m) => m.id === id)?.content?.content;
        const last = (hub: ReturnType<typeof fakeHub>) => hub.messages[hub.messages.length - 1]!.id;

        for (const bobStarts of [false, true]) {
          it(`reads both ways from the new device, then from the old one again (${bobStarts ? "peer" : "we"} started)`, async () => {
            const { hub, laptop, bob, phone } = await people(bobStarts);
            await phone.dms.messages("c1");
            await phone.dms.sendText("c1", "from the phone");
            expect(await text(bob, last(hub))).toBe("from the phone");
            await bob.dms.sendText("c1", "to the phone");
            expect(await text(phone, last(hub))).toBe("to the phone");
            await phone.dms.sendText("c1", "phone again");
            expect(await text(bob, last(hub))).toBe("phone again");

            await laptop.dms.messages("c1");
            await laptop.dms.sendText("c1", "from the laptop");
            expect(await text(bob, last(hub))).toBe("from the laptop");
            await bob.dms.sendText("c1", "to the laptop");
            expect(await text(laptop, last(hub))).toBe("to the laptop");
          });
        }

        it("keeps working after the peer reads the whole history again from its store", async () => {
          const { hub, bob, phone } = await people(false);
          await phone.dms.sendText("c1", "from the phone");
          await bob.dms.messages("c1");
          // A restart: the in-memory plaintext cache is gone, the store is not.
          const again = party(hub, B, new Map(bob.store));
          await again.dms.messages("c1");
          await again.dms.sendText("c1", "to the phone");
          expect(await text(phone, last(hub))).toBe("to the phone");
        });

        it("does not let the first message displace a session kept from before dr-alt existed", async () => {
          const { hub, laptop, bob } = await people(false);
          const legacy = new Map(bob.store);
          legacy.delete("dr-alt/c1");
          const again = party(hub, B, legacy);
          await again.dms.messages("c1");
          await again.dms.sendText("c1", "still on the old session");
          expect(await text(laptop, last(hub))).toBe("still on the old session");
        });
      });

      it("still requires the cert to be signed by its master and the envelope by its subkey", async () => {
        const { hub, bob } = await setup();
        const env = hub.messages[0]!.encrypted_envelope as { signer_cert: { signature: string }; signature_hex: string };
        const goodCertSig = env.signer_cert.signature;
        env.signer_cert.signature = "00".repeat(64);
        expect((await bob.dms.messages("c1"))[0]!.error).toMatchObject({ kind: "not_signed_by_sender" });
        env.signer_cert.signature = goodCertSig;
        env.signature_hex = "00".repeat(64);
        expect(verifyDmEnvelope("c1", env as never, account.publicKey)).toBe(false);
      });
    });
  });
});

function hexOf(s: string): Uint8Array {
  return Uint8Array.from(s.match(/../g)!.map((h) => parseInt(h, 16)));
}
function master_signer(seed: string) {
  return identityFromSeed(seed);
}
function scalarOf(seedHex: string): Uint8Array {
  const s = sha512(hexOf(seedHex)).slice(0, 32);
  s[0]! &= 248;
  s[31]! &= 127;
  s[31]! |= 64;
  return s;
}
const dhBytes = dhKeySigningBytes;
