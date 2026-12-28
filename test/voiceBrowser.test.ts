import { afterEach, describe, expect, it, vi } from "vitest";
import {
  UnsupportedByHubError,
  Voice,
  WavvonClient,
  browserTransport,
  identityFromSeed,
  resolveTransport,
  voicePacketOpen,
  type ClientMessage,
  type EventStream,
  type VoiceEvent,
  type WsEvent,
} from "../src/index.js";

class FakeChannel extends EventTarget {
  listeners = 0;
  get listenerCount() {
    return this.listeners;
  }
  override addEventListener(...a: Parameters<EventTarget["addEventListener"]>) {
    this.listeners++;
    super.addEventListener(...a);
  }
  binaryType = "blob";
  readyState = "connecting";
  sent: Uint8Array[] = [];
  send(d: Uint8Array) {
    this.sent.push(d);
  }
  close() {
    this.readyState = "closed";
    this.dispatchEvent(new Event("close"));
  }
  open() {
    this.readyState = "open";
    this.dispatchEvent(new Event("open"));
  }
}

class FakePeer extends EventTarget {
  static last: FakePeer;
  channel = new FakeChannel();
  iceGatheringState = "new";
  connectionState = "new";
  localDescription: { sdp: string } | null = null;
  remote: { type: string; sdp: string } | undefined;
  closed = false;
  config: unknown;
  channelInit: unknown;
  constructor(config?: unknown) {
    super();
    this.config = config;
    FakePeer.last = this;
  }
  createDataChannel(_label: string, init: unknown) {
    this.channelInit = init;
    return this.channel;
  }
  async createOffer() {
    return { type: "offer", sdp: "v=0 fake" };
  }
  async setLocalDescription(d: { sdp: string }) {
    this.localDescription = { sdp: `${d.sdp} candidates` };
    setTimeout(() => {
      this.iceGatheringState = "complete";
      this.dispatchEvent(new Event("icegatheringstatechange"));
    }, 0);
  }
  async setRemoteDescription(d: { type: string; sdp: string }) {
    this.remote = d;
    setTimeout(() => this.channel.open(), 0);
  }
  close() {
    this.closed = true;
  }
}

const stubDevices = { ownSecret: async () => new Uint8Array(32).fill(7), checkPresented: async () => "ok" } as unknown as import("../src/deviceKeys.js").Devices;
const stubRecord = { device_id: "ab".repeat(16) } as import("../src/deviceWire.js").DeviceKeyRecord;

const fakeTransport = () => browserTransport(FakePeer as never);

afterEach(() => vi.unstubAllGlobals());

describe("browserTransport", () => {
  it("negotiates the one voice channel and offers only after ICE gathering", async () => {
    const offer = await fakeTransport().createOffer();
    expect(offer.sdp).toBe("v=0 fake candidates");
    expect(FakePeer.last.channelInit).toEqual({ negotiated: true, id: 0, ordered: false, maxRetransmits: 0 });
    expect(FakePeer.last.channel.binaryType).toBe("arraybuffer");

    const got: Uint8Array[] = [];
    let closed = 0;
    const link = await offer.accept("answer-sdp", { onMessage: (p) => got.push(p), onClose: () => closed++ });
    expect(FakePeer.last.remote).toEqual({ type: "answer", sdp: "answer-sdp" });

    link.send(Uint8Array.of(1, 2, 3));
    expect(FakePeer.last.channel.sent).toEqual([Uint8Array.of(1, 2, 3)]);

    const m = new Event("message") as Event & { data: unknown };
    m.data = Uint8Array.of(9, 8).buffer;
    FakePeer.last.channel.dispatchEvent(m);
    expect(got).toEqual([Uint8Array.of(9, 8)]);

    FakePeer.last.channel.close();
    expect(closed).toBe(1);
    link.close();
    expect(closed).toBe(1);
    expect(FakePeer.last.closed).toBe(true);
  });

  it("calls onChannel synchronously, before any await, and closes the peer even if the channel cannot close", async () => {
    let seen: unknown;
    const pending = fakeTransport().createOffer({ onChannel: (c) => ((seen = c), true) });
    expect(seen).toBe(FakePeer.last.channel);
    const offer = await pending;
    FakePeer.last.channel.close = () => {
      throw new Error("detached");
    };
    offer.close();
    expect(FakePeer.last.closed).toBe(true);
  });

  it("does not send before the channel is open", async () => {
    const offer = await fakeTransport().createOffer();
    const link = await offer.accept("a", { onMessage: () => {}, onClose: () => {} });
    FakePeer.last.channel.readyState = "closing";
    link.send(Uint8Array.of(1));
    expect(FakePeer.last.channel.sent).toEqual([]);
  });

  it("is chosen by auto when RTCPeerConnection exists, and says so when it does not", async () => {
    vi.stubGlobal("RTCPeerConnection", FakePeer);
    const offer = await resolveTransport("auto").createOffer();
    expect(offer.sdp).toContain("candidates");
    vi.unstubAllGlobals();
    await expect(browserTransport().createOffer()).rejects.toThrow(/RTCPeerConnection/);
  });
});

class FakeStream {
  state = "open";
  sent: ClientMessage[] = [];
  closed = false;
  handlers = new Set<(ev: WsEvent) => void>();
  on(_type: string, fn: (ev: WsEvent) => void) {
    this.handlers.add(fn);
    return () => this.handlers.delete(fn);
  }
  onStateChange() {
    return () => {};
  }
  send(m: ClientMessage) {
    this.sent.push(m);
    const raw = m as unknown as Record<string, unknown>;
    if (m.type === "voice_join") {
      setTimeout(
        () =>
          this.push({
            type: "voice_joined",
            channel_id: raw.channel_id,
            sender_id: 7,
            participants: [],
            voice_token: "tok",
          } as unknown as WsEvent),
        0,
      );
    }
    if (m.type === "voice_rtc_offer") {
      setTimeout(() => this.push({ type: "voice_rtc_answer", sdp: "answer" } as WsEvent), 0);
    }
  }
  close() {
    this.closed = true;
  }
  push(ev: WsEvent) {
    for (const h of [...this.handlers]) h(ev);
  }
}

async function joined() {
  const stream = new FakeStream();
  const me = identityFromSeed("0a".repeat(32));
  const client = { identity: me, canonicalPubkey: me.publicKey, rest: {} } as unknown as WavvonClient;
  const voice = new Voice(client, stream as unknown as EventStream, "ch1", stubDevices, stubRecord, {
    ownsStream: false,
    transport: fakeTransport(),
  });
  await voice.start();
  return { stream, voice };
}

describe("Voice on a lent socket", () => {
  it("joins without waiting for a hello, and leaves the socket open", async () => {
    const { stream, voice } = await joined();
    expect(stream.sent.map((m) => m.type)).toEqual(["voice_join", "voice_rtc_offer"]);
    expect(voice.senderId).toBe(7);
    await voice.leave();
    expect(stream.sent.at(-1)).toEqual({ type: "voice_leave", channel_id: "ch1" });
    expect(stream.closed).toBe(false);
    expect(stream.handlers.size).toBe(0);
  });

  it("sends whisper, self state and move frames", async () => {
    const { stream, voice } = await joined();
    voice.startWhisper([{ type: "user", id: "pk" }]);
    voice.stopWhisper();
    voice.setWhisperOptout(true);
    voice.setSelfState(true, false);
    voice.requestMove("pk", "ch2");
    expect(stream.sent.slice(2)).toEqual([
      { type: "voice_whisper_start", targets: [{ type: "user", id: "pk" }] },
      { type: "voice_whisper_stop" },
      { type: "voice_whisper_optout", enabled: true },
      { type: "voice_self_state", channel_id: "ch1", muted: true, deafened: false },
      { type: "voice_move", target_pubkey: "pk", target_channel_id: "ch2", event_id: undefined },
    ]);
    await voice.leave();
  });

  it("turns floor, pins, self state and whisper pushes into events", async () => {
    const { stream, voice } = await joined();
    const push = (o: object) => stream.push(o as WsEvent);
    push({ type: "voice_hands", channel_id: "ch1", public_keys: ["a"] });
    push({ type: "voice_pins", channel_id: "ch1", public_keys: ["b"] });
    push({ type: "voice_participant_self_state", channel_id: "ch1", public_key: "c", muted: true, deafened: false });
    push({ type: "voice_whisper_started", sender_pubkey: "d" });
    push({ type: "voice_whisper_stopped", sender_pubkey: "d" });
    push({ type: "voice_hands", channel_id: "other", public_keys: ["x"] });
    const seen: VoiceEvent[] = [];
    for (let i = 0; i < 5; i++) seen.push((await voice.next())!);
    expect(seen).toEqual([
      { type: "hands", publicKeys: ["a"] },
      { type: "pins", publicKeys: ["b"] },
      { type: "self_state", publicKey: "c", muted: true, deafened: false },
      { type: "whisper", publicKey: "d", active: true },
      { type: "whisper", publicKey: "d", active: false },
    ]);
    await voice.leave();
  });

  it("reaches floor and pins over REST", async () => {
    const calls: string[] = [];
    const ok = { response: new Response(null, { status: 204 }) };
    const rest = {
      POST: async (p: string, o: { params: { path: Record<string, string> } }) => (calls.push(`POST ${p} ${o.params.path.pubkey}`), ok),
      DELETE: async (p: string, o: { params: { path: Record<string, string> } }) => (calls.push(`DELETE ${p} ${o.params.path.pubkey}`), ok),
      GET: async (p: string) => ({
        response: new Response(null, { status: 200 }),
        data: p.endsWith("raise-hands") ? [{ pubkey: "h1" }] : { public_keys: ["p1"], can_pin: true },
      }),
    };
    const stream = new FakeStream();
    const me = identityFromSeed("0a".repeat(32));
    const client = { identity: me, canonicalPubkey: me.publicKey, rest } as unknown as WavvonClient;
    const voice = new Voice(client, stream as unknown as EventStream, "ch1", stubDevices, stubRecord, { ownsStream: false, transport: fakeTransport() });
    await voice.start();
    await voice.raiseHand();
    await voice.lowerHand();
    await voice.grantTalk("t");
    await voice.pin("p");
    await voice.unpin("p");
    await voice.kick("k");
    expect(await voice.raisedHands()).toEqual(["h1"]);
    expect(await voice.listPins()).toEqual({ publicKeys: ["p1"], canPin: true });
    expect(calls).toEqual([
      "POST /channels/{channel_id}/raise-hand undefined",
      `DELETE /channels/{channel_id}/raise-hand/{pubkey} ${me.publicKey}`,
      "POST /channels/{channel_id}/talk-grants/{pubkey} t",
      "POST /channels/{channel_id}/voice-pins/{pubkey} p",
      "DELETE /channels/{channel_id}/voice-pins/{pubkey} p",
      "POST /channels/{channel_id}/voice-kick/{pubkey} k",
    ]);
    await voice.leave();
  });
});

describe("joinAllianceVoice", () => {
  const seat = { token: "t", scope: "member", canonicalPubkey: "aa" };
  function client(ownerCaps: string[], log: string[]) {
    const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = new Request(input as RequestInfo, init);
      const u = new URL(req.url);
      log.push(`${req.method} ${u.origin}${u.pathname}`);
      const json = (o: unknown) => new Response(JSON.stringify(o), { headers: { "content-type": "application/json" } });
      if (u.origin === "https://home.test" && u.pathname === "/info") return json({ capabilities: ["voice.alliance"] });
      if (u.origin === "https://owner.test" && u.pathname === "/info") return json({ capabilities: ownerCaps });
      if (u.pathname === "/alliances/al1/voice-grant") {
        expect(await req.json()).toEqual({ channel_id: "ch9" });
        return json({ grant: { payload: {}, signature: "s" }, owner_hub_url: "https://owner.test/", owner_hub_pubkey: "ff" });
      }
      return new Response("nope", { status: 404 });
    }) as typeof fetch;
    return new WavvonClient({ hubUrl: "https://home.test", seed: "0b".repeat(32), session: seat, fetch: fetchFn });
  }

  it("uses a pre-minted grant without minting another", async () => {
    const log: string[] = [];
    const c = client([], log);
    const grant = await c.mintAllianceVoiceGrant("al1", "ch9");
    expect(grant).toEqual({ grant: { payload: {}, signature: "s" }, ownerHubUrl: "https://owner.test/", ownerHubPubkey: "ff" });
    log.length = 0;
    await expect(c.joinAllianceVoice("al1", "ch9", { grant })).rejects.toBeInstanceOf(UnsupportedByHubError);
    expect(log).toEqual(["GET https://home.test/info", "GET https://owner.test/info"]);
  });

  it("mints a grant on the home hub and asks the owner what it does", async () => {
    const log: string[] = [];
    await expect(client([], log).joinAllianceVoice("al1", "ch9")).rejects.toBeInstanceOf(UnsupportedByHubError);
    expect(log).toEqual([
      "GET https://home.test/info",
      "POST https://home.test/alliances/al1/voice-grant",
      "GET https://owner.test/info",
    ]);
  });
});

describe("Voice sendFrom worker", () => {
  async function workerRoom(onChannel?: (c: unknown) => boolean) {
    const stream = new FakeStream();
    const me = identityFromSeed("0a".repeat(32));
    const client = { identity: me, canonicalPubkey: me.publicKey, rest: {} } as unknown as WavvonClient;
    const voice = new Voice(client, stream as unknown as EventStream, "ch1", stubDevices, stubRecord, {
      ownsStream: false,
      transport: fakeTransport(),
      sendFrom: "worker",
      onChannel: onChannel as never,
    });
    const keys: { keyId: number }[] = [];
    voice.onSenderKey((k) => keys.push(k));
    await voice.start();
    return { stream, voice, keys };
  }

  it("hands the channel over as it is created and leaves it alone afterwards", async () => {
    const seen: string[] = [];
    const { voice } = await workerRoom((c) => (seen.push((c as FakeChannel).readyState), true));
    expect(seen).toEqual(["connecting"]);
    expect(FakePeer.last.channel.readyState).toBe("connecting");
    expect(FakePeer.last.channel.listenerCount).toBe(0);
    voice.sendSealed(Uint8Array.of(1));
    expect(FakePeer.last.channel.sent).toEqual([]);
    await voice.leave();
  });

  it("keeps the channel when the app declines or throws", async () => {
    for (const take of [() => false, () => { throw new Error("DataCloneError"); }]) {
      const { voice } = await workerRoom(take);
      expect(FakePeer.last.channel.readyState).toBe("open");
      voice.sendSealed(Uint8Array.of(1));
      expect(FakePeer.last.channel.sent).toEqual([Uint8Array.of(1)]);
      await voice.leave();
    }
  });

  it("exposes the key, and does not send audio itself", async () => {
    const { voice, keys } = await workerRoom();
    expect(keys.map((k) => k.keyId)).toEqual([1]);
    const k = voice.senderKey();
    expect([k.key.length, k.salt.length, k.keyId]).toEqual([32, 4, 1]);
    await expect(voice.sendOpus(Uint8Array.of(0x08, 1))).rejects.toThrow(/sendFrom/);
    expect(FakePeer.last.channel.sent).toEqual([]);
    await voice.leave();
  });

  it("emits a new key when a participant leaves, and unwraps the key it seals with", async () => {
    const { stream, voice, keys } = await workerRoom();
    stream.push({ type: "voice_participant_left", channel_id: "ch1", public_key: "gone" } as unknown as WsEvent);
    expect((await voice.next())?.type).toBe("roster");
    expect(keys.map((k) => k.keyId)).toEqual([1, 2]);
    expect(voice.senderKey().keyId).toBe(2);
    await voice.leave();
  });

  it("relays speaking edges, sealed packets and a lost channel", async () => {
    const { stream, voice } = await workerRoom();
    voice.setSpeaking(true);
    voice.setSpeaking(true);
    voice.setSpeaking(false);
    expect(stream.sent.slice(2)).toEqual([
      { type: "voice_speaking", channel_id: "ch1", speaking: true },
      { type: "voice_speaking", channel_id: "ch1", speaking: false },
    ]);
    voice.sendSealed(Uint8Array.of(1, 2));
    expect(FakePeer.last.channel.sent).toEqual([Uint8Array.of(1, 2)]);
    voice.channelClosed();
    const ev = await voice.next();
    expect(ev?.type).toBe("rejoining");
    await voice.leave();
  });

  it("keeps the main-thread path working: sendOpus seals with the same key", async () => {
    const { voice } = await joined();
    const k = voice.senderKey();
    await voice.sendOpus(Uint8Array.of(0x08, 1));
    const sent = FakePeer.last.channel.sent[0]!;
    expect(voicePacketOpen(k.key, k.salt, sent).opus).toEqual(Uint8Array.of(0x08, 1));
    await voice.leave();
  });
});
