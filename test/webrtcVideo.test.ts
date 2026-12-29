import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CameraMesh, StreamRtc, type EventStream, type PeerCtor } from "../src/index.js";

type Frame = Record<string, unknown>;

class FakeTrack extends EventTarget {
  readyState = "live";
  contentHint = "";
  constructor(readonly kind: string) {
    super();
  }
  stop() {
    this.readyState = "ended";
  }
}

class FakeMedia {
  constructor(readonly tracks: FakeTrack[] = []) {}
  getTracks = () => this.tracks;
  getVideoTracks = () => this.tracks.filter((t) => t.kind === "video");
  getAudioTracks = () => this.tracks.filter((t) => t.kind === "audio");
  addTrack = (t: FakeTrack) => void this.tracks.push(t);
}

class FakePeer extends EventTarget {
  static all: FakePeer[] = [];
  iceGatheringState = "new";
  connectionState = "new";
  localDescription: { type: string; sdp: string } | null = null;
  remote: Frame | null = null;
  candidates: unknown[] = [];
  sending: unknown[] = [];
  transceivers: { what: unknown; init: Frame }[] = [];
  params = { encodings: [{} as { maxBitrate?: number }] };
  closed = false;
  constructor(readonly config?: RTCConfiguration) {
    super();
    FakePeer.all.push(this);
  }
  addTrack(t: unknown) {
    this.sending.push(t);
  }
  addTransceiver(what: unknown, init: Frame) {
    this.transceivers.push({ what, init });
    return { sender: { getParameters: () => this.params, setParameters: async () => {} } };
  }
  createOffer = async () => ({ type: "offer", sdp: "offer" });
  createAnswer = async () => ({ type: "answer", sdp: "answer" });
  async setLocalDescription(d: { type: string; sdp: string }) {
    this.localDescription = { ...d, sdp: `${d.sdp}+candidates` };
    this.iceGatheringState = "complete";
  }
  async setRemoteDescription(d: Frame) {
    await new Promise((r) => setTimeout(r, 2));
    this.remote = d;
  }
  async addIceCandidate(c: unknown) {
    if (!this.remote) throw new Error("no remote description");
    this.candidates.push(c);
  }
  getStats = async () => new Map([["a", { type: "outbound-rtp", bytesSent: 1000 }]]);
  close() {
    this.closed = true;
  }
  become(state: string) {
    this.connectionState = state;
    this.dispatchEvent(new Event("connectionstatechange"));
  }
}

const peer = FakePeer as unknown as PeerCtor;
const media = (...kinds: string[]) => new FakeMedia(kinds.map((k) => new FakeTrack(k))) as unknown as MediaStream;
const tick = () => new Promise((r) => setTimeout(r, 15));
const last = () => FakePeer.all[FakePeer.all.length - 1]!;

let sent: Frame[];
const send = (m: Frame) => void sent.push(m);
beforeEach(() => {
  sent = [];
  FakePeer.all = [];
  vi.stubGlobal("MediaStream", FakeMedia);
});
afterEach(() => vi.unstubAllGlobals());

describe("StreamRtc", () => {
  it("shares a screen: announces it, offers whole, caps the encoder, ends once", async () => {
    const rtc = new StreamRtc(send, { peer });
    const ended = vi.fn();
    const screen = media("video", "audio");
    const share = rtc.share("c1", screen, { maxKbps: 4000, declared: { width: 1920 }, onEnded: ended });
    await tick();
    expect(sent.map((m) => m.type)).toEqual(["subscribe", "screen_share_start", "stream_publish_offer"]);
    expect(sent[1]).toMatchObject({ channel_id: "c1", stream_id: share.streamId, kind: "screen", has_audio: true, width: 1920 });
    expect(sent[2]).toMatchObject({ stream_id: share.streamId, sdp: "offer+candidates" });
    expect(screen.getVideoTracks()[0]!.contentHint).toBe("detail");
    expect(rtc.handle({ type: "stream_publish_answer", stream_id: share.streamId, sdp: "hub" })).toBe(true);
    await share.ready;
    expect(last().remote).toEqual({ type: "answer", sdp: "hub" });
    expect(last().params.encodings[0]!.maxBitrate).toBe(4_000_000);
    expect(await rtc.bytesSent(share.streamId)).toBe(1000);

    screen.getVideoTracks()[0]!.dispatchEvent(new Event("ended"));
    share.stop();
    expect(sent.filter((m) => m.type === "screen_share_stop")).toEqual([{ type: "screen_share_stop", channel_id: "c1", stream_id: share.streamId }]);
    expect(ended).toHaveBeenCalledTimes(1);
    expect(last().closed).toBe(true);
    expect(screen.getTracks().every((t) => t.readyState === "ended")).toBe(true);
  });

  it("ends a share the hub refuses, with the hub's reason", async () => {
    const rtc = new StreamRtc(send, { peer });
    const ended = vi.fn();
    const share = rtc.share("c1", media("video"), { onEnded: ended });
    await tick();
    rtc.handle({ type: "stream_rtc_error", stream_id: share.streamId, message: "too many streams" });
    await expect(share.ready).rejects.toThrow("too many streams");
    expect(ended).toHaveBeenCalledTimes(1);
    expect(sent.at(-1)!.type).toBe("screen_share_stop");
  });

  it("says why the hub refused the announcement, not that the stream is unknown", async () => {
    const rtc = new StreamRtc(send, { peer });
    const share = rtc.share("c1", media("video"));
    await tick();
    expect(rtc.handle({ type: "error", context: "screen_share_start", message: "You cannot share into this channel." })).toBe(true);
    rtc.handle({ type: "stream_rtc_error", stream_id: share.streamId, message: "No active stream with that ID." });
    await expect(share.ready).rejects.toThrow("You cannot share into this channel.");
    expect(rtc.handle({ type: "error", context: "screen_share_start", message: "x" })).toBe(false);
  });

  it("watches a stream over an EventStream, and stops listening when disposed", async () => {
    let listener: ((ev: unknown) => void) | undefined;
    const events = {
      sendRaw: send,
      on: (_: string, fn: (ev: unknown) => void) => {
        listener = fn;
        return () => (listener = undefined);
      },
    } as unknown as EventStream;
    const rtc = new StreamRtc(events, { peer });
    const watching = rtc.view("s1", true);
    await tick();
    expect(last().transceivers.map((t) => [t.what, t.init.direction])).toEqual([["video", "recvonly"], ["audio", "recvonly"]]);
    listener!({ type: "stream_view_answer", stream_id: "s1", sdp: "hub" });
    const stream = await watching;
    last().dispatchEvent(Object.assign(new Event("track"), { track: new FakeTrack("video") }));
    expect(stream.getVideoTracks()).toHaveLength(1);
    rtc.dispose();
    expect(sent.at(-1)).toEqual({ type: "stream_view_close", stream_id: "s1" });
    expect(listener).toBeUndefined();
  });

  it("reports a connection that failed later, and a closed view never resolves", async () => {
    const failed = vi.fn();
    const rtc = new StreamRtc(send, { peer, onFailed: failed });
    const watching = rtc.view("s1", false);
    await tick();
    rtc.closeView("s1");
    await expect(watching).rejects.toThrow("closed");
    const again = rtc.view("s1", false);
    await tick();
    rtc.handle({ type: "stream_view_answer", stream_id: "s1", sdp: "hub" });
    await again;
    last().become("failed");
    expect(failed).toHaveBeenCalledWith("s1", "view");
    expect(last().closed).toBe(true);
  });
});

describe("CameraMesh", () => {
  function mesh(publicKey: string) {
    const seen: string[] = [];
    const cameras: string[][] = [];
    const m = new CameraMesh(send, "room", {
      publicKey,
      peer,
      onCameras: (keys) => cameras.push(keys),
      onStream: (k) => seen.push(`+${k}`),
      onGone: (k) => seen.push(`-${k}`),
    });
    return { m, seen, cameras };
  }
  const requests = () => sent.filter((f) => f.type === "video_request").map((f) => [f.to_pubkey, f.watch]);
  const offered = (from: string) => ({ type: "video_offer_in", channel_id: "room", from_pubkey: from, to_pubkey: "b", sdp: "theirs" });
  const asked = (from: string, watch = true) => ({ type: "video_request_in", channel_id: "room", from_pubkey: from, to_pubkey: "b", watch });

  it("only names the cameras that are on: nothing connects until one is watched", async () => {
    const { m, cameras } = mesh("b");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a", "b"] });
    m.enable(media("video"));
    await m.handle({ type: "video_participant_enabled", channel_id: "room", pubkey: "c" });
    await m.handle({ type: "video_participant_enabled", channel_id: "other", pubkey: "e" });
    expect(cameras).toEqual([["a"], ["a", "c"]]);
    expect(sent.map((f) => f.type)).toEqual(["subscribe", "video_enable"]);
    expect(FakePeer.all).toHaveLength(0);
    m.watch("nobody");
    m.watch("a");
    m.watch("a");
    expect(requests()).toEqual([["a", true]]);
  });

  it("watches with its own camera off, and keeps a candidate that arrives on the offer's heels", async () => {
    const { m, seen } = mesh("b");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a"] });
    m.watch("a");
    const offer = m.handle(offered("a"));
    const ice = m.handle({ type: "video_ice_in", channel_id: "room", from_pubkey: "a", to_pubkey: "b", candidate: '{"candidate":"x","camera":true}' });
    await Promise.all([offer, ice]);
    expect(sent.at(-1)).toEqual({ type: "video_answer", channel_id: "room", to_pubkey: "a", sdp: "answer" });
    expect(last().sending).toEqual([]);
    expect(last().candidates).toEqual([{ candidate: "x" }]);
    last().dispatchEvent(Object.assign(new Event("track"), { streams: [media("video")] }));
    last().become("disconnected");
    expect(seen).toEqual(["+a"]);
    await m.handle({ type: "video_participant_disabled", channel_id: "room", pubkey: "a" });
    expect(seen).toEqual(["+a", "-a"]);
    expect(last().closed).toBe(true);
  });

  it("ignores an offer it did not ask for, or meant for someone else", async () => {
    const { m } = mesh("b");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a"] });
    await m.handle(offered("a"));
    m.watch("a");
    await m.handle({ ...offered("a"), to_pubkey: "z" });
    expect(FakePeer.all).toHaveLength(0);
  });

  it("sends its camera to whoever asks, only while it is on, until they stop or leave", async () => {
    const { m } = mesh("b");
    await m.handle(asked("a"));
    expect(FakePeer.all).toHaveLength(0);
    m.enable(media("video"));
    await m.handle(asked("a"));
    const first = last();
    expect(first.sending).toHaveLength(1);
    expect(sent.at(-1)).toEqual({ type: "video_offer", channel_id: "room", to_pubkey: "a", sdp: "offer" });
    await m.handle(asked("a", false));
    expect(first.closed).toBe(true);
    await m.handle(asked("a"));
    await m.handle({ type: "voice_participant_left", channel_id: "room", public_key: "a" });
    expect(last().closed).toBe(true);
  });

  it("keeps the two connections apart when two people watch each other", async () => {
    const { m, seen } = mesh("b");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a"] });
    m.enable(media("video"));
    await m.handle(asked("a"));
    m.watch("a");
    await m.handle(offered("a"));
    const [out, incoming] = FakePeer.all as [FakePeer, FakePeer];
    await m.handle({ type: "video_answer_in", channel_id: "room", from_pubkey: "a", to_pubkey: "b", sdp: "ok" });
    await m.handle({ type: "video_ice_in", channel_id: "room", from_pubkey: "a", to_pubkey: "b", candidate: '{"candidate":"v","camera":false}' });
    await m.handle({ type: "video_ice_in", channel_id: "room", from_pubkey: "a", to_pubkey: "b", candidate: '{"candidate":"c","camera":true}' });
    expect(out.candidates).toEqual([{ candidate: "v" }]);
    expect(incoming.candidates).toEqual([{ candidate: "c" }]);
    incoming.dispatchEvent(Object.assign(new Event("icecandidate"), { candidate: { toJSON: () => ({ candidate: "mine" }) } }));
    expect(JSON.parse(sent.at(-1)!.candidate as string)).toEqual({ candidate: "mine", camera: false });
    m.disable();
    expect([out.closed, incoming.closed]).toEqual([true, false]);
    m.unwatch("a");
    expect(incoming.closed).toBe(true);
    expect(requests()).toEqual([["a", true], ["a", false]]);
    expect(seen).toEqual(["-a"]);
  });

  it("after a rejoin turns its camera on again and asks again for what it watched", async () => {
    const { m, seen } = mesh("b");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a", "c"] });
    m.watch("a");
    m.watch("c");
    await m.handle(offered("a"));
    const cam = media("video");
    m.enable(cam);
    sent.length = 0;
    await m.handle({ type: "voice_joined", channel_id: "room" });
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a"] });
    expect(seen).toEqual(["-a", "-c"]);
    expect(sent.map((f) => f.type)).toEqual(["subscribe", "video_enable", "video_request"]);
    expect(requests()).toEqual([["a", true]]);
    expect(cam.getTracks()[0]!.readyState).toBe("live");
  });

  it("a connection that fails can be asked for again", async () => {
    const { m, seen } = mesh("b");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a"] });
    m.watch("a");
    await m.handle(offered("a"));
    last().become("failed");
    expect(seen).toEqual(["-a"]);
    m.watch("a");
    expect(requests()).toEqual([["a", true], ["a", false], ["a", true]]);
  });

  it("turns the camera off when the hub refuses it, and says why", async () => {
    const refused = vi.fn();
    const m = new CameraMesh(send, "room", { publicKey: "a", peer, onStream: () => {}, onGone: () => {}, onRefused: refused });
    const cam = media("video");
    m.enable(cam);
    await m.handle({ type: "error", context: "voice_position_update", message: "no" });
    expect(m.enabled).toBe(true);
    await m.handle({ type: "error", context: "video_enable", message: "not here" });
    expect(m.enabled).toBe(false);
    expect(cam.getTracks()[0]!.readyState).toBe("ended");
    expect(refused).toHaveBeenCalledWith("not here");
  });

  it("dispose closes everything once", async () => {
    const { m } = mesh("b");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a"] });
    m.enable(media("video"));
    m.watch("a");
    await m.handle(offered("a"));
    m.dispose();
    m.dispose();
    expect(last().closed).toBe(true);
    expect(sent.filter((f) => f.type === "video_disable")).toHaveLength(1);
    expect(requests().at(-1)).toEqual(["a", false]);
  });
});
