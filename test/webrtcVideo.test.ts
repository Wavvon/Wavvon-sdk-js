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
    const m = new CameraMesh(send, "room", {
      publicKey,
      peer,
      onStream: (k) => seen.push(`+${k}`),
      onGone: (k) => seen.push(`-${k}`),
    });
    return { m, seen };
  }
  const offers = () => sent.filter((f) => f.type === "video_offer").map((f) => f.to_pubkey);

  it("offers only to larger keys, and only once its own camera is on", async () => {
    const { m } = mesh("b");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["a", "b", "c"] });
    expect(sent).toEqual([]);
    m.enable(media("video"));
    await tick();
    expect(sent.slice(0, 2).map((f) => f.type)).toEqual(["subscribe", "video_enable"]);
    expect(offers()).toEqual(["c"]);
    await m.handle({ type: "video_participant_enabled", channel_id: "room", pubkey: "d" });
    await m.handle({ type: "video_participant_enabled", channel_id: "other", pubkey: "e" });
    expect(offers()).toEqual(["c", "d"]);
  });

  it("answers an offer, and keeps a candidate that arrives on its heels", async () => {
    const { m, seen } = mesh("b");
    m.enable(media("video"));
    const offer = m.handle({ type: "video_offer_in", channel_id: "room", from_pubkey: "a", to_pubkey: "b", sdp: "theirs" });
    const ice = m.handle({ type: "video_ice_in", channel_id: "room", from_pubkey: "a", to_pubkey: "b", candidate: '{"candidate":"x"}' });
    await Promise.all([offer, ice]);
    expect(sent.at(-1)).toEqual({ type: "video_answer", channel_id: "room", to_pubkey: "a", sdp: "answer" });
    expect(last().candidates).toEqual([{ candidate: "x" }]);
    last().dispatchEvent(Object.assign(new Event("track"), { streams: [media("video")] }));
    last().become("disconnected");
    expect(seen).toEqual(["+a"]);
    await m.handle({ type: "video_participant_disabled", channel_id: "room", pubkey: "a" });
    expect(seen).toEqual(["+a", "-a"]);
  });

  it("ignores an offer with its camera off or meant for someone else", async () => {
    const { m } = mesh("b");
    await m.handle({ type: "video_offer_in", channel_id: "room", from_pubkey: "a", to_pubkey: "b", sdp: "x" });
    m.enable(media("video"));
    await m.handle({ type: "video_offer_in", channel_id: "room", from_pubkey: "a", to_pubkey: "z", sdp: "x" });
    expect(FakePeer.all).toHaveLength(0);
  });

  it("turns its camera on again when the room is joined again", async () => {
    const { m, seen } = mesh("a");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["b"] });
    const cam = media("video");
    m.enable(cam);
    await tick();
    sent.length = 0;
    await m.handle({ type: "voice_joined", channel_id: "room" });
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["b"] });
    expect(seen).toEqual(["-b"]);
    expect(sent.map((f) => f.type)).toEqual(["subscribe", "video_enable", "video_offer"]);
    expect(cam.getTracks()[0]!.readyState).toBe("live");
  });

  it("stays off after a rejoin when it was off", async () => {
    const { m } = mesh("a");
    await m.handle({ type: "voice_joined", channel_id: "room" });
    expect(sent).toEqual([]);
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

  it("turning off stops the camera and keeps following the room", async () => {
    const { m, seen } = mesh("a");
    await m.handle({ type: "video_participants", channel_id: "room", pubkeys: ["b"] });
    const cam = media("video");
    m.enable(cam);
    await tick();
    m.disable();
    expect(cam.getTracks()[0]!.readyState).toBe("ended");
    expect(sent.at(-1)).toEqual({ type: "video_disable", channel_id: "room" });
    expect(seen).toEqual(["-b"]);
    m.enable(media("video"));
    await tick();
    expect(offers()).toEqual(["b", "b"]);
    m.dispose();
    m.dispose();
    expect(sent.filter((f) => f.type === "video_disable")).toHaveLength(2);
  });
});
