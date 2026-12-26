import { describe, expect, it } from "vitest";
import { EventStream, parseFrame, rttStats, type WebSocketLike, type WsEvent } from "../src/index.js";

const pk = "ab".repeat(32);
const att = { model: "linear", max_radius: 200, ref_dist: 20, rolloff: 1 };
const participant = { public_key: pk, display_name: "Ann", sender_id: 3, muted: false, deafened: false };
const msg = {
  id: "m1",
  channel_id: "c1",
  sender: pk,
  sender_name: "Ann",
  content: "hi",
  created_at: 1,
  attachments: [],
  reactions: [],
};

// One fixture per frame the hub sends, shaped as serde serialises WsServerMessage.
const fixtures: Record<string, object> = {
  hello: { live_seq: 5 },
  error: { context: "voice_join", message: "no" },
  pong: { nonce: 1700000000000, outbound_loss_pct: 1.5 },
  access_changed: {},
  message: { channel_id: "c1", message: msg },
  message_edited: { channel_id: "c1", message: { ...msg, edited_at: 2 } },
  message_deleted: { channel_id: "c1", message_id: "m1" },
  message_pinned: { channel_id: "c1", message_id: "m1" },
  message_unpinned: { channel_id: "c1", message_id: "m1" },
  reactions_updated: { channel_id: "c1", message_id: "m1", reactions: [{ emoji: "x", count: 2, me: true }] },
  typing: { channel_id: "c1", public_key: pk, display_name: null, typing: true },
  dm: { conversation_id: "d1", sender: pk, sender_name: null, content: "enc", timestamp: 9 },
  dm_typing: { conversation_id: "d1", sender: pk, sender_name: "Ann", typing: false },
  dm_member_changed: { conversation_id: "d1", added: [pk], removed: [] },
  forum_event: { channel_id: "c1", event: { type: "post_created", channel_id: "c1", post_id: "p1" } },
  poll_deleted: { channel_id: "c1", poll_id: "p" },
  poll_vote_updated: { channel_id: "c1", poll_id: "p", totals: { a: 2, b: 0 } },
  soundboard_played: { channel_id: "c1", clip_id: "k", clip_name: "boom", emoji: null, public_key: pk },
  member_online: { public_key: pk },
  member_offline: { public_key: pk },
  member_updated: { public_key: pk, display_name: "Ann", avatar: null, name_color: null },
  member_status: { public_key: pk, status: "away", custom: null },
  channels_updated: {},
  hub_updated: {},
  roles_updated: {},
  lagged: { count: 12 },
  recovery_attestation_requested: { request_id: "r1" },
  recovery_admin_decision_needed: { identity_id: pk, request_id: "r1", request_hash: "h", factor_id: "admin-1", device_label: "Phone", opened_at: 5 },
  webhook_disabled: { webhook_id: "w", reason: "failures" },
  voice_joined: { channel_id: "c1", sender_id: 3, participants: [participant], voice_token: "t", may_speak: true },
  voice_participant_joined: { channel_id: "c1", participant },
  voice_participant_left: { channel_id: "c1", public_key: pk },
  voice_participant_speaking: { channel_id: "c1", public_key: pk, speaking: true },
  voice_participant_self_state: { channel_id: "c1", public_key: pk, muted: true, deafened: false },
  voice_roster_update: { channel_id: "c1", participants: [{ sender_id: 3, public_key: pk }] },
  voice_hands: { channel_id: "c1", public_keys: [pk] },
  voice_pins: { channel_id: "c1", public_keys: [] },
  voice_talk_granted: { channel_id: "c1", public_key: pk },
  voice_kicked: { channel_id: "c1" },
  voice_rtc_answer: { sdp: "v=0" },
  voice_key_received: { channel_id: "c1", from_sender_id: 3, from_pubkey: pk, ciphertext_hex: "00", nonce_hex: "11" },
  voice_key_request: { channel_id: "c1", new_sender_id: 4, new_pubkey: pk },
  voice_move: { target_channel_id: "c2", target_channel_name: "Lobby", source_channel_id: null, event_id: null, auto: false },
  voice_whisper_started: { sender_pubkey: pk },
  voice_whisper_stopped: { sender_pubkey: pk },
  voice_zone_created: { channel_id: "c1", zone_id: "z", name: "Z", coordinate_system: "2d", attenuation: att },
  voice_zone_destroyed: { channel_id: "c1", zone_id: "z" },
  voice_position_updated: { channel_id: "c1", zone_id: "z", pubkey: pk, position: [1, 2] },
  voice_zone_state: {
    channel_id: "c1",
    zones: [{ zone_id: "z", name: "Z", coordinate_system: "2d", attenuation: att, positions: { [pk]: [0, 0] } }],
  },
  video_participant_enabled: { channel_id: "c1", pubkey: pk },
  video_participant_disabled: { channel_id: "c1", pubkey: pk },
  video_participants: { channel_id: "c1", pubkeys: [pk] },
  video_offer_in: { channel_id: "c1", from_pubkey: pk, to_pubkey: pk, sdp: "s" },
  video_answer_in: { channel_id: "c1", from_pubkey: pk, to_pubkey: pk, sdp: "s" },
  video_ice_in: { channel_id: "c1", from_pubkey: pk, to_pubkey: pk, candidate: "cand" },
  screen_share_started: { channel_id: "c1", stream_id: "s", sharer_pubkey: pk, kind: "screen", mime: "video/vp8", has_audio: true },
  screen_share_stopped: { channel_id: "c1", stream_id: "s", sharer_pubkey: pk },
  hub_streams: {
    streams: [{ channel_id: "c1", stream_id: "s", sharer_pubkey: pk, kind: "screen", mime: "video/vp8", has_audio: false }],
  },
  stream_publish_answer: { stream_id: "s", sdp: "v=0" },
  stream_view_answer: { stream_id: "s", sdp: "v=0" },
  stream_rtc_error: { stream_id: "s", message: "no" },
  hub_event: { seq: 1, event: "member.joined", hub_url: "h", at: 1, payload: {} },
  replay_complete: { replayed: 2, live_from_seq: 9 },
  replay_unavailable: { earliest_seq: 1, earliest_at: 2 },
  app_launch: { app_id: "a", title: "T", description: "D", channel_id: "c1" },
  app_open: { app_id: "a", channel_id: "c1", mini_app_url: "u", session_token: "s", requires_camera: false },
  app_close: { app_id: "a", channel_id: "c1" },
  mini_app_message: { app_id: "a", channel_id: "c1", payload: "{}", from_pubkey: pk },
};

describe("parseFrame: every hub frame is typed", () => {
  it.each(Object.entries(fixtures))("%s", (type, body) => {
    const frame = { type, ...body };
    const e = parseFrame(JSON.stringify(frame));
    expect(e.type).toBe(type);
    expect(e).toEqual(frame);
  });

  it("narrows by type", () => {
    const e: WsEvent = parseFrame(JSON.stringify({ type: "lagged", count: 3 }));
    if (e.type === "lagged") expect(e.count).toBe(3);
    else throw new Error("not lagged");
  });

  it("keeps a frame of a future type loud", () => {
    const raw = { type: "member_quacked", public_key: pk };
    expect(parseFrame(JSON.stringify(raw))).toEqual({ type: "unknown", rawType: "member_quacked", raw });
  });
});

class FakeSocket implements WebSocketLike {
  static all: FakeSocket[] = [];
  readyState = 1;
  sent: { type: string; [k: string]: unknown }[] = [];
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: ((ev: unknown) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  constructor(readonly url: string) {
    FakeSocket.all.push(this);
  }
  send(data: string) {
    this.sent.push(JSON.parse(data));
  }
  close() {
    this.onclose?.({});
  }
  frame(obj: unknown) {
    this.onmessage?.({ data: JSON.stringify(obj) });
  }
}

const tick = (ms = 15) => new Promise((r) => setTimeout(r, ms));
const make = (retryMs: number, opts: ConstructorParameters<typeof EventStream>[1] = {}) => {
  FakeSocket.all = [];
  return new EventStream(
    {
      url: async () => "ws://hub/ws",
      reauthenticate: async () => {},
      WebSocket: FakeSocket,
      retry: { baseDelayMs: retryMs, maxDelayMs: retryMs },
    },
    opts,
  );
};

describe("EventStream controls", () => {
  it("probes with ping, and turns pongs into round-trip and loss figures", async () => {
    const stream = make(1, { pingIntervalMs: 5 });
    await tick();
    const ws = FakeSocket.all[0]!;
    expect(stream.connectionStats()).toEqual({ rttMs: null, jitterMs: null, samples: 0 });
    ws.frame({ type: "hello", live_seq: 1 });
    await tick(30);
    const pings = ws.sent.filter((m) => m.type === "ping");
    expect(pings.length).toBeGreaterThan(1);
    ws.frame({ type: "pong", nonce: Date.now() - 40, outbound_loss_pct: 2.5 });
    const stats = stream.connectionStats();
    expect(stats.samples).toBe(1);
    expect(stats.rttMs).toBeGreaterThanOrEqual(40);
    expect(stream.outboundLossPercent()).toBe(2.5);
    ws.frame({ type: "pong", nonce: Date.now() });
    expect(stream.outboundLossPercent()).toBeNull();
    ws.close();
    const n = ws.sent.length;
    await tick(30);
    expect(ws.sent.length).toBe(n);
    stream.close();
  });

  it("sends no probes unless asked", async () => {
    const stream = make(1);
    await tick();
    const ws = FakeSocket.all[0]!;
    ws.frame({ type: "hello", live_seq: 1 });
    await tick(30);
    expect(ws.sent).toEqual([]);
    stream.close();
  });

  it("whenOpen resolves on hello, rejects on timeout and on close", async () => {
    const stream = make(1);
    const opened = stream.whenOpen(1000);
    await tick();
    FakeSocket.all[0]!.frame({ type: "hello", live_seq: 1 });
    await expect(opened).resolves.toBeUndefined();
    await expect(stream.whenOpen()).resolves.toBeUndefined();
    stream.close();
    await expect(stream.whenOpen()).rejects.toThrow(/closed/);

    const slow = make(1);
    await expect(slow.whenOpen(10)).rejects.toThrow(/in time/);
    const dying = make(1);
    const p = dying.whenOpen(1000);
    dying.close();
    await expect(p).rejects.toThrow(/closed/);
  });

  it("reconnectNow skips the backoff wait", async () => {
    const stream = make(60_000);
    await tick();
    FakeSocket.all[0]!.frame({ type: "hello", live_seq: 1 });
    FakeSocket.all[0]!.close();
    await tick();
    expect(stream.state).toBe("reconnecting");
    expect(FakeSocket.all).toHaveLength(1);
    stream.reconnectNow();
    await tick();
    expect(FakeSocket.all).toHaveLength(2);
    stream.reconnectNow();
    await tick();
    expect(FakeSocket.all).toHaveLength(2);
    stream.close();
  });

  it("send takes typed messages and sendRaw takes anything", async () => {
    const stream = make(1);
    await tick();
    const ws = FakeSocket.all[0]!;
    ws.frame({ type: "hello", live_seq: 1 });
    stream.send({ type: "set_status", status: "away", custom: "brb" });
    stream.send({ type: "voice_move", target_pubkey: pk, target_channel_id: "c2" });
    stream.send({ type: "stream_list" });
    stream.sendRaw({ type: "from_the_future", n: 1 });
    expect(ws.sent).toEqual([
      { type: "set_status", status: "away", custom: "brb" },
      { type: "voice_move", target_pubkey: pk, target_channel_id: "c2" },
      { type: "stream_list" },
      { type: "from_the_future", n: 1 },
    ]);
    stream.close();
  });
});

describe("rttStats", () => {
  it("is the median with mean absolute deviation, ignoring junk", () => {
    expect(rttStats([])).toEqual({ rttMs: null, jitterMs: null, samples: 0 });
    expect(rttStats([30])).toEqual({ rttMs: 30, jitterMs: null, samples: 1 });
    expect(rttStats([10, 20, 1000, Number.NaN, -1])).toEqual({ rttMs: 20, jitterMs: 330, samples: 3 });
  });
});
