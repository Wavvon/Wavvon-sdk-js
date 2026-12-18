import { afterEach, describe, expect, it } from "vitest";
import { Voice, type EventStream, type VoiceEvent, type VoiceTransport, type WavvonClient } from "../src/index.js";
import type { Devices } from "../src/deviceKeys.js";
import type { DeviceKeyRecord } from "../src/deviceWire.js";

type Frame = Record<string, unknown>;

// A lent socket that is already open, so the room does not wait for a first hello.
function fakeStream() {
  const sent: Frame[] = [];
  let deliver: (ev: Frame) => void = () => {};
  const stream = {
    state: "open",
    on: (_type: string, fn: (ev: Frame) => void) => {
      deliver = fn;
      return () => {};
    },
    send: (m: Frame) => void sent.push(m),
    close: () => {},
  };
  return { stream: stream as unknown as EventStream, sent, push: (ev: Frame) => deliver(ev) };
}

function fakeTransport() {
  const offers = { made: 0, closed: 0 };
  const transport: VoiceTransport = {
    createOffer: async () => {
      offers.made++;
      return {
        sdp: `offer${offers.made}`,
        close: () => void offers.closed++,
        accept: async () => ({ send: () => {}, close: () => {} }),
      };
    },
  };
  return { transport, offers };
}

const client = { canonicalPubkey: "me", identity: { publicKey: "me" } } as unknown as WavvonClient;
const devices = { ownSecret: async () => new Uint8Array(32).fill(7), checkPresented: async () => "ok" } as unknown as Devices;
const record = { device_id: "ab".repeat(16) } as DeviceKeyRecord;
const tick = () => new Promise((r) => setTimeout(r, 5));

async function until(sent: Frame[], type: string, count: number) {
  for (let i = 0; i < 200 && sent.filter((m) => m.type === type).length < count; i++) await tick();
  expect(sent.filter((m) => m.type === type)).toHaveLength(count);
}

let rooms: Voice[] = [];
afterEach(() => {
  for (const r of rooms) r.shutdown();
  rooms = [];
});

async function joined() {
  const s = fakeStream();
  const t = fakeTransport();
  const voice = new Voice(client, s.stream, "room", devices, record, { ownsStream: false, transport: t.transport });
  rooms.push(voice);
  const started = voice.start();
  await until(s.sent, "voice_join", 1);
  s.push({ type: "voice_joined", channel_id: "room", sender_id: 1, participants: [], voice_token: "t1" });
  await until(s.sent, "voice_rtc_offer", 1);
  s.push({ type: "voice_rtc_answer", sdp: "answer" });
  await started;
  return { voice, ...s, ...t };
}

async function drain(voice: Voice): Promise<VoiceEvent[]> {
  const out: VoiceEvent[] = [];
  for (;;) {
    const ev = await voice.next();
    if (!ev) return out;
    out.push(ev);
  }
}

describe("voice rejoin", () => {
  it("starts over when the socket drops again while waiting for voice_joined", async () => {
    const { voice, sent, push } = await joined();
    push({ type: "hello" });
    await until(sent, "voice_join", 2);
    push({ type: "hello" });
    await until(sent, "voice_join", 3);
    push({ type: "voice_joined", channel_id: "room", sender_id: 2, participants: [], voice_token: "t3" });
    await until(sent, "voice_rtc_offer", 2);
    push({ type: "voice_rtc_answer", sdp: "answer" });
    for (let i = 0; i < 50 && voice.senderId !== 2; i++) await tick();
    expect(voice.senderId).toBe(2);
    expect(sent.filter((m) => m.type === "voice_rtc_offer").at(-1)).toMatchObject({ token: "t3" });
  });

  it("starts over when the socket drops again while waiting for the answer", async () => {
    const { voice, sent, push, offers } = await joined();
    push({ type: "hello" });
    await until(sent, "voice_join", 2);
    push({ type: "voice_joined", channel_id: "room", sender_id: 2, participants: [], voice_token: "t2" });
    await until(sent, "voice_rtc_offer", 2);
    push({ type: "hello" });
    await until(sent, "voice_join", 3);
    expect(offers.closed).toBe(1);
    push({ type: "voice_joined", channel_id: "room", sender_id: 3, participants: [], voice_token: "t3" });
    await until(sent, "voice_rtc_offer", 3);
    push({ type: "voice_rtc_answer", sdp: "answer" });
    for (let i = 0; i < 50 && voice.senderId !== 3; i++) await tick();
    expect(voice.senderId).toBe(3);
  });

  it("reports rejoined once the room is back, ahead of what the hub sent during the join", async () => {
    const { voice, sent, push } = await joined();
    push({ type: "hello" });
    await until(sent, "voice_join", 2);
    push({ type: "voice_joined", channel_id: "room", sender_id: 2, participants: [], voice_token: "t2" });
    await until(sent, "voice_rtc_offer", 2);
    push({ type: "voice_hands", channel_id: "room", public_keys: ["peer"] });
    push({ type: "voice_rtc_answer", sdp: "answer" });
    for (let i = 0; i < 50 && voice.senderId !== 2; i++) await tick();
    voice.shutdown();
    const types = (await drain(voice)).map((e) => e.type);
    expect(types.slice(0, 2)).toEqual(["rejoining", "rejoined"]);
    expect(types.indexOf("rejoined")).toBeLessThan(types.indexOf("hands"));
  });

  it("closes the room when the rejoin fails", async () => {
    const { voice, sent, push } = await joined();
    push({ type: "hello" });
    await until(sent, "voice_join", 2);
    push({ type: "error", context: "voice_join", message: "no longer allowed" });
    const events = await drain(voice);
    expect(events.map((e) => e.type)).toEqual(["rejoining", "error"]);
    expect((events[1] as { error: Error }).error.message).toContain("no longer allowed");
  });
});
