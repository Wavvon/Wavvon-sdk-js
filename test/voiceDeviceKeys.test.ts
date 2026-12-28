import { afterEach, describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes } from "../src/bytes.js";
import { Voice, voiceKeyUnwrap, voiceKeyWrap, type EventStream, type VoiceEvent, type VoiceTransport, type WavvonClient } from "../src/index.js";
import type { Devices } from "../src/deviceKeys.js";
import type { DeviceKeyRecord } from "../src/deviceWire.js";

type Frame = Record<string, unknown>;

function fakeStream() {
  const sent: Frame[] = [];
  let deliver: (ev: Frame) => void = () => {};
  const stream = {
    state: "open",
    onStateChange: () => () => {},
    on: (_type: string, fn: (ev: Frame) => void) => {
      deliver = fn;
      return () => {};
    },
    send: (m: Frame) => void sent.push(m),
    close: () => {},
  };
  return { stream: stream as unknown as EventStream, sent, push: (ev: Frame) => deliver(ev) };
}

const transport: VoiceTransport = {
  createOffer: async () => ({
    sdp: "offer",
    close: () => {},
    accept: async () => ({ send: () => {}, close: () => {} }),
  }),
};

const mySecret = new Uint8Array(32).fill(7);
const myRecord = { identity_id: "me", device_id: "aa".repeat(16), dh_pubkey_hex: bytesToHex(x25519.getPublicKey(mySecret)) } as DeviceKeyRecord;
const peerSecret = new Uint8Array(32).fill(9);
const peerRecord = { identity_id: "peer", device_id: "bb".repeat(16), dh_pubkey_hex: bytesToHex(x25519.getPublicKey(peerSecret)) } as DeviceKeyRecord;
const myChain = [{ identity_id: "me", sequence: 0 }];
const peerChain = [{ identity_id: "peer", sequence: 0 }];
const client = { canonicalPubkey: "me", identity: { publicKey: "me", controlChain: myChain } } as unknown as WavvonClient;
const presented: unknown[] = [];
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

async function joined(state: "ok" | "blocked", peer: Frame) {
  const s = fakeStream();
  const devices = { ownSecret: async () => mySecret, checkPresented: async (_rec: unknown, chain: unknown) => (presented.push(chain), state) } as unknown as Devices;
  const voice = new Voice(client, s.stream, "room", devices, myRecord, { ownsStream: false, transport });
  rooms.push(voice);
  const started = voice.start();
  await until(s.sent, "voice_join", 1);
  s.push({ type: "voice_joined", channel_id: "room", sender_id: 1, participants: [{ public_key: "me", sender_id: 1, device_record: myRecord }, peer], voice_token: "t" });
  await until(s.sent, "voice_rtc_offer", 1);
  s.push({ type: "voice_rtc_answer", sdp: "answer" });
  await started;
  return { voice, ...s };
}

async function events(voice: Voice, n = 20): Promise<VoiceEvent[]> {
  const out: VoiceEvent[] = [];
  for (let i = 0; i < n; i++) {
    const ev = await Promise.race([voice.next(), tick().then(() => null)]);
    if (ev) out.push(ev);
  }
  return out;
}

describe("voice keys on device keys", () => {
  it("sends the device record on join and wraps the sender key to the device each peer joined with", async () => {
    presented.length = 0;
    const { sent } = await joined("ok", { public_key: "peer", sender_id: 2, device_record: peerRecord, device_chain: peerChain });
    expect(sent.find((m) => m.type === "voice_join")?.device_record).toBe(myRecord);
    expect(sent.find((m) => m.type === "voice_join")?.device_chain).toEqual(myChain);
    await until(sent, "voice_key_offer", 1);
    const offer = sent.find((m) => m.type === "voice_key_offer") as { bundles: { recipient_pubkey: string; recipient_device_id: string; ciphertext_hex: string; nonce_hex: string }[] };
    expect(offer.bundles).toHaveLength(1);
    const b = offer.bundles[0]!;
    expect(b).toMatchObject({ recipient_pubkey: "peer", recipient_device_id: peerRecord.device_id });
    expect(presented).toEqual([peerChain]);
    const k = voiceKeyUnwrap(x25519.getSharedSecret(peerSecret, hexToBytes(myRecord.dh_pubkey_hex)), "room", hexToBytes(b.ciphertext_hex), hexToBytes(b.nonce_hex));
    expect(k.senderKey).toHaveLength(32);
  });

  it("skips a peer whose record names another identity", async () => {
    const { voice, sent } = await joined("ok", { public_key: "peer", sender_id: 2, device_record: { ...peerRecord, identity_id: "someone" } });
    const evs = await events(voice);
    expect(evs.some((e) => e.type === "key_skipped" && e.publicKey === "peer")).toBe(true);
    expect(sent.filter((m) => m.type === "voice_key_offer")).toHaveLength(0);
  });

  it("skips a peer whose device key changed, and a keyless peer, with nothing wrapped to them", async () => {
    const { voice, sent } = await joined("blocked", { public_key: "peer", sender_id: 2, device_record: peerRecord });
    const evs = await events(voice);
    expect(evs.some((e) => e.type === "key_skipped" && e.publicKey === "peer")).toBe(true);
    expect(sent.filter((m) => m.type === "voice_key_offer")).toHaveLength(0);
    const keyless = await joined("ok", { public_key: "peer2", sender_id: 3 });
    await tick();
    expect(keyless.sent.filter((m) => m.type === "voice_key_offer")).toHaveLength(0);
  });

  it("opens a bundle only from the device the sender joined with, and only for this device", async () => {
    const { voice, push } = await joined("ok", { public_key: "peer", sender_id: 2, device_record: peerRecord });
    const shared = x25519.getSharedSecret(peerSecret, hexToBytes(myRecord.dh_pubkey_hex));
    const nonce = new Uint8Array(12).fill(1);
    const ct = voiceKeyWrap(shared, "room", new Uint8Array(32).fill(3), new Uint8Array(4).fill(4), 5, nonce);
    const frame = { type: "voice_key_received", channel_id: "room", from_pubkey: "peer", ciphertext_hex: bytesToHex(ct), nonce_hex: bytesToHex(nonce) };
    push({ ...frame, sender_device_id: "cc".repeat(16), recipient_device_id: myRecord.device_id });
    const evs = await events(voice);
    expect(evs.find((e) => e.type === "key_skipped")).toMatchObject({ publicKey: "peer" });
    const remote = (voice as unknown as { remote: Map<string, unknown> }).remote;
    push({ ...frame, sender_device_id: peerRecord.device_id, recipient_device_id: "dd".repeat(16) });
    await tick();
    expect(remote.size).toBe(0);
    push({ ...frame, sender_device_id: peerRecord.device_id, recipient_device_id: myRecord.device_id });
    for (let i = 0; i < 20 && !remote.size; i++) await tick();
    expect([...remote.keys()]).toEqual(["peer/5"]);
  });

  it("tells an alliance visitor by the hub that vouched for them", async () => {
    const { voice } = await joined("ok", { public_key: "peer", sender_id: 2, device_record: peerRecord, device_chain: peerChain, visiting_from: "Officina" });
    const roster = voice.roster();
    expect(roster.find((p) => p.publicKey === "peer")?.visitingFrom).toBe("Officina");
    expect(roster.find((p) => p.publicKey === "me")?.visitingFrom).toBeUndefined();
  });

  it("keeps a visitor's hub across a roster update, which does not carry it", async () => {
    const { voice, push } = await joined("ok", { public_key: "peer", sender_id: 2, device_record: peerRecord, device_chain: peerChain, visiting_from: "Officina" });
    push({ type: "voice_roster_update", channel_id: "room", participants: [{ public_key: "me", sender_id: 1 }, { public_key: "peer", sender_id: 2, display_name: "Peer" }] });
    for (let i = 0; i < 20 && voice.roster().find((p) => p.publicKey === "peer")?.displayName !== "Peer"; i++) await tick();
    expect(voice.roster().find((p) => p.publicKey === "peer")?.visitingFrom).toBe("Officina");
  });
});
