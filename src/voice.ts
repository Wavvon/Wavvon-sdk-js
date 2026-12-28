// A program in a voice channel (sdk-voice.md). It does what the desktop and
// web clients do: signalling rides a WebSocket of the room's own, the audio a
// WebRTC data channel, and every packet is sealed with a per-sender key
// wrapped to the device key each listener joined with.
//
// The SDK owns the mechanisms (key distribution and rotation, 20 ms pacing,
// the replay watermark, the proximity rate limit). It decides nothing for the
// program: mute, deafen, AFK moves and a changed device key are events and calls.

import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8 } from "./bytes.js";
import type { WavvonClient } from "./client.js";
import type { Devices } from "./deviceKeys.js";
import type { DeviceKeyRecord } from "./deviceWire.js";
import { RecipientHasNoDevicesError, VoiceError } from "./errors.js";
import { ControlChainError, IdentityConflictError, type ControlRecord } from "./control.js";
import type { ClientMessage, EventStream, WsEvent } from "./events.js";
import { VoiceSealer, type SenderKey } from "./voiceSealer.js";
import type { Link, VoiceTransport, VoiceTransportOption } from "./voiceTransport.js";
import { resolveTransport } from "./voiceTransportSelect.js";
import * as ops from "./voiceOps.js";
import type { VoicePins, WhisperTarget } from "./voiceOps.js";

// ---------------------------------------------------------------------------
// Crypto (wire-format.md, "Voice key wrap" and "Voice packet seal")
// ---------------------------------------------------------------------------

const VOICE_KEY_INFO = utf8("wavvon/voice-key/v2");
const HEADER_LEN = 16;

function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

const view = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, b.byteLength);

function wrapKey(sharedSecret: Uint8Array, channelId: string): Uint8Array {
  return hkdf(sha256, sharedSecret, utf8(channelId), VOICE_KEY_INFO, 32);
}

/** `sharedSecret` is X25519(own device DM secret, the other device's DM public key). */
export function voiceKeyWrap(
  sharedSecret: Uint8Array,
  channelId: string,
  senderKey: Uint8Array,
  nonceSalt: Uint8Array,
  keyId: number,
  nonce: Uint8Array,
): Uint8Array {
  return gcm(wrapKey(sharedSecret, channelId), nonce).encrypt(concatBytes(senderKey, nonceSalt, u32be(keyId)));
}

export function voiceKeyUnwrap(
  sharedSecret: Uint8Array,
  channelId: string,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
): { senderKey: Uint8Array; nonceSalt: Uint8Array; keyId: number } {
  const p = gcm(wrapKey(sharedSecret, channelId), nonce).decrypt(ciphertext);
  if (p.length !== 40) throw new Error(`wrapped voice key is ${p.length} bytes, not 40`);
  return { senderKey: p.slice(0, 32), nonceSalt: p.slice(32, 36), keyId: view(p).getUint32(36, false) };
}

export function voicePacketOpen(
  senderKey: Uint8Array,
  nonceSalt: Uint8Array,
  packet: Uint8Array,
): { keyId: number; ctr: bigint; ts: number; opus: Uint8Array } {
  if (packet.length < HEADER_LEN + 16) throw new Error(`voice packet too short: ${packet.length} bytes`);
  const header = packet.subarray(0, HEADER_LEN);
  const v = view(header);
  const nonce = concatBytes(nonceSalt, header.subarray(4, 12));
  const opus = gcm(senderKey, nonce, header).decrypt(packet.subarray(HEADER_LEN));
  return { keyId: v.getUint32(0, false), ctr: v.getBigUint64(4, false), ts: v.getUint32(12, false), opus };
}

// ---------------------------------------------------------------------------
// The room
// ---------------------------------------------------------------------------

/** More than one position every 50 ms risks the hub's silent 30 ms rate drop. */
const POSITION_EVERY_MS = 50;
const SPEAKING_IDLE_MS = 200;
const STEP_TIMEOUT_MS = 15_000;
/** A hub that goes down closes the audio first: how long its socket has to follow. */
const LINK_GRACE_MS = 10_000;

export interface Participant {
  publicKey: string;
  senderId: number;
  displayName?: string;
  /** The device this participant joined with; absent for a keyless join (nothing is wrapped to it). */
  deviceId?: string;
  /** An alliance-voice visitor: the hub that vouched for them. Render the name as mediated ("name · hub"), never as a local member. */
  visitingFrom?: string;
}

export interface Zone {
  zoneId: string;
  name: string;
  /** `"2d"` or `"3d"`. */
  coordinateSystem: string;
  attenuation: unknown;
  positions: Record<string, number[]>;
}

/** One decrypted 20 ms packet from one speaker. Jitter buffering is the program's: order by `ts` and `ctr`. */
export interface AudioFrame {
  from: string;
  senderId: number;
  keyId: number;
  /** 48 kHz sample clock, +960 per frame. */
  ts: number;
  ctr: bigint;
  whisper: boolean;
  opus: Uint8Array;
}

export type VoiceEvent =
  | ({ type: "audio" } & AudioFrame)
  /** Who is in the room, after any change. */
  | { type: "roster"; participants: Participant[] }
  | { type: "speaking"; publicKey: string; speaking: boolean }
  /** The room's zones, after any change. */
  | { type: "zones"; zones: Zone[] }
  | { type: "position"; zoneId: string; publicKey: string; position: number[] }
  /** The hub refused a position (unknown zone, or someone else's creator-only zone). */
  | { type: "position_refused"; reason: string }
  /** A moderator gave this program the floor; `maySpeak` is now true. */
  | { type: "talk_granted" }
  /** A moderator, or the AFK sweep (`auto`), asks the program to move. The hub moves no one. */
  | {
      type: "move_requested";
      targetChannelId: string;
      targetChannelName: string;
      sourceChannelId?: string;
      eventId?: string;
      auto: boolean;
    }
  /** A moderator removed this program from the room. The room is closed and not rejoined; joining again is allowed at once. */
  | { type: "kicked" }
  /** The socket or the audio connection dropped; the SDK joins again with a fresh key once the socket is back. If that fails, the error is reported and the room closes. */
  | { type: "rejoining" }
  /**
   * The room is joined again. Its roster, sender ids and `maySpeak` are new,
   * and the hub forgot what it held with the old session: an open camera, the
   * mute and deafen state. Comes ahead of what the hub sends right after the join.
   */
  | { type: "rejoined" }
  /** A participant could not be given this program's key (no DH key, or a changed one), so it cannot hear it. */
  | { type: "key_skipped"; publicKey: string; reason: string }
  /** The raised hands of the room (the floor in a room with a talk-power threshold), after any change. */
  | { type: "hands"; publicKeys: string[] }
  /** The room's stage pins, after any change. */
  | { type: "pins"; publicKeys: string[] }
  /** A participant's own mute and deafen, as they reported it. */
  | { type: "self_state"; publicKey: string; muted: boolean; deafened: boolean }
  /** Someone started or stopped whispering to this program. */
  | { type: "whisper"; publicKey: string; active: boolean }
  /** A `voice_*` message this SDK does not model. */
  | { type: "unknown"; raw: unknown }
  | { type: "error"; error: Error };

/** An unbounded queue with an awaitable head. `undefined` means closed. */
class Queue<T> {
  private items: T[] = [];
  private waiters: ((v: T | undefined) => void)[] = [];
  private closed = false;

  push(v: T): void {
    if (this.closed) return;
    const w = this.waiters.shift();
    if (w) w(v);
    else this.items.push(v);
  }

  close(): void {
    this.closed = true;
    for (const w of this.waiters.splice(0)) w(undefined);
  }

  next(timeoutMs?: number): Promise<T | undefined> {
    if (this.items.length) return Promise.resolve(this.items.shift());
    if (this.closed) return Promise.resolve(undefined);
    return new Promise((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const w = (v: T | undefined) => {
        clearTimeout(timer);
        resolve(v);
      };
      this.waiters.push(w);
      if (timeoutMs !== undefined) {
        timer = setTimeout(() => {
          this.waiters = this.waiters.filter((x) => x !== w);
          reject(new VoiceError("transport", "timed out waiting for the hub"));
        }, timeoutMs);
      }
    });
  }
}

interface Raw {
  [k: string]: unknown;
}
const str = (r: Raw, k: string): string => (typeof r[k] === "string" ? (r[k] as string) : "");
const u16 = (v: unknown): number | undefined =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 0xffff ? v : undefined;
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const numbers = (v: unknown): number[] => (Array.isArray(v) ? v.filter((x): x is number => typeof x === "number") : []);

function participant(v: unknown): Participant | undefined {
  const r = (v ?? {}) as Raw;
  const senderId = u16(r.sender_id);
  if (typeof r.public_key !== "string" || senderId === undefined) return undefined;
  const rec = r.device_record as DeviceKeyRecord | undefined;
  return {
    publicKey: r.public_key,
    senderId,
    displayName: typeof r.display_name === "string" ? r.display_name : undefined,
    deviceId: typeof rec?.device_id === "string" ? rec.device_id : undefined,
    visitingFrom: typeof r.visiting_from === "string" ? r.visiting_from : undefined,
  };
}

function recordOf(v: unknown): DeviceKeyRecord | undefined {
  const rec = ((v ?? {}) as Raw).device_record;
  return rec && typeof rec === "object" ? (rec as DeviceKeyRecord) : undefined;
}

function chainOf(v: unknown): ControlRecord[] | undefined {
  const chain = ((v ?? {}) as Raw).device_chain;
  return Array.isArray(chain) ? (chain as ControlRecord[]) : undefined;
}

function zone(v: unknown): Zone | undefined {
  const r = (v ?? {}) as Raw;
  if (typeof r.zone_id !== "string") return undefined;
  const positions: Record<string, number[]> = {};
  for (const [k, p] of Object.entries((r.positions ?? {}) as Raw)) positions[k] = numbers(p);
  return { zoneId: r.zone_id, name: str(r, "name"), coordinateSystem: str(r, "coordinate_system"), attenuation: r.attenuation, positions };
}



const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export interface JoinVoiceOptions {
  /**
   * The program's main socket. Voice then rides it instead of opening one of
   * its own; `leave()` and `kicked` leave it open. A socket that drops ends
   * the room on the hub, and the room joins again on its next `hello`.
   */
  stream?: EventStream;
  /** `"auto"` (default): the browser's RTCPeerConnection when there is one, werift otherwise. */
  transport?: VoiceTransportOption;
  /**
   * `"main"` (default): `sendOpus` seals and sends here. `"worker"`: the app
   * seals in a Worker with `VoiceSealer` (`@wavvon/sdk/voice-sealer`) and
   * this room does not send audio. Feed the worker `senderKey()` /
   * `onSenderKey` and relay what it reports: datagrams to `receive`, speaking
   * edges to `setSpeaking`, sealed packets it could not send itself to
   * `sendSealed`.
   */
  sendFrom?: "main" | "worker";
  /**
   * Called synchronously with the voice data channel the moment it is
   * created, on every join and rejoin: the only moment a browser can transfer
   * it (`worker.postMessage(m, [channel])`; later is a DataCloneError). Return
   * `true` once it is transferred; the room then neither sends nor listens on
   * it, and the worker owns it, its datagrams (relay them to `receive`) and
   * its opening.
   * Return `false`, or throw, to keep it here (`sendSealed` then sends).
   * Never called on a transport without a channel (werift).
   */
  onChannel?: (channel: RTCDataChannel) => boolean;
}

/**
 * Joins the channel's voice room with this device's record and opens the
 * audio session. One room per client: the hub allows one per identity.
 * `devices` is the program's device layer. No home hub is needed: the record
 * travels inline in `voice_join` and is checked against the chain sent with
 * it; it is also published only if the identity has a home hub.
 */
export async function joinVoice(
  client: WavvonClient,
  channelId: string,
  devices: Devices,
  opts: JoinVoiceOptions = {},
): Promise<Voice> {
  await client.requireCapability("channels.voice");
  // Voice transport v3: a hub without it speaks only WebTransport.
  await client.requireCapability("voice.webrtc");
  // Keys are wrapped to the device that joined; a hub without it cannot host an updated client.
  await client.requireCapability("voice.devicekeys");
  // Without a record nobody wraps a voice key to this program and it cannot
  // unwrap theirs: it would be deaf and mute. No home hub is needed for it.
  const record = await devices.voiceRecord();
  // The hub ties the room to the connection: the room's own socket unless the
  // program lends its main one.
  const voice = new Voice(client, opts.stream ?? client.connect(), channelId, devices, record, {
    ownsStream: !opts.stream,
    transport: resolveTransport(opts.transport),
    sendFrom: opts.sendFrom,
    onChannel: opts.onChannel,
  });
  try {
    await voice.start();
  } catch (e) {
    voice.shutdown();
    throw e;
  }
  return voice;
}

/** A joined voice room. Read events with `next()` or `for await`; send from anywhere. */
export class Voice implements AsyncIterable<VoiceEvent> {
  private me: string;
  private readonly inbox = new Queue<WsEvent>();
  private readonly out = new Queue<VoiceEvent>();
  /** The record each participant joined with, by pubkey; roster updates do not carry it. */
  private readonly records = new Map<string, DeviceKeyRecord>();
  private readonly chains = new Map<string, ControlRecord[]>();
  /** Checked records, by `pubkey/device_id`: the shared secret, or why the peer is skipped. */
  private readonly checked = new Map<string, Uint8Array | string>();
  /** Requests and bundles that came before the record they need. */
  private readonly waiting = new Map<string, Raw[]>();
  private secret: Uint8Array | undefined;
  private _channelId: string;
  private _senderId = 0;
  private inRoom = false;
  private _maySpeak = true;
  private muted = false;
  private deafened = false;
  private rosterMap = new Map<number, Participant>();
  private own: SenderKey = { key: new Uint8Array(32), salt: new Uint8Array(4), keyId: 0 };
  private readonly sealer = new VoiceSealer();
  private readonly keyListeners = new Set<(k: SenderKey) => void>();
  private readonly sendFromWorker: boolean;
  private readonly onChannel: ((channel: RTCDataChannel) => boolean) | undefined;
  private remote = new Map<string, { key: Uint8Array; salt: Uint8Array }>();
  private marks = new Map<string, bigint>();
  private zoneList: Zone[] = [];
  private link: Link | undefined;
  private speaking = false;
  private lastSend = 0;
  private position: { zoneId: string; position: number[] } | undefined;
  private lastPosition = -Infinity;
  private tick: ReturnType<typeof setInterval> | undefined;
  private stopped = false;
  private waitingForHello = false;
  private linkTimer: ReturnType<typeof setTimeout> | undefined;
  private readonly unsubscribe: () => void;
  private readonly unwatch: () => void;
  private readonly ownsStream: boolean;
  private readonly transport: VoiceTransport;

  /** @internal use `client.joinVoice`. */
  constructor(
    private readonly client: WavvonClient,
    private readonly stream: EventStream,
    channelId: string,
    private readonly devices: Devices,
    private readonly record: DeviceKeyRecord,
    opts: { ownsStream?: boolean; transport?: VoiceTransport; sendFrom?: "main" | "worker"; onChannel?: (channel: RTCDataChannel) => boolean } = {},
  ) {
    this.me = client.canonicalPubkey ?? client.identity.publicKey;
    this._channelId = channelId;
    this.ownsStream = opts.ownsStream ?? true;
    this.transport = opts.transport ?? resolveTransport();
    this.sendFromWorker = opts.sendFrom === "worker";
    this.onChannel = opts.onChannel;
    this.unsubscribe = stream.on("*", (ev) => this.inbox.push(ev));
    // Closed for good while the room waits to join again: no hello will come.
    this.unwatch = stream.onStateChange((s) => {
      if (s === "closed" && this.waitingForHello) this.giveUp("socket closed");
    });
  }

  /** @internal */
  async start(): Promise<void> {
    // A lent socket that is already open said hello before this room listened.
    if (this.ownsStream || this.stream.state !== "open") {
      for (;;) {
        const ev = await this.inbox.next(STEP_TIMEOUT_MS);
        if (!ev) throw new VoiceError("transport", "socket closed");
        if (ev.type === "hello") break;
      }
    }
    await this.establish(this._channelId);
    this.tick = setInterval(() => this.housekeeping(), 25);
    void this.loop();
  }

  /** @internal */
  shutdown(): void {
    this.stopped = true;
    clearInterval(this.tick);
    clearTimeout(this.linkTimer);
    this.link?.close();
    this.link = undefined;
    this.unsubscribe();
    this.unwatch();
    if (this.ownsStream) this.stream.close();
    this.inbox.close();
    this.out.close();
  }

  /** The next thing that happened in the room; `undefined` after `leave`. */
  next(): Promise<VoiceEvent | undefined> {
    return this.out.next();
  }

  async *[Symbol.asyncIterator](): AsyncIterator<VoiceEvent> {
    for (;;) {
      const ev = await this.out.next();
      if (!ev) return;
      yield ev;
    }
  }

  get channelId(): string {
    return this._channelId;
  }

  /** This program's relay id in the room. */
  get senderId(): number {
    return this._senderId;
  }

  roster(): Participant[] {
    return [...this.rosterMap.values()].sort((a, b) => a.senderId - b.senderId);
  }

  zones(): Zone[] {
    return [...this.zoneList];
  }

  /** False means the relay drops what this program sends; `sendOpus` then throws `may_not_speak`. */
  get maySpeak(): boolean {
    return this._maySpeak;
  }

  /** Local: the hub has no self-mute. Stops sending (calls still wait their slot) and ends the speaking indication. */
  setMuted(muted: boolean): void {
    this.muted = muted;
    if (muted && this.speaking) {
      this.speaking = false;
      this.trySend({ type: "voice_speaking", channel_id: this._channelId, speaking: false });
    }
  }

  /** Local: stops delivering audio. Key distribution keeps running, so undeafening is instant. */
  setDeafened(deafened: boolean): void {
    this.deafened = deafened;
  }

  /**
   * One 20 ms Opus packet, held until its slot on a monotonic clock. A source
   * faster than real time is slowed to it; one more than three frames behind
   * is re-anchored, `ts` jumping by the slots it missed.
   */
  async sendOpus(packet: Uint8Array): Promise<void> {
    if (this.sendFromWorker) throw new VoiceError("bad_frame", "this room was joined with sendFrom: \"worker\"; seal with VoiceSealer");
    this.sealer.check(packet);
    if (!this.inRoom) throw new VoiceError("not_in_room", "not in a voice room");
    if (!this._maySpeak) throw new VoiceError("may_not_speak", "this program may not speak in this room");
    const { slot, ts } = this.sealer.schedule(performance.now());
    const wait = slot - performance.now();
    if (wait > 0) await sleep(wait);

    if (!this.inRoom || !this.link) throw new VoiceError("not_in_room", "not in a voice room");
    if (this.muted) return;
    const sealed = this.sealer.seal(packet, ts);
    this.setSpeaking(true);
    this.lastSend = performance.now();
    this.link.send(sealed);
  }

  /** With `sendFrom: "worker"`: the sender key now in force. Copies; the worker's `VoiceSealer.setKey` takes it. */
  senderKey(): SenderKey {
    return { key: this.own.key.slice(), salt: this.own.salt.slice(), keyId: this.own.keyId };
  }

  /** Called with every new sender key (join, rejoin, a participant leaving). Returns the unsubscribe. */
  onSenderKey(fn: (k: SenderKey) => void): () => void {
    this.keyListeners.add(fn);
    return () => this.keyListeners.delete(fn);
  }

  /** A downlink datagram (`sender_id[2] || type[1] || sealed`) that arrived somewhere other than this thread. */
  receive(datagram: Uint8Array): void {
    this.onDatagram(datagram);
  }

  /** A packet sealed elsewhere, sent here because the worker could not own the channel. */
  sendSealed(sealed: Uint8Array): void {
    if (!this.inRoom || !this.link || this.muted) return;
    this.lastSend = performance.now();
    this.link.send(sealed);
  }

  /** Speaking edges of a program that seals elsewhere (`sendOpus` reports its own). Sends `voice_speaking` once per change. */
  setSpeaking(speaking: boolean): void {
    if (this.speaking === speaking) return;
    this.speaking = speaking;
    this.trySend({ type: "voice_speaking", channel_id: this._channelId, speaking });
  }

  /** The worker lost the channel it owns: handled as a channel that closed here. */
  channelClosed(): void {
    if (this.link) this.linkLost();
  }

  /**
   * Latest position in a zone of this room. At most one reaches the hub every
   * 50 ms (it silently drops one under 30 ms after the last); the newest is
   * always the one sent. Checked here, because the hub drops a bad one silently.
   */
  setPosition(zoneId: string, position: number[]): void {
    const z = this.zoneList.find((x) => x.zoneId === zoneId);
    if (!z) throw new VoiceError("unknown_zone", `no zone ${zoneId} in this room`);
    const want =
      z.coordinateSystem === "2d" ? 2 : z.coordinateSystem === "3d" ? 3 : Math.min(3, Math.max(1, position.length));
    if (position.length !== want) {
      throw new VoiceError("bad_position", `${position.length} coordinates, the zone wants ${want}`);
    }
    this.position = { zoneId, position: [...position] };
  }

  /**
   * Needs `channels.manage` on the channel. `attenuation` is the hub's
   * `{model, max_radius, ref_dist, rolloff}` object; `{}` takes the defaults.
   */
  createZone(
    zoneId: string,
    name: string,
    coordinateSystem: "2d" | "3d",
    attenuation: Record<string, unknown> = {},
    authMode: "creator_only" | "any_channel_member" = "any_channel_member",
  ): void {
    this.stream.send({
      type: "voice_zone_create",
      zone_id: zoneId,
      name,
      coordinate_system: coordinateSystem,
      attenuation,
      auth_mode: authMode,
    });
  }

  destroyZone(zoneId: string): void {
    this.stream.send({ type: "voice_zone_destroy", zone_id: zoneId });
  }

  /** Reports this program's own mute and deafen to the room (`voice_self_state`) and applies them locally as `setMuted` and `setDeafened` do. */
  setSelfState(muted: boolean, deafened: boolean): void {
    this.setMuted(muted);
    this.setDeafened(deafened);
    this.trySend({ type: "voice_self_state", channel_id: this._channelId, muted, deafened });
  }

  /** Whispers to `targets` until `stopWhisper`; frames sent meanwhile reach only them. The hub resolves users, channels and roles. */
  startWhisper(targets: WhisperTarget[]): void {
    this.stream.send({ type: "voice_whisper_start", targets });
  }

  stopWhisper(): void {
    this.stream.send({ type: "voice_whisper_stop" });
  }

  /** Refuse incoming whispers. Held by the hub per connection, so it outlives the room. */
  setWhisperOptout(enabled: boolean): void {
    this.stream.send({ type: "voice_whisper_optout", enabled });
  }

  /** Asks a moderator for the floor (`POST /channels/{id}/raise-hand`). */
  raiseHand(): Promise<void> {
    return ops.raiseHand(this.client, this._channelId);
  }

  /** Your own hand by default; anyone's with `moderation.mute`. */
  lowerHand(publicKey: string = this.me): Promise<void> {
    return ops.lowerHand(this.client, this._channelId, publicKey);
  }

  raisedHands(): Promise<string[]> {
    return ops.raisedHands(this.client, this._channelId);
  }

  /** Gives `publicKey` the floor; they get `talk_granted`. */
  grantTalk(publicKey: string): Promise<void> {
    return ops.grantTalk(this.client, this._channelId, publicKey);
  }

  /** The room's stage; `canPin` is this program's own `voice.stage` here. */
  listPins(): Promise<VoicePins> {
    return ops.listPins(this.client, this._channelId);
  }

  pin(publicKey: string): Promise<void> {
    return ops.pin(this.client, this._channelId, publicKey);
  }

  /** Anyone off the stage with `moderation.mute`, or yourself. */
  unpin(publicKey: string): Promise<void> {
    return ops.unpin(this.client, this._channelId, publicKey);
  }

  /** Removes `publicKey` from the room only (`voice.kick`); they may rejoin at once. */
  kick(publicKey: string): Promise<void> {
    return ops.kick(this.client, this._channelId, publicKey);
  }

  /** Asks `publicKey` to move to another channel (they get `move_requested`); the hub moves no one. */
  requestMove(publicKey: string, targetChannelId: string, eventId?: string): void {
    this.stream.send({ type: "voice_move", target_pubkey: publicKey, target_channel_id: targetChannelId, event_id: eventId });
  }

  /** `voice_leave`, then the audio session closes. Closing the session alone would not leave the roster. */
  async leave(): Promise<void> {
    if (this.stopped) return;
    this.inRoom = false;
    if (this.speaking) this.trySend({ type: "voice_speaking", channel_id: this._channelId, speaking: false });
    this.trySend({ type: "voice_leave", channel_id: this._channelId });
    this.link?.close();
    this.link = undefined;
    // Lets the hub read voice_leave before the socket closes.
    if (this.ownsStream) await sleep(100);
    this.shutdown();
  }

  // ---- internals ----

  private emit(ev: VoiceEvent) {
    this.out.push(ev);
  }

  private fail(e: unknown) {
    this.emit({ type: "error", error: e instanceof Error ? e : new Error(String(e)) });
  }

  private trySend(m: ClientMessage) {
    try {
      this.stream.send(m);
    } catch (e) {
      this.fail(e);
    }
  }

  /**
   * The audio connection is gone and nobody here closed it. A hub that went
   * down takes the socket too, and the next `hello` joins again. If the
   * socket stays up, only the audio was lost, and the room is over.
   */
  private linkLost() {
    this.link?.close();
    this.link = undefined;
    // After leave the close is ours.
    if (!this.inRoom) return;
    this.inRoom = false;
    this.waitingForHello = true;
    this.emit({ type: "rejoining" });
    if (this.stream.state === "closed") return this.giveUp("socket closed");
    this.linkTimer = setTimeout(() => {
      if (this.waitingForHello && this.stream.state === "open") this.giveUp("voice data channel closed");
    }, LINK_GRACE_MS);
  }

  private giveUp(reason: string) {
    this.fail(new VoiceError("transport", reason));
    // With the socket up the hub still lists us.
    if (this.stream.state === "open") this.trySend({ type: "voice_leave", channel_id: this._channelId });
    this.shutdown();
  }

  private async loop() {
    while (!this.stopped) {
      const ev = await this.inbox.next();
      if (!ev) return;
      // A second hello: the socket dropped and came back, and the hub already
      // ran leave_voice. The old session is dead; join again.
      if (ev.type === "hello") await this.rejoin();
      else this.handleEvent(ev);
    }
  }

  /** A failed rejoin leaves no room on the hub, so it closes this one: `next()` ends after the error. */
  private async rejoin() {
    clearTimeout(this.linkTimer);
    if (!this.waitingForHello) this.emit({ type: "rejoining" });
    this.waitingForHello = false;
    this.inRoom = false;
    this.link?.close();
    this.link = undefined;
    try {
      while (!(await this.establish(this._channelId, true))) {
        // The socket dropped again: what was asked went with it, so ask again.
      }
    } catch (e) {
      if (this.stopped) return;
      this.fail(e);
      this.shutdown();
    }
  }

  /**
   * `voice_join` to an open session: joined, audio connected, key offered.
   * False when, on a rejoin (`again`), the socket dropped once more.
   */
  private async establish(channelId: string, again = false): Promise<boolean> {
    this.secret ??= await this.devices.ownSecret();
    this.stream.send({ type: "voice_join", channel_id: channelId, device_record: this.record, device_chain: [...(this.client.identity.controlChain ?? [])] });
    let joined: Raw;
    for (;;) {
      const ev = await this.inbox.next(STEP_TIMEOUT_MS);
      if (!ev) throw new VoiceError("transport", "socket closed");
      if (ev.type === "voice_joined") {
        joined = ev as unknown as Raw;
        break;
      }
      if (ev.type === "hello" && again) return false;
      if (ev.type === "error" && ev.context === "voice_join") throw new VoiceError("refused", ev.message);
    }

    const offer = await this.transport.createOffer({ onChannel: this.onChannel as ((channel: unknown) => boolean) | undefined });
    // What arrives while the answer is awaited is kept, a key bundle above
    // all: dropping it would leave this room unable to open that speaker.
    const deferred: WsEvent[] = [];
    let answer: string;
    try {
      this.stream.send({ type: "voice_rtc_offer", token: str(joined, "voice_token"), sdp: offer.sdp });
      for (;;) {
        const ev = await this.inbox.next(STEP_TIMEOUT_MS);
        if (!ev) throw new VoiceError("transport", "socket closed");
        if (ev.type === "voice_rtc_answer") {
          answer = ev.sdp;
          break;
        }
        if (ev.type === "error" && ev.context === "voice_rtc_offer") throw new VoiceError("refused", ev.message);
        if (ev.type === "hello" && again) {
          offer.close();
          return false;
        }
        deferred.push(ev);
      }
    } catch (e) {
      offer.close();
      throw e;
    }
    const link: Link = await offer.accept(answer, {
      onMessage: (p) => this.onDatagram(p),
      onClose: () => {
        if (this.link === link) this.linkLost();
      },
    });

    const participants = Array.isArray(joined.participants)
      ? joined.participants.map(participant).filter((p): p is Participant => !!p)
      : [];
    const senderId = u16(joined.sender_id);
    if (senderId === undefined) {
      link.close();
      throw new VoiceError("transport", "voice_joined carries no valid sender_id");
    }
    this._channelId = str(joined, "channel_id") || channelId;
    this._senderId = senderId;
    // The key id never goes back: a rejoin must not reuse a (sender, key_id)
    // pair whose replay watermark listeners still hold.
    this.newKey();
    // A hub without `voice.talk` omits the field; absence is not "muted".
    this._maySpeak = joined.may_speak !== false;
    this.rosterMap = new Map(participants.map((p) => [p.senderId, p]));
    this.records.clear();
    this.chains.clear();
    this.checked.clear();
    this.waiting.clear();
    if (Array.isArray(joined.participants)) {
      for (const raw of joined.participants as Raw[]) {
        const rec = recordOf(raw);
        if (rec && typeof raw.public_key === "string") {
          this.records.set(raw.public_key, rec);
          const chain = chainOf(raw);
          if (chain) this.chains.set(raw.public_key, chain);
        }
      }
    }
    this.remote.clear();
    this.marks.clear();
    this.sealer.resetPacing();
    this.speaking = false;
    this.link = link;
    this.inRoom = true;
    void this.offerTo(participants.map((p) => p.publicKey).filter((k) => k !== this.me));
    if (again) this.emit({ type: "rejoined" });
    for (const ev of deferred) this.handleEvent(ev);
    return true;
  }

  /**
   * The X25519 secret shared with the device `pubkey` joined with, after its
   * record is verified against the identity's control chain (presented with
   * it, or the one pinned) and the key pinned for that device. A string says why the peer is skipped.
   */
  private async sharedWith(pubkey: string, deviceId?: string): Promise<Uint8Array | string | undefined> {
    const rec = this.records.get(pubkey);
    if (!rec) return undefined;
    if (deviceId !== undefined && rec.device_id !== deviceId) return "the bundle names another device than the one that joined";
    const tag = `${pubkey}/${rec.device_id}`;
    let out = this.checked.get(tag);
    if (out === undefined) {
      try {
        if (rec.identity_id !== pubkey) throw new TypeError("the record is for another identity");
        const state = await this.devices.checkPresented(rec, this.chains.get(pubkey));
        out = state === "ok" ? x25519.getSharedSecret(this.secret!, hexToBytes(rec.dh_pubkey_hex)) : "the device's key changed since it was pinned";
      } catch (e) {
        if (e instanceof IdentityConflictError || e instanceof ControlChainError || e instanceof RecipientHasNoDevicesError) out = (e as Error).message;
        else if (e instanceof TypeError) out = "the device record does not verify";
        else throw e;
      }
      this.checked.set(tag, out);
    }
    return out;
  }

  /** Wraps the current sender key to the device each of `to` joined with and sends one offer. A keyless or changed peer is skipped. */
  private async offerTo(to: string[]) {
    if (!to.length) return;
    const channel = this._channelId;
    const { key, salt, keyId } = this.own;
    const bundles: { recipient_pubkey: string; recipient_device_id: string; ciphertext_hex: string; nonce_hex: string }[] = [];
    for (const pubkey of to) {
      let shared: Uint8Array | string | undefined;
      try {
        shared = await this.sharedWith(pubkey);
      } catch (e) {
        this.fail(e);
        return;
      }
      if (shared === undefined) continue;
      if (typeof shared === "string") {
        this.emit({ type: "key_skipped", publicKey: pubkey, reason: shared });
        continue;
      }
      const nonce = randomBytes(12);
      const ct = voiceKeyWrap(shared, channel, key, salt, keyId, nonce);
      bundles.push({
        recipient_pubkey: pubkey,
        recipient_device_id: this.records.get(pubkey)!.device_id,
        ciphertext_hex: bytesToHex(ct),
        nonce_hex: bytesToHex(nonce),
      });
    }
    if (bundles.length && !this.stopped) this.trySend({ type: "voice_key_offer", channel_id: channel, bundles });
  }

  private wait(pubkey: string, raw: Raw) {
    const list = this.waiting.get(pubkey) ?? [];
    list.push(raw);
    this.waiting.set(pubkey, list.slice(-8));
  }

  private async unwrap(raw: Raw) {
    const from = str(raw, "from_pubkey");
    const channel = this._channelId;
    if (str(raw, "recipient_device_id") !== this.record.device_id) return;
    let ct: Uint8Array, nonce: Uint8Array;
    try {
      ct = hexToBytes(str(raw, "ciphertext_hex"));
      nonce = hexToBytes(str(raw, "nonce_hex"));
    } catch {
      return;
    }
    if (nonce.length !== 12) return;
    let shared: Uint8Array | string | undefined;
    try {
      shared = await this.sharedWith(from, str(raw, "sender_device_id"));
    } catch (e) {
      this.fail(e);
      return;
    }
    if (shared === undefined) {
      this.wait(from, raw);
      return;
    }
    if (typeof shared === "string") {
      this.emit({ type: "key_skipped", publicKey: from, reason: shared });
      return;
    }
    let k: ReturnType<typeof voiceKeyUnwrap>;
    try {
      k = voiceKeyUnwrap(shared, channel, ct, nonce);
    } catch {
      // A bundle that does not open is dropped: there is no key to use.
      return;
    }
    // A new key for this pair restarts its counter.
    for (const p of this.rosterMap.values()) if (p.publicKey === from) this.marks.delete(`${p.senderId}/${k.keyId}`);
    this.remote.set(`${from}/${k.keyId}`, { key: k.senderKey, salt: k.nonceSalt });
  }

  private newKey() {
    this.own = { key: randomBytes(32), salt: randomBytes(4), keyId: this.own.keyId + 1 };
    this.sealer.setKey(this.own);
    for (const fn of this.keyListeners) fn(this.senderKey());
  }

  private handleEvent(ev: WsEvent) {
    if (ev.type === "error") {
      if (ev.context === "voice_position_update") this.emit({ type: "position_refused", reason: ev.message });
      else if (ev.context.startsWith("voice")) this.fail(new VoiceError("refused", `${ev.context}: ${ev.message}`));
      return;
    }
    const rawType = ev.type === "unknown" ? ev.rawType : ev.type;
    if (!rawType.startsWith("voice_")) return;
    const raw = (ev.type === "unknown" ? ev.raw : ev) as Raw;
    // Messages about another room are not this session's.
    if (typeof raw.channel_id === "string" && raw.channel_id !== this._channelId) return;
    switch (rawType) {
      case "voice_participant_joined": {
        const p = participant(raw.participant);
        const rec = recordOf(raw.participant);
        if (p && rec) {
          this.records.set(p.publicKey, rec);
          const chain = chainOf(raw.participant);
          if (chain) this.chains.set(p.publicKey, chain);
          for (const r of this.waiting.get(p.publicKey) ?? []) {
            if (r.type === "voice_key_request") void this.offerTo([p.publicKey]);
            else void this.unwrap(r);
          }
          this.waiting.delete(p.publicKey);
        }
        if (p) {
          this.rosterMap.set(p.senderId, p);
          this.emit({ type: "roster", participants: this.roster() });
        }
        break;
      }
      case "voice_participant_left": {
        const left = str(raw, "public_key");
        for (const p of [...this.rosterMap.values()]) {
          if (p.publicKey !== left) continue;
          this.rosterMap.delete(p.senderId);
          for (const m of [...this.marks.keys()]) if (m.startsWith(`${p.senderId}/`)) this.marks.delete(m);
        }
        for (const r of [...this.remote.keys()]) if (r.startsWith(`${left}/`)) this.remote.delete(r);
        this.records.delete(left);
        this.chains.delete(left);
        this.waiting.delete(left);
        // Whoever left kept the key: a new one for the rest.
        this.newKey();
        this.emit({ type: "roster", participants: this.roster() });
        void this.offerTo(this.roster().map((p) => p.publicKey).filter((k) => k !== this.me));
        break;
      }
      case "voice_roster_update": {
        const list = Array.isArray(raw.participants) ? raw.participants.map(participant) : [];
        // A roster update does not carry the vouching hub: it stays as the join told it.
        const before = this.rosterMap;
        this.rosterMap = new Map(list.filter((p): p is Participant => !!p).map((p) => {
          const visitingFrom = p.visitingFrom ?? before.get(p.senderId)?.visitingFrom;
          return [p.senderId, visitingFrom ? { ...p, visitingFrom } : p];
        }));
        this.emit({ type: "roster", participants: this.roster() });
        break;
      }
      case "voice_participant_speaking":
        this.emit({ type: "speaking", publicKey: str(raw, "public_key"), speaking: raw.speaking === true });
        break;
      case "voice_key_request": {
        const newcomer = str(raw, "new_pubkey");
        const id = u16(raw.new_sender_id);
        if (id !== undefined && !this.rosterMap.has(id)) this.rosterMap.set(id, { publicKey: newcomer, senderId: id });
        if (newcomer === this.me || typeof raw.new_device_id !== "string") break;
        if (this.records.get(newcomer)?.device_id === raw.new_device_id) void this.offerTo([newcomer]);
        else this.wait(newcomer, { ...raw, type: "voice_key_request" });
        break;
      }
      case "voice_key_received": {
        const id = u16(raw.from_sender_id);
        if (id !== undefined && !this.rosterMap.has(id)) {
          this.rosterMap.set(id, { publicKey: str(raw, "from_pubkey"), senderId: id });
        }
        void this.unwrap(raw);
        break;
      }
      case "voice_talk_granted":
        if (str(raw, "public_key") === this.me) {
          this._maySpeak = true;
          this.emit({ type: "talk_granted" });
        }
        break;
      case "voice_kicked":
        // The hub already dropped us: no voice_leave, and no rejoin.
        if (str(raw, "channel_id") === this._channelId) {
          this.inRoom = false;
          this.link?.close();
          this.link = undefined;
          this.emit({ type: "kicked" });
          this.shutdown();
        }
        break;
      case "voice_move":
        this.emit({
          type: "move_requested",
          targetChannelId: str(raw, "target_channel_id"),
          targetChannelName: str(raw, "target_channel_name"),
          sourceChannelId: typeof raw.source_channel_id === "string" ? raw.source_channel_id : undefined,
          eventId: typeof raw.event_id === "string" ? raw.event_id : undefined,
          auto: raw.auto === true,
        });
        break;
      case "voice_zone_state":
        this.zoneList = Array.isArray(raw.zones) ? raw.zones.map(zone).filter((z): z is Zone => !!z) : [];
        this.emit({ type: "zones", zones: this.zones() });
        break;
      case "voice_zone_created": {
        const z = zone(raw);
        if (z) {
          this.zoneList = [...this.zoneList.filter((x) => x.zoneId !== z.zoneId), z];
          this.emit({ type: "zones", zones: this.zones() });
        }
        break;
      }
      case "voice_zone_destroyed":
        this.zoneList = this.zoneList.filter((z) => z.zoneId !== str(raw, "zone_id"));
        this.emit({ type: "zones", zones: this.zones() });
        break;
      case "voice_position_updated": {
        const zoneId = str(raw, "zone_id");
        const who = str(raw, "pubkey");
        const position = numbers(raw.position);
        const z = this.zoneList.find((x) => x.zoneId === zoneId);
        if (z) z.positions[who] = position;
        this.emit({ type: "position", zoneId, publicKey: who, position });
        break;
      }
      case "voice_hands":
        this.emit({ type: "hands", publicKeys: strings(raw.public_keys) });
        break;
      case "voice_pins":
        this.emit({ type: "pins", publicKeys: strings(raw.public_keys) });
        break;
      case "voice_participant_self_state":
        this.emit({
          type: "self_state",
          publicKey: str(raw, "public_key"),
          muted: raw.muted === true,
          deafened: raw.deafened === true,
        });
        break;
      case "voice_whisper_started":
      case "voice_whisper_stopped":
        this.emit({ type: "whisper", publicKey: str(raw, "sender_pubkey"), active: rawType === "voice_whisper_started" });
        break;
      case "voice_joined":
        break;
      default:
        this.emit({ type: "unknown", raw });
    }
  }

  private onDatagram(payload: Uint8Array) {
    // sender_id[2] || packet_type[1] || key_id[4] || ctr[8] || ts[4] || AEAD
    if (payload.length < 3 + 32 || this.deafened) return;
    const senderId = (payload[0]! << 8) | payload[1]!;
    const whisper = payload[2] === 1;
    const sealed = payload.subarray(3);
    const v = view(sealed);
    const keyId = v.getUint32(0, false);
    const ctr = v.getBigUint64(4, false);
    const from = this.rosterMap.get(senderId)?.publicKey;
    if (from === undefined) return;
    const k = this.remote.get(`${from}/${keyId}`);
    if (!k) return;
    const mark = `${senderId}/${keyId}`;
    const seen = this.marks.get(mark);
    if (seen !== undefined && ctr <= seen) return;
    let opened: ReturnType<typeof voicePacketOpen>;
    try {
      opened = voicePacketOpen(k.key, k.salt, sealed);
    } catch {
      return;
    }
    // The watermark moves only for a packet that opened: a forged one must
    // not be able to lock the real sender out.
    this.marks.set(mark, ctr);
    this.emit({ type: "audio", from, senderId, keyId, ts: opened.ts, ctr, whisper, opus: opened.opus });
  }

  /** Every 25 ms: end a transmission that went quiet, and send the trailing position once the hub's limit is safely behind. */
  private housekeeping() {
    if (!this.inRoom) return;
    const now = performance.now();
    if (!this.sendFromWorker && this.speaking && now - this.lastSend > SPEAKING_IDLE_MS) {
      this.speaking = false;
      this.trySend({ type: "voice_speaking", channel_id: this._channelId, speaking: false });
    }
    if (this.position && now - this.lastPosition >= POSITION_EVERY_MS) {
      const { zoneId, position } = this.position;
      this.position = undefined;
      this.lastPosition = now;
      this.trySend({ type: "voice_position_update", zone_id: zoneId, position });
    }
  }
}
