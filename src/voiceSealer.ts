// The part of voice that can run in a Worker: seals 20 ms Opus packets for the
// current sender key. Uint8Array in, Uint8Array out; no socket, no DOM, no
// WebRTC. Entry point `@wavvon/sdk/voice-sealer`, so a worker bundle carries
// nothing else. The main thread keeps signalling, keys and receiving, and sends
// key updates (`SenderKey`) to the worker as plain messages.

import { gcm } from "@noble/ciphers/aes.js";
import { concatBytes } from "./bytes.js";
import { VoiceError } from "./errors.js";

const HEADER_LEN = 16;
const FRAME_MS = 20;
const FRAME_SAMPLES = 960;
/** A program this far behind is re-anchored instead of bursting to catch up. */
const MAX_LAG_FRAMES = 3;

/** A packet that still fits one SCTP chunk in a 1280-byte path MTU; a split one is lost whole if any piece is. */
export const MAX_PACKET = 1200;

function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

function u64be(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, false);
  return b;
}

/** `key_id[4] || ctr[8] || ts[4]` in clear (and as AAD), then AES-256-GCM(opus). */
export function voicePacketSeal(
  senderKey: Uint8Array,
  nonceSalt: Uint8Array,
  keyId: number,
  ctr: bigint,
  ts: number,
  opus: Uint8Array,
): Uint8Array {
  const header = concatBytes(u32be(keyId), u64be(ctr), u32be(ts));
  return concatBytes(header, gcm(senderKey, concatBytes(nonceSalt, u64be(ctr)), header).encrypt(opus));
}

/**
 * Duration of an Opus packet in microseconds, from its TOC byte (RFC 6716
 * 3.1). The SDK sends only 20 ms packets: the desktop decoder's output buffer
 * holds 20 ms, so a 40 or 60 ms packet fails to decode on every desktop listener.
 */
export function opusDurationUs(packet: Uint8Array): number {
  const toc = packet[0];
  if (toc === undefined) throw new Error("empty packet");
  const config = toc >> 3;
  const frameUs =
    config <= 11 ? [10_000, 20_000, 40_000, 60_000][config % 4]! : config <= 15 ? [10_000, 20_000][config % 2]! : [2_500, 5_000, 10_000, 20_000][config % 4]!;
  let frames: number;
  if ((toc & 3) === 0) frames = 1;
  else if ((toc & 3) !== 3) frames = 2;
  else {
    const n = packet[1];
    if (n === undefined) throw new Error("code-3 packet without a frame count");
    frames = n & 0x3f;
  }
  if (frames === 0) throw new Error("packet declares zero frames");
  return frameUs * frames;
}

/** This program's own sender key for the room: what `Voice` wraps to listeners. */
export interface SenderKey {
  key: Uint8Array;
  salt: Uint8Array;
  keyId: number;
}

/** A slot on the 20 ms clock: wait until `slot` (ms on the caller's monotonic clock), then seal with `ts`. */
export interface Slot {
  slot: number;
  ts: number;
}

export class VoiceSealer {
  private key: SenderKey | undefined;
  private ctr = 0n;
  private pacing: { next: number; ts: number } | undefined;

  constructor(key?: SenderKey) {
    if (key) this.setKey(key);
  }

  /** A new key id restarts the counter; the same id again (a duplicate message) changes nothing. */
  setKey(key: SenderKey): void {
    if (!this.key || this.key.keyId !== key.keyId) this.ctr = 0n;
    this.key = { key: key.key, salt: key.salt, keyId: key.keyId };
  }

  get hasKey(): boolean {
    return this.key !== undefined;
  }

  resetPacing(): void {
    this.pacing = undefined;
  }

  /** Refuses what the hub or a listener would drop: not 20 ms, or too big for one SCTP chunk. */
  check(opus: Uint8Array): void {
    let us: number;
    try {
      us = opusDurationUs(opus);
    } catch (e) {
      throw new VoiceError("bad_frame", (e as Error).message);
    }
    if (us !== 20_000) throw new VoiceError("bad_frame", `${us / 1000} ms, not 20 ms`);
    // The hub adds the 3-byte relay prefix on the way out.
    if (HEADER_LEN + opus.length + 16 + 3 > MAX_PACKET) {
      throw new VoiceError("packet_too_large", `a ${opus.length}-byte packet does not fit one SCTP chunk`);
    }
  }

  /**
   * Reserves the next slot on a monotonic clock (`performance.now()`). A source
   * faster than real time is slowed to it; one more than three frames behind
   * is re-anchored, `ts` jumping by the slots it missed.
   */
  schedule(now: number): Slot {
    const p = (this.pacing ??= { next: now, ts: 0 });
    if (now > p.next + FRAME_MS * MAX_LAG_FRAMES) {
      const missed = Math.floor((now - p.next) / FRAME_MS);
      p.ts = (p.ts + FRAME_SAMPLES * missed) >>> 0;
      p.next = now;
    }
    const slot = { slot: p.next, ts: p.ts };
    p.next += FRAME_MS;
    p.ts = (p.ts + FRAME_SAMPLES) >>> 0;
    return slot;
  }

  /** Seals one packet under the current key and moves the counter. `ts` is the 48 kHz sample clock, +960 per frame. */
  seal(opus: Uint8Array, ts: number): Uint8Array {
    if (!this.key) throw new VoiceError("not_in_room", "no sender key yet");
    const { key, salt, keyId } = this.key;
    const ctr = this.ctr++;
    return voicePacketSeal(key, salt, keyId, ctr, ts, opus);
  }
}
