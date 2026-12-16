import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes } from "../src/bytes.js";
import { VoiceSealer, voicePacketOpen } from "../src/index.js";
import { VoiceSealer as FromEntry } from "../src/voiceSealer.js";

const path = resolve(process.env.WAVVON_WIRE_VECTORS ?? "../../server/crates/identity/wire-vectors.json");
const present = existsSync(path);

const key = { key: new Uint8Array(32).fill(7), salt: Uint8Array.of(1, 2, 3, 4), keyId: 5 };
const opus = Uint8Array.of(0x08, 1, 2, 3);

describe("VoiceSealer", () => {
  it("is the same class from the root and from the worker entry", () => {
    expect(FromEntry).toBe(VoiceSealer);
  });

  it("counts per key and restarts on a new key id", () => {
    const s = new VoiceSealer(key);
    const open = (p: Uint8Array) => voicePacketOpen(key.key, key.salt, p);
    expect(open(s.seal(opus, 0)).ctr).toBe(0n);
    expect(open(s.seal(opus, 960)).ctr).toBe(1n);
    s.setKey({ ...key, keyId: 6 });
    const o = voicePacketOpen(key.key, key.salt, s.seal(opus, 1920));
    expect([o.keyId, o.ctr, o.ts]).toEqual([6, 0n, 1920]);
    s.setKey({ ...key, keyId: 6 });
    expect(voicePacketOpen(key.key, key.salt, s.seal(opus, 0)).ctr).toBe(1n);
  });

  it("refuses to seal without a key, and refuses bad frames", () => {
    expect(() => new VoiceSealer().seal(opus, 0)).toThrow(/no sender key/);
    const s = new VoiceSealer(key);
    expect(() => s.check(Uint8Array.of(0xf9, 0))).toThrow(/not 20 ms/);
    expect(() => s.check(new Uint8Array(1200).fill(8))).toThrow(/SCTP/);
    expect(() => s.check(opus)).not.toThrow();
  });

  it("paces on a 20 ms clock and re-anchors a late program", () => {
    const s = new VoiceSealer(key);
    expect(s.schedule(1000)).toEqual({ slot: 1000, ts: 0 });
    expect(s.schedule(1000)).toEqual({ slot: 1020, ts: 960 });
    expect(s.schedule(1010)).toEqual({ slot: 1040, ts: 1920 });
    const late = s.schedule(1200);
    expect(late.slot).toBe(1200);
    expect(late.ts).toBe(2880 + 960 * Math.floor((1200 - 1060) / 20));
    s.resetPacing();
    expect(s.schedule(5000)).toEqual({ slot: 5000, ts: 0 });
  });

  it.runIf(present).each(["voice_packet_ctr0", "voice_packet_ctr7"])("%s: byte-identical to the conformance vector", (name) => {
    const file = JSON.parse(readFileSync(path, "utf8")) as { fixtures: Record<string, string>; vectors: Record<string, Record<string, any>> }; // eslint-disable-line @typescript-eslint/no-explicit-any
    const ref = (x: any): any => // eslint-disable-line @typescript-eslint/no-explicit-any
      typeof x === "string" && x.startsWith("@") ? file.fixtures[x.slice(1)] : x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, y]) => [k, ref(y)])) : x;
    const v = ref(file.vectors[name]);
    const s = new VoiceSealer({ key: hexToBytes(v.inputs.sender_key), salt: hexToBytes(v.inputs.nonce_salt), keyId: v.inputs.key_id });
    let sealed: Uint8Array = new Uint8Array();
    for (let i = 0; i <= Number(v.inputs.counter); i++) sealed = s.seal(hexToBytes(v.inputs.opus), v.inputs.timestamp);
    expect(bytesToHex(sealed)).toBe(v.packet);
  });
});
