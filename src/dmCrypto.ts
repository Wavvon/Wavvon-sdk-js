// The pure half of E2E DMs (sdk-dm.md, multi-device-dms.md): envelope v3
// signing bytes, the body sealed once under a message key K, the slot that
// wraps K for one device, and the pairwise double ratchet between two device
// DM keys that produces each slot's key. No I/O, no clock; nonces and
// ephemeral scalars are arguments so the vectors can pin them.

import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import type { SubkeyCert } from "./auth.js";
import type { ControlChain } from "./control.js";
import { base64ToBytes, bytesToHex, concatBytes, hexToBytes, u32le, u64le, utf8, writeStr } from "./bytes.js";
import { DmError } from "./errors.js";
import type { components } from "./generated/schema.js";
import type { GuardianAcceptance } from "./recoveryWire.js";

export type Attachment = components["schemas"]["Attachment"];

/**
 * A recovery guardian invitation or its answer, riding in a DM (wire-format.md,
 * "DM plaintext"). Nothing in it is trusted as received: verify an acceptance
 * (`friendGuardian` does) and match its identity id to the invitation sent.
 */
export type GuardianMessage =
  | { type: "invitation"; identity_id: string }
  | { type: "acceptance"; acceptance: GuardianAcceptance }
  | { type: "decline"; identity_id: string };

/**
 * A poll or a vote, riding in a DM (wire-format.md, "DM plaintext"). The hub
 * cannot read a DM, so the tally is the reader's: a person's latest vote
 * counts, by the envelope's sender.
 */
export type DmPollMessage =
  | {
      type: "poll";
      id: string;
      question: string;
      options: { id: string; text: string }[];
      max_choices: number;
      ends_at?: number;
    }
  | { type: "vote"; poll_id: string; option_ids: string[] };

/** An event or an answer to one, riding in a DM like a poll. */
export type DmEventMessage =
  | {
      type: "event";
      id: string;
      title: string;
      starts_at: number;
      description?: string;
      ends_at?: number;
      location?: string;
    }
  | { type: "rsvp"; event_id: string; status: "going" | "maybe" | "not_going" };

/** A sticker sealed with its bytes, so a reader needs no hub to show it, and
 *  its origin, so they can save it (wire-format.md, "DM plaintext"). */
export interface DmSticker {
  name: string;
  mime: string;
  data_b64: string;
  /** Lowercase hex SHA-256 of the decoded bytes; checked on decode. */
  sha256: string;
  origin_hub_url: string;
  origin_hub_name: string;
}

/** The largest sticker any hub accepts (`stickers_max_file_bytes`). */
export const DM_STICKER_MAX_BYTES = 4 * 1024 * 1024;

/** What a DM carries inside its ciphertext (attachments ride inside, never beside). */
export interface DmPlaintext {
  content: string;
  attachments?: Attachment[];
  /** Only on a guardian invitation or its answer; `content` still reads as a sentence. */
  guardian?: GuardianMessage;
  /** A poll or a vote; `content` still reads as a sentence. */
  poll?: DmPollMessage;
  /** An event or an answer to one; `content` still reads as a sentence. */
  event?: DmEventMessage;
  /** A sticker; `content` still reads as a sentence. */
  sticker?: DmSticker;
  /** Ids of messages of the other person that this device could not open, for
   *  them to know; `content` still reads as a sentence. */
  unreadable?: string[];
}

/** The most ids one `unreadable` names. */
const UNREADABLE_MAX = 50;

const HEX64 = /^[0-9a-f]{64}$/;

function guardianOf(v: unknown): GuardianMessage | undefined {
  if (!v || typeof v !== "object") return undefined;
  const g = v as Record<string, unknown>;
  if ((g.type === "invitation" || g.type === "decline") && typeof g.identity_id === "string" && HEX64.test(g.identity_id)) {
    return { type: g.type, identity_id: g.identity_id };
  }
  if (g.type === "acceptance" && g.acceptance && typeof g.acceptance === "object") {
    return { type: "acceptance", acceptance: g.acceptance as GuardianAcceptance };
  }
  return undefined;
}

const isId = (v: unknown): v is string => typeof v === "string" && v.length >= 1 && v.length <= 64;
const isTime = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v);
const isText = (v: unknown): v is string => typeof v === "string";

function pollOf(v: unknown): DmPollMessage | undefined {
  if (!v || typeof v !== "object") return undefined;
  const g = v as Record<string, unknown>;
  if (g.type === "poll") {
    if (!isId(g.id) || !isText(g.question) || !Array.isArray(g.options)) return undefined;
    const options = g.options.map((o) => o as Record<string, unknown>);
    if (options.length < 2 || !options.every((o) => o && isId(o.id) && isText(o.text))) return undefined;
    if (new Set(options.map((o) => o.id)).size !== options.length) return undefined;
    if (!isTime(g.max_choices) || g.max_choices < 1) return undefined;
    if (g.ends_at !== undefined && !isTime(g.ends_at)) return undefined;
    const out: DmPollMessage = {
      type: "poll",
      id: g.id,
      question: g.question,
      options: options.map((o) => ({ id: o.id as string, text: o.text as string })),
      max_choices: g.max_choices,
    };
    if (g.ends_at !== undefined) out.ends_at = g.ends_at as number;
    return out;
  }
  if (g.type === "vote" && isId(g.poll_id) && Array.isArray(g.option_ids) && g.option_ids.every(isId)) {
    return { type: "vote", poll_id: g.poll_id, option_ids: g.option_ids as string[] };
  }
  return undefined;
}

function eventOf(v: unknown): DmEventMessage | undefined {
  if (!v || typeof v !== "object") return undefined;
  const g = v as Record<string, unknown>;
  if (g.type === "event") {
    if (!isId(g.id) || !isText(g.title) || !isTime(g.starts_at)) return undefined;
    if (g.description !== undefined && !isText(g.description)) return undefined;
    if (g.ends_at !== undefined && !isTime(g.ends_at)) return undefined;
    if (g.location !== undefined && !isText(g.location)) return undefined;
    const out: DmEventMessage = { type: "event", id: g.id, title: g.title, starts_at: g.starts_at };
    if (g.description !== undefined) out.description = g.description as string;
    if (g.ends_at !== undefined) out.ends_at = g.ends_at as number;
    if (g.location !== undefined) out.location = g.location as string;
    return out;
  }
  if (g.type === "rsvp" && isId(g.event_id) && (g.status === "going" || g.status === "maybe" || g.status === "not_going")) {
    return { type: "rsvp", event_id: g.event_id, status: g.status };
  }
  return undefined;
}

function stickerOf(v: unknown): DmSticker | undefined {
  if (!v || typeof v !== "object") return undefined;
  const g = v as Record<string, unknown>;
  const fields = ["name", "mime", "data_b64", "sha256", "origin_hub_url", "origin_hub_name"] as const;
  if (!fields.every((f) => typeof g[f] === "string")) return undefined;
  const s = g as unknown as DmSticker;
  if (!s.mime.startsWith("image/") || !HEX64.test(s.sha256) || !/^https?:\/\//.test(s.origin_hub_url)) return undefined;
  let bytes: Uint8Array;
  try {
    bytes = base64ToBytes(s.data_b64);
  } catch {
    return undefined;
  }
  if (bytes.length === 0 || bytes.length > DM_STICKER_MAX_BYTES) return undefined;
  // A hash that does not match the bytes: the message reads as its content.
  if (bytesToHex(sha256(bytes)) !== s.sha256) return undefined;
  return { name: s.name, mime: s.mime, data_b64: s.data_b64, sha256: s.sha256, origin_hub_url: s.origin_hub_url, origin_hub_name: s.origin_hub_name };
}

export function encodeDmPlaintext(p: DmPlaintext): Uint8Array {
  const body: DmPlaintext = { content: p.content };
  if (p.attachments?.length) body.attachments = p.attachments;
  if (p.guardian) body.guardian = p.guardian;
  if (p.poll) body.poll = p.poll;
  if (p.event) body.event = p.event;
  if (p.sticker) body.sticker = p.sticker;
  if (p.unreadable?.length) body.unreadable = p.unreadable;
  return utf8(JSON.stringify(body));
}

export function decodeDmPlaintext(bytes: Uint8Array): DmPlaintext {
  let json: Partial<DmPlaintext>;
  try {
    json = JSON.parse(new TextDecoder().decode(bytes)) as Partial<DmPlaintext>;
  } catch {
    throw new DmError("malformed", "the plaintext is not JSON");
  }
  const out: DmPlaintext = { content: typeof json.content === "string" ? json.content : "" };
  if (Array.isArray(json.attachments) && json.attachments.length) out.attachments = json.attachments;
  const guardian = guardianOf(json.guardian);
  if (guardian) out.guardian = guardian;
  const poll = pollOf(json.poll);
  if (poll) out.poll = poll;
  const event = eventOf(json.event);
  if (event) out.event = event;
  const sticker = stickerOf(json.sticker);
  if (sticker) out.sticker = sticker;
  const u: unknown = json.unreadable;
  if (Array.isArray(u) && u.length >= 1 && u.length <= UNREADABLE_MAX && u.every(isId)) out.unreadable = u;
  return out;
}

/** One wrap of the message key K, for one device. */
export interface DmSlot {
  device_id: string;
  /** The ratchet public key of the pair session the slot was sealed in. */
  dh_pubkey_hex: string;
  message_index: number;
  prev_count: number;
  key_ct_hex: string;
}

/** The only encrypted 1:1 envelope (wire-format.md, "DM envelope v3"). */
export interface DmEnvelopeV3 {
  v: 3;
  conv_id: string;
  message_id: string;
  /** The sender's canonical (roster) pubkey. */
  sender_pubkey: string;
  sender_device_id: string;
  signer_cert?: SubkeyCert | null;
  body_nonce_hex: string;
  body_ct_hex: string;
  slots: DmSlot[];
  signature_hex: string;
}

/** Signing bytes of an envelope v3; slots are sorted by `device_id` here, whatever order they travel in. */
export function dmV3SigningBytes(
  convId: string,
  messageId: string,
  senderDeviceId: string,
  bodyNonceHex: string,
  bodyCtHex: string,
  slots: DmSlot[],
): Uint8Array {
  const sorted = [...slots].sort((a, b) => (a.device_id < b.device_id ? -1 : a.device_id > b.device_id ? 1 : 0));
  return concatBytes(
    utf8("wavvon/dm-ciphertext/v3\0"),
    writeStr(convId),
    writeStr(messageId),
    writeStr(senderDeviceId),
    writeStr(bodyNonceHex),
    writeStr(bodyCtHex),
    u32le(sorted.length),
    ...sorted.flatMap((s) => [
      writeStr(s.device_id),
      writeStr(s.dh_pubkey_hex),
      u32le(s.message_index),
      u32le(s.prev_count),
      writeStr(s.key_ct_hex),
    ]),
  );
}

/** What the sender signs over a plaintext DM crossing hubs (v1: no id, time or members). */
export function federatedPlaintextDmSigningBytes(convId: string, convType: string, content: string): Uint8Array {
  return concatBytes(utf8("wavvon/federated-dm/v1\0"), writeStr(convId), writeStr(convType), writeStr(content));
}

/** v2, for a hub advertising `dms.plaintext.v2`: binds the message id, time and member set. */
export function federatedPlaintextDmV2SigningBytes(
  convId: string,
  convType: string,
  content: string,
  messageId: string,
  createdAt: number,
  members: string[],
): Uint8Array {
  const sorted = [...new Set(members)].sort();
  return concatBytes(
    utf8("wavvon/federated-dm/v2\0"),
    writeStr(convId),
    writeStr(convType),
    writeStr(content),
    writeStr(messageId),
    u64le(BigInt(createdAt)),
    u32le(sorted.length),
    ...sorted.map(writeStr),
  );
}

// ---- body and slots ----

const bodyAad = (convId: string, messageId: string) => concatBytes(utf8(convId), utf8(messageId));

/** A fresh random message key K. */
export function generateMessageKey(): Uint8Array {
  return randomBytes(32);
}

/** AES-256-GCM(K, nonce, plaintext), AAD `conv_id || message_id`. */
export function dmV3BodySeal(messageKey: Uint8Array, nonce: Uint8Array, convId: string, messageId: string, plaintext: Uint8Array): Uint8Array {
  return gcm(messageKey, nonce, bodyAad(convId, messageId)).encrypt(plaintext);
}

export function dmV3BodyOpen(messageKey: Uint8Array, nonce: Uint8Array, convId: string, messageId: string, ciphertext: Uint8Array): Uint8Array {
  if (nonce.length !== 12) throw new DmError("malformed", "body nonce is not 12 bytes");
  try {
    return gcm(messageKey, nonce, bodyAad(convId, messageId)).decrypt(ciphertext);
  } catch {
    throw new DmError("decryption_failed");
  }
}

/** A slot's ciphertext: AES-256-GCM(mk, derive_nonce(mk), K), 48 bytes. */
export function dmV3SlotSeal(ratchetKey: Uint8Array, messageKey: Uint8Array): Uint8Array {
  return gcm(ratchetKey, deriveNonce(ratchetKey)).encrypt(messageKey);
}

export function dmV3SlotOpen(ratchetKey: Uint8Array, keyCt: Uint8Array): Uint8Array {
  let k: Uint8Array;
  try {
    k = gcm(ratchetKey, deriveNonce(ratchetKey)).decrypt(keyCt);
  } catch {
    throw new DmError("decryption_failed");
  }
  if (k.length !== 32) throw new DmError("malformed", "a slot does not carry a 32-byte key");
  return k;
}

// ---- key schedule ----

export function kdfRk(rk: Uint8Array, dhOutput: Uint8Array): [Uint8Array, Uint8Array] {
  const out = hkdf(sha256, dhOutput, rk, utf8("wavvon/dr-rk/v2"), 64);
  return [out.slice(0, 32), out.slice(32, 64)];
}

export function kdfCk(ck: Uint8Array): [Uint8Array, Uint8Array] {
  const out = hkdf(sha256, ck, new Uint8Array(0), utf8("wavvon/dr-ck-step/v2"), 64);
  return [out.slice(0, 32), out.slice(32, 64)];
}

export function deriveNonce(messageKey: Uint8Array): Uint8Array {
  return hkdf(sha256, messageKey, new Uint8Array(0), utf8("wavvon/dr-nonce/v2"), 12);
}

/** `rk0 = HKDF(X25519(own device, peer device), salt = conv_id, info "wavvon/dr-init/v3")`; the same on both sides. */
export function drRootKey(ownDeviceSecret: Uint8Array, theirDevicePub: Uint8Array, convId: string): Uint8Array {
  return hkdf(sha256, agree(ownDeviceSecret, theirDevicePub), utf8(convId), utf8("wavvon/dr-init/v3"), 32);
}

// ---- pairwise double ratchet ----

/** The persisted shape of one device-pair session. */
export interface DrSession {
  rk: string;
  cks: string | null;
  ckr: string | null;
  ns: number;
  nr: number;
  pn: number;
  dhsPriv: string;
  dhsPub: string;
  dhr: string | null;
  mkskipped: Record<string, string>;
}

export interface RatchetKey {
  priv: Uint8Array;
  pub: Uint8Array;
}

export function newRatchetKey(): RatchetKey {
  const priv = randomBytes(32);
  priv[0]! &= 248;
  priv[31]! &= 127;
  priv[31]! |= 64;
  return { priv, pub: x25519.getPublicKey(priv) };
}

/** A ratchet key from a fixed scalar (vectors). */
export function ratchetKeyFrom(priv: Uint8Array): RatchetKey {
  return { priv, pub: x25519.getPublicKey(priv) };
}

const MAX_SKIP = 1000;

function pub32(hex: string): Uint8Array {
  let b: Uint8Array;
  try {
    b = hexToBytes(hex);
  } catch {
    throw new DmError("malformed", "expected 32 bytes of hex");
  }
  if (b.length !== 32) throw new DmError("malformed", "expected 32 bytes of hex");
  return b;
}

function agree(priv: Uint8Array, pub: Uint8Array): Uint8Array {
  try {
    return x25519.getSharedSecret(priv, pub);
  } catch {
    throw new DmError("malformed", "unusable DH key");
  }
}

/** The device that sends first in a pair: its ephemeral key is the first ratchet key. */
export function drInitiator(
  ownDeviceSecret: Uint8Array,
  theirDevicePub: Uint8Array,
  convId: string,
  eph: RatchetKey = newRatchetKey(),
): DrSession {
  const [rk, cks] = kdfRk(drRootKey(ownDeviceSecret, theirDevicePub, convId), agree(eph.priv, theirDevicePub));
  return {
    rk: bytesToHex(rk),
    cks: bytesToHex(cks),
    ckr: null,
    ns: 0,
    nr: 0,
    pn: 0,
    dhsPriv: bytesToHex(eph.priv),
    dhsPub: bytesToHex(eph.pub),
    dhr: null,
    mkskipped: {},
  };
}

/** The device that receives first, initialised from the initiator's first ratchet key. */
export function drResponder(
  ownDeviceSecret: Uint8Array,
  theirDevicePub: Uint8Array,
  convId: string,
  incomingDhrHex: string,
  eph: RatchetKey = newRatchetKey(),
): DrSession {
  const incoming = pub32(incomingDhrHex);
  const [rk1, ckr] = kdfRk(drRootKey(ownDeviceSecret, theirDevicePub, convId), agree(ownDeviceSecret, incoming));
  const [rk, cks] = kdfRk(rk1, agree(eph.priv, incoming));
  return {
    rk: bytesToHex(rk),
    cks: bytesToHex(cks),
    ckr: bytesToHex(ckr),
    ns: 0,
    nr: 0,
    pn: 0,
    dhsPriv: bytesToHex(eph.priv),
    dhsPub: bytesToHex(eph.pub),
    dhr: incomingDhrHex,
    mkskipped: {},
  };
}

/** The next sending message key of a session, and the session advanced past it; `session` is not modified. */
export function drNextSendKey(session: DrSession): { session: DrSession; messageKey: Uint8Array; index: number; prev: number } {
  if (!session.cks) throw new DmError("no_session");
  const [mk, next] = kdfCk(hexToBytes(session.cks));
  return { session: { ...session, cks: bytesToHex(next), ns: session.ns + 1 }, messageKey: mk, index: session.ns, prev: session.pn };
}

function skip(state: DrSession, dhr: string, ckHex: string, from: number, to: number): string {
  if (Object.keys(state.mkskipped).length + Math.max(0, to - from) > MAX_SKIP) throw new DmError("too_many_skipped");
  let ck = hexToBytes(ckHex);
  for (let n = from; n < to; n++) {
    const [mk, next] = kdfCk(ck);
    state.mkskipped[`${dhr}:${n}`] = bytesToHex(mk);
    ck = next;
  }
  return bytesToHex(ck);
}

/**
 * The receive side of a pair session: skipped-key cache, DH-ratchet step on a
 * new remote key, chain advance. `open` is tried with the message key it
 * yields; the returned session is kept only when `open` succeeded.
 */
export function drReceive<T>(
  session: DrSession,
  dhPubHex: string,
  index: number,
  prev: number,
  open: (messageKey: Uint8Array) => T,
  eph: () => RatchetKey = newRatchetKey,
): { session: DrSession; value: T } {
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff || !Number.isInteger(prev) || prev < 0 || prev > 0xffffffff) {
    throw new DmError("malformed", "message_index or prev_count is not a u32");
  }
  const state: DrSession = { ...session, mkskipped: { ...session.mkskipped } };
  const cached = state.mkskipped[`${dhPubHex}:${index}`];
  if (cached) {
    const value = open(hexToBytes(cached));
    delete state.mkskipped[`${dhPubHex}:${index}`];
    return { session: state, value };
  }
  if (state.dhr !== dhPubHex) {
    if (state.ckr) state.ckr = skip(state, state.dhr ?? "", state.ckr, state.nr, prev);
    const their = pub32(dhPubHex);
    const [rk1, ckr] = kdfRk(hexToBytes(state.rk), agree(hexToBytes(state.dhsPriv), their));
    const next = eph();
    const [rk2, cks] = kdfRk(rk1, agree(next.priv, their));
    state.rk = bytesToHex(rk2);
    state.cks = bytesToHex(cks);
    state.ckr = bytesToHex(ckr);
    state.pn = state.ns;
    state.ns = 0;
    state.nr = 0;
    state.dhr = dhPubHex;
    state.dhsPriv = bytesToHex(next.priv);
    state.dhsPub = bytesToHex(next.pub);
  }
  if (!state.ckr) throw new DmError("no_session");
  const ck = skip(state, dhPubHex, state.ckr, state.nr, index);
  const [mk, nextCk] = kdfCk(hexToBytes(ck));
  const value = open(mk);
  state.ckr = bytesToHex(nextCk);
  state.nr = index + 1;
  return { session: state, value };
}

// ---- verification ----

/** Whether a SubkeyCert is signed by its era's controller and live at the head of `chain`. */
export function verifySubkeyCert(cert: SubkeyCert, chain: ControlChain): boolean {
  try {
    return cert.identity_id === chain.identityId && chain.verifyCert(cert);
  } catch {
    return false;
  }
}

/**
 * Whether the envelope is well-formed for `convId` and `sender` and signed:
 * by the cert's subkey, the cert live under `chain` (the sender's chain, as
 * pinned), or by `sender` itself when no cert rides along. Which device
 * signed (the device list) is the caller's check.
 */
export function verifyDmEnvelopeV3(convId: string, env: DmEnvelopeV3, sender: string, chain?: ControlChain): boolean {
  try {
    if (env.v !== 3 || env.sender_pubkey !== sender || env.conv_id !== convId || !Array.isArray(env.slots)) return false;
    let signer = sender;
    if (env.signer_cert) {
      if (!chain || env.signer_cert.identity_id !== sender || !verifySubkeyCert(env.signer_cert, chain)) return false;
      signer = env.signer_cert.subkey_pubkey;
    }
    const signed = dmV3SigningBytes(env.conv_id, env.message_id, env.sender_device_id, env.body_nonce_hex, env.body_ct_hex, env.slots);
    return ed25519.verify(hexToBytes(env.signature_hex), signed, hexToBytes(signer));
  } catch {
    return false;
  }
}
