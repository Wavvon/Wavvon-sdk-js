// The pure half of E2E DMs (sdk-dm.md, e2e-encryption.md): signing bytes, the
// 1:1 double ratchet (v2) and the static v1 receive path. No I/O, no clock;
// nonces and ephemeral scalars are arguments so the vectors can pin them.

import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import type { SubkeyCert } from "./auth.js";
import { subkeyCertSigningBytes } from "./auth.js";
import { bytesToHex, concatBytes, hexToBytes, u64le, utf8 } from "./bytes.js";
import { DmError } from "./errors.js";
import type { components } from "./generated/schema.js";

export type Attachment = components["schemas"]["Attachment"];

/** What a DM carries inside its ciphertext (attachments ride inside, never beside). */
export interface DmPlaintext {
  content: string;
  attachments?: Attachment[];
}

export function encodeDmPlaintext(p: DmPlaintext): Uint8Array {
  const body: DmPlaintext = { content: p.content };
  if (p.attachments?.length) body.attachments = p.attachments;
  return utf8(JSON.stringify(body));
}

export function decodeDmPlaintext(bytes: Uint8Array): DmPlaintext {
  let json: Partial<DmPlaintext>;
  try {
    json = JSON.parse(new TextDecoder().decode(bytes)) as Partial<DmPlaintext>;
  } catch {
    throw new DmError("malformed", "the plaintext is not JSON");
  }
  const out: DmPlaintext = { content: json.content ?? "" };
  if (Array.isArray(json.attachments) && json.attachments.length) out.attachments = json.attachments;
  return out;
}

export interface DmEnvelope {
  sender_pubkey: string;
  conv_id: string;
  ciphertext_hex: string;
  nonce_hex: string;
  dh_pubkey_hex: string;
  signature_hex: string;
  v?: number;
  message_index?: number;
  prev_count?: number;
  signer_cert?: SubkeyCert | null;
}

/** X25519 of the program's own static DH secret with a peer key (`Identity.dh`). */
export type DhFn = (peerPublic: Uint8Array) => Uint8Array;

const MAX_SKIP = 1000;

const writeStr = (s: string): Uint8Array => {
  const b = utf8(s);
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, b.length, true);
  return concatBytes(len, b);
};

const u32le = (n: number): Uint8Array => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
};

/** Signed over a 1:1 static (v1) envelope. */
export function dmEnvelopeSigningBytes(convId: string, ciphertextHex: string, nonceHex: string, dhPubkeyHex: string): Uint8Array {
  return concatBytes(
    utf8("wavvon/dm-ciphertext/v1\0"),
    writeStr(convId),
    writeStr(ciphertextHex),
    writeStr(nonceHex),
    writeStr(dhPubkeyHex),
  );
}

/** Signed over a double-ratchet (v2) envelope. */
export function drEnvelopeSigningBytes(
  convId: string,
  messageIndex: number,
  prevCount: number,
  ciphertextHex: string,
  dhPubkeyHex: string,
): Uint8Array {
  return concatBytes(
    utf8("wavvon/dm-ciphertext/v2\0"),
    writeStr(convId),
    u32le(messageIndex),
    u32le(prevCount),
    writeStr(ciphertextHex),
    writeStr(dhPubkeyHex),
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

/** AES-256-GCM key of a v1 static DM: symmetric, either side derives it. */
export function dmKeyV1(sharedSecret: Uint8Array, convId: string): Uint8Array {
  return hkdf(sha256, sharedSecret, utf8(convId), utf8("wavvon/dm-key/v1"), 32);
}

/** Opens a v1 static envelope's ciphertext. `shared` = X25519(own static, envelope.dh_pubkey_hex). */
export function openDmV1(shared: Uint8Array, convId: string, nonceHex: string, ciphertextHex: string): Uint8Array {
  try {
    return gcm(dmKeyV1(shared, convId), hexToBytes(nonceHex)).decrypt(hexToBytes(ciphertextHex));
  } catch {
    throw new DmError("decryption_failed");
  }
}

// ---- double ratchet ----

/** The persisted shape; the same fields the Wavvon clients store. */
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

function rootKey0(dh: DhFn, theirStatic: Uint8Array, convId: string): Uint8Array {
  return hkdf(sha256, dh(theirStatic), utf8(convId), utf8("wavvon/dr-init/v2"), 32);
}

/** The side that sends first: its ephemeral key is the first ratchet key. */
export function drInitiator(dh: DhFn, theirStatic: Uint8Array, convId: string, eph: RatchetKey = newRatchetKey()): DrSession {
  const [rk, cks] = kdfRk(rootKey0(dh, theirStatic, convId), agree(eph.priv, theirStatic));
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

/** The side that receives first, initialised from the initiator's first ratchet key. */
export function drResponder(
  dh: DhFn,
  theirStatic: Uint8Array,
  convId: string,
  incomingDhrHex: string,
  eph: RatchetKey = newRatchetKey(),
): DrSession {
  const incoming = pub32(incomingDhrHex);
  const [rk1, ckr] = kdfRk(rootKey0(dh, theirStatic, convId), dh(incoming));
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

export interface Sealed {
  session: DrSession;
  ciphertext: Uint8Array;
  index: number;
  prev: number;
}

/** Seals with the next sending key and advances the chain; `session` is not modified. */
export function drSeal(session: DrSession, plaintext: Uint8Array): Sealed {
  if (!session.cks) throw new DmError("no_session");
  const [mk, next] = kdfCk(hexToBytes(session.cks));
  const ciphertext = gcm(mk, deriveNonce(mk)).encrypt(plaintext);
  return {
    session: { ...session, cks: bytesToHex(next), ns: session.ns + 1 },
    ciphertext,
    index: session.ns,
    prev: session.pn,
  };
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

function openWith(mk: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  try {
    return gcm(mk, deriveNonce(mk)).decrypt(ciphertext);
  } catch {
    throw new DmError("decryption_failed");
  }
}

/**
 * e2e-encryption.md "1:1 DM Encryption - v2", receive side: skipped-key cache,
 * DH-ratchet step on a new remote key, chain advance. Works on a copy and
 * returns it; a caller keeps the new session only when this returned.
 */
export function drOpen(
  session: DrSession,
  dhPubHex: string,
  index: number,
  prev: number,
  ciphertext: Uint8Array,
  eph: () => RatchetKey = newRatchetKey,
): { session: DrSession; plaintext: Uint8Array } {
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff || !Number.isInteger(prev) || prev < 0 || prev > 0xffffffff) {
    throw new DmError("malformed", "message_index or prev_count is not a u32");
  }
  const state: DrSession = { ...session, mkskipped: { ...session.mkskipped } };
  const cached = state.mkskipped[`${dhPubHex}:${index}`];
  if (cached) {
    delete state.mkskipped[`${dhPubHex}:${index}`];
    return { session: state, plaintext: openWith(hexToBytes(cached), ciphertext) };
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
  const plaintext = openWith(mk, ciphertext);
  state.ckr = bytesToHex(nextCk);
  state.nr = index + 1;
  return { session: state, plaintext };
}

// ---- envelope verification ----

/** Whether a SubkeyCert's master signature verifies. */
export function verifySubkeyCert(cert: SubkeyCert): boolean {
  try {
    return ed25519.verify(hexToBytes(cert.signature), subkeyCertSigningBytes(cert), hexToBytes(cert.master_pubkey));
  } catch {
    return false;
  }
}

/**
 * Whether `sender` (the member the hub names) signed this envelope for
 * conversation `convId`: directly, or through a device whose SubkeyCert
 * chains to a master. The envelope must be signed by the cert's subkey and the
 * cert by its master. That master is the sender's key only for an account that
 * began on a paired device; an account that began on one device has a canonical
 * key that is not its master, and the hub binds the cert to the session's
 * master, not to the sender. A reader cannot tell the two apart from the
 * envelope, so `pinnedMaster` (the master it first saw for this sender), when
 * given, must match a cert master that differs from the sender.
 * The hub verified too; a program does not rely on that.
 */
export function verifyDmEnvelope(convId: string, env: DmEnvelope, sender: string, pinnedMaster?: string): boolean {
  try {
    if (env.sender_pubkey !== sender || env.conv_id !== convId) return false;
    const signed =
      env.v === 2
        ? drEnvelopeSigningBytes(convId, u32Of(env.message_index), u32Of(env.prev_count), env.ciphertext_hex, env.dh_pubkey_hex)
        : dmEnvelopeSigningBytes(convId, env.ciphertext_hex, env.nonce_hex, env.dh_pubkey_hex);
    let signer = sender;
    if (env.signer_cert) {
      const master = env.signer_cert.master_pubkey;
      if (!verifySubkeyCert(env.signer_cert)) return false;
      if (master !== sender && pinnedMaster !== undefined && master !== pinnedMaster) return false;
      signer = env.signer_cert.subkey_pubkey;
    }
    return ed25519.verify(hexToBytes(env.signature_hex), signed, hexToBytes(signer));
  } catch {
    return false;
  }
}

function u32Of(n: number | undefined): number {
  if (n === undefined || !Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new TypeError("not a u32");
  return n;
}
