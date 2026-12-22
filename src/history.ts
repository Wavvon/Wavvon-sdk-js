// Message history handed to a newly linked device at pairing
// (multi-device-dms-plan.md §1, option (a)). The bundle format is the SDKs'
// own, identical in every SDK:
//
//   plaintext : UTF-8 JSON {"format":"wavvon-dm-history","v":1,"messages":[HistoryMessage...]}
//   packed    : gzip (RFC 1952) of the plaintext
//   bundle    : nonce[12] || AES-256-GCM(H, nonce, packed, aad = "wavvon/dm-history/v1")
//
// H is a fresh 32-byte key, ECIES-wrapped to the new device's subkey in
// `PairingComplete.wrapped_history_key_hex`; `history_sha256` is the lowercase
// hex SHA-256 of the whole bundle. The hub holds the bundle, never H.

import { gcm } from "@noble/ciphers/aes.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { bytesToHex, concatBytes, utf8 } from "./bytes.js";
import type { Attachment } from "./dmCrypto.js";
import { HubError, WavvonError } from "./errors.js";
import { hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { fetchWithRetry } from "./retry.js";

export const HISTORY_FORMAT = "wavvon-dm-history";
export const HISTORY_VERSION = 1;
/** The largest bundle a hub takes (100 MB). */
export const MAX_HISTORY_BUNDLE = 100 * 1024 * 1024;
const AAD = utf8("wavvon/dm-history/v1");

/** One message as the confirming device can show it. */
export interface HistoryMessage {
  conv_id: string;
  message_id: string;
  sender: string;
  created_at: number;
  content: string;
  attachments?: Attachment[];
}

export class HistoryError extends WavvonError {
  override name = "HistoryError";
  constructor(readonly kind: "too_large" | "hash_mismatch" | "decrypt_failed" | "malformed") {
    super(kind.replaceAll("_", " "));
  }
}

async function pipe(data: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  const out = new Response(new Blob([data as BlobPart]).stream().pipeThrough(stream as unknown as ReadableWritablePair<Uint8Array, Uint8Array>)).arrayBuffer();
  return new Uint8Array(await out);
}

/** Seals messages into a bundle under a fresh key. `includeAttachments: false` drops them to keep the bundle small. */
export async function sealHistory(
  messages: HistoryMessage[],
  opts: { includeAttachments?: boolean; key?: Uint8Array; nonce?: Uint8Array } = {},
): Promise<{ bundle: Uint8Array; key: Uint8Array; sha256: string }> {
  const keep = opts.includeAttachments ?? true;
  const list = messages.map((m) => {
    const out: HistoryMessage = { conv_id: m.conv_id, message_id: m.message_id, sender: m.sender, created_at: m.created_at, content: m.content };
    if (keep && m.attachments?.length) out.attachments = m.attachments;
    return out;
  });
  const plain = utf8(JSON.stringify({ format: HISTORY_FORMAT, v: HISTORY_VERSION, messages: list }));
  const packed = await pipe(plain, new CompressionStream("gzip"));
  const key = opts.key ?? randomBytes(32);
  const nonce = opts.nonce ?? randomBytes(12);
  const bundle = concatBytes(nonce, gcm(key, nonce, AAD).encrypt(packed));
  if (bundle.length > MAX_HISTORY_BUNDLE) throw new HistoryError("too_large");
  return { bundle, key, sha256: bytesToHex(sha256(bundle)) };
}

/** Checks the bundle against the hash `PairingComplete` carried, then opens it. */
export async function openHistory(bundle: Uint8Array, key: Uint8Array, expectedSha256: string): Promise<HistoryMessage[]> {
  if (bytesToHex(sha256(bundle)) !== expectedSha256.toLowerCase()) throw new HistoryError("hash_mismatch");
  if (bundle.length < 12 + 16) throw new HistoryError("malformed");
  let packed: Uint8Array;
  try {
    packed = gcm(key, bundle.slice(0, 12), AAD).decrypt(bundle.slice(12));
  } catch {
    throw new HistoryError("decrypt_failed");
  }
  let doc: { format?: unknown; v?: unknown; messages?: unknown };
  try {
    doc = JSON.parse(new TextDecoder().decode(await pipe(packed, new DecompressionStream("gzip"))));
  } catch {
    throw new HistoryError("malformed");
  }
  if (doc.format !== HISTORY_FORMAT || doc.v !== HISTORY_VERSION || !Array.isArray(doc.messages)) throw new HistoryError("malformed");
  const out: HistoryMessage[] = [];
  for (const m of doc.messages as Partial<HistoryMessage>[]) {
    if (typeof m?.conv_id !== "string" || typeof m.message_id !== "string" || typeof m.sender !== "string") continue;
    if (typeof m.created_at !== "number" || typeof m.content !== "string") continue;
    const msg: HistoryMessage = { conv_id: m.conv_id, message_id: m.message_id, sender: m.sender, created_at: m.created_at, content: m.content };
    if (Array.isArray(m.attachments) && m.attachments.length) msg.attachments = m.attachments;
    out.push(msg);
  }
  return out;
}

/** The confirming device uploads the bundle once the new device has claimed the offer. */
export async function uploadHistory(hub: HubTarget, token: string, bundle: Uint8Array, opts: HubCallOptions = {}): Promise<void> {
  const doFetch = opts.fetch ?? fetch;
  const res = await fetchWithRetry(
    (signal) =>
      doFetch(`${hubUrlOf(hub)}/identity/pairing/history/${encodeURIComponent(token)}`, {
        method: "POST",
        body: bundle as BodyInit,
        headers: { "Content-Type": "application/octet-stream" },
        signal,
      }),
    opts.retry,
    {},
    { idempotent: false },
  );
  if (!res.ok) throw new HubError(res.status, await res.text(), res.headers);
}

/** The new device downloads the bundle; the hub deletes it as it is read. `null` when there is none. */
export async function downloadHistory(hub: HubTarget, token: string, opts: HubCallOptions = {}): Promise<Uint8Array | null> {
  const res = await hubCall(hub, `/identity/pairing/history/${encodeURIComponent(token)}`, { allow: [404] }, opts);
  if (res.status === 404) return null;
  return new Uint8Array(await res.arrayBuffer());
}
