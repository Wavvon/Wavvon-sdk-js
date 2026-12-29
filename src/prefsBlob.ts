import { gcm } from "@noble/ciphers/aes.js";
import { sha256 } from "@noble/hashes/sha2.js";
import type { SubkeyCert } from "./auth.js";
import { bytesToHex, concatBytes, hexToBytes, u64le, utf8, writeStr } from "./bytes.js";
import { signHex, subkeyCertSigningBytesV2, verifySig, type ControlChain, type Signer } from "./control.js";
import { HubError, HubUnavailableError } from "./errors.js";
import { fromEveryHub, hubCall, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { toEveryHub } from "./devices.js";
import type { IdentityKeys } from "./identityKeys.js";

/** One saved sticker (stickers.md section 2): a reference, never bytes. */
export interface SavedSticker {
  sha256: string;
  name: string;
  origin_hub_url: string;
  origin_hub_name: string;
  saved_at: number;
}

/**
 * What the blob holds once decrypted. A client must carry every field it does
 * not manage forward on a push untouched, or the next write erases it.
 */
export interface PrefsBlobContents {
  blocked_users: string[];
  voice_settings: Record<string, unknown>;
  hide_birthdays?: boolean;
  /** Client-agnostic map: a storage key to its raw string. The key names are the client's own. */
  settings?: Record<string, string>;
  stickers?: SavedSticker[];
}

/**
 * The hub stores this ciphertext, a version and a device's signature, and can
 * read nothing. Any linked device writes it: its subkey signs, its cert rides
 * along (SignedPrefsBlob v2).
 */
export interface SignedPrefsBlob {
  identity_id: string;
  blob_version: number;
  ciphertext_hex: string;
  signer_pubkey: string;
  signer_cert: SubkeyCert;
  signature: string;
}

export function prefsBlobSigningBytes(identityId: string, blobVersion: number, ciphertext: Uint8Array, signerPubkey: string): Uint8Array {
  return concatBytes(utf8("wavvon/prefs-blob/v2\0"), writeStr(identityId), u64le(BigInt(blobVersion)), sha256(ciphertext), writeStr(signerPubkey));
}

/** Signs a blob with a device subkey. `blobVersion` must exceed what the hub holds, or it answers 409. (`prefs_blob` vector) */
export function buildPrefsBlob(device: Signer, cert: SubkeyCert, blobVersion: number, ciphertextHex: string): SignedPrefsBlob {
  if (cert.subkey_pubkey !== device.publicKey) throw new TypeError("the cert names a different subkey");
  const signing = prefsBlobSigningBytes(cert.identity_id, blobVersion, hexToBytes(ciphertextHex), device.publicKey);
  return {
    identity_id: cert.identity_id,
    blob_version: blobVersion,
    ciphertext_hex: ciphertextHex,
    signer_pubkey: device.publicKey,
    signer_cert: cert,
    signature: signHex(device, signing),
  };
}

/** The signer's cert is live under `chain` and its subkey signed the blob. */
export function verifyPrefsBlob(blob: SignedPrefsBlob, chain: ControlChain): boolean {
  try {
    const cert = blob.signer_cert;
    if (blob.identity_id !== chain.identityId || cert?.identity_id !== blob.identity_id || cert.subkey_pubkey !== blob.signer_pubkey) return false;
    if (!chain.verifyCert(cert)) return false;
    return verifySig(blob.signer_pubkey, prefsBlobSigningBytes(blob.identity_id, blob.blob_version, hexToBytes(blob.ciphertext_hex), blob.signer_pubkey), blob.signature);
  } catch {
    return false;
  }
}

/**
 * A blob a device of this identity really signed, whose era has since ended (a
 * recovery, or a transfer that did not carry the device). `verifyPrefsBlob`
 * refuses it, but the hub still counts its version. False for a live one.
 */
export function isEndedEraPrefsBlob(blob: SignedPrefsBlob, chain: ControlChain): boolean {
  try {
    const cert = blob.signer_cert;
    if (blob.identity_id !== chain.identityId || cert?.identity_id !== blob.identity_id || cert.subkey_pubkey !== blob.signer_pubkey) return false;
    if (chain.isLiveSubkey(cert.control_seq, cert.subkey_pubkey)) return false;
    if (!chain.verifyControllerSignature(cert.control_seq, subkeyCertSigningBytesV2(cert), cert.signature)) return false;
    return verifySig(blob.signer_pubkey, prefsBlobSigningBytes(blob.identity_id, blob.blob_version, hexToBytes(blob.ciphertext_hex), blob.signer_pubkey), blob.signature);
  } catch {
    return false;
  }
}

/** Ciphertext hex: nonce[12] || AES-256-GCM(ciphertext + tag), the layout the desktop's prefs_blob.rs reads. */
export function encryptPrefsBlob(contents: PrefsBlobContents, blobKey: Uint8Array): string {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  return bytesToHex(concatBytes(nonce, gcm(blobKey, nonce).encrypt(utf8(JSON.stringify(contents)))));
}

/** Opens ciphertext fetched from a home hub. Throws on a wrong key or damage. */
export function decryptPrefsBlob(ciphertextHex: string, blobKey: Uint8Array): PrefsBlobContents {
  const data = hexToBytes(ciphertextHex);
  if (data.length < 12) throw new TypeError("the prefs blob ciphertext is too short");
  const plain = gcm(blobKey, data.slice(0, 12)).decrypt(data.slice(12));
  return JSON.parse(new TextDecoder().decode(plain)) as PrefsBlobContents;
}

/** The blob one hub holds for an identity, or `null` on a 404. The endpoint is unauthenticated: the envelope carries its own signature. */
export async function getPrefsBlob(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<SignedPrefsBlob | null> {
  const res = await hubCall(hub, `/identity/${identityId}/prefs`, { allow: [404] }, opts);
  return res.status === 404 ? null : ((await res.json()) as SignedPrefsBlob);
}

/** Publishes a blob to one hub. A non-increasing `blob_version` is a `HubError` with status 409: re-read and retry. */
export async function putPrefsBlob(hub: HubTarget, blob: SignedPrefsBlob, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, `/identity/${blob.identity_id}/prefs`, { method: "PUT", body: blob }, opts);
}

export interface PrefsSnapshot {
  version: number;
  contents: PrefsBlobContents;
}

export interface PrefsBlobSyncOptions extends HubCallOptions {
  /** This device's keys: the subkey signs, the cert rides along, the chain checks what is read. */
  keys: IdentityKeys;
  /** The blob key. Default: the one `keys` holds (made by the master, handed over at pairing). */
  blobKey?: Uint8Array;
  /** The identity's home hubs: the blob lives there and nowhere else. */
  targets: string[];
}

/**
 * The protocol half of cross-device settings: pull the highest verified
 * version from any home hub, push a new one to all of them, and recover from
 * losing the version race. Any linked device reads and writes. It holds no app
 * state; the caller decides what goes in `contents` and when to push.
 */
export class PrefsBlobSync {
  readonly identityId: string;
  private readonly key: Uint8Array;
  private version = 0;
  /** The highest version of an ended era: the hub refuses anything not above it. */
  private endedVersion = 0;
  private base: PrefsBlobContents = { blocked_users: [], voice_settings: {} };

  constructor(private readonly opts: PrefsBlobSyncOptions) {
    const key = opts.blobKey ?? opts.keys.blobKey;
    if (!key) throw new TypeError("PrefsBlobSync needs the blob key: the master makes it and pairing hands it over");
    if (!opts.targets.length) throw new TypeError("PrefsBlobSync needs the identity's home hubs");
    this.key = key;
    this.identityId = opts.keys.identityId;
  }

  /** The newest contents seen or written; what a push carries forward. */
  get contents(): PrefsBlobContents {
    return this.base;
  }

  /**
   * The highest-versioned blob any target holds, decrypted. A blob whose
   * signature does not verify, or that does not open, is skipped: the hub is
   * not trusted to hold it faithfully. One of an ended era counts for its
   * version, and for its contents when no live one is found and it opens:
   * after a recovery the key is new and it does not. A hub that cannot be read (unreachable,
   * or refusing) is skipped, but `null` needs at least one target to have
   * answered: when none did, this throws `HubUnavailableError`, so "no blob
   * anywhere" is never concluded from an outage.
   */
  async pull(): Promise<PrefsSnapshot | null> {
    let best: PrefsSnapshot | null = null;
    let ended: PrefsSnapshot | null = null;
    let answered = false;
    let lastError: unknown;
    for (const answer of await fromEveryHub(this.opts.targets, (hub) => getPrefsBlob(hub, this.identityId, this.opts))) {
      if (!answer.ok) {
        lastError = answer.error;
        continue;
      }
      const blob = answer.value;
      answered = true;
      if (!blob || blob.identity_id !== this.identityId) continue;
      const live = verifyPrefsBlob(blob, this.opts.keys.chain);
      if (!live) {
        if (!isEndedEraPrefsBlob(blob, this.opts.keys.chain)) continue;
        this.endedVersion = Math.max(this.endedVersion, blob.blob_version);
      }
      const known = live ? best : ended;
      if (known && blob.blob_version <= known.version) continue;
      try {
        const opened = { version: blob.blob_version, contents: decryptPrefsBlob(blob.ciphertext_hex, this.key) };
        if (live) best = opened;
        else ended = opened;
      } catch {
        continue;
      }
    }
    if (!answered) {
      const status = lastError instanceof HubUnavailableError ? lastError.lastStatus : lastError instanceof HubError ? lastError.status : undefined;
      throw new HubUnavailableError("no prefs blob target answered", status, { cause: lastError });
    }
    best ??= ended;
    if (best && best.version >= this.version) {
      this.version = best.version;
      this.base = best.contents;
    }
    return best;
  }

  /**
   * Writes `{ ...current, ...patch }` as the next version to every target.
   * True when at least one took it. When all refuse (most likely a stale
   * counter, 409) it re-reads so the next attempt lands above, and returns
   * false.
   */
  async push(patch: Partial<PrefsBlobContents>): Promise<boolean> {
    const contents: PrefsBlobContents = { ...this.base, ...patch };
    const version = Math.max(this.version, this.endedVersion) + 1;
    const keys = this.opts.keys;
    const blob = buildPrefsBlob(keys.deviceSigner, keys.subkeyCert, version, encryptPrefsBlob(contents, this.key));
    // unreachable, or another device won the race: pull() below sorts out which
    const accepted = (await toEveryHub(this.opts.targets, (hub) => putPrefsBlob(hub, blob, this.opts))).accepted.length > 0;
    if (accepted) {
      this.version = version;
      this.base = contents;
      return true;
    }
    try {
      await this.pull();
    } catch (e) {
      if (!(e instanceof HubUnavailableError)) throw e;
    }
    return false;
  }
}
