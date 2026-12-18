import { gcm } from "@noble/ciphers/aes.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, seedBytes, u64le, utf8, writeStr } from "./bytes.js";
import { HubError, HubUnavailableError } from "./errors.js";
import { getHomeHubDesignation } from "./homeHub.js";
import { hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { derivePrefsBlobKey, masterSeedFromEntropy } from "./master.js";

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

/** The hub stores this ciphertext, a version and the master's signature, and can read nothing. */
export interface SignedPrefsBlob {
  master_pubkey: string;
  blob_version: number;
  ciphertext_hex: string;
  signature: string;
}

export function prefsBlobSigningBytes(masterPubkey: string, blobVersion: number, ciphertext: Uint8Array): Uint8Array {
  return concatBytes(utf8("wavvon/prefs-blob/v1\0"), writeStr(masterPubkey), u64le(BigInt(blobVersion)), sha256(ciphertext));
}

/** Master-signs a blob. `blobVersion` must exceed what the hub holds, or it answers 409. (`prefs_blob` vector) */
export function buildPrefsBlob(masterSeed: string | Uint8Array, blobVersion: number, ciphertextHex: string): SignedPrefsBlob {
  const secret = seedBytes(masterSeed, "master seed");
  const master = bytesToHex(ed25519.getPublicKey(secret));
  const signing = prefsBlobSigningBytes(master, blobVersion, hexToBytes(ciphertextHex));
  return { master_pubkey: master, blob_version: blobVersion, ciphertext_hex: ciphertextHex, signature: bytesToHex(ed25519.sign(signing, secret)) };
}

export function verifyPrefsBlob(blob: SignedPrefsBlob): boolean {
  try {
    const signing = prefsBlobSigningBytes(blob.master_pubkey, blob.blob_version, hexToBytes(blob.ciphertext_hex));
    return ed25519.verify(hexToBytes(blob.signature), signing, hexToBytes(blob.master_pubkey));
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

/** The blob one hub holds for a master, or `null` on a 404. The endpoint is unauthenticated: the envelope carries its own signature. */
export async function getPrefsBlob(hub: HubTarget, masterPubkey: string, opts?: HubCallOptions): Promise<SignedPrefsBlob | null> {
  const res = await hubCall(hub, `/identity/${masterPubkey}/prefs`, { allow: [404] }, opts);
  return res.status === 404 ? null : ((await res.json()) as SignedPrefsBlob);
}

/** Publishes a blob to one hub. A non-increasing `blob_version` is a `HubError` with status 409: re-read and retry. */
export async function putPrefsBlob(hub: HubTarget, blob: SignedPrefsBlob, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, `/identity/${blob.master_pubkey}/prefs`, { method: "PUT", body: blob }, opts);
}

export interface PrefsTargetsOptions extends HubCallOptions {
  /** Hubs to use when no designation is published, so the sync works before anything is set up. */
  fallbackHubs?: string[];
  /** The hub to try first. */
  preferred?: string;
}

/**
 * Where a master's blob lives: the hubs it designated as home, else
 * `fallbackHubs`. The designation is read from `hub`; a hub too old to serve
 * one counts as none.
 */
export async function resolvePrefsTargets(hub: HubTarget, masterPubkey: string, opts: PrefsTargetsOptions = {}): Promise<string[]> {
  const urls = new Set<string>();
  try {
    for (const u of (await getHomeHubDesignation(hub, masterPubkey, opts))?.hubs ?? []) urls.add(u.replace(/\/+$/, ""));
  } catch (e) {
    if (!(e instanceof HubError) && !(e instanceof HubUnavailableError)) throw e;
  }
  if (urls.size === 0) for (const u of opts.fallbackHubs ?? [hubUrlOf(hub)]) urls.add(u.replace(/\/+$/, ""));
  const first = opts.preferred?.replace(/\/+$/, "");
  return [...urls].sort((a, b) => (a === first ? -1 : b === first ? 1 : 0));
}

export interface PrefsSnapshot {
  version: number;
  contents: PrefsBlobContents;
}

export interface PrefsBlobSyncOptions extends HubCallOptions {
  /** The seed of the identity that holds the master. A paired device cannot sync (it holds a subkey) unless it was handed `blobKey`. */
  entropy?: string | Uint8Array;
  /** A paired device given the key at pairing reads with `blobKey` and `masterPubkey` (its cert's master); it cannot write. */
  blobKey?: Uint8Array;
  masterPubkey?: string;
  masterSeed?: string | Uint8Array;
  /** Hub URLs that hold the blob, from `resolvePrefsTargets`. */
  targets: string[];
}

/**
 * The protocol half of cross-device settings: pull the highest verified
 * version from any home hub, push a new one to all of them, and recover from
 * losing the version race. It holds no app state; the caller decides what goes
 * in `contents` and when to push.
 */
export class PrefsBlobSync {
  readonly masterPubkey: string;
  private readonly key: Uint8Array;
  private readonly seed: Uint8Array | undefined;
  private version = 0;
  private base: PrefsBlobContents = { blocked_users: [], voice_settings: {} };

  constructor(private readonly opts: PrefsBlobSyncOptions) {
    const seed = opts.entropy !== undefined ? masterSeedFromEntropy(opts.entropy) : opts.masterSeed !== undefined ? seedBytes(opts.masterSeed, "master seed") : undefined;
    const key = opts.blobKey ?? (seed ? derivePrefsBlobKey(seed) : undefined);
    if (!key) throw new TypeError("PrefsBlobSync needs the entropy, or a blob key");
    this.key = key;
    this.seed = seed;
    const master = seed ? bytesToHex(ed25519.getPublicKey(seed)) : opts.masterPubkey;
    if (!master) throw new TypeError("PrefsBlobSync needs the master pubkey when it has no seed");
    this.masterPubkey = master;
  }

  /** The newest contents seen or written; what a push carries forward. */
  get contents(): PrefsBlobContents {
    return this.base;
  }

  /**
   * The highest-versioned blob any target holds, decrypted. A blob whose
   * signature does not verify, or that does not open, is skipped: the hub is
   * not trusted to hold it faithfully. A hub that cannot be read (unreachable,
   * or refusing) is skipped, but `null` needs at least one target to have
   * answered: when none did, this throws `HubUnavailableError`, so "no blob
   * anywhere" is never concluded from an outage.
   */
  async pull(): Promise<PrefsSnapshot | null> {
    let best: PrefsSnapshot | null = null;
    let answered = false;
    let lastError: unknown;
    for (const hub of this.opts.targets) {
      let blob: SignedPrefsBlob | null;
      try {
        blob = await getPrefsBlob(hub, this.masterPubkey, this.opts);
      } catch (e) {
        lastError = e;
        continue;
      }
      answered = true;
      if (!blob || blob.master_pubkey !== this.masterPubkey || !verifyPrefsBlob(blob)) continue;
      if (best && blob.blob_version <= best.version) continue;
      try {
        best = { version: blob.blob_version, contents: decryptPrefsBlob(blob.ciphertext_hex, this.key) };
      } catch {
        continue;
      }
    }
    if (!answered) {
      const status = lastError instanceof HubUnavailableError ? lastError.lastStatus : lastError instanceof HubError ? lastError.status : undefined;
      throw new HubUnavailableError("no prefs blob target answered", status, { cause: lastError });
    }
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
    if (!this.seed) throw new TypeError("this device cannot write the prefs blob: it does not hold the master seed");
    const contents: PrefsBlobContents = { ...this.base, ...patch };
    const version = this.version + 1;
    const blob = buildPrefsBlob(this.seed, version, encryptPrefsBlob(contents, this.key));
    let accepted = false;
    for (const hub of this.opts.targets) {
      try {
        await putPrefsBlob(hub, blob, this.opts);
        accepted = true;
      } catch {
        // unreachable, or another device won the race: pull() below sorts out which
      }
    }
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
