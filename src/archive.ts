import { gcm } from "@noble/ciphers/aes.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";
import { base64ToBytes, bytesToBase64, utf8 } from "./bytes.js";
import { BackupError } from "./errors.js";
import { kdfParamsAcceptable } from "./kdfBounds.js";
import type { SaltNonce } from "./backup.js";

// The envelope around the personal-data archive (data-export.md 0): the same
// KDF and cipher as `.wavvon-backup`, but self-describing, so an import can
// tell an archive from an identity backup. The desktop's archive.rs writes
// the same bytes.
export const ARCHIVE_FORMAT = "wavvon-archive" as const;
export const ARCHIVE_ENVELOPE_VERSION = 1;
export const ARCHIVE_FILE_EXTENSION = ".json.enc";

const KDF_PARAMS = { m: 65536, t: 3, p: 1 } as const;

export interface ArchiveEnvelope {
  format: typeof ARCHIVE_FORMAT;
  version: number;
  kdf: { alg: "argon2id"; m: number; t: number; p: number; salt: string };
  cipher: { alg: "aes-256-gcm"; nonce: string };
  ciphertext: string;
}

export async function encryptArchive(json: string, passphrase: string, fixed?: SaltNonce): Promise<ArchiveEnvelope> {
  const salt = fixed?.salt ?? crypto.getRandomValues(new Uint8Array(16));
  const nonce = fixed?.nonce ?? crypto.getRandomValues(new Uint8Array(12));
  const key = await argon2idAsync(passphrase, salt, { ...KDF_PARAMS, dkLen: 32 });
  return {
    format: ARCHIVE_FORMAT,
    version: ARCHIVE_ENVELOPE_VERSION,
    kdf: { alg: "argon2id", ...KDF_PARAMS, salt: bytesToBase64(salt) },
    cipher: { alg: "aes-256-gcm", nonce: bytesToBase64(nonce) },
    ciphertext: bytesToBase64(gcm(key, nonce).encrypt(utf8(json))),
  };
}

/**
 * Throws `BackupError`: `unsupported_archive_format` for anything else,
 * `archive_too_new` for a newer envelope version, `decrypt_failed` for a wrong
 * passphrase or damaged ciphertext.
 */
export async function decryptArchive(fileText: string, passphrase: string): Promise<string> {
  let env: Partial<ArchiveEnvelope> | null;
  try {
    env = JSON.parse(fileText) as Partial<ArchiveEnvelope> | null;
  } catch {
    throw new BackupError("unsupported_archive_format");
  }
  if (!env || env.format !== ARCHIVE_FORMAT) throw new BackupError("unsupported_archive_format");
  if (env.version !== ARCHIVE_ENVELOPE_VERSION) throw new BackupError("archive_too_new");
  const { kdf, cipher } = env;
  if (
    kdf?.alg !== "argon2id" ||
    cipher?.alg !== "aes-256-gcm" ||
    typeof kdf.salt !== "string" ||
    typeof cipher.nonce !== "string" ||
    typeof env.ciphertext !== "string" ||
    !kdfParamsAcceptable(kdf.m, kdf.t, kdf.p)
  ) {
    throw new BackupError("unsupported_archive_format");
  }
  try {
    const key = await argon2idAsync(passphrase, base64ToBytes(kdf.salt), { m: kdf.m, t: kdf.t, p: kdf.p, dkLen: 32 });
    return new TextDecoder().decode(gcm(key, base64ToBytes(cipher.nonce)).decrypt(base64ToBytes(env.ciphertext)));
  } catch {
    throw new BackupError("decrypt_failed");
  }
}

export function suggestArchiveFilename(now = new Date()): string {
  return `wavvon-archive-${now.toISOString().slice(0, 10)}${ARCHIVE_FILE_EXTENSION}`;
}
