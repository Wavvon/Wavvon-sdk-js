import { gcm } from "@noble/ciphers/aes.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";
import { base64ToBytes, bytesToBase64, utf8 } from "./bytes.js";
import { BackupError } from "./errors.js";
import { kdfParamsAcceptable } from "./kdfBounds.js";

// The cross-platform identity backup (settings-ia.md 4a): one account per
// file, Argon2id then AES-256-GCM. The desktop's Rust side writes the same
// bytes; test/backup.test.ts pins one envelope both sides assert. Under
// identity control (identity-recovery-guardians.md) the file restores no key:
// it says which identity and where its home hubs are, the starting point of a
// recovery.
export const BACKUP_FILE_EXTENSION = ".wavvon-backup";

export const BACKUP_KDF_PARAMS = { m: 65536, t: 3, p: 1 } as const;

export interface BackupAccount {
  label: string;
  /** The identity id. */
  identity_id: string;
  /** The home hubs the user chose, by URL: where a recovery starts. */
  home_hubs: string[];
}

export interface BackupEnvelope {
  version: 1;
  kdf: "argon2id";
  kdf_params: { m: number; t: number; p: number };
  salt: string;
  nonce: string;
  ciphertext: string;
}

/** Fixed salt and nonce, for a vector. Production callers omit it and get random ones. */
export interface SaltNonce {
  salt: Uint8Array;
  nonce: Uint8Array;
}

export async function encryptBackup(account: BackupAccount, passphrase: string, fixed?: SaltNonce): Promise<BackupEnvelope> {
  const salt = fixed?.salt ?? crypto.getRandomValues(new Uint8Array(16));
  const nonce = fixed?.nonce ?? crypto.getRandomValues(new Uint8Array(12));
  const key = await argon2idAsync(passphrase, salt, { ...BACKUP_KDF_PARAMS, dkLen: 32 });
  const ciphertext = gcm(key, nonce).encrypt(utf8(JSON.stringify(account)));
  return {
    version: 1,
    kdf: "argon2id",
    kdf_params: { ...BACKUP_KDF_PARAMS },
    salt: bytesToBase64(salt),
    nonce: bytesToBase64(nonce),
    ciphertext: bytesToBase64(ciphertext),
  };
}

export function isBackupEnvelope(json: unknown): json is BackupEnvelope {
  if (!json || typeof json !== "object") return false;
  const j = json as Record<string, unknown>;
  return (
    j.version === 1 &&
    j.kdf === "argon2id" &&
    typeof j.salt === "string" &&
    typeof j.nonce === "string" &&
    typeof j.ciphertext === "string" &&
    !!j.kdf_params &&
    typeof j.kdf_params === "object"
  );
}

/**
 * Opens a `.wavvon-backup` file's text. Throws `BackupError`:
 * `unsupported_backup_format` for anything that is not this envelope,
 * `decrypt_failed` for a wrong passphrase or damaged ciphertext.
 */
export async function decryptBackup(fileText: string, passphrase: string): Promise<BackupAccount> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(fileText);
  } catch {
    throw new BackupError("unsupported_backup_format");
  }
  if (!isBackupEnvelope(parsed)) throw new BackupError("unsupported_backup_format");
  const { m, t, p } = parsed.kdf_params;
  if (!kdfParamsAcceptable(m, t, p)) throw new BackupError("unsupported_backup_format");
  let account: Partial<BackupAccount> | null;
  try {
    const key = await argon2idAsync(passphrase, base64ToBytes(parsed.salt), { m, t, p, dkLen: 32 });
    const plain = gcm(key, base64ToBytes(parsed.nonce)).decrypt(base64ToBytes(parsed.ciphertext));
    account = JSON.parse(new TextDecoder().decode(plain)) as Partial<BackupAccount> | null;
  } catch {
    throw new BackupError("decrypt_failed");
  }
  if (
    !account ||
    typeof account.label !== "string" ||
    typeof account.identity_id !== "string" ||
    !Array.isArray(account.home_hubs) ||
    !account.home_hubs.every((h) => typeof h === "string")
  ) {
    throw new BackupError("unsupported_backup_format");
  }
  return { label: account.label, identity_id: account.identity_id, home_hubs: account.home_hubs };
}

export function suggestBackupFilename(label: string, now = new Date()): string {
  const slug = label.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return `wavvon-${slug || "account"}-${now.toISOString().slice(0, 10)}${BACKUP_FILE_EXTENSION}`;
}
