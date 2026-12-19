import { describe, expect, it } from "vitest";
import { hexToBytes } from "../src/bytes.js";
import {
  BackupError,
  decryptArchive,
  decryptBackup,
  encryptArchive,
  encryptBackup,
  isBackupEnvelope,
  phraseToSeed,
  seedToPhrase,
  suggestArchiveFilename,
  suggestBackupFilename,
  validatePhrase,
} from "../src/index.js";

// Shared with the desktop's backup.rs / archive.rs: both sides assert these exact envelopes.
// Under identity control the backup carries the identity id and home hubs, no key.
const SALT = hexToBytes("000102030405060708090a0b0c0d0e0f");
const NONCE = hexToBytes("101112131415161718191a1b");
const PASSPHRASE = "correct horse battery staple";
const ACCOUNT = { label: "test-account", identity_id: "a1".repeat(32), home_hubs: ["https://hub.example"] };
const BACKUP_CIPHERTEXT =
  "Z09hWEMqmbrPQD9lNMlEFy9pan5hNuegXE2I3hWfDs0D4k/bz0XzgeE9mIGVLQgptIwhWyfLbiRm6YhukeG60hQ2Fu7VyjNJ0sVSbsTX6nLA/Pcpr2zD0TX5C44EXxV37C0O5ah/7LMqOpmtbLusfPBPFiRNHqV6kFbJW/hUjo1K30kslipvTT3VwIBFmh33de6A1ZuSgcy+9mtoOQ==";
const ARCHIVE_PLAINTEXT = '{"kind":"full-archive","version":1,"drafts":{"hub/chan":"héllo"}}';
const ARCHIVE_CIPHERTEXT =
  "Z09mUE8r16LXBD5sK5AIBC9ibH1qYOmuCEGeyBKECZtAjAqdiQ2whqQvi9rfblE958JzUnfEfX914HqmzOzkkVgqoN0g34v3b+vz7Z/m70IWjA==";

// Argon2id at 64 MiB takes seconds, more under parallel load.
const SLOW = { timeout: 60_000 };

describe(".wavvon-backup", () => {
  it("matches the shared cross-platform vector", SLOW, async () => {
    expect(await encryptBackup(ACCOUNT, PASSPHRASE, { salt: SALT, nonce: NONCE })).toEqual({
      version: 1,
      kdf: "argon2id",
      kdf_params: { m: 65536, t: 3, p: 1 },
      salt: "AAECAwQFBgcICQoLDA0ODw==",
      nonce: "EBESExQVFhcYGRob",
      ciphertext: BACKUP_CIPHERTEXT,
    });
  });

  it("round-trips and refuses a wrong passphrase", SLOW, async () => {
    const text = JSON.stringify(await encryptBackup(ACCOUNT, PASSPHRASE, { salt: SALT, nonce: NONCE }));
    expect(await decryptBackup(text, PASSPHRASE)).toEqual(ACCOUNT);
    await expect(decryptBackup(text, "wrong")).rejects.toMatchObject({ kind: "decrypt_failed" });
  });

  it("refuses other formats", async () => {
    const legacy = JSON.stringify({ format: "wavvon-backup", version: 2, kdf: { alg: "pbkdf2-sha256" } });
    await expect(decryptBackup(legacy, PASSPHRASE)).rejects.toBeInstanceOf(BackupError);
    await expect(decryptBackup("not json", PASSPHRASE)).rejects.toMatchObject({ kind: "unsupported_backup_format" });
    expect(isBackupEnvelope(JSON.parse(legacy))).toBe(false);
  });

  it("names the file", () => {
    expect(suggestBackupFilename("My Laptop!", new Date("2026-07-20T00:00:00Z"))).toBe("wavvon-my-laptop-2026-07-20.wavvon-backup");
    expect(suggestArchiveFilename(new Date("2026-07-20T00:00:00Z"))).toBe("wavvon-archive-2026-07-20.json.enc");
  });
});

describe("wavvon-archive", () => {
  it("matches the shared cross-platform vector and round-trips", SLOW, async () => {
    const env = await encryptArchive(ARCHIVE_PLAINTEXT, PASSPHRASE, { salt: SALT, nonce: NONCE });
    expect(env).toEqual({
      format: "wavvon-archive",
      version: 1,
      kdf: { alg: "argon2id", m: 65536, t: 3, p: 1, salt: "AAECAwQFBgcICQoLDA0ODw==" },
      cipher: { alg: "aes-256-gcm", nonce: "EBESExQVFhcYGRob" },
      ciphertext: ARCHIVE_CIPHERTEXT,
    });
    expect(await decryptArchive(JSON.stringify(env), PASSPHRASE)).toBe(ARCHIVE_PLAINTEXT);
    await expect(decryptArchive(JSON.stringify(env), "wrong")).rejects.toMatchObject({ kind: "decrypt_failed" });
  });

  it("tells a newer envelope and a foreign file apart", async () => {
    await expect(decryptArchive(JSON.stringify({ format: "wavvon-archive", version: 2 }), PASSPHRASE)).rejects.toMatchObject({ kind: "archive_too_new" });
    await expect(decryptArchive("{}", PASSPHRASE)).rejects.toMatchObject({ kind: "unsupported_archive_format" });
  });
});

describe("recovery phrase", () => {
  const seed = Array.from({ length: 32 }, (_, i) => (i + 1).toString(16).padStart(2, "0")).join("");

  it("round-trips 24 words", () => {
    const phrase = seedToPhrase(seed);
    expect(phrase.split(" ")).toHaveLength(24);
    expect(validatePhrase(phrase)).toBe(true);
    expect(phraseToSeed(` ${phrase} `)).toBe(seed);
  });

  it("refuses a bad checksum", () => {
    const words = seedToPhrase(seed).split(" ");
    words[23] = words[23] === "abandon" ? "zoo" : "abandon";
    expect(validatePhrase(words.join(" "))).toBe(false);
    expect(() => phraseToSeed(words.join(" "))).toThrow();
  });
});

describe("KDF bounds a file may ask for", () => {
  const backup = (kdf_params: unknown) =>
    JSON.stringify({ version: 1, kdf: "argon2id", kdf_params, salt: "AAEC", nonce: "EBESExQVFhcYGRob", ciphertext: "AAAA" });
  const archive = (kdf: Record<string, unknown>) =>
    JSON.stringify({
      format: "wavvon-archive",
      version: 1,
      kdf: { alg: "argon2id", salt: "AAEC", ...kdf },
      cipher: { alg: "aes-256-gcm", nonce: "EBESExQVFhcYGRob" },
      ciphertext: "AAAA",
    });
  const over = [
    { m: (1 << 20) + 1, t: 3, p: 1 },
    { m: 65536, t: 17, p: 1 },
    { m: 65536, t: 3, p: 17 },
    { m: 65536, t: 0, p: 1 },
    { m: 4, t: 3, p: 1 },
    { m: 65536.5, t: 3, p: 1 },
  ];

  it("refuses a backup before deriving anything", async () => {
    for (const k of over) {
      const started = Date.now();
      await expect(decryptBackup(backup(k), PASSPHRASE)).rejects.toMatchObject({ kind: "unsupported_backup_format" });
      expect(Date.now() - started).toBeLessThan(1000);
    }
  });

  it("refuses an archive before deriving anything", async () => {
    for (const k of over) {
      const started = Date.now();
      await expect(decryptArchive(archive(k), PASSPHRASE)).rejects.toMatchObject({ kind: "unsupported_archive_format" });
      expect(Date.now() - started).toBeLessThan(1000);
    }
  });

  it("still opens a file at the bounds' edge as a decrypt failure, not a refusal", async () => {
    await expect(decryptBackup(backup({ m: 8, t: 16, p: 1 }), PASSPHRASE)).rejects.toMatchObject({ kind: "decrypt_failed" });
    await expect(decryptArchive(archive({ m: 8, t: 16, p: 1 }), PASSPHRASE)).rejects.toMatchObject({ kind: "decrypt_failed" });
  });
});
