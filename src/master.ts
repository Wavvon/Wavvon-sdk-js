import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, seedBytes, utf8 } from "./bytes.js";
import { identityFromSeed, type Identity } from "./auth.js";

const MASTER_HKDF_INFO = "wavvon/master/v1";
const PREFS_BLOB_KEY_INFO = "wavvon/prefs-blob-key/v1";
// Rust's Hkdf::new(None, ..) means an all-zero salt of the hash length.
const ZERO_SALT = new Uint8Array(32);

/**
 * The master signing seed of an identity: HKDF-SHA256(salt none, ikm = the
 * 32 bytes behind the single-device identity, info "wavvon/master/v1").
 * "Entropy" is the seed of a plain `identityFromSeed` identity (its subkey
 * 0), so the master is a different key from the one an older hub knows.
 * Pinned by the `master_from_entropy` vector.
 */
export function masterSeedFromEntropy(entropy: string | Uint8Array): Uint8Array {
  return hkdf(sha256, seedBytes(entropy, "entropy"), ZERO_SALT, utf8(MASTER_HKDF_INFO), 32);
}

/** The master's Ed25519 public key, lowercase hex. */
export function masterPublicKey(entropy: string | Uint8Array): string {
  return bytesToHex(ed25519.getPublicKey(masterSeedFromEntropy(entropy)));
}

/** An Identity that signs as the master. Use it only where the master signs (envelopes), never to log in as a device. */
export function masterIdentity(entropy: string | Uint8Array): Identity {
  return identityFromSeed(masterSeedFromEntropy(entropy));
}

/**
 * The X25519 DH scalar of a seed (SHA-512, clamped): what `identityFromSeed`
 * uses for DMs and voice. For the canonical identity this is what the
 * pairing flow hands to a new device, wrapped.
 */
export function dhScalarFromSeed(seed: string | Uint8Array): Uint8Array {
  const scalar = sha512(seedBytes(seed)).slice(0, 32);
  scalar[0]! &= 248;
  scalar[31]! &= 127;
  scalar[31]! |= 64;
  return scalar;
}

/** The X25519 public key for a DH scalar, lowercase hex. */
export function dhPublicKeyOf(scalar: Uint8Array): string {
  return bytesToHex(x25519.getPublicKey(scalar));
}

/**
 * The AES-256-GCM key the hub-synced prefs blob is encrypted under, from the
 * master signing seed: HKDF-SHA256(salt none, ikm = master seed, info
 * "wavvon/prefs-blob-key/v1"). A home hub only ever holds ciphertext.
 */
export function derivePrefsBlobKey(masterSeed: string | Uint8Array): Uint8Array {
  return hkdf(sha256, seedBytes(masterSeed, "master seed"), ZERO_SALT, utf8(PREFS_BLOB_KEY_INFO), 32);
}
