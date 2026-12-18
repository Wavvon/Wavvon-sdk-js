import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, seedBytes, utf8 } from "./bytes.js";
import { dhScalarFromSeed } from "./master.js";

// wrapped = eph_x25519_pub[32] || aes_gcm_nonce[12] || ciphertext+tag[48]
// key     = HKDF-SHA256(ikm = ecdh, salt = eph_pub, info = "wavvon/ecies/v1", 32)
// Pinned by the `ecies_wrap` vector.
const ECIES_INFO = utf8("wavvon/ecies/v1");

/** Wraps a 32-byte secret for the holder of an Ed25519 public key (hex). Returns hex. */
export function wrapBlobKey(secret: Uint8Array, recipientEd25519Pubkey: string): string {
  return wrapBlobKeyWith(
    secret,
    recipientEd25519Pubkey,
    crypto.getRandomValues(new Uint8Array(32)),
    crypto.getRandomValues(new Uint8Array(12)),
  );
}

/**
 * `wrapBlobKey` with the ephemeral X25519 secret and the nonce supplied, so a
 * vector can pin the output. Reusing either value breaks the encryption:
 * everything else calls `wrapBlobKey`.
 */
export function wrapBlobKeyWith(
  secret: Uint8Array,
  recipientEd25519Pubkey: string,
  ephSecret: Uint8Array,
  nonce: Uint8Array,
): string {
  if (secret.length !== 32) throw new TypeError("the wrapped secret is 32 bytes");
  const recipient = ed25519.utils.toMontgomery(hexToBytes(recipientEd25519Pubkey));
  const ephPub = x25519.getPublicKey(ephSecret);
  const key = hkdf(sha256, x25519.getSharedSecret(ephSecret, recipient), ephPub, ECIES_INFO, 32);
  return bytesToHex(concatBytes(ephPub, nonce, gcm(key, nonce).encrypt(secret)));
}

/** Unwraps what `wrapBlobKey` produced, with the recipient's Ed25519 seed. Throws when it does not open. */
export function unwrapBlobKey(wrappedHex: string, recipientSeed: string | Uint8Array): Uint8Array {
  const bytes = hexToBytes(wrappedHex);
  if (bytes.length !== 92) throw new TypeError(`a wrapped key is 92 bytes, got ${bytes.length}`);
  const ephPub = bytes.slice(0, 32);
  const nonce = bytes.slice(32, 44);
  const key = hkdf(
    sha256,
    x25519.getSharedSecret(dhScalarFromSeed(seedBytes(recipientSeed)), ephPub),
    ephPub,
    ECIES_INFO,
    32,
  );
  return gcm(key, nonce).decrypt(bytes.slice(44));
}

/**
 * The paired device's side of `wrapped_dh_seed_hex`: the canonical identity's
 * X25519 DH scalar, hex, ready for `deviceIdentity({ dhScalar })`.
 */
export function unwrapDhScalar(wrappedHex: string, deviceSeed: string | Uint8Array): string {
  return bytesToHex(unwrapBlobKey(wrappedHex, deviceSeed));
}
