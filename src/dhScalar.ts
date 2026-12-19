import { sha512 } from "@noble/hashes/sha2.js";
import { seedBytes } from "./bytes.js";

/** The X25519 scalar of an Ed25519 seed (SHA-512, clamped): what an ECIES-wrapped secret is opened with. */
export function dhScalarFromSeed(seed: string | Uint8Array): Uint8Array {
  const scalar = sha512(seedBytes(seed)).slice(0, 32);
  scalar[0]! &= 248;
  scalar[31]! &= 127;
  scalar[31]! |= 64;
  return scalar;
}
