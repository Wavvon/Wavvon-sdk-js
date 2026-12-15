import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, u64le, utf8 } from "./bytes.js";
import { WavvonError } from "./errors.js";

/** A claimed (nonce, level) pair for `/auth/verify`'s `security_nonce` and `security_level`. */
export interface SecurityProof {
  nonce: number;
  level: number;
}

/** Count leading zero bits in a hash output. */
export function leadingZeroBits(hash: Uint8Array): number {
  let count = 0;
  for (const byte of hash) {
    if (byte === 0) {
      count += 8;
      continue;
    }
    count += Math.clz32(byte) - 24;
    break;
  }
  return count;
}

/**
 * SHA-256(public_key_hex_ascii || nonce as u64 LE), counted in leading zero
 * bits: the hub's rule (identity::pow). `publicKey` is the key `/auth/verify`
 * presents, which for a paired device is the device key.
 */
export function securityLevelOf(publicKey: string, nonce: number | bigint): number {
  return leadingZeroBits(sha256(concatBytes(utf8(publicKey), u64le(BigInt(nonce)))));
}

/** Whether `nonce` really reaches `claimedLevel` for `publicKey`, as the hub checks it. */
export function verifySecurityLevel(publicKey: string, nonce: number | bigint, claimedLevel: number): boolean {
  return claimedLevel === 0 || securityLevelOf(publicKey, nonce) >= claimedLevel;
}

export class PowAbortedError extends WavvonError {
  override name = "PowAbortedError";
  constructor() {
    super("proof-of-work search aborted");
  }
}

export interface SolveOptions {
  /** Resume from a previous search; the search is memoryless, so any start is fair. Default 0. */
  startNonce?: number;
  /** Nonces tried between yields to the event loop. Default 20000. */
  chunk?: number;
  signal?: AbortSignal;
  /** Called after each chunk with the best level seen so far. */
  onProgress?: (info: { nonce: number; bestLevel: number }) => void;
}

/**
 * Searches for a nonce whose hash reaches `targetLevel` leading zero bits.
 * Yields to the event loop between chunks so a UI or socket keeps running;
 * the work itself is single-threaded, so a program that wants it off the main
 * thread runs this in a worker. Level 0 needs no proof and returns at once.
 */
export async function solveSecurityLevel(
  publicKey: string,
  targetLevel: number,
  opts: SolveOptions = {},
): Promise<SecurityProof> {
  if (targetLevel <= 0) return { nonce: 0, level: 0 };
  const chunk = opts.chunk ?? 20_000;
  let nonce = opts.startNonce ?? 0;
  let bestLevel = 0;
  for (;;) {
    for (let i = 0; i < chunk; i++) {
      nonce += 1;
      const level = securityLevelOf(publicKey, nonce);
      if (level > bestLevel) bestLevel = level;
      if (level >= targetLevel) return { nonce, level };
    }
    opts.onProgress?.({ nonce, bestLevel });
    if (opts.signal?.aborted) throw new PowAbortedError();
    await new Promise<void>((r) => setTimeout(r, 0));
  }
}
