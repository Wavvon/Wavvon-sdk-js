import { ed25519 } from "@noble/curves/ed25519.js";
import { hexToBytes, utf8 } from "./bytes.js";
import { WavvonError } from "./errors.js";

/**
 * A hub's signed endorsement of its own new identity key, served at
 * `GET /key-rotation` and carried on `/info.rotation` while the transition
 * window is open. The old key signs the handover.
 */
export interface HubKeyRotation {
  old_pubkey: string;
  new_pubkey: string;
  effective_at: number;
  signature: string;
}

/**
 * `"<old>:<new>:<effective_at>"`, UTF-8, no tag and no length prefixes. It
 * predates the tagged-envelope convention; matching the hub's bytes is the
 * contract.
 */
export function hubRotationSigningBytes(oldPubkey: string, newPubkey: string, effectiveAt: number): Uint8Array {
  return utf8(`${oldPubkey}:${newPubkey}:${effectiveAt}`);
}

/** True when the endorsement really was signed by the key it says it is leaving. */
export function verifyHubRotation(rotation: HubKeyRotation): boolean {
  try {
    if (!rotation.old_pubkey || !rotation.new_pubkey || !rotation.signature) return false;
    if (rotation.old_pubkey === rotation.new_pubkey) return false;
    const msg = hubRotationSigningBytes(rotation.old_pubkey, rotation.new_pubkey, rotation.effective_at);
    return ed25519.verify(hexToBytes(rotation.signature), msg, hexToBytes(rotation.old_pubkey));
  } catch {
    return false;
  }
}

/**
 * Whether `rotation` is the hub we hold under `knownPubkey` becoming
 * `rotation.new_pubkey`. A valid endorsement between two keys we never met
 * proves nothing, so the old key must be the one we already trust.
 */
export function rotationAppliesTo(
  rotation: HubKeyRotation | null | undefined,
  knownPubkey: string,
): rotation is HubKeyRotation {
  if (!rotation) return false;
  if (rotation.old_pubkey !== knownPubkey) return false;
  return verifyHubRotation(rotation);
}

/**
 * The hub at this address presents a key the one we hold never endorsed: a
 * different hub (or a reinstall) at a familiar address. Never adopted silently.
 */
export class HubIdentityChangedError extends WavvonError {
  override name = "HubIdentityChangedError";
  constructor(
    readonly knownPubkey: string,
    readonly presentedPubkey: string,
  ) {
    super(`the hub now presents ${presentedPubkey} with no verifiable endorsement from ${knownPubkey}`);
  }
}
