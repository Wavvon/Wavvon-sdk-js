import { bytesToHex, concatBytes, seedBytes, u64le, utf8, writeStr, writeStrVec } from "./bytes.js";
import { subkeyCertSigningBytes, type SubkeyCert } from "./auth.js";
import { seedSigner, signHex, verifySig, type ControlChain, type Signer } from "./control.js";
import { ed25519 } from "@noble/curves/ed25519.js";

// Every signing-bytes function here is pinned by a vector in wire-vectors.json
// (`subkey_cert`, `revocation`, `pairing_offer`, `pairing_claim`).

/** Unlinks one device, signed by the controller key; only good in the era it was signed in. */
export interface RevocationEntry {
  identity_id: string;
  control_seq: number;
  subkey_pubkey: string;
  revoked_at: number;
  signature: string;
}

/** The pairing offer the master posts to every home hub and shows as a code; it names the head it was made against. */
export interface PairingOffer {
  identity_id: string;
  control_seq: number;
  head_hash: string;
  home_hubs: string[];
  pairing_token: string;
  issued_at: number;
  expires_at: number;
  signature: string;
}

export interface PairingClaim {
  pairing_token: string;
  subkey_pubkey: string;
  device_label: string;
  proof: string;
}

export interface PairingComplete {
  pairing_token: string;
  cert: SubkeyCert;
  /** The prefs-blob key wrapped for the claiming subkey; "" when none is handed over. */
  wrapped_blob_key_hex: string;
  /** The history bundle's key, ECIES-wrapped for the claiming subkey; only when history was sent. */
  wrapped_history_key_hex?: string;
  /** Lowercase hex SHA-256 of the uploaded bundle; with `wrapped_history_key_hex`. */
  history_sha256?: string;
}

export type PairingStatus =
  | { state: "pending" }
  | { state: "claimed"; subkey_pubkey: string; device_label: string }
  | {
      state: "complete";
      cert: SubkeyCert;
      wrapped_blob_key_hex: string;
      wrapped_history_key_hex?: string | null;
      history_sha256?: string | null;
    }
  | { state: "refused" }
  | { state: "expired" };

export interface BuildSubkeyCertOptions {
  /** The controller key of the head's era. */
  controller: Signer;
  identityId: string;
  /** The head's sequence: the era the cert is signed in. */
  controlSeq: number;
  subkeyPubkey: string;
  /** Empty stays empty: a client words an unnamed device itself, at render time. */
  deviceLabel: string;
  issuedAt: number;
  notAfter?: number | null;
  fallbackHubs?: string[];
}

/** A controller-signed SubkeyCert v2 naming a device's key (`subkey_cert` vector). */
export function buildSubkeyCert(opts: BuildSubkeyCertOptions): SubkeyCert {
  const body = {
    identity_id: opts.identityId,
    control_seq: opts.controlSeq,
    subkey_pubkey: opts.subkeyPubkey,
    device_label: opts.deviceLabel,
    issued_at: opts.issuedAt,
    not_after: opts.notAfter ?? null,
    fallback_hubs: opts.fallbackHubs ?? [],
  };
  return { ...body, signature: signHex(opts.controller, subkeyCertSigningBytes(body)) };
}

export function revocationSigningBytes(e: Omit<RevocationEntry, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/revocation/v2\0"),
    writeStr(e.identity_id),
    u64le(BigInt(e.control_seq)),
    writeStr(e.subkey_pubkey),
    u64le(BigInt(e.revoked_at)),
  );
}

/** A controller-signed revocation of a device subkey (`revocation` vector). */
export function buildRevocation(controller: Signer, identityId: string, controlSeq: number, subkeyPubkey: string, revokedAt: number): RevocationEntry {
  const body = { identity_id: identityId, control_seq: controlSeq, subkey_pubkey: subkeyPubkey, revoked_at: revokedAt };
  return { ...body, signature: signHex(controller, revocationSigningBytes(body)) };
}

/** An unlink is good only in the era it was signed in, by that era's controller. */
export function verifyRevocation(entry: RevocationEntry, chain: ControlChain): boolean {
  return (
    entry.identity_id === chain.identityId &&
    entry.control_seq === chain.sequence &&
    chain.verifyControllerSignature(entry.control_seq, revocationSigningBytes(entry), entry.signature)
  );
}

export function pairingOfferSigningBytes(offer: Omit<PairingOffer, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/pairing-offer/v2\0"),
    writeStr(offer.identity_id),
    u64le(BigInt(offer.control_seq)),
    writeStr(offer.head_hash),
    writeStrVec(offer.home_hubs),
    writeStr(offer.pairing_token),
    u64le(BigInt(offer.issued_at)),
    u64le(BigInt(offer.expires_at)),
  );
}

/** A controller-signed PairingOffer, made by the master device (`pairing_offer` vector). */
export function buildPairingOffer(controller: Signer, body: Omit<PairingOffer, "signature">): PairingOffer {
  return { ...body, signature: signHex(controller, pairingOfferSigningBytes(body)) };
}

/**
 * Whether an offer is signed by the controller of its era and made against
 * the chain's head. The claiming device checks it against the chain it read
 * for the identity the code names: the code is the only part the hub did not
 * choose, and the chain is self-certifying from that id.
 */
export function verifyPairingOffer(offer: PairingOffer, chain: ControlChain): boolean {
  return (
    offer.identity_id === chain.identityId &&
    offer.control_seq === chain.sequence &&
    offer.head_hash === chain.headHash &&
    chain.verifyControllerSignature(offer.control_seq, pairingOfferSigningBytes(offer), offer.signature)
  );
}

export function pairingClaimSigningBytes(pairingToken: string, subkeyPubkey: string, deviceLabel: string): Uint8Array {
  return concatBytes(utf8("wavvon/pairing-claim/v1\0"), writeStr(pairingToken), writeStr(subkeyPubkey), writeStr(deviceLabel));
}

/** A PairingClaim signed by the new device's own subkey, proving it holds it (`pairing_claim` vector). */
export function buildPairingClaim(subkeySeed: string | Uint8Array, pairingToken: string, subkeyPubkey: string, deviceLabel: string): PairingClaim {
  return {
    pairing_token: pairingToken,
    subkey_pubkey: subkeyPubkey,
    device_label: deviceLabel,
    proof: signHex(seedSigner(seedBytes(subkeySeed)), pairingClaimSigningBytes(pairingToken, subkeyPubkey, deviceLabel)),
  };
}

export function verifyPairingClaim(claim: PairingClaim): boolean {
  return verifySig(claim.subkey_pubkey, pairingClaimSigningBytes(claim.pairing_token, claim.subkey_pubkey, claim.device_label), claim.proof);
}

/** The public key of a 32-byte Ed25519 seed, lowercase hex. */
export function publicKeyOfSeed(seed: string | Uint8Array): string {
  return bytesToHex(ed25519.getPublicKey(seedBytes(seed)));
}
