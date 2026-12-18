import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, concatBytes, hexToBytes, seedBytes, u64le, utf8, writeStr, writeStrVec } from "./bytes.js";
import { subkeyCertSigningBytes, type SubkeyCert } from "./auth.js";

// Every signing-bytes function here is pinned by a vector in wire-vectors.json.

export interface RevocationEntry {
  master_pubkey: string;
  subkey_pubkey: string;
  revoked_at: number;
  signature: string;
}

export interface PairingOffer {
  master_pubkey: string;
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
  | { state: "expired" };

const sign = (message: Uint8Array, seed: string | Uint8Array): string =>
  bytesToHex(ed25519.sign(message, seedBytes(seed)));

function verify(signatureHex: string, message: Uint8Array, pubkey: string): boolean {
  try {
    return ed25519.verify(hexToBytes(signatureHex), message, hexToBytes(pubkey));
  } catch {
    return false;
  }
}

export interface BuildSubkeyCertOptions {
  /** The seed of the master key, from `masterSeedFromEntropy`. The master pubkey is derived from it. */
  masterSeed: string | Uint8Array;
  subkeyPubkey: string;
  /** Empty stays empty: a client words an unnamed device itself, at render time. */
  deviceLabel: string;
  issuedAt: number;
  notAfter?: number | null;
  fallbackHubs?: string[];
}

/** A master-signed SubkeyCert naming a device's key (`subkey_cert` vector). */
export function buildSubkeyCert(opts: BuildSubkeyCertOptions): SubkeyCert {
  const secret = seedBytes(opts.masterSeed, "master seed");
  const body = {
    master_pubkey: bytesToHex(ed25519.getPublicKey(secret)),
    subkey_pubkey: opts.subkeyPubkey,
    device_label: opts.deviceLabel,
    issued_at: opts.issuedAt,
    not_after: opts.notAfter ?? null,
    fallback_hubs: opts.fallbackHubs ?? [],
  };
  return { ...body, signature: sign(subkeyCertSigningBytes(body), secret) };
}

export function revocationSigningBytes(masterPubkey: string, subkeyPubkey: string, revokedAt: number): Uint8Array {
  return concatBytes(utf8("wavvon/revocation/v1\0"), writeStr(masterPubkey), writeStr(subkeyPubkey), u64le(BigInt(revokedAt)));
}

/** A master-signed revocation of a device subkey (`revocation` vector). */
export function buildRevocation(masterSeed: string | Uint8Array, subkeyPubkey: string, revokedAt: number): RevocationEntry {
  const secret = seedBytes(masterSeed, "master seed");
  const master = bytesToHex(ed25519.getPublicKey(secret));
  return {
    master_pubkey: master,
    subkey_pubkey: subkeyPubkey,
    revoked_at: revokedAt,
    signature: sign(revocationSigningBytes(master, subkeyPubkey, revokedAt), secret),
  };
}

export function verifyRevocation(entry: RevocationEntry): boolean {
  return verify(entry.signature, revocationSigningBytes(entry.master_pubkey, entry.subkey_pubkey, entry.revoked_at), entry.master_pubkey);
}

export function pairingOfferSigningBytes(offer: Omit<PairingOffer, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/pairing-offer/v1\0"),
    writeStr(offer.master_pubkey),
    writeStrVec(offer.home_hubs),
    writeStr(offer.pairing_token),
    u64le(BigInt(offer.issued_at)),
    u64le(BigInt(offer.expires_at)),
  );
}

/** A master-signed PairingOffer, made by the existing device (`pairing_offer` vector). */
export function buildPairingOffer(
  masterSeed: string | Uint8Array,
  homeHubs: string[],
  pairingToken: string,
  issuedAt: number,
  expiresAt: number,
): PairingOffer {
  const secret = seedBytes(masterSeed, "master seed");
  const body = {
    master_pubkey: bytesToHex(ed25519.getPublicKey(secret)),
    home_hubs: homeHubs,
    pairing_token: pairingToken,
    issued_at: issuedAt,
    expires_at: expiresAt,
  };
  return { ...body, signature: sign(pairingOfferSigningBytes(body), secret) };
}

/**
 * Whether an offer's master signature verifies. The claiming device checks it
 * before claiming: the offer arrives on the screen the user is looking at, and
 * that is the only place the master pubkey comes from that the hub did not
 * choose.
 */
export function verifyPairingOffer(offer: PairingOffer): boolean {
  return verify(offer.signature, pairingOfferSigningBytes(offer), offer.master_pubkey);
}

export function pairingClaimSigningBytes(pairingToken: string, subkeyPubkey: string, deviceLabel: string): Uint8Array {
  return concatBytes(utf8("wavvon/pairing-claim/v1\0"), writeStr(pairingToken), writeStr(subkeyPubkey), writeStr(deviceLabel));
}

/** A PairingClaim signed by the new device's own subkey, proving it holds it (`pairing_claim` vector). */
export function buildPairingClaim(
  subkeySeed: string | Uint8Array,
  pairingToken: string,
  subkeyPubkey: string,
  deviceLabel: string,
): PairingClaim {
  return {
    pairing_token: pairingToken,
    subkey_pubkey: subkeyPubkey,
    device_label: deviceLabel,
    proof: sign(pairingClaimSigningBytes(pairingToken, subkeyPubkey, deviceLabel), subkeySeed),
  };
}

export function verifyPairingClaim(claim: PairingClaim): boolean {
  return verify(claim.proof, pairingClaimSigningBytes(claim.pairing_token, claim.subkey_pubkey, claim.device_label), claim.subkey_pubkey);
}

function recoveryBundle(tag: string, hubPubkey: string, oldPubkey: string, newPubkey: string): Uint8Array {
  return concatBytes(utf8(tag), writeStr(hubPubkey), writeStr(oldPubkey), writeStr(newPubkey));
}

/** What the requester's new key signs for `POST /recovery/rotate-key` (`recovery_request` vector). */
export function recoveryRequestSigningBytes(hubPubkey: string, oldPubkey: string, newPubkey: string): Uint8Array {
  return recoveryBundle("wavvon/recovery-request/v1\0", hubPubkey, oldPubkey, newPubkey);
}

/** What a recovery contact signs to vouch for one request (`recovery_attestation` vector). */
export function recoveryAttestationSigningBytes(
  hubPubkey: string,
  oldPubkey: string,
  newPubkey: string,
  requestNonce: string,
): Uint8Array {
  return concatBytes(recoveryBundle("wavvon/recovery-attestation/v1\0", hubPubkey, oldPubkey, newPubkey), writeStr(requestNonce));
}

/** The new-key proof, signed by the key the requester is rotating to. Returns hex. */
export function signRecoveryRequest(
  newKeySeed: string | Uint8Array,
  hubPubkey: string,
  oldPubkey: string,
  newPubkey: string,
): string {
  return sign(recoveryRequestSigningBytes(hubPubkey, oldPubkey, newPubkey), newKeySeed);
}

/**
 * A contact's attestation. Sign with the roster key the hub knows the contact
 * by, never a derived master. Returns hex.
 */
export function signRecoveryAttestation(
  contactSeed: string | Uint8Array,
  hubPubkey: string,
  oldPubkey: string,
  newPubkey: string,
  requestNonce: string,
): string {
  return sign(recoveryAttestationSigningBytes(hubPubkey, oldPubkey, newPubkey, requestNonce), contactSeed);
}

