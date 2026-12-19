// Device DM keys (multi-device-dms.md §3, identity-control.md §8): the signed
// record that publishes a device's X25519 key, the retirement that ends it and
// the idle policy that lets the home hubs detach an unused device. Each is
// trusted only through the identity's control chain. Every signing-bytes
// function here is pinned by a vector in wire-vectors.json (`device_dh_key`,
// `device_retire`, `device_idle`).

import { x25519 } from "@noble/curves/ed25519.js";
import type { SubkeyCert } from "./auth.js";
import { bytesToHex, concatBytes, hexToBytes, u32le, u64le, utf8, writeStr } from "./bytes.js";
import { signHex, signedRecordHash, verifySig, type ControlChain, type Signer } from "./control.js";

export type { Signer } from "./control.js";

/** A device's published DM and voice key. Never changes for its `device_id`. */
export interface DeviceKeyRecord {
  identity_id: string;
  /** 16 random bytes as 32 lowercase hex characters. */
  device_id: string;
  /** The device's subkey, which signed the record. */
  signer_pubkey: string;
  /** The device's X25519 public key, 64 lowercase hex characters. */
  dh_pubkey_hex: string;
  label: string;
  issued_at: number;
  /** Chains `signer_pubkey` to `identity_id`; not part of the signing bytes. */
  signer_cert: SubkeyCert;
  signature: string;
}

/** Ends a device's DM key for good. Signed by the controller (current era only) or by the device itself. */
export interface DeviceKeyRetirement {
  identity_id: string;
  control_seq: number;
  device_id: string;
  retired_at: number;
  signer_pubkey: string;
  signature: string;
}

/** How long a device may go unused before its home hubs detach it; 0 is never. Signed by the controller only. */
export interface DeviceIdlePolicy {
  identity_id: string;
  control_seq: number;
  device_id: string;
  max_idle_days: number;
  sequence: number;
  issued_at: number;
  signature: string;
}

/** The idle choices the design offers (days); 0 is "never". */
export const IDLE_DAY_CHOICES = [7, 30, 90, 180, 365, 0] as const;
/** The idle limit the master signs for a linked device when the user chose none (identity-control-ux.md §5). */
export const DEFAULT_IDLE_DAYS = 90;

const DEVICE_ID = /^[0-9a-f]{32}$/;
const LOWER_HEX_32 = /^[0-9a-f]{64}$/;

export function isValidDeviceId(deviceId: string): boolean {
  return DEVICE_ID.test(deviceId);
}

/** A fresh random device id: 16 bytes, lowercase hex. */
export function generateDeviceId(): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
}

/** A fresh random X25519 device DM secret, hex. One per install, never derived. */
export function generateDeviceDhSecret(): string {
  return bytesToHex(x25519.utils.randomSecretKey());
}

/** The public half of a device DM secret, lowercase hex. */
export function deviceDhPublic(secret: string | Uint8Array): string {
  const s = typeof secret === "string" ? hexToBytes(secret) : secret;
  if (s.length !== 32) throw new TypeError("a device DM secret is 32 bytes");
  return bytesToHex(x25519.getPublicKey(s));
}

export function deviceKeyRecordSigningBytes(
  identityId: string,
  deviceId: string,
  signerPubkey: string,
  dhPubkeyHex: string,
  label: string,
  issuedAt: number,
): Uint8Array {
  return concatBytes(
    utf8("wavvon/device-dh-key/v1\0"),
    writeStr(identityId),
    writeStr(deviceId),
    writeStr(signerPubkey),
    writeStr(dhPubkeyHex),
    writeStr(label),
    u64le(BigInt(issuedAt)),
  );
}

export function deviceRetirementSigningBytes(identityId: string, controlSeq: number, deviceId: string, retiredAt: number): Uint8Array {
  return concatBytes(utf8("wavvon/device-retire/v2\0"), writeStr(identityId), u64le(BigInt(controlSeq)), writeStr(deviceId), u64le(BigInt(retiredAt)));
}

export function deviceIdlePolicySigningBytes(
  identityId: string,
  controlSeq: number,
  deviceId: string,
  maxIdleDays: number,
  sequence: number,
  issuedAt: number,
): Uint8Array {
  return concatBytes(
    utf8("wavvon/device-idle/v2\0"),
    writeStr(identityId),
    u64le(BigInt(controlSeq)),
    writeStr(deviceId),
    u32le(maxIdleDays),
    u64le(BigInt(sequence)),
    u64le(BigInt(issuedAt)),
  );
}

/** A record signed by `signer`, the device's subkey, whose `cert` the controller signed. */
export function buildDeviceKeyRecord(opts: {
  signer: Signer;
  cert: SubkeyCert;
  deviceId: string;
  dhPubkeyHex: string;
  label: string;
  issuedAt: number;
}): DeviceKeyRecord {
  if (opts.cert.subkey_pubkey !== opts.signer.publicKey) throw new TypeError("the cert names a different subkey");
  const id = opts.cert.identity_id;
  const bytes = deviceKeyRecordSigningBytes(id, opts.deviceId, opts.signer.publicKey, opts.dhPubkeyHex, opts.label, opts.issuedAt);
  return {
    identity_id: id,
    device_id: opts.deviceId,
    signer_pubkey: opts.signer.publicKey,
    dh_pubkey_hex: opts.dhPubkeyHex,
    label: opts.label,
    issued_at: opts.issuedAt,
    signer_cert: opts.cert,
    signature: signHex(opts.signer, bytes),
  };
}

/** Signed by the controller of era `controlSeq`, or by the retiring device's own subkey. */
export function buildDeviceRetirement(signer: Signer, identityId: string, controlSeq: number, deviceId: string, retiredAt: number): DeviceKeyRetirement {
  return {
    identity_id: identityId,
    control_seq: controlSeq,
    device_id: deviceId,
    retired_at: retiredAt,
    signer_pubkey: signer.publicKey,
    signature: signHex(signer, deviceRetirementSigningBytes(identityId, controlSeq, deviceId, retiredAt)),
  };
}

/** Signed by the controller of era `controlSeq`. */
export function buildDeviceIdlePolicy(
  controller: Signer,
  identityId: string,
  controlSeq: number,
  deviceId: string,
  maxIdleDays: number,
  sequence: number,
  issuedAt: number,
): DeviceIdlePolicy {
  if (!Number.isInteger(maxIdleDays) || maxIdleDays < 0 || maxIdleDays > 36_500) throw new TypeError("max_idle_days is 0..=36500");
  return {
    identity_id: identityId,
    control_seq: controlSeq,
    device_id: deviceId,
    max_idle_days: maxIdleDays,
    sequence,
    issued_at: issuedAt,
    signature: signHex(controller, deviceIdlePolicySigningBytes(identityId, controlSeq, deviceId, maxIdleDays, sequence, issuedAt)),
  };
}

/** The hash a transfer carries to keep this policy alive. */
export function deviceIdlePolicyHash(p: DeviceIdlePolicy): string {
  return signedRecordHash(deviceIdlePolicySigningBytes(p.identity_id, p.control_seq, p.device_id, p.max_idle_days, p.sequence, p.issued_at), p.signature);
}

/**
 * The record's shape, its cert against the control chain (signature and era),
 * the cert's `not_after` against `now` (seconds; pass 0 to skip), and the
 * record's own signature. Revocation of the subkey is the caller's to apply.
 */
export function verifyDeviceKeyRecord(r: DeviceKeyRecord, chain: ControlChain, now = Math.floor(Date.now() / 1000)): boolean {
  if (!r || typeof r !== "object" || !r.signer_cert) return false;
  if (!isValidDeviceId(r.device_id) || !LOWER_HEX_32.test(r.dh_pubkey_hex)) return false;
  if (typeof r.label !== "string" || utf8(r.label).length > 256) return false;
  if (!Number.isSafeInteger(r.issued_at) || r.issued_at < 0) return false;
  const cert = r.signer_cert;
  if (r.identity_id !== chain.identityId || cert.identity_id !== r.identity_id || cert.subkey_pubkey !== r.signer_pubkey) return false;
  if (now && cert.not_after !== null && cert.not_after !== undefined && now >= cert.not_after) return false;
  if (!chain.verifyCert(cert)) return false;
  return verifySig(r.signer_pubkey, deviceKeyRecordSigningBytes(r.identity_id, r.device_id, r.signer_pubkey, r.dh_pubkey_hex, r.label, r.issued_at), r.signature);
}

/**
 * Signed by the head's controller in the head's era, or by the device itself
 * (checked through `record`, the device's own valid record).
 */
export function verifyDeviceRetirement(r: DeviceKeyRetirement, chain: ControlChain, record?: DeviceKeyRecord): boolean {
  if (!r || !isValidDeviceId(r.device_id) || r.identity_id !== chain.identityId) return false;
  const bytes = deviceRetirementSigningBytes(r.identity_id, r.control_seq, r.device_id, r.retired_at);
  if (r.control_seq === chain.sequence && chain.controllerAt(r.control_seq) === r.signer_pubkey) return verifySig(r.signer_pubkey, bytes, r.signature);
  if (!record || record.identity_id !== r.identity_id || record.device_id !== r.device_id || record.signer_pubkey !== r.signer_pubkey) return false;
  return verifyDeviceKeyRecord(record, chain, 0) && verifySig(r.signer_pubkey, bytes, r.signature);
}

/** Signed by the controller of its era, and live at the head (signed in its era, or carried). */
export function verifyDeviceIdlePolicy(p: DeviceIdlePolicy, chain: ControlChain): boolean {
  if (!p || !isValidDeviceId(p.device_id) || p.identity_id !== chain.identityId) return false;
  return chain.verifySignedRecord(p.control_seq, deviceIdlePolicySigningBytes(p.identity_id, p.control_seq, p.device_id, p.max_idle_days, p.sequence, p.issued_at), p.signature);
}

