// Device DM keys (multi-device-dms.md §3, multi-device-dms-plan.md §2): the
// signed record that publishes a device's X25519 key, the retirement that ends
// it and the idle policy that lets the home hubs detach an unused device.
// Every signing-bytes function here is pinned by a vector in wire-vectors.json
// (`device_dh_key`, `device_retire`, `device_idle`).

import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import type { SubkeyCert } from "./auth.js";
import { bytesToHex, concatBytes, hexToBytes, u32le, u64le, utf8, writeStr } from "./bytes.js";
import { verifySubkeyCert } from "./dmCrypto.js";

/** A device's published DM and voice key. Never changes for its `device_id`. */
export interface DeviceKeyRecord {
  master_pubkey: string;
  /** 16 random bytes as 32 lowercase hex characters. */
  device_id: string;
  /** The device's subkey, which signed the record. */
  signer_pubkey: string;
  /** The device's X25519 public key, 64 lowercase hex characters. */
  dh_pubkey_hex: string;
  label: string;
  issued_at: number;
  /** Chains `signer_pubkey` to `master_pubkey`; not part of the signing bytes. */
  signer_cert: SubkeyCert;
  signature: string;
}

/** Ends a device's DM key for good. Signed by the master or by the device itself. */
export interface DeviceKeyRetirement {
  master_pubkey: string;
  device_id: string;
  retired_at: number;
  signer_pubkey: string;
  signature: string;
}

/** How long a device may go unused before its home hubs detach it; 0 is never. */
export interface DeviceIdlePolicy {
  master_pubkey: string;
  device_id: string;
  max_idle_days: number;
  sequence: number;
  issued_at: number;
  signer_pubkey: string;
  signature: string;
}

/** A key that signs: an `Identity`, or a master signer. */
export interface Signer {
  readonly publicKey: string;
  sign(message: Uint8Array): Uint8Array;
}

/** The idle choices the design offers (days); 0 is "never". */
export const IDLE_DAY_CHOICES = [7, 30, 90, 180, 365, 0] as const;
/** The idle setting a newly linked device publishes. */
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
  masterPubkey: string,
  deviceId: string,
  signerPubkey: string,
  dhPubkeyHex: string,
  label: string,
  issuedAt: number,
): Uint8Array {
  return concatBytes(
    utf8("wavvon/device-dh-key/v1\0"),
    writeStr(masterPubkey),
    writeStr(deviceId),
    writeStr(signerPubkey),
    writeStr(dhPubkeyHex),
    writeStr(label),
    u64le(BigInt(issuedAt)),
  );
}

export function deviceRetirementSigningBytes(masterPubkey: string, deviceId: string, retiredAt: number): Uint8Array {
  return concatBytes(utf8("wavvon/device-retire/v1\0"), writeStr(masterPubkey), writeStr(deviceId), u64le(BigInt(retiredAt)));
}

export function deviceIdlePolicySigningBytes(
  masterPubkey: string,
  deviceId: string,
  maxIdleDays: number,
  sequence: number,
  issuedAt: number,
): Uint8Array {
  return concatBytes(
    utf8("wavvon/device-idle/v1\0"),
    writeStr(masterPubkey),
    writeStr(deviceId),
    u32le(maxIdleDays),
    u64le(BigInt(sequence)),
    u64le(BigInt(issuedAt)),
  );
}

/**
 * A record signed by `signer`, the device's subkey, whose `cert` the master
 * signed. The cert must name that subkey.
 */
export function buildDeviceKeyRecord(opts: {
  signer: Signer;
  cert: SubkeyCert;
  deviceId: string;
  dhPubkeyHex: string;
  label: string;
  issuedAt: number;
}): DeviceKeyRecord {
  if (opts.cert.subkey_pubkey !== opts.signer.publicKey) throw new TypeError("the cert names a different subkey");
  const master = opts.cert.master_pubkey;
  const bytes = deviceKeyRecordSigningBytes(master, opts.deviceId, opts.signer.publicKey, opts.dhPubkeyHex, opts.label, opts.issuedAt);
  return {
    master_pubkey: master,
    device_id: opts.deviceId,
    signer_pubkey: opts.signer.publicKey,
    dh_pubkey_hex: opts.dhPubkeyHex,
    label: opts.label,
    issued_at: opts.issuedAt,
    signer_cert: opts.cert,
    signature: bytesToHex(opts.signer.sign(bytes)),
  };
}

/** Signed by the master, or by the retiring device's own subkey. */
export function buildDeviceRetirement(signer: Signer, masterPubkey: string, deviceId: string, retiredAt: number): DeviceKeyRetirement {
  return {
    master_pubkey: masterPubkey,
    device_id: deviceId,
    retired_at: retiredAt,
    signer_pubkey: signer.publicKey,
    signature: bytesToHex(signer.sign(deviceRetirementSigningBytes(masterPubkey, deviceId, retiredAt))),
  };
}

/** Signed by the master, or by the device the policy applies to. */
export function buildDeviceIdlePolicy(
  signer: Signer,
  masterPubkey: string,
  deviceId: string,
  maxIdleDays: number,
  sequence: number,
  issuedAt: number,
): DeviceIdlePolicy {
  if (!Number.isInteger(maxIdleDays) || maxIdleDays < 0 || maxIdleDays > 36_500) throw new TypeError("max_idle_days is 0..=36500");
  return {
    master_pubkey: masterPubkey,
    device_id: deviceId,
    max_idle_days: maxIdleDays,
    sequence,
    issued_at: issuedAt,
    signer_pubkey: signer.publicKey,
    signature: bytesToHex(signer.sign(deviceIdlePolicySigningBytes(masterPubkey, deviceId, maxIdleDays, sequence, issuedAt))),
  };
}

function sigOk(signatureHex: string, message: Uint8Array, pubkey: string): boolean {
  try {
    return ed25519.verify(hexToBytes(signatureHex), message, hexToBytes(pubkey));
  } catch {
    return false;
  }
}

/**
 * The record's shape and both signatures: the cert (master to subkey), then
 * the record (subkey). The cert's `not_after` is checked against `now`
 * (seconds); revocation of the subkey is the caller's to apply.
 */
export function verifyDeviceKeyRecord(r: DeviceKeyRecord, now = Math.floor(Date.now() / 1000)): boolean {
  if (!r || typeof r !== "object" || !r.signer_cert) return false;
  if (!isValidDeviceId(r.device_id) || !LOWER_HEX_32.test(r.dh_pubkey_hex)) return false;
  if (typeof r.label !== "string" || utf8(r.label).length > 256) return false;
  if (!Number.isSafeInteger(r.issued_at) || r.issued_at < 0) return false;
  const cert = r.signer_cert;
  if (cert.master_pubkey !== r.master_pubkey || cert.subkey_pubkey !== r.signer_pubkey) return false;
  if (cert.not_after !== null && cert.not_after !== undefined && now >= cert.not_after) return false;
  if (!verifySubkeyCert(cert)) return false;
  return sigOk(
    r.signature,
    deviceKeyRecordSigningBytes(r.master_pubkey, r.device_id, r.signer_pubkey, r.dh_pubkey_hex, r.label, r.issued_at),
    r.signer_pubkey,
  );
}

/** Signed by the master, or by the signer of `record` (the device's own, valid record). */
function masterOrDevice(master: string, deviceId: string, signer: string, record: DeviceKeyRecord | undefined): boolean {
  if (signer === master) return true;
  return !!record && record.master_pubkey === master && record.device_id === deviceId && record.signer_pubkey === signer && verifyDeviceKeyRecord(record, 0);
}

export function verifyDeviceRetirement(r: DeviceKeyRetirement, record?: DeviceKeyRecord): boolean {
  if (!r || !isValidDeviceId(r.device_id) || !masterOrDevice(r.master_pubkey, r.device_id, r.signer_pubkey, record)) return false;
  return sigOk(r.signature, deviceRetirementSigningBytes(r.master_pubkey, r.device_id, r.retired_at), r.signer_pubkey);
}

export function verifyDeviceIdlePolicy(p: DeviceIdlePolicy, record?: DeviceKeyRecord): boolean {
  if (!p || !isValidDeviceId(p.device_id) || !masterOrDevice(p.master_pubkey, p.device_id, p.signer_pubkey, record)) return false;
  return sigOk(
    p.signature,
    deviceIdlePolicySigningBytes(p.master_pubkey, p.device_id, p.max_idle_days, p.sequence, p.issued_at),
    p.signer_pubkey,
  );
}
