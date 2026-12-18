import { ed25519 } from "@noble/curves/ed25519.js";
import { deviceIdentity, type Identity, type SubkeyCert } from "./auth.js";
import { bytesToHex, seedBytes } from "./bytes.js";
import { verifySubkeyCert } from "./dmCrypto.js";
import { WavvonError, HubUnavailableError } from "./errors.js";
import { deviceFingerprint } from "./fingerprint.js";
import { hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import {
  buildPairingClaim,
  buildPairingOffer,
  buildSubkeyCert,
  verifyPairingOffer,
  type PairingClaim,
  type PairingComplete,
  type PairingOffer,
  type PairingStatus,
} from "./identityWire.js";
import { unwrapBlobKey, unwrapDhScalar, wrapBlobKey } from "./ecies.js";
import { dhScalarFromSeed, masterSeedFromEntropy } from "./master.js";

// multi-device.md. All calls go to an explicit hub and carry no session: the
// offer and the claim carry their own signatures and the token gates the rest.

export type PairingErrorKind = "invalid_code" | "expired" | "unreachable" | "wrong_identity" | "timeout" | "aborted";

export class PairingError extends WavvonError {
  override name = "PairingError";
  constructor(readonly kind: PairingErrorKind) {
    super(kind.replaceAll("_", " "));
  }
}

export interface PairingPollOptions extends HubCallOptions {
  signal?: AbortSignal;
  /** Time between polls. Default 2 s. */
  intervalMs?: number;
  /** Give up after this long. Default 320 s (the offer lives 300). */
  timeoutMs?: number;
  sleep?: (ms: number) => Promise<void>;
}

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export async function postPairingOffer(hub: HubTarget, offer: PairingOffer, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, "/identity/pairing/offer", { method: "POST", body: offer }, opts);
}

export async function postPairingClaim(hub: HubTarget, claim: PairingClaim, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, "/identity/pairing/claim", { method: "POST", body: claim }, opts);
}

export async function postPairingComplete(hub: HubTarget, complete: PairingComplete, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, "/identity/pairing/complete", { method: "POST", body: complete }, opts);
}

export async function getPairingStatus(hub: HubTarget, token: string, opts?: HubCallOptions): Promise<PairingStatus> {
  return (await hubCall(hub, `/identity/pairing/status/${encodeURIComponent(token)}`, {}, opts)).json() as Promise<PairingStatus>;
}

async function pollStatus(
  hub: HubTarget,
  token: string,
  done: (s: PairingStatus) => boolean,
  opts: PairingPollOptions,
): Promise<PairingStatus> {
  const sleep = opts.sleep ?? realSleep;
  const deadline = Date.now() + (opts.timeoutMs ?? 320_000);
  for (;;) {
    if (opts.signal?.aborted) throw new PairingError("aborted");
    let status: PairingStatus | undefined;
    try {
      status = await getPairingStatus(hub, token, opts);
    } catch (e) {
      // "not now" is not an answer: keep polling until the offer lapses
      if (!(e instanceof HubUnavailableError)) throw e;
    }
    if (status?.state === "expired") throw new PairingError("expired");
    if (status && done(status)) return status;
    if (Date.now() >= deadline) throw new PairingError("timeout");
    await sleep(opts.intervalMs ?? 2000);
  }
}

export function generatePairingToken(): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
}

/** A fresh 32-byte seed for the new device's own subkey. */
export function generateSubkeySeed(): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
}

// --- Existing device ---

export interface PairingHost {
  offer: PairingOffer;
  /** The pairing code to show: the signed offer, verbatim JSON. */
  code: string;
  hubUrl: string;
}

export interface CreatePairingOfferOptions extends HubCallOptions {
  /** Hubs the new device may claim on. Default: just `hub`. */
  homeHubs?: string[];
  /** Seconds the offer lives. Default 300. */
  ttlSeconds?: number;
  now?: number;
  token?: string;
}

/**
 * Existing device, step 1: signs an offer as the master and posts it to
 * `hub`. `entropy` is the seed of the identity that holds the master.
 */
export async function createPairingOffer(
  hub: HubTarget,
  entropy: string | Uint8Array,
  opts: CreatePairingOfferOptions = {},
): Promise<PairingHost> {
  const hubUrl = hubUrlOf(hub);
  const issuedAt = opts.now ?? Math.floor(Date.now() / 1000);
  const offer = buildPairingOffer(
    masterSeedFromEntropy(entropy),
    opts.homeHubs ?? [hubUrl],
    opts.token ?? generatePairingToken(),
    issuedAt,
    issuedAt + (opts.ttlSeconds ?? 300),
  );
  await postPairingOffer(hubUrl, offer, opts);
  return { offer, code: JSON.stringify(offer), hubUrl };
}

export interface PairingClaimInfo {
  subkeyPubkey: string;
  deviceLabel: string;
  /** What the user compares with the one the new device shows. */
  fingerprint: string;
}

/** Existing device, step 2: waits for the new device's claim. Throws `PairingError` on expiry, timeout or abort. */
export async function awaitPairingClaim(host: PairingHost, opts: PairingPollOptions = {}): Promise<PairingClaimInfo> {
  const s = await pollStatus(host.hubUrl, host.offer.pairing_token, (x) => x.state === "claimed", opts);
  if (s.state !== "claimed") throw new PairingError("wrong_identity");
  return { subkeyPubkey: s.subkey_pubkey, deviceLabel: s.device_label, fingerprint: deviceFingerprint(s.subkey_pubkey) };
}

export interface ApprovePairingOptions extends HubCallOptions {
  now?: number;
  /** A prefs-blob key (`derivePrefsBlobKey`) to hand over too; otherwise the new device starts fresh. */
  blobKey?: Uint8Array;
}

/**
 * Existing device, step 3, after the user has matched the fingerprints:
 * issues the new device a master-signed cert and wraps the canonical DM DH
 * scalar for it, so it can agree on DM keys as the canonical identity without
 * ever holding a signing seed. Returns the cert.
 */
export async function approvePairing(
  host: PairingHost,
  entropy: string | Uint8Array,
  claim: Pick<PairingClaimInfo, "subkeyPubkey" | "deviceLabel">,
  opts: ApprovePairingOptions = {},
): Promise<SubkeyCert> {
  const cert = buildSubkeyCert({
    masterSeed: masterSeedFromEntropy(entropy),
    subkeyPubkey: claim.subkeyPubkey,
    deviceLabel: claim.deviceLabel,
    issuedAt: opts.now ?? Math.floor(Date.now() / 1000),
    notAfter: null,
    fallbackHubs: [host.hubUrl],
  });
  await postPairingComplete(
    host.hubUrl,
    {
      pairing_token: host.offer.pairing_token,
      cert,
      wrapped_blob_key_hex: opts.blobKey ? wrapBlobKey(opts.blobKey, claim.subkeyPubkey) : "",
      wrapped_dh_seed_hex: wrapBlobKey(dhScalarFromSeed(seedBytes(entropy)), claim.subkeyPubkey),
    },
    opts,
  );
  return cert;
}

// --- New device ---

/** Reads and checks a pairing code: JSON, a valid master signature, not expired. Throws `PairingError`. */
export function parsePairingCode(code: string, now = Date.now()): PairingOffer {
  let offer: PairingOffer;
  try {
    offer = JSON.parse(code.trim()) as PairingOffer;
    if (!offer?.pairing_token || !offer.master_pubkey || !Array.isArray(offer.home_hubs) || !offer.home_hubs.length) {
      throw new Error("bad code");
    }
    if (!verifyPairingOffer(offer)) throw new Error("bad signature");
  } catch {
    throw new PairingError("invalid_code");
  }
  if (offer.expires_at * 1000 <= now) throw new PairingError("expired");
  return offer;
}

export interface ClaimedPairing {
  offer: PairingOffer;
  subkeySeed: string;
  subkeyPubkey: string;
  deviceLabel: string;
  /** The hub that took the claim. */
  hubUrl: string;
  /** Show this on the new device; the user matches it against the existing one. */
  fingerprint: string;
}

/**
 * New device, step 1: claims the offer on its first reachable home hub with a
 * fresh subkey (any of them can take it, so one hostile or down hub does not
 * block pairing). Throws `PairingError("unreachable")` when none does.
 */
export async function claimPairing(
  offer: PairingOffer,
  deviceLabel: string,
  opts: HubCallOptions & { subkeySeed?: string | Uint8Array } = {},
): Promise<ClaimedPairing> {
  const seed = opts.subkeySeed === undefined ? generateSubkeySeed() : bytesToHex(seedBytes(opts.subkeySeed));
  const subkeyPubkey = bytesToHex(ed25519.getPublicKey(seedBytes(seed)));
  const label = deviceLabel.trim() || "New device";
  const claim = buildPairingClaim(seed, offer.pairing_token, subkeyPubkey, label);
  for (const hubUrl of offer.home_hubs) {
    try {
      await postPairingClaim(hubUrl, claim, opts);
    } catch {
      continue;
    }
    return { offer, subkeySeed: seed, subkeyPubkey, deviceLabel: label, hubUrl: hubUrl.replace(/\/+$/, ""), fingerprint: deviceFingerprint(subkeyPubkey) };
  }
  throw new PairingError("unreachable");
}

export interface PairedDevice {
  subkeySeed: string;
  cert: SubkeyCert;
  /** The canonical identity's DH scalar, hex; absent when the hub or the other device predates the wrap, or it did not open. */
  dhScalar?: string;
  /** The prefs-blob key, when the other device handed it over. */
  blobKey?: Uint8Array;
  /** A login-ready Identity: the device key, presenting the cert, with the DH scalar when there is one. */
  identity(): Identity;
}

/**
 * New device, step 2: waits for the existing device to approve, then checks
 * what came back. The cert must name the master the code named and this
 * device's subkey with a valid signature: the hub must not pick which identity
 * this device joins. Throws `PairingError("wrong_identity")` otherwise.
 */
export async function awaitPairingComplete(claimed: ClaimedPairing, opts: PairingPollOptions = {}): Promise<PairedDevice> {
  const s = await pollStatus(claimed.hubUrl, claimed.offer.pairing_token, (x) => x.state === "complete", opts);
  if (s.state !== "complete") throw new PairingError("wrong_identity");
  const { cert } = s;
  if (
    cert.master_pubkey !== claimed.offer.master_pubkey ||
    cert.subkey_pubkey !== claimed.subkeyPubkey ||
    !verifySubkeyCert(cert)
  ) {
    throw new PairingError("wrong_identity");
  }
  let dhScalar: string | undefined;
  if (s.wrapped_dh_seed_hex) {
    try {
      dhScalar = unwrapDhScalar(s.wrapped_dh_seed_hex, claimed.subkeySeed);
    } catch {
      // a missing or corrupt wrap degrades this device to "no DH key"; pairing still stands
    }
  }
  let blobKey: Uint8Array | undefined;
  if (s.wrapped_blob_key_hex) {
    try {
      blobKey = unwrapBlobKey(s.wrapped_blob_key_hex, claimed.subkeySeed);
    } catch {
      // same: a device without the prefs key starts its prefs fresh
    }
  }
  return {
    subkeySeed: claimed.subkeySeed,
    cert,
    dhScalar,
    blobKey,
    identity: () => deviceIdentity({ seed: claimed.subkeySeed, subkeyCert: cert, dhScalar }),
  };
}
