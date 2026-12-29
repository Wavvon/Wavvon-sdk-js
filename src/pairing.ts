import { ed25519 } from "@noble/curves/ed25519.js";
import type { SubkeyCert } from "./auth.js";
import { bytesToHex, seedBytes } from "./bytes.js";
import { compareChains, controlRecordHash, isPubkeyHex, type ControlChain } from "./control.js";
import { getControlChain } from "./controlRest.js";
import { toEveryHub } from "./devices.js";
import { HubError, WavvonError, HubUnavailableError } from "./errors.js";
import { NoHomeHubError } from "./identityControl.js";
import { deviceFingerprint } from "./fingerprint.js";
import { fromEveryHub, hubCall, hubNow, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { IdentityKeys } from "./identityKeys.js";
import {
  buildPairingClaim,
  pairingOfferSigningBytes,
  verifyPairingOffer,
  type PairingClaim,
  type PairingComplete,
  type PairingOffer,
  type PairingStatus,
} from "./identityWire.js";
import { unwrapBlobKey, wrapBlobKey } from "./ecies.js";
import { downloadHistory, openHistory, sealHistory, uploadHistory, type HistoryMessage } from "./history.js";

// multi-device.md, identity-control.md §8. Only the master links a device. All
// calls go to an explicit hub and carry no session: the offer and the claim
// carry their own signatures and the token gates the rest.

export type PairingErrorKind = "invalid_code" | "expired" | "refused" | "unreachable" | "wrong_identity" | "timeout" | "aborted";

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
    if (status?.state === "expired" || status?.state === "refused") throw new PairingError(status.state);
    if (status && done(status)) return status;
    if (Date.now() >= deadline) throw new PairingError("timeout");
    await sleep(opts.intervalMs ?? 2000);
  }
}

async function pollStatusAny(
  hubs: readonly string[],
  token: string,
  done: (s: PairingStatus) => boolean,
  opts: PairingPollOptions,
): Promise<{ hubUrl: string; status: PairingStatus }> {
  if (hubs.length === 1) return { hubUrl: hubs[0]!, status: await pollStatus(hubs[0]!, token, done, opts) };
  const sleep = opts.sleep ?? realSleep;
  const deadline = Date.now() + (opts.timeoutMs ?? 320_000);
  for (;;) {
    if (opts.signal?.aborted) throw new PairingError("aborted");
    const polls = await fromEveryHub(hubs, (hubUrl) => getPairingStatus(hubUrl, token, opts));
    for (const poll of polls) {
      if (!poll.ok && !(poll.error instanceof HubUnavailableError)) continue;
      const hubUrl = poll.hubUrl;
      const status = poll.ok ? poll.value : undefined;
      if (status?.state === "expired" || status?.state === "refused") throw new PairingError(status.state);
      if (status && done(status)) return { hubUrl, status };
    }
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
  /** The first home hub that took the offer. */
  hubUrl: string;
  /** Every home hub that took it: the new device claims on one of them. */
  hubs: string[];
}

export interface CreatePairingOfferOptions extends HubCallOptions {
  /** Seconds the offer lives. Default 300. */
  ttlSeconds?: number;
  /** When it was issued, unix seconds. Default: the clock of the first home hub that answers. */
  now?: number;
  token?: string;
}

/**
 * Master, step 1: signs an offer against the head and posts it to every home
 * hub (the new device may claim on any). `homeHubs` is the identity's home hub
 * list: linking needs one (`NoHomeHubError` when it is empty). Throws when no
 * hub took the offer.
 */
export async function createPairingOffer(
  keys: IdentityKeys,
  homeHubs: readonly string[],
  opts: CreatePairingOfferOptions = {},
): Promise<PairingHost> {
  const hubs = homeHubs.map((h) => hubUrlOf(h));
  if (!hubs.length) throw new NoHomeHubError();
  const issuedAt = opts.now ?? (await firstHubNow(hubs, opts));
  const offer = keys.signPairingOffer({
    homeHubs: hubs,
    pairingToken: opts.token ?? generatePairingToken(),
    issuedAt,
    expiresAt: issuedAt + (opts.ttlSeconds ?? 300),
  });
  const out = await toEveryHub(hubs, (hub) => postPairingOffer(hub, offer, opts));
  if (!out.accepted.length) throw out.failed[0]?.error ?? new PairingError("unreachable");
  return { offer, code: JSON.stringify(offer), hubUrl: out.accepted[0]!, hubs: out.accepted };
}

async function firstHubNow(hubs: readonly string[], opts: HubCallOptions): Promise<number> {
  const answers = await fromEveryHub(hubs, (hub) => hubNow(hub, opts));
  for (const a of answers) if (a.ok) return a.value;
  const [first] = answers;
  throw first && !first.ok ? first.error : new PairingError("unreachable");
}

export interface PairingClaimInfo {
  subkeyPubkey: string;
  deviceLabel: string;
  /** What the user compares with the one the new device shows. */
  fingerprint: string;
}

/**
 * Master, step 2: waits for the new device's claim on any home hub that took
 * the offer. Throws `PairingError` on expiry, timeout or abort.
 */
export async function awaitPairingClaim(host: PairingHost, opts: PairingPollOptions = {}): Promise<PairingClaimInfo> {
  const hubs = host.hubs?.length ? host.hubs : [host.hubUrl];
  const s = await pollStatusAny(hubs, host.offer.pairing_token, (x) => x.state === "claimed", opts);
  if (s.status.state !== "claimed") throw new PairingError("wrong_identity");
  host.hubUrl = s.hubUrl;
  return { subkeyPubkey: s.status.subkey_pubkey, deviceLabel: s.status.device_label, fingerprint: deviceFingerprint(s.status.subkey_pubkey) };
}

export interface ApprovePairingOptions extends HubCallOptions {
  now?: number;
  /** The prefs-blob key to hand over. Default: the one `keys` holds; pass `null` to hand none. */
  blobKey?: Uint8Array | null;
  /**
   * "Transfer message history?": what this device can show of every
   * conversation, sealed and handed to the new device through the hub. Omit
   * to send none.
   */
  history?: HistoryMessage[];
  /** Keep attachments in the history bundle. Default true; drop them when the bundle would be too large. */
  includeAttachments?: boolean;
}

/**
 * Master, step 3, after the user has matched the fingerprints: issues the new
 * device a cert in the head's era and, when asked, uploads the message
 * history sealed under a fresh key wrapped for the new device. The new device
 * makes its own DM key. Returns the cert.
 */
export async function approvePairing(
  host: PairingHost,
  keys: IdentityKeys,
  claim: Pick<PairingClaimInfo, "subkeyPubkey" | "deviceLabel">,
  opts: ApprovePairingOptions = {},
): Promise<SubkeyCert> {
  const cert = keys.issueCert(claim.subkeyPubkey, claim.deviceLabel, {
    issuedAt: opts.now ?? Math.floor(Date.now() / 1000),
    fallbackHubs: [host.hubUrl],
  });
  let history: { wrapped_history_key_hex: string; history_sha256: string } | undefined;
  if (opts.history) {
    const sealed = await sealHistory(opts.history, { includeAttachments: opts.includeAttachments });
    await uploadHistory(host.hubUrl, host.offer.pairing_token, sealed.bundle, opts);
    history = { wrapped_history_key_hex: wrapBlobKey(sealed.key, claim.subkeyPubkey), history_sha256: sealed.sha256 };
  }
  const blobKey = opts.blobKey === null ? undefined : (opts.blobKey ?? keys.blobKey);
  await postPairingComplete(
    host.hubUrl,
    {
      pairing_token: host.offer.pairing_token,
      cert,
      wrapped_blob_key_hex: blobKey ? wrapBlobKey(blobKey, claim.subkeyPubkey) : "",
      ...history,
    },
    opts,
  );
  return cert;
}

/**
 * Master, instead of step 3, when the fingerprints do not match or the device
 * is not wanted: ends the offer on every home hub that took it, so the new
 * device stops waiting (`PairingError("refused")`). A hub older than this
 * answers 404 and the new device waits until the offer expires.
 */
export async function refusePairing(host: PairingHost, opts?: HubCallOptions): Promise<void> {
  const hubs = host.hubs?.length ? host.hubs : [host.hubUrl];
  await toEveryHub(hubs, (hub) => hubCall(hub, "/identity/pairing/refuse", { method: "POST", body: { pairing_token: host.offer.pairing_token } }, opts));
}

// --- New device ---

/**
 * Reads a pairing code: JSON of the right shape. Throws `PairingError`. The
 * signature is checked by `claimPairing` against the identity's chain, which
 * it reads first; whether the code has expired is for the hub to say there.
 */
export function parsePairingCode(code: string): PairingOffer {
  let offer: PairingOffer;
  try {
    offer = JSON.parse(code.trim()) as PairingOffer;
    if (
      !offer?.pairing_token ||
      !isPubkeyHex(offer.identity_id) ||
      !Number.isSafeInteger(offer.control_seq) ||
      typeof offer.head_hash !== "string" ||
      !Array.isArray(offer.home_hubs) ||
      !offer.home_hubs.length
    ) {
      throw new Error("bad code");
    }
  } catch {
    throw new PairingError("invalid_code");
  }
  return offer;
}

/** Whether the identity's master signed the offer before its control chain moved on. */
function isOutdatedOffer(offer: PairingOffer, chain: ControlChain): boolean {
  const at = chain.records[offer.control_seq];
  return (
    offer.control_seq < chain.sequence &&
    at !== undefined &&
    controlRecordHash(at) === offer.head_hash &&
    chain.verifyControllerSignature(offer.control_seq, pairingOfferSigningBytes(offer), offer.signature)
  );
}

export interface ClaimedPairing {
  offer: PairingOffer;
  /** The chain the offer verified under (read from the claiming hub, self-certifying from the id in the code). */
  chain: ControlChain;
  subkeySeed: string;
  subkeyPubkey: string;
  deviceLabel: string;
  /** The hub that took the claim. */
  hubUrl: string;
  /** Show this on the new device; the user matches it against the existing one. */
  fingerprint: string;
}

/**
 * New device, step 1: on its first reachable home hub, reads the identity's
 * chain, checks the offer was signed by the head's controller against that
 * head, and claims it with a fresh subkey (any home hub can take it, so one
 * hostile or down hub does not block pairing). Throws
 * `PairingError("wrong_identity")` when no hub serves a chain the offer
 * verifies under, `PairingError("expired")` when any hub shows the chain moved on
 * since the offer (the master makes a new one) or no hub that verifies it holds it any more, `PairingError("unreachable")` when none
 * answers.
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
  let mismatch = false;
  let gone = false;
  const chains = await fromEveryHub(offer.home_hubs, (hubUrl) => getControlChain(hubUrl, offer.identity_id, opts));
  // One hub showing the newer chain settles it: the master no longer takes this
  // code, even where a hub that is behind still would.
  if (chains.some((a) => a.ok && a.value && isOutdatedOffer(offer, a.value))) throw new PairingError("expired");
  for (const answer of chains) {
    if (!answer.ok) continue;
    const hubUrl = answer.hubUrl;
    const chain = answer.value;
    if (!chain || !verifyPairingOffer(offer, chain)) {
      mismatch = true;
      continue;
    }
    try {
      await postPairingClaim(hubUrl, claim, opts);
    } catch (e) {
      gone ||= e instanceof HubError && (e.status === 404 || e.status === 410);
      continue;
    }
    return { offer, chain, subkeySeed: seed, subkeyPubkey, deviceLabel: label, hubUrl: hubUrl.replace(/\/+$/, ""), fingerprint: deviceFingerprint(subkeyPubkey) };
  }
  throw new PairingError(gone ? "expired" : mismatch ? "wrong_identity" : "unreachable");
}

/** The chain the claiming hub serves now, when it extends the one claimed under. */
async function extendedChain(claimed: ClaimedPairing, opts: HubCallOptions): Promise<ControlChain | null> {
  const fresh = await getControlChain(claimed.hubUrl, claimed.offer.identity_id, opts);
  try {
    return fresh && compareChains(claimed.chain, fresh).verdict === "advances" ? fresh : null;
  } catch {
    return null;
  }
}

export interface PairedDevice {
  /** This device's keys: a linked device of the identity, ready to log in. Persist `keys.toJSON()`. */
  keys: IdentityKeys;
  cert: SubkeyCert;
  /** The prefs-blob key, when the master handed it over (also stored in `keys`). */
  blobKey?: Uint8Array;
  /**
   * The message history the other device sent, checked against its hash:
   * import it by `message_id` (`Dms.importHistory`). Absent when none was sent.
   */
  history?: HistoryMessage[];
  /** Why history that was sent could not be read; pairing still stands. */
  historyError?: Error;
}

/**
 * New device, step 2: waits for the master to approve, then checks what came
 * back. The cert must name the identity the code named and this device's
 * subkey, signed by the head's controller: the hub must not pick which
 * identity this device joins. A chain that moved on since the claim is read
 * again and must extend the one the code verified under. Throws
 * `PairingError("wrong_identity")` otherwise.
 */
export async function awaitPairingComplete(claimed: ClaimedPairing, opts: PairingPollOptions = {}): Promise<PairedDevice> {
  const s = await pollStatus(claimed.hubUrl, claimed.offer.pairing_token, (x) => x.state === "complete", opts);
  if (s.state !== "complete") throw new PairingError("wrong_identity");
  const { cert } = s;
  if (cert.identity_id !== claimed.offer.identity_id || cert.subkey_pubkey !== claimed.subkeyPubkey) throw new PairingError("wrong_identity");
  const chain = claimed.chain.verifyCert(cert) ? claimed.chain : await extendedChain(claimed, opts);
  if (!chain?.verifyCert(cert)) throw new PairingError("wrong_identity");
  let blobKey: Uint8Array | undefined;
  if (s.wrapped_blob_key_hex) {
    try {
      blobKey = unwrapBlobKey(s.wrapped_blob_key_hex, claimed.subkeySeed);
    } catch {
      // same: a device without the prefs key starts its prefs fresh
    }
  }
  let history: HistoryMessage[] | undefined;
  let historyError: Error | undefined;
  if (s.wrapped_history_key_hex && s.history_sha256) {
    try {
      const key = unwrapBlobKey(s.wrapped_history_key_hex, claimed.subkeySeed);
      const bundle = await downloadHistory(claimed.hubUrl, claimed.offer.pairing_token, opts);
      if (bundle) history = await openHistory(bundle, key, s.history_sha256);
      else historyError = new Error("the history bundle was already downloaded or has expired");
    } catch (e) {
      historyError = e instanceof Error ? e : new Error(String(e));
    }
  }
  const keys = await IdentityKeys.fromPairing({
    subkeySeed: claimed.subkeySeed,
    cert,
    control: chain.records,
    deviceLabel: claimed.deviceLabel,
    blobKey,
  });
  return { keys, cert, blobKey, history, historyError };
}
