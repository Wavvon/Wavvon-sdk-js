// What one device of a controlled identity holds (identity-control.md §2-§8):
// its subkey and cert, the control chain as last seen (the own pin), and, on
// the master device only, the controller key. A program is a one-device
// identity: its key file holds the controller key and its subkey, and it never
// links a device or sets up recovery.

import { bytesToHex, hexToBytes, seedBytes } from "./bytes.js";
import type { Identity, SubkeyCert } from "./auth.js";
import {
  ControlChainError,
  buildControllerCandidate,
  buildGenesisRecord,
  buildTransferRecord,
  compareChains,
  pinOf,
  seedSigner,
  verifyControllerCandidate,
  verifyControlChain,
  type ControlChain,
  type ControlPin,
  type ControlRecord,
  type ControllerCandidate,
  type Signer,
} from "./control.js";
import { DeviceDetachedError, WavvonError } from "./errors.js";
import { buildHomeHubList, type HomeHubList } from "./homeHub.js";
import { buildPairingOffer, buildRevocation, buildSubkeyCert, type PairingOffer, type RevocationEntry } from "./identityWire.js";
import { buildDeviceIdlePolicy, buildDeviceRetirement, type DeviceIdlePolicy, type DeviceKeyRetirement } from "./deviceWire.js";
import { buildRecoveryCancel, buildRecoveryPolicy, type RecoveryCancel, type RecoveryPolicy } from "./recoveryWire.js";

export const IDENTITY_KEYS_FORMAT = "wavvon.identity-keys";

/**
 * The persisted form of `IdentityKeys`. It holds secrets: keep it as private
 * as any private key. The genesis key is never in it (it is dropped when the
 * identity is made).
 */
export interface IdentityKeyFile {
  format: typeof IDENTITY_KEYS_FORMAT;
  v: 1;
  identity_id: string;
  device_label: string;
  subkey_seed_hex: string;
  cert: SubkeyCert;
  /** The chain as last seen, genesis first: this device's own pin. */
  control: ControlRecord[];
  /** Only on the master device. */
  controller_seed_hex?: string;
  /** A controller key this device offered in a transfer and is waiting to be handed. */
  candidate_seed_hex?: string;
  /** The prefs-blob key, random, handed to every device at pairing. */
  blob_key_hex?: string;
  /** A program identity: one device, never linked to another, never recovered. */
  program?: boolean;
}

/** This device is not the master: only the master signs certs, unlinks, the home hub list, the recovery policy, transfers and cancels. */
export class NotMasterError extends WavvonError {
  override name = "NotMasterError";
  constructor(what: string) {
    super(`only the master device can ${what}`);
  }
}

/** What changed when a newer chain was adopted. */
export interface ChainChange {
  verdict: "same" | "advances" | "replaced";
  /** The head moved by a transfer: the master device changed. */
  transfer?: boolean;
  /** The head moved by a recovery: every device of the old era is unlinked. */
  recovery?: boolean;
  /** This device just became the master (its candidate was taken). */
  becameMaster?: boolean;
  /** This device handed the master role over (or lost it to a recovery). */
  lostMaster?: boolean;
  /** This device's cert is dead at the new head: it must be linked again. */
  unlinked?: boolean;
}

const now = () => Math.floor(Date.now() / 1000);
const randomSeed = () => crypto.getRandomValues(new Uint8Array(32));

export interface CreateIdentityOptions {
  /** This device's name in other devices' lists. Default "". */
  deviceLabel?: string;
  /** A program identity: one device, never linked, never recovered. */
  program?: boolean;
  issuedAt?: number;
}

/**
 * The keys of one device. Implements `Identity`, so it is what a
 * `WavvonClient` logs in with: the subkey signs, and the cert and chain ride
 * along. Call `toJSON` (or listen with `onChange`) to persist it.
 */
export class IdentityKeys implements Identity {
  private subkey: Signer;
  private subkeySeed: Uint8Array;
  private controllerSeed: Uint8Array | undefined;
  private candidateSeed: Uint8Array | undefined;
  private blob: Uint8Array | undefined;
  private listeners = new Set<(keys: IdentityKeys) => unknown>();
  private saving: Promise<unknown> = Promise.resolve();
  private stored: (() => Promise<IdentityKeyFile | null>) | undefined;

  private constructor(
    private file: Omit<IdentityKeyFile, "subkey_seed_hex" | "controller_seed_hex" | "candidate_seed_hex" | "blob_key_hex">,
    private ctl: ControlChain,
    secrets: { subkey: Uint8Array; controller?: Uint8Array; candidate?: Uint8Array; blob?: Uint8Array },
  ) {
    this.subkeySeed = secrets.subkey;
    this.subkey = seedSigner(secrets.subkey);
    this.controllerSeed = secrets.controller;
    this.candidateSeed = secrets.candidate;
    this.blob = secrets.blob;
  }

  /**
   * Creates an identity on this device (identity-control.md §2): a genesis key
   * that signs record 0 and is then dropped, a controller key, this device's
   * subkey and its cert. No phrase, no home hub, no recovery: those are chosen
   * and signed later, by the user or the program.
   */
  static async create(opts: CreateIdentityOptions = {}): Promise<IdentityKeys> {
    const issuedAt = opts.issuedAt ?? now();
    const label = opts.deviceLabel ?? "";
    const genesisSeed = randomSeed();
    const controllerSeed = randomSeed();
    const subkeySeed = randomSeed();
    const controller = seedSigner(controllerSeed);
    const subkey = seedSigner(subkeySeed);
    const genesis = buildGenesisRecord(seedSigner(genesisSeed), controller.publicKey, subkey.publicKey, issuedAt);
    genesisSeed.fill(0);
    const cert = buildSubkeyCert({
      controller,
      identityId: genesis.identity_id,
      controlSeq: 0,
      subkeyPubkey: subkey.publicKey,
      deviceLabel: label,
      issuedAt,
    });
    const chain = await verifyControlChain(genesis.identity_id, [genesis]);
    return new IdentityKeys(
      { format: IDENTITY_KEYS_FORMAT, v: 1, identity_id: genesis.identity_id, device_label: label, cert, control: [genesis], program: opts.program || undefined },
      chain,
      { subkey: subkeySeed, controller: controllerSeed, blob: opts.program ? undefined : randomSeed() },
    );
  }

  /** A program identity: one device, its own master, never linked, never recovered. */
  static createProgram(opts: Omit<CreateIdentityOptions, "program"> = {}): Promise<IdentityKeys> {
    return IdentityKeys.create({ ...opts, program: true });
  }

  /**
   * Loads a key file: the chain is verified, the cert must name the subkey,
   * and a controller key that is not the head's is dropped. Throws on anything
   * else. A device a recovery or a transfer has since cut off still loads, so
   * the app can say so: `chain.verifyCert(subkeyCert)` is false for it.
   */
  static async load(file: IdentityKeyFile | string): Promise<IdentityKeys> {
    const f = (typeof file === "string" ? JSON.parse(file) : file) as IdentityKeyFile;
    if (f?.format !== IDENTITY_KEYS_FORMAT || f.v !== 1) throw new TypeError("not a Wavvon identity key file");
    const chain = await verifyControlChain(f.identity_id, f.control);
    const subkeySeed = seedBytes(f.subkey_seed_hex, "subkey seed");
    const keys = new IdentityKeys(
      { format: f.format, v: 1, identity_id: f.identity_id, device_label: f.device_label ?? "", cert: f.cert, control: [...chain.records], program: f.program || undefined },
      chain,
      {
        subkey: subkeySeed,
        controller: f.controller_seed_hex ? seedBytes(f.controller_seed_hex, "controller seed") : undefined,
        candidate: f.candidate_seed_hex ? seedBytes(f.candidate_seed_hex, "candidate seed") : undefined,
        blob: f.blob_key_hex ? hexToBytes(f.blob_key_hex) : undefined,
      },
    );
    // A recovery may have replaced the very record the cert was signed under.
    const linkedOnce = () => chain.upTo(f.cert.control_seq).verifyCert(f.cert) || chain.records.some((r) => r.kind === "recovery");
    if (f.cert.subkey_pubkey !== keys.publicKey || f.cert.identity_id !== f.identity_id || !(chain.verifyCert(f.cert) || linkedOnce())) {
      throw new ControlChainError("the cert does not link this device's subkey under the chain's head");
    }
    if (keys.controllerSeed && seedSigner(keys.controllerSeed).publicKey !== chain.headController) keys.dropController();
    return keys;
  }

  /**
   * A device that was just linked by pairing: its subkey, the cert the master
   * signed, and the chain it was issued under (verified here). Not a master.
   */
  static async fromPairing(opts: {
    subkeySeed: string | Uint8Array;
    cert: SubkeyCert;
    control: readonly ControlRecord[];
    deviceLabel: string;
    blobKey?: Uint8Array;
  }): Promise<IdentityKeys> {
    const chain = await verifyControlChain(opts.cert.identity_id, opts.control);
    const keys = new IdentityKeys(
      { format: IDENTITY_KEYS_FORMAT, v: 1, identity_id: chain.identityId, device_label: opts.deviceLabel, cert: opts.cert, control: [...chain.records] },
      chain,
      { subkey: seedBytes(opts.subkeySeed, "subkey seed"), blob: opts.blobKey },
    );
    if (opts.cert.subkey_pubkey !== keys.publicKey || !chain.verifyCert(opts.cert)) throw new ControlChainError("the cert does not link this subkey");
    return keys;
  }

  /**
   * The device that completed a recovery: the new controller and subkey it
   * made for the request, the chain ending in its recovery record. It signs
   * its own cert in the new era.
   */
  static async fromRecovery(opts: {
    controllerSeed: string | Uint8Array;
    subkeySeed: string | Uint8Array;
    control: readonly ControlRecord[];
    deviceLabel: string;
    issuedAt?: number;
  }): Promise<IdentityKeys> {
    const head = opts.control[opts.control.length - 1];
    if (!head) throw new ControlChainError("an empty chain");
    const chain = await verifyControlChain(head.identity_id, opts.control);
    const controllerSeed = seedBytes(opts.controllerSeed, "controller seed");
    const subkeySeed = seedBytes(opts.subkeySeed, "subkey seed");
    const controller = seedSigner(controllerSeed);
    const subkey = seedSigner(subkeySeed);
    if (chain.headController !== controller.publicKey || chain.masterSubkey !== subkey.publicKey) {
      throw new ControlChainError("the chain's head does not name this device's keys");
    }
    const cert = buildSubkeyCert({
      controller,
      identityId: chain.identityId,
      controlSeq: chain.sequence,
      subkeyPubkey: subkey.publicKey,
      deviceLabel: opts.deviceLabel,
      issuedAt: opts.issuedAt ?? now(),
    });
    return new IdentityKeys(
      { format: IDENTITY_KEYS_FORMAT, v: 1, identity_id: chain.identityId, device_label: opts.deviceLabel, cert, control: [...chain.records] },
      chain,
      { subkey: subkeySeed, controller: controllerSeed, blob: randomSeed() },
    );
  }

  /** The key file to persist. It holds secrets. */
  toJSON(): IdentityKeyFile {
    return {
      ...this.file,
      control: [...this.ctl.records],
      subkey_seed_hex: bytesToHex(this.subkeySeed),
      ...(this.controllerSeed && { controller_seed_hex: bytesToHex(this.controllerSeed) }),
      ...(this.candidateSeed && { candidate_seed_hex: bytesToHex(this.candidateSeed) }),
      ...(this.blob && { blob_key_hex: bytesToHex(this.blob) }),
    };
  }

  /**
   * Called after every change the program should persist (a new chain, the
   * master role moving, a new blob key). A returned promise is awaited where a
   * new controller key must be on disk before it is used (`saved`).
   */
  onChange(fn: (keys: IdentityKeys) => unknown): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  /** Resolves when every `onChange` listener has written what changed so far; throws when one could not. */
  async saved(): Promise<void> {
    await this.saving;
  }

  /**
   * For a key file that several copies of this object share, such as the tabs
   * of one browser: how to read it again. When the chain moves to a controller
   * key this copy does not hold, the file is read before giving up the master
   * role, since another copy may have made that key.
   */
  shareStored(read: () => Promise<IdentityKeyFile | null>): void {
    this.stored = read;
  }

  private changed() {
    const writes: unknown[] = [];
    for (const fn of this.listeners) {
      try {
        writes.push(fn(this));
      } catch (e) {
        writes.push(Promise.reject(e instanceof Error ? e : new Error(String(e))));
      }
    }
    this.saving = Promise.all(writes);
    // a listener's failure is its own, unless `saved` asks
    this.saving.catch(() => {});
  }

  private holds(pubkey: string): boolean {
    return [this.controllerSeed, this.candidateSeed].some((s) => s && seedSigner(s).publicKey === pubkey);
  }

  /** The seed for `pubkey` in the shared key file, when another copy put it there. */
  private async storedSeed(pubkey: string): Promise<Uint8Array | undefined> {
    const file = await this.stored?.().catch(() => null);
    if (!file || file.identity_id !== this.identityId || file.subkey_seed_hex !== bytesToHex(this.subkeySeed)) return undefined;
    return [file.controller_seed_hex, file.candidate_seed_hex]
      .filter((h): h is string => !!h)
      .map((h) => seedBytes(h, "controller seed"))
      .find((s) => seedSigner(s).publicKey === pubkey);
  }

  // ---- Identity ----

  /** The identity id: stable, what contacts pin and hubs seat. */
  get identityId(): string {
    return this.file.identity_id;
  }

  /** This device's subkey: what signs in, DMs and voice. */
  get publicKey(): string {
    return this.subkey.publicKey;
  }

  sign(message: Uint8Array): Uint8Array {
    return this.subkey.sign(message);
  }

  get subkeyCert(): SubkeyCert {
    return this.file.cert;
  }

  get controlChain(): readonly ControlRecord[] {
    return this.ctl.records;
  }

  get deviceLabel(): string {
    return this.file.device_label;
  }

  /** The verified chain as last seen. */
  get chain(): ControlChain {
    return this.ctl;
  }

  get pin(): ControlPin {
    return pinOf(this.ctl);
  }

  get isProgram(): boolean {
    return !!this.file.program;
  }

  /** Whether this device holds the head's controller key. */
  get isMaster(): boolean {
    return !!this.controllerSeed;
  }

  /** The device subkey as a `Signer` (the same key `sign` uses). */
  get deviceSigner(): Signer {
    return this.subkey;
  }

  /** The controller key. Throws `NotMasterError` on a linked device. */
  controller(what = "do this"): Signer {
    if (!this.controllerSeed) throw new NotMasterError(what);
    return seedSigner(this.controllerSeed);
  }

  /** The prefs-blob key, when this device holds one (the master makes it; pairing hands it over). */
  get blobKey(): Uint8Array | undefined {
    return this.blob;
  }

  /** Stores the blob key a linked device was handed at pairing, or one the program chose. */
  setBlobKey(key: Uint8Array): void {
    if (key.length !== 32) throw new TypeError("the blob key is 32 bytes");
    this.blob = Uint8Array.from(key);
    this.changed();
  }

  private dropController() {
    this.controllerSeed?.fill(0);
    this.controllerSeed = undefined;
  }

  // ---- the chain ----

  /**
   * Adopts a chain read from the home hubs (or pushed by `identity_control_changed`).
   * Verified here; a strict prefix of what this device holds throws
   * `ControlRollbackError`. A fork is settled by the fork rule (a losing
   * branch changes nothing); two transfers throw `IdentityConflictError`. On a
   * transfer to a key this device made (its candidate, or the one of
   * `signPolicyTransfer`) it uses that key from then on; on any move away from
   * its controller key the key is zeroized.
   */
  async adoptChain(records: readonly ControlRecord[], hubUrl?: string): Promise<ChainChange> {
    const chain = await verifyControlChain(this.identityId, records);
    const seed = this.stored && !this.holds(chain.headController) ? await this.storedSeed(chain.headController) : undefined;
    const cmp = compareChains(this.ctl, chain, hubUrl);
    if (cmp.verdict === "same" || cmp.verdict === "loses") return { verdict: "same" };
    if (seed) {
      this.candidateSeed?.fill(0);
      this.candidateSeed = seed;
    }
    const from = cmp.verdict === "replaced" ? cmp.at : this.ctl.sequence + 1;
    const fresh = chain.records.filter((r) => r.sequence >= from);
    const change: ChainChange = {
      verdict: cmp.verdict,
      transfer: fresh.some((r) => r.kind === "transfer"),
      recovery: fresh.some((r) => r.kind === "recovery"),
    };
    const wasMaster = this.isMaster;
    const candidate = this.candidateSeed && seedSigner(this.candidateSeed).publicKey;
    this.ctl = chain;
    this.file = { ...this.file, control: [...chain.records] };
    if (candidate && candidate === chain.headController) {
      this.dropController();
      this.controllerSeed = this.candidateSeed;
      this.candidateSeed = undefined;
      if (!wasMaster) change.becameMaster = true;
    } else {
      if (this.controllerSeed && seedSigner(this.controllerSeed).publicKey !== chain.headController) {
        this.dropController();
        change.lostMaster = wasMaster;
      }
      if (candidate && fresh.length) {
        // the head moved to another key: this offer can never be taken now
        this.candidateSeed!.fill(0);
        this.candidateSeed = undefined;
      }
    }
    if (!chain.verifyCert(this.file.cert)) change.unlinked = true;
    this.changed();
    return change;
  }

  /** Throws `DeviceDetachedError` when this device's cert is dead at the head (a recovery unlinked it). */
  assertLinked(): void {
    if (!this.ctl.verifyCert(this.file.cert)) throw new DeviceDetachedError("", !this.isMaster);
  }

  // ---- what the master signs ----

  private master(what: string): Signer {
    return this.controller(what);
  }

  private notProgram(what: string) {
    if (this.isProgram) throw new WavvonError(`a program identity has one device and no recovery: it cannot ${what}`);
  }

  /** A cert for a device subkey, in the head's era. */
  issueCert(subkeyPubkey: string, deviceLabel: string, opts: { issuedAt?: number; notAfter?: number | null; fallbackHubs?: string[] } = {}): SubkeyCert {
    this.notProgram("link a device");
    return buildSubkeyCert({
      controller: this.master("link a device"),
      identityId: this.identityId,
      controlSeq: this.ctl.sequence,
      subkeyPubkey,
      deviceLabel,
      issuedAt: opts.issuedAt ?? now(),
      notAfter: opts.notAfter,
      fallbackHubs: opts.fallbackHubs,
    });
  }

  /** A pairing offer against the head. */
  signPairingOffer(body: { homeHubs: string[]; pairingToken: string; issuedAt: number; expiresAt: number }): PairingOffer {
    this.notProgram("link a device");
    return buildPairingOffer(this.master("link a device"), {
      identity_id: this.identityId,
      control_seq: this.ctl.sequence,
      head_hash: this.ctl.headHash,
      home_hubs: body.homeHubs,
      pairing_token: body.pairingToken,
      issued_at: body.issuedAt,
      expires_at: body.expiresAt,
    });
  }

  /** The home hub list the user or the program chose. `sequence` must exceed the one the hubs hold. */
  signHomeHubList(hubs: string[], sequence: number, issuedAt = now()): HomeHubList {
    return buildHomeHubList(this.master("choose the home hubs"), {
      identity_id: this.identityId,
      control_seq: this.ctl.sequence,
      hubs,
      issued_at: issuedAt,
      sequence,
    });
  }

  /** Unlinks a device subkey, in the head's era. */
  signRevocation(subkeyPubkey: string, revokedAt = now()): RevocationEntry {
    return buildRevocation(this.master("unlink a device"), this.identityId, this.ctl.sequence, subkeyPubkey, revokedAt);
  }

  /** How long a linked device may go unused (0 = never); the master sets every limit. */
  signIdlePolicy(deviceId: string, maxIdleDays: number, sequence: number, issuedAt = now()): DeviceIdlePolicy {
    return buildDeviceIdlePolicy(this.master("set a device's idle limit"), this.identityId, this.ctl.sequence, deviceId, maxIdleDays, sequence, issuedAt);
  }

  /** Retires a device's DM key: the master for any device, or a device for itself (`self`). */
  signRetirement(deviceId: string, by: "master" | "self", retiredAt = now()): DeviceKeyRetirement {
    const signer = by === "self" ? this.subkey : this.master("retire another device");
    return buildDeviceRetirement(signer, this.identityId, this.ctl.sequence, deviceId, retiredAt);
  }

  /** The recovery policy the user chose; validated before signing (the single-hub refusal included). */
  signRecoveryPolicy(body: Omit<RecoveryPolicy, "identity_id" | "control_seq" | "signature">): RecoveryPolicy {
    this.notProgram("set up recovery");
    return buildRecoveryPolicy(this.master("set up recovery"), { ...body, identity_id: this.identityId, control_seq: this.ctl.sequence });
  }

  /** Stops a recovery request. Only the master cancels. */
  signRecoveryCancel(requestHash: string, cancelledAt = now()): RecoveryCancel {
    return buildRecoveryCancel(this.master("cancel a recovery"), this.identityId, requestHash, cancelledAt);
  }

  // ---- transfer ----

  /**
   * A linked device offers to become the master: a fresh controller key,
   * kept here until the transfer names it, and the candidate signed by this
   * device's subkey. Show `deviceFingerprint(candidate.candidate_pubkey)`.
   */
  offerControllerCandidate(): ControllerCandidate {
    if (this.isMaster) throw new WavvonError("this device is already the master");
    this.candidateSeed?.fill(0);
    this.candidateSeed = randomSeed();
    const candidate = buildControllerCandidate(this.subkey, this.identityId, this.ctl.headHash, seedSigner(this.candidateSeed).publicKey);
    this.changed();
    return candidate;
  }

  /**
   * The master signs the transfer to `candidate`. `carriedSubkeys` are the
   * live subkeys (this device's and the candidate's are added),
   * `carriedRecords` the hashes of the live home hub list, recovery policy and
   * idle policies. The record still has to reach a home hub; then
   * `adoptChain` drops this device's controller key.
   */
  signTransfer(candidate: ControllerCandidate, carriedSubkeys: string[], carriedRecords: string[], issuedAt = now()): ControlRecord {
    const outgoing = this.master("hand the master role over");
    if (candidate.identity_id !== this.identityId || !verifyControllerCandidate(candidate)) throw new ControlChainError("the candidate is not signed by a device of this identity");
    if (candidate.head_hash !== this.ctl.headHash) throw new ControlChainError("the candidate was made against another head");
    return buildTransferRecord({
      prev: this.ctl.head,
      outgoing,
      newControllerPubkey: candidate.candidate_pubkey,
      newSubkey: candidate.subkey,
      carriedSubkeys: [...carriedSubkeys, this.publicKey, candidate.subkey],
      carriedRecords,
      issuedAt,
    });
  }

  /**
   * How a recovery policy enters the chain (identity-recovery-guardians.md §3):
   * the master moves to a new controller key on this same device, and the
   * record carries `carriedRecords`, the policy's hash among them. The new key
   * is kept in the key file from here on, so save it (`onChange`) before the
   * record leaves; `adoptChain` starts using it. `anchorRecoveryPolicy` does
   * all of this.
   */
  signPolicyTransfer(carriedSubkeys: string[], carriedRecords: string[], issuedAt = now()): ControlRecord {
    this.notProgram("set up recovery");
    const outgoing = this.master("set up recovery");
    this.candidateSeed?.fill(0);
    this.candidateSeed = randomSeed();
    const record = buildTransferRecord({
      prev: this.ctl.head,
      outgoing,
      newControllerPubkey: seedSigner(this.candidateSeed).publicKey,
      newSubkey: this.publicKey,
      carriedSubkeys: [...carriedSubkeys, this.publicKey],
      carriedRecords,
      issuedAt,
    });
    this.changed();
    return record;
  }
}
