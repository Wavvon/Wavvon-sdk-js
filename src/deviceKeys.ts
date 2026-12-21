// This install's device DM key and everyone's device lists
// (multi-device-dms.md §3 and §7, identity-control.md §6 and §8). One
// `Devices` per program: it holds the key, publishes it to every home hub,
// reports use, and verifies, pins and caches the lists the DMs and voice seal
// to. Every list is checked against the identity's control chain, which is
// pinned (id, sequence, head) and never allowed to go back.

import { hexToBytes } from "./bytes.js";
import type { Identity, SubkeyCert } from "./auth.js";
import type { WavvonClient } from "./client.js";
import {
  ControlRollbackError,
  IdentityConflictError,
  compareChains,
  verifyControlChain,
  type ControlChain,
  type ControlRecord,
} from "./control.js";
import {
  DEFAULT_IDLE_DAYS,
  buildDeviceKeyRecord,
  deviceDhPublic,
  generateDeviceDhSecret,
  generateDeviceId,
  verifyDeviceIdlePolicy,
  verifyDeviceKeyRecord,
  verifyDeviceRetirement,
  type DeviceIdlePolicy,
  type DeviceKeyRecord,
  type DeviceKeyRetirement,
} from "./deviceWire.js";
import { postDeviceRevocation, toEveryHub } from "./devices.js";
import { DeviceDetachedError, HubError, HubUnavailableError, RecipientHasNoDevicesError, WavvonError } from "./errors.js";
import type { EventStream } from "./events.js";
import { getHomeHubDesignation, type HomeHubList } from "./homeHub.js";
import { hubCall, type HubCallOptions } from "./hubHttp.js";
import { NoHomeHubError } from "./identityControl.js";
import { IdentityKeys } from "./identityKeys.js";
import type { RevocationEntry } from "./identityWire.js";
import type { RetryOptions } from "./retry.js";

/**
 * Where the device key, the pins and the ratchet sessions live. A `Map` is the
 * in-memory default: a program that restarts with it is a new device every
 * time and cannot read what was sealed to the old one. Persist it to keep both.
 */
export interface KeyStore {
  get(key: string): string | undefined | Promise<string | undefined>;
  set(key: string, value: string): unknown;
  delete?(key: string): unknown;
}

/** This install's own DM key. The secret never leaves the store. */
export interface OwnDeviceKey {
  deviceId: string;
  dhPubkeyHex: string;
  label: string;
}

export interface LiveDevice {
  record: DeviceKeyRecord;
  idlePolicy?: DeviceIdlePolicy;
  /** Unix seconds; only in the owner's own lists. */
  lastSeenAt?: number;
  /** This device's subkey is the head's master subkey. */
  isMaster: boolean;
  /**
   * The key served for this device differs from the one pinned for it. It is
   * left out of every fan-out until `acceptDeviceKey`.
   */
  blocked: boolean;
}

export interface DetachedDevice {
  record: DeviceKeyRecord;
  idlePolicy?: DeviceIdlePolicy;
  detachedAt: number;
}

/** An identity's devices as every reachable home hub reported them, each checked here against the control chain. */
export interface DeviceList {
  identityId: string;
  /** The chain the list was checked against: the pinned one, or a newer one adopted now. */
  chain: ControlChain;
  devices: LiveDevice[];
  detached: DetachedDevice[];
  /** Device ids retired by a verified retirement from any home hub. */
  retired: string[];
  /** Home hubs that served a chain below what is pinned: behind, or hiding newer records. */
  behindHubs: string[];
}

/** What the program shows as a notice; nothing here needs an answer except `identity_conflict` and `device_key_changed`. */
export type DeviceEvent =
  /** A device appeared under an identity already pinned (the user's own or a peer's): a notice, not a block. */
  | { type: "device_added"; identityId: string; own: boolean; record: DeviceKeyRecord }
  /** A device stopped being live: retired, detached for being unused, unlinked by a recovery, or gone from every list. */
  | { type: "device_removed"; identityId: string; own: boolean; deviceId: string; label: string; reason: "retired" | "detached" | "gone"; idleDays?: number }
  /** A known device id now carries another key: only that device is left out until `acceptDeviceKey`. */
  | { type: "device_key_changed"; identityId: string; own: boolean; deviceId: string; label: string; pinned: string; fetched: string }
  /**
   * The control chain moved past the pin. `transfer`: the master device
   * changed (for a contact: show nothing). `recovery`: the identity was
   * recovered, vouched by `vouchedBy` (a contact shows a notice in the
   * conversation; the owner's old devices are unlinked).
   */
  | { type: "identity_changed"; identityId: string; own: boolean; kind: "transfer" | "recovery"; sequence: number; vouchedBy?: string }
  /** Two transfers extend the same head: the conversation is blocked until `acceptIdentityHead`. */
  | { type: "identity_conflict"; identityId: string; pinnedHead: string; fetchedHead: string }
  /** A hub served a control chain below the pin: show it as behind or hiding. */
  | { type: "control_behind"; identityId: string; hubUrl: string; pinnedSequence: number; servedSequence: number }
  /** This device was unlinked; its DM key is deleted. */
  | { type: "device_detached"; deviceId: string; mustRelink: boolean; idleDays?: number }
  /** One of the user's own devices will be detached soon unless it is used. */
  | { type: "device_idle_warning"; deviceId: string; label: string; detachesAt: number }
  /** The master revoked a detached device's subkey. */
  | { type: "device_revoked"; deviceId: string; label: string; subkeyPubkey: string }
  /** The master signed the idle limit of a linked device that had none (the user's choice at linking, else 90 days). */
  | { type: "idle_limit_set"; deviceId: string; days: number }
  /** An identity's device list changed (socket event or a send refused with `devices_changed`). */
  | { type: "devices_changed"; identityId: string };

export interface DevicesOptions {
  store?: KeyStore;
  /** This device's name in other devices' lists. Default: the cert's device label. */
  label?: string;
  /** Clock in unix seconds, for tests. */
  now?: () => number;
}

/** What this program remembers of a device it has seen. */
export interface PinnedDevice {
  dh: string;
  label: string;
  /** The subkey that signed its record. */
  signer?: string;
  gone?: true;
  blocked?: string;
}

interface StoredKey {
  device_id: string;
  secret_hex: string;
  label: string;
  issued_at: number;
  /** The sequence of the last recovery in the chain when the key was made: a recovery gives every device a new id. */
  recovery_seq: number;
}

/** @internal The wire shape of `GET /identity/{id}/device-keys`. */
export interface WireList {
  control?: ControlRecord[];
  devices?: { record: DeviceKeyRecord; idle_policy?: DeviceIdlePolicy; last_seen_at?: number }[];
  retirements?: DeviceKeyRetirement[];
  detached?: { record: DeviceKeyRecord; idle_policy?: DeviceIdlePolicy; detached_at: number }[];
}

const CACHE_MS = 10 * 60 * 1000;
const SEEN_EVERY_MS = 24 * 60 * 60 * 1000;
const WARN_BEFORE_S = 7 * 86400;

const isConflict = (e: unknown, what: string) => e instanceof HubError && e.status === 409 && e.body.includes(what);
const trim = (u: string) => u.replace(/\/+$/, "");
const lastRecovery = (chain: ControlChain) => chain.records.reduce((n, r) => (r.kind === "recovery" ? r.sequence : n), 0);

/** The vouching hub's key of a recovery record, from its evidence when a hub served it. */
function vouchOf(record: ControlRecord): string | undefined {
  const e = (record as { evidence?: { vouch?: { hub_pubkey?: string } } }).evidence;
  return e?.vouch?.hub_pubkey;
}

export class Devices {
  readonly store: KeyStore;
  private readonly listeners = new Set<(e: DeviceEvent) => void>();
  private readonly cache = new Map<string, { at: number; list: DeviceList }>();
  private readonly identityOfKey = new Map<string, string>();
  private readonly warned = new Set<string>();
  private published: Promise<DeviceKeyRecord> | undefined;
  private lock: Promise<unknown> = Promise.resolve();
  private readonly now: () => number;

  /**
   * `client` is a hub the program is on: where its record is published along
   * with every home hub, its use reported, and every list asked for. Its
   * identity must be a device of a controlled identity (an `IdentityKeys`, or
   * an `Identity` presenting a cert and a chain); master actions need an
   * `IdentityKeys` that holds the controller key.
   */
  constructor(
    readonly client: WavvonClient,
    private readonly opts: DevicesOptions = {},
  ) {
    this.store = opts.store ?? new Map<string, string>();
    this.now = opts.now ?? (() => Math.floor(Date.now() / 1000));
  }

  onEvent(fn: (e: DeviceEvent) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private emit(e: DeviceEvent) {
    for (const fn of this.listeners) {
      try {
        fn(e);
      } catch {
        // a listener's failure is its own
      }
    }
  }

  private async serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.lock.then(fn, fn);
    this.lock = run.catch(() => undefined);
    return run;
  }

  private async load<T>(key: string): Promise<T | undefined> {
    const raw = await this.store.get(key);
    return raw === undefined ? undefined : (JSON.parse(raw) as T);
  }

  private async save(key: string, value: unknown) {
    await this.store.set(key, JSON.stringify(value));
  }

  private async drop(key: string) {
    await this.store.delete?.(key);
  }

  // ---- own identity ----

  private get identity(): Identity {
    return this.client.identity;
  }

  /** The keys, when the program logged in with an `IdentityKeys`. */
  get keys(): IdentityKeys | undefined {
    const id = this.identity;
    return id instanceof IdentityKeys ? id : undefined;
  }

  /** The identity this program belongs to. */
  get ownIdentity(): string {
    const cert = this.identity.subkeyCert;
    if (!cert) throw new TypeError("devices need a controlled identity: log in with IdentityKeys (or a device identity presenting a cert and chain)");
    return cert.identity_id;
  }

  private ownIdentityOrUndefined(): string | undefined {
    return this.identity.subkeyCert?.identity_id;
  }

  /** This device's cert, as presented at login. */
  ownCert(): SubkeyCert {
    const cert = this.identity.subkeyCert;
    if (!cert) throw new TypeError("devices need a controlled identity");
    return cert;
  }

  /** The own chain as this device holds it (the pin). */
  async ownChain(): Promise<ControlChain> {
    if (this.keys) return this.keys.chain;
    const records = (await this.load<ControlRecord[]>(`control/${this.ownIdentity}`)) ?? this.identity.controlChain ?? [];
    return verifyControlChain(this.ownIdentity, records);
  }

  /** Whether this device is the master (holds the head's controller key). */
  get isMaster(): boolean {
    return !!this.keys?.isMaster;
  }

  private master(what: string): IdentityKeys {
    const keys = this.keys;
    if (!keys?.isMaster) throw new WavvonError(`only the master device can ${what}`);
    return keys;
  }

  /**
   * The home hubs the identity's master chose, read from the program's hub
   * and checked against the chain. Nothing is chosen here: with none chosen
   * this throws `NoHomeHubError`, and the program asks its user or operator
   * (then `publishHomeHubs` on the master).
   */
  async homeHubs(): Promise<string[]> {
    const chain = await this.ownChain();
    let list: HomeHubList | null;
    try {
      list = await getHomeHubDesignation(this.client, chain.identityId, { ...this.http(), chain });
    } catch (e) {
      const cached = await this.load<string[]>("home/own");
      if (cached?.length) return cached;
      throw e;
    }
    const hubs = (list?.hubs ?? []).map(trim);
    if (!hubs.length) throw new NoHomeHubError();
    await this.save("home/own", hubs);
    return hubs;
  }

  private async storedKey(): Promise<StoredKey> {
    const chain = await this.ownChain();
    const era = lastRecovery(chain);
    let k = await this.load<StoredKey>("device/self");
    if (!k || (k.recovery_seq ?? 0) !== era) {
      k = {
        device_id: generateDeviceId(),
        secret_hex: generateDeviceDhSecret(),
        label: this.opts.label ?? this.ownCert().device_label,
        issued_at: this.now(),
        recovery_seq: era,
      };
      await this.save("device/self", k);
    }
    return k;
  }

  /** This install's device id and DM public key, made on first use (and again after a recovery). */
  async ownKey(): Promise<OwnDeviceKey> {
    const k = await this.storedKey();
    return { deviceId: k.device_id, dhPubkeyHex: deviceDhPublic(k.secret_hex), label: k.label };
  }

  /** @internal X25519 with this device's DM secret. */
  async ownSecret(): Promise<Uint8Array> {
    return hexToBytes((await this.storedKey()).secret_hex);
  }

  /** This device's signed record. */
  async ownRecord(): Promise<DeviceKeyRecord> {
    const k = await this.storedKey();
    return buildDeviceKeyRecord({
      signer: this.identity,
      cert: this.ownCert(),
      deviceId: k.device_id,
      dhPubkeyHex: deviceDhPublic(k.secret_hex),
      label: k.label,
      issuedAt: k.issued_at,
    });
  }

  // ---- publication and use ----

  /**
   * Makes sure the device is ready to seal and be sealed to: its record on
   * every home hub and a `seen` report. Done once per `Devices`; `refresh`
   * forces it again. Throws `NoHomeHubError` while the identity has no home
   * hub, `DeviceDetachedError` when the hubs say this device was unlinked.
   */
  ensurePublished(refresh = false): Promise<DeviceKeyRecord> {
    if (!this.published || refresh) {
      const p = this.serial(() => this.publish());
      this.published = p;
      p.catch(() => {
        if (this.published === p) this.published = undefined;
      });
    }
    return this.published;
  }

  /**
   * The record a voice join carries. Voice needs no home hub: the record
   * travels inline in `voice_join`, and the hub and every peer check it
   * against the chain sent with it. With a home hub it is also published, as
   * for DMs; without one it is only checked against this identity's chain.
   */
  async voiceRecord(): Promise<DeviceKeyRecord> {
    try {
      return await this.ensurePublished();
    } catch (e) {
      if (!(e instanceof NoHomeHubError)) throw e;
    }
    const chain = await this.ownChain();
    if (!chain.verifyCert(this.ownCert())) await this.detached(undefined);
    return this.ownRecord();
  }

  private async publish(): Promise<DeviceKeyRecord> {
    await this.client.requireCapability("dms.devices");
    const chain = await this.ownChain();
    if (!chain.verifyCert(this.ownCert())) await this.detached(undefined);
    const hubs = await this.homeHubs();
    const record = await this.ownRecord();
    for (const hub of this.withOwnHub(hubs)) {
      try {
        await hubCall(hub, `/identity/${record.identity_id}/device-keys`, { method: "PUT", body: { record } }, this.http());
      } catch (e) {
        if (isConflict(e, "device_detached") || isConflict(e, "device_retired")) await this.detached(record);
        if (hub === this.client.hubUrl) throw e;
      }
    }
    await this.reportSeen(record);
    return record;
  }

  private http(retry?: RetryOptions): HubCallOptions {
    const base = this.client.httpOptions;
    return retry ? { ...base, retry: { ...base.retry, ...retry } } : base;
  }

  private withOwnHub(hubs: string[]): string[] {
    const own = this.client.hubUrl;
    return [own, ...hubs.filter((h) => h !== own)];
  }

  /** Reports that this device is in use (on connect and every 24 hours; see `start`). */
  async seen(): Promise<void> {
    const record = await this.ensurePublished();
    await this.reportSeen(record);
  }

  private async reportSeen(record: DeviceKeyRecord): Promise<void> {
    const res = await this.client.rest.POST("/identity/{pubkey}/device-keys/{device_id}/seen", {
      params: { path: { pubkey: record.identity_id, device_id: record.device_id } },
      parseAs: "text",
    });
    if (res.response.ok) return;
    const body = String(res.error ?? "");
    if (res.response.status === 409 && body.includes("device_detached")) await this.detached(record);
    throw new HubError(res.response.status, body);
  }

  private seenTimer: ReturnType<typeof setInterval> | undefined;
  private watching: (() => void) | undefined;

  /**
   * Publishes, reports use now and every 24 hours, and follows
   * `dm_devices_changed` and `identity_control_changed` on `stream` when one
   * is given. `stop` ends both.
   */
  async start(stream?: EventStream): Promise<void> {
    await this.ensurePublished(true);
    if (!this.seenTimer) {
      this.seenTimer = setInterval(() => {
        this.seen().catch((e: unknown) => {
          if (e instanceof DeviceDetachedError) this.stop();
        });
      }, SEEN_EVERY_MS);
      (this.seenTimer as { unref?: () => void }).unref?.();
    }
    if (stream && !this.watching) this.watching = this.watch(stream);
  }

  stop(): void {
    if (this.seenTimer) clearInterval(this.seenTimer);
    this.seenTimer = undefined;
    this.watching?.();
    this.watching = undefined;
  }

  /**
   * Follows `dm_devices_changed` and `identity_control_changed`: the list is
   * fetched again (with its chain) and its notices emitted. Returns the
   * unsubscribe.
   */
  watch(stream: EventStream): () => void {
    const offDevices = stream.on("dm_devices_changed", (ev) => {
      this.invalidate(ev.master);
      this.emit({ type: "devices_changed", identityId: ev.master });
      this.list(ev.master).catch(() => undefined);
    });
    const offControl = stream.on("identity_control_changed", (ev) => {
      this.invalidate(ev.identity_id);
      this.list(ev.identity_id, { fresh: true }).catch(() => undefined);
    });
    return () => {
      offDevices();
      offControl();
    };
  }

  /** Forgets the cached list of `identityId`, so the next use fetches it. */
  invalidate(identityId: string): void {
    this.cache.delete(identityId);
  }

  /**
   * This device was unlinked: it gives itself up with its own signature (when
   * its record still verifies), deletes its DM key and reports it. It must be
   * linked again.
   */
  private async detached(record: DeviceKeyRecord | undefined, idleDays?: number): Promise<never> {
    const self = await this.load<StoredKey>("device/self");
    const deviceId = record?.device_id ?? self?.device_id ?? "";
    if (record && this.keys) {
      const ret = this.keys.signRetirement(record.device_id, "self", this.now());
      const hubs = await this.homeHubs().catch(() => [] as string[]);
      for (const hub of this.withOwnHub(hubs)) {
        await hubCall(hub, `/identity/${ret.identity_id}/device-keys/${ret.device_id}/retire`, { method: "POST", body: ret }, this.http()).catch(() => undefined);
      }
    }
    await this.drop("device/self");
    this.published = undefined;
    const mustRelink = !this.isMaster;
    this.emit({ type: "device_detached", deviceId, mustRelink, idleDays });
    throw new DeviceDetachedError(deviceId, mustRelink, idleDays);
  }

  // ---- the master's settings of the user's devices ----

  /** Posts a retirement or idle policy to every home hub; the program's own hub must take it. */
  private async toHomeHubs(path: string, method: "PUT" | "POST", body: unknown): Promise<void> {
    for (const hub of this.withOwnHub(await this.homeHubs())) {
      try {
        await hubCall(hub, path, { method, body }, this.http());
      } catch (e) {
        if (hub === this.client.hubUrl) throw e;
      }
    }
  }

  /**
   * Sets how long a linked device may go unused before its home hubs detach
   * it (0 = never). Master only; the master device itself is never detached.
   */
  async setIdleDays(deviceId: string, days: number): Promise<DeviceIdlePolicy> {
    const keys = this.master("set a device's idle limit");
    const list = await this.list(this.ownIdentity, { fresh: true });
    const device = list.devices.find((d) => d.record.device_id === deviceId);
    if (device?.isMaster) throw new WavvonError("the master device is never detached for being idle");
    const sequence = (device?.idlePolicy?.sequence ?? 0) + 1;
    const policy = keys.signIdlePolicy(deviceId, days, sequence, this.now());
    await this.toHomeHubs(`/identity/${policy.identity_id}/device-keys/${deviceId}/idle-policy`, "PUT", policy);
    this.invalidate(this.ownIdentity);
    return policy;
  }

  /** The idle limit of a device in days (0 = never; a device without a policy is never detached). */
  async idleDays(deviceId?: string): Promise<number> {
    const target = deviceId ?? (await this.ownKey()).deviceId;
    const list = await this.list(this.ownIdentity);
    return list.devices.find((d) => d.record.device_id === target)?.idlePolicy?.max_idle_days ?? 0;
  }

  /**
   * Retires a device's DM key for good. Any device may give itself up ("Remove
   * this device": its DM key is then deleted); another device's needs the
   * master. To end the device's link as well, the master also unlinks its
   * subkey (`unlink`).
   */
  async retire(deviceId?: string): Promise<DeviceKeyRetirement> {
    const keys = this.keys;
    if (!keys) throw new TypeError("retiring a device needs IdentityKeys");
    const own = await this.ownKey();
    const target = deviceId ?? own.deviceId;
    const ret = keys.signRetirement(target, target === own.deviceId ? "self" : "master", this.now());
    await this.toHomeHubs(`/identity/${ret.identity_id}/device-keys/${target}/retire`, "POST", ret);
    if (target === own.deviceId) {
      await this.drop("device/self");
      this.published = undefined;
    }
    this.invalidate(this.ownIdentity);
    return ret;
  }

  /** Master only: unlinks a device (revokes its subkey on every home hub) and retires its DM key when it published one. */
  async unlink(subkeyPubkey: string): Promise<RevocationEntry> {
    const keys = this.master("unlink a device");
    if (subkeyPubkey === keys.publicKey) throw new WavvonError("the master device cannot unlink itself: hand the master role over first");
    const list = await this.list(this.ownIdentity, { fresh: true });
    for (const d of list.devices) {
      if (d.record.signer_pubkey !== subkeyPubkey) continue;
      const ret = keys.signRetirement(d.record.device_id, "master", this.now());
      await this.toHomeHubs(`/identity/${ret.identity_id}/device-keys/${ret.device_id}/retire`, "POST", ret).catch(() => undefined);
    }
    const entry = await this.revokeSubkey(subkeyPubkey);
    this.invalidate(this.ownIdentity);
    return entry;
  }

  private async revokeSubkey(subkey: string): Promise<RevocationEntry> {
    const entry = this.master("unlink a device").signRevocation(subkey, this.now());
    const out = await toEveryHub(this.withOwnHub(await this.homeHubs()), (hub) => postDeviceRevocation(hub, entry, this.http()));
    const own = out.failed.find((f) => f.hubUrl === this.client.hubUrl);
    if (own) throw own.error;
    return entry;
  }

  // ---- lists ----

  /**
   * The verified device list of `pubkey`: an identity id (a roster pubkey is
   * one, for anyone who presented a cert). The chain served with it is
   * verified and compared with the pin: a chain below it is refused
   * (`ControlRollbackError` when every hub is behind), two transfers throw
   * `IdentityConflictError`. Every record's cert is checked against the
   * chain, so a hub can hide a device but never add one; retirements and
   * detachments are the union of every home hub that answers. `hub` names
   * where an identity on another hub lives. Throws
   * `RecipientHasNoDevicesError` when no hub knows a device for it.
   */
  async list(pubkey: string, opts: { hub?: string; fresh?: boolean } = {}): Promise<DeviceList> {
    const known = this.identityOfKey.get(pubkey) ?? pubkey;
    if ((await this.store.get(`conflict/${known}`)) !== undefined) {
      const c = (await this.load<{ pinned: string; fetched: string }>(`conflict/${known}`))!;
      throw new IdentityConflictError(known, c.pinned, c.fetched);
    }
    const hit = this.cache.get(known);
    if (hit && !opts.fresh && Date.now() - hit.at < CACHE_MS) return hit.list;
    const hub = opts.hub ?? (await this.store.get(`hub/${pubkey}`));
    const res = await this.client.rest.GET("/identity/{pubkey}/device-keys", {
      params: { path: { pubkey }, query: hub ? { hub } : {} },
    });
    if (res.response.status === 404) throw new RecipientHasNoDevicesError(pubkey);
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""));
    return this.ingest(pubkey, res.data as WireList, hub);
  }

  /** @internal A list the hub sent with a 409 `devices_changed`, keyed by identity id. */
  async ingestFromConflict(lists: Record<string, WireList>): Promise<void> {
    for (const [id, list] of Object.entries(lists)) {
      this.invalidate(id);
      this.emit({ type: "devices_changed", identityId: id });
      await this.ingest(id, list, undefined);
    }
  }

  /** The pinned chain of an identity, or undefined for one never seen. */
  async pinnedChain(identityId: string): Promise<ControlChain | undefined> {
    if (identityId === this.ownIdentityOrUndefined()) return this.ownChain();
    const records = await this.load<ControlRecord[]>(`control/${identityId}`);
    return records ? verifyControlChain(identityId, records) : undefined;
  }

  /**
   * Checks a chain served for `identityId` against the pin and adopts it when
   * it advances or wins a fork. Returns the chain to trust. Emits
   * `identity_changed`, `control_behind` and `identity_conflict`.
   */
  async checkChain(identityId: string, records: readonly ControlRecord[] | undefined, servedBy?: string): Promise<ControlChain> {
    const pinned = await this.pinnedChain(identityId);
    if (!records?.length) {
      if (pinned) return pinned;
      throw new RecipientHasNoDevicesError(identityId);
    }
    const fetched = await verifyControlChain(identityId, records);
    if (!pinned) {
      await this.save(`control/${identityId}`, fetched.records);
      return fetched;
    }
    const own = identityId === this.ownIdentityOrUndefined();
    let cmp;
    try {
      cmp = compareChains(pinned, fetched, servedBy);
    } catch (e) {
      if (e instanceof ControlRollbackError) {
        this.emit({ type: "control_behind", identityId, hubUrl: servedBy ?? this.client.hubUrl, pinnedSequence: pinned.sequence, servedSequence: fetched.sequence });
        return pinned;
      }
      if (e instanceof IdentityConflictError) {
        await this.save(`conflict/${identityId}`, { pinned: e.pinnedHead, fetched: e.fetchedHead });
        this.emit({ type: "identity_conflict", identityId, pinnedHead: e.pinnedHead, fetchedHead: e.fetchedHead });
      }
      throw e;
    }
    if (cmp.verdict === "same") return pinned;
    if (cmp.verdict === "loses") {
      this.emit({ type: "control_behind", identityId, hubUrl: servedBy ?? this.client.hubUrl, pinnedSequence: pinned.sequence, servedSequence: fetched.sequence });
      return pinned;
    }
    const from = cmp.verdict === "replaced" ? cmp.at : pinned.sequence + 1;
    if (own && this.keys) await this.keys.adoptChain(fetched.records, servedBy);
    else await this.save(`control/${identityId}`, fetched.records);
    for (const r of fetched.records.slice(from)) {
      if (r.kind === "transfer" || r.kind === "recovery") {
        this.emit({ type: "identity_changed", identityId, own, kind: r.kind, sequence: r.sequence, vouchedBy: r.kind === "recovery" ? vouchOf(r) : undefined });
      }
    }
    return fetched;
  }

  private async ingest(pubkey: string, primary: WireList, hint: string | undefined): Promise<DeviceList> {
    const firstRecord = [...(primary.devices ?? []), ...(primary.detached ?? [])].map((d) => d.record)[0];
    const identityId = primary.control?.[0]?.identity_id ?? firstRecord?.identity_id ?? this.identityOfKey.get(pubkey) ?? pubkey;
    if (pubkey !== identityId) this.identityOfKey.set(pubkey, identityId);

    const sources: { list: WireList; hub?: string }[] = [{ list: primary, hub: hint }];
    let chain = await this.checkChain(identityId, primary.control, hint);
    for (const hub of await this.otherHomeHubs(identityId, chain, hint)) {
      try {
        const list = (await (await hubCall(hub, `/identity/${identityId}/device-keys`, {}, this.http({ maxAttempts: 2 }))).json()) as WireList;
        chain = await this.checkChain(identityId, list.control, hub);
        sources.push({ list, hub });
      } catch (e) {
        if (e instanceof IdentityConflictError) throw e;
        // another home hub only adds what it knows; one that does not answer hides nothing new
      }
    }
    const behindHubs: string[] = [];
    for (const s of sources) {
      const seq = (s.list.control?.length ?? 0) - 1;
      if (s.list.control && seq < chain.sequence) behindHubs.push(s.hub ?? this.client.hubUrl);
    }

    const now = this.now();
    const records = new Map<string, DeviceKeyRecord>();
    const live = new Map<string, LiveDevice>();
    const detached = new Map<string, DetachedDevice>();
    const retired = new Set<string>();
    for (const { list: src } of sources) {
      for (const d of src.devices ?? []) {
        if (d.record?.identity_id !== identityId || !verifyDeviceKeyRecord(d.record, chain, now)) continue;
        records.set(d.record.device_id, d.record);
        const prev = live.get(d.record.device_id);
        const policy = d.idle_policy && d.idle_policy.device_id === d.record.device_id && verifyDeviceIdlePolicy(d.idle_policy, chain) ? d.idle_policy : undefined;
        if (!prev) {
          live.set(d.record.device_id, {
            record: d.record,
            idlePolicy: policy,
            lastSeenAt: d.last_seen_at,
            isMaster: d.record.signer_pubkey === chain.masterSubkey,
            blocked: false,
          });
        } else {
          if (policy && (!prev.idlePolicy || policy.sequence > prev.idlePolicy.sequence)) prev.idlePolicy = policy;
          if (d.last_seen_at !== undefined) prev.lastSeenAt = Math.max(prev.lastSeenAt ?? 0, d.last_seen_at);
        }
      }
      for (const d of src.detached ?? []) {
        if (d.record?.identity_id !== identityId || !verifyDeviceKeyRecord(d.record, chain, 0)) continue;
        records.set(d.record.device_id, d.record);
        if (!detached.has(d.record.device_id)) detached.set(d.record.device_id, { record: d.record, idlePolicy: d.idle_policy, detachedAt: d.detached_at });
      }
    }
    for (const { list: src } of sources) {
      for (const r of src.retirements ?? []) {
        if (r?.identity_id === identityId && verifyDeviceRetirement(r, chain, records.get(r.device_id))) retired.add(r.device_id);
      }
    }
    for (const id of [...retired, ...detached.keys()]) live.delete(id);
    for (const id of retired) detached.delete(id);

    const list: DeviceList = { identityId, chain, devices: [...live.values()], detached: [...detached.values()], retired: [...retired], behindHubs };
    await this.pinDevices(list);
    this.cache.set(identityId, { at: Date.now(), list });
    if (identityId === this.ownIdentityOrUndefined()) await this.ownHousekeeping(list);
    return list;
  }

  private async otherHomeHubs(identityId: string, chain: ControlChain, hint: string | undefined): Promise<string[]> {
    if (identityId === this.ownIdentityOrUndefined()) return (await this.homeHubs().catch(() => [] as string[])).filter((h) => h !== this.client.hubUrl);
    let list: HomeHubList | null = null;
    for (const where of [this.client.hubUrl, hint].filter((h): h is string => !!h)) {
      try {
        list = await getHomeHubDesignation(where, identityId, { ...this.http({ maxAttempts: 2 }), chain });
      } catch {
        list = null;
      }
      if (list) break;
    }
    return (list?.hubs ?? []).map(trim).filter((h) => h !== this.client.hubUrl && h !== hint);
  }

  private async pinDevices(list: DeviceList): Promise<void> {
    const key = `devs/${list.identityId}`;
    const own = list.identityId === this.ownIdentityOrUndefined();
    const ownId = own ? (await this.load<StoredKey>("device/self"))?.device_id : undefined;
    const pins = await this.load<Record<string, PinnedDevice>>(key);
    const next: Record<string, PinnedDevice> = { ...(pins ?? {}) };
    for (const d of list.devices) {
      const id = d.record.device_id;
      const pin = next[id];
      if (!pin) {
        next[id] = { dh: d.record.dh_pubkey_hex, label: d.record.label, signer: d.record.signer_pubkey };
        if (pins && id !== ownId) this.emit({ type: "device_added", identityId: list.identityId, own, record: d.record });
      } else if (pin.dh !== d.record.dh_pubkey_hex) {
        d.blocked = true;
        if (pin.blocked !== d.record.dh_pubkey_hex) {
          next[id] = { ...pin, blocked: d.record.dh_pubkey_hex };
          this.emit({ type: "device_key_changed", identityId: list.identityId, own, deviceId: id, label: pin.label, pinned: pin.dh, fetched: d.record.dh_pubkey_hex });
        }
      } else if (pin.gone) {
        // a device that came back under the same key is the same device
        next[id] = { dh: pin.dh, label: d.record.label, signer: d.record.signer_pubkey };
      }
    }
    const liveIds = new Set(list.devices.map((d) => d.record.device_id));
    for (const [id, pin] of Object.entries(next)) {
      if (liveIds.has(id) || pin.gone) continue;
      next[id] = { ...pin, gone: true };
      const det = list.detached.find((d) => d.record.device_id === id);
      const reason = list.retired.includes(id) ? "retired" : det ? "detached" : "gone";
      if (pins && id !== ownId) {
        this.emit({ type: "device_removed", identityId: list.identityId, own, deviceId: id, label: pin.label, reason, idleDays: det?.idlePolicy?.max_idle_days });
      }
    }
    await this.save(key, next);
  }

  /**
   * Own list: is this device still in it; on the master, revoke detached
   * subkeys and sign the idle limit of linked devices that have none; warn
   * about devices about to go.
   */
  private async ownHousekeeping(list: DeviceList): Promise<void> {
    const self = await this.load<StoredKey>("device/self");
    if (self) {
      const det = list.detached.find((d) => d.record.device_id === self.device_id);
      if (det || list.retired.includes(self.device_id) || !list.chain.verifyCert(this.ownCert())) {
        await this.detached(det?.record, det?.idlePolicy?.max_idle_days).catch(() => undefined);
      }
    }
    if (this.isMaster) {
      const keys = this.keys!;
      for (const d of list.detached) {
        const subkey = d.record.signer_pubkey;
        if (subkey === keys.publicKey || (await this.store.get(`revoked/${subkey}`)) !== undefined) continue;
        try {
          await this.revokeSubkey(subkey);
          await this.store.set(`revoked/${subkey}`, "1");
          this.emit({ type: "device_revoked", deviceId: d.record.device_id, label: d.record.label, subkeyPubkey: subkey });
        } catch (e) {
          if (!(e instanceof HubUnavailableError) && !(e instanceof HubError)) throw e;
        }
      }
      for (const d of list.devices) {
        if (d.isMaster || d.idlePolicy || d.record.signer_pubkey === keys.publicKey) continue;
        const pendingKey = `idle/pending/${d.record.signer_pubkey}`;
        const pending = await this.store.get(pendingKey);
        const days = pending !== undefined ? Number(pending) : DEFAULT_IDLE_DAYS;
        try {
          const policy = keys.signIdlePolicy(d.record.device_id, days, 1, this.now());
          await this.toHomeHubs(`/identity/${policy.identity_id}/device-keys/${d.record.device_id}/idle-policy`, "PUT", policy);
          d.idlePolicy = policy;
          await this.drop(pendingKey);
          this.emit({ type: "idle_limit_set", deviceId: d.record.device_id, days });
        } catch (e) {
          if (!(e instanceof HubUnavailableError) && !(e instanceof HubError)) throw e;
        }
      }
    }
    const now = this.now();
    for (const d of list.devices) {
      const days = d.idlePolicy?.max_idle_days ?? 0;
      if (!days || d.isMaster || d.lastSeenAt === undefined || d.record.device_id === self?.device_id) continue;
      const detachesAt = d.lastSeenAt + days * 86400;
      const tag = `${d.record.device_id}/${detachesAt}`;
      if (detachesAt - now <= WARN_BEFORE_S && !this.warned.has(tag)) {
        this.warned.add(tag);
        this.emit({ type: "device_idle_warning", deviceId: d.record.device_id, label: d.record.label, detachesAt });
      }
    }
  }

  // ---- decisions the user makes ----

  /**
   * After an identity conflict: the user checked (out of band) and accepts the
   * chain the hub serves now. The pin is replaced and the conversation
   * unblocked.
   */
  async acceptIdentityHead(identityId: string): Promise<void> {
    await this.drop(`conflict/${identityId}`);
    await this.drop(`control/${identityId}`);
    this.invalidate(identityId);
    await this.list(identityId, { fresh: true });
  }

  /** The user checked and accepts the new key of a known device of `identityId`. */
  async acceptDeviceKey(identityId: string, deviceId: string): Promise<void> {
    const key = `devs/${identityId}`;
    const pins = (await this.load<Record<string, PinnedDevice>>(key)) ?? {};
    const pin = pins[deviceId];
    if (pin?.blocked) pins[deviceId] = { dh: pin.blocked, label: pin.label };
    await this.save(key, pins);
    this.invalidate(identityId);
  }

  /** Where an identity on another hub is reached. */
  async rememberPeer(pubkey: string, hubUrl?: string): Promise<void> {
    if (hubUrl) await this.store.set(`hub/${pubkey}`, trim(hubUrl));
  }

  /**
   * @internal The pinned key of a known device, for reading what it sent
   * after it left the list; undefined for a device never seen.
   */
  async pinnedDevice(identityId: string, deviceId: string): Promise<PinnedDevice | undefined> {
    return (await this.load<Record<string, PinnedDevice>>(`devs/${identityId}`))?.[deviceId];
  }

  /**
   * The record of a device a peer presented inline (a voice roster), with the
   * chain it came with: the chain is checked against the pin, the record
   * against the chain, the key against the device pins.
   */
  async checkPresented(record: DeviceKeyRecord, control?: readonly ControlRecord[]): Promise<"ok" | "blocked"> {
    const chain = await this.checkChain(record.identity_id, control);
    if (!verifyDeviceKeyRecord(record, chain, this.now())) throw new TypeError("the record does not verify");
    const key = `devs/${record.identity_id}`;
    const pins = (await this.load<Record<string, PinnedDevice>>(key)) ?? {};
    const pin = pins[record.device_id];
    if (!pin) {
      pins[record.device_id] = { dh: record.dh_pubkey_hex, label: record.label, signer: record.signer_pubkey };
      await this.save(key, pins);
      return "ok";
    }
    return pin.dh === record.dh_pubkey_hex ? "ok" : "blocked";
  }
}
