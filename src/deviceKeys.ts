// This install's device DM key and everyone's device lists
// (multi-device-dms.md §3 and §7, multi-device-dms-plan.md §2). One `Devices`
// per program: it holds the key, publishes it to every home hub, reports use,
// and verifies, pins and caches the lists the DMs and voice seal to.

import { bytesToHex, hexToBytes } from "./bytes.js";
import { subkeyCertSigningBytes, type SubkeyCert } from "./auth.js";
import type { WavvonClient } from "./client.js";
import {
  DEFAULT_IDLE_DAYS,
  buildDeviceIdlePolicy,
  buildDeviceKeyRecord,
  buildDeviceRetirement,
  deviceDhPublic,
  generateDeviceDhSecret,
  generateDeviceId,
  verifyDeviceIdlePolicy,
  verifyDeviceKeyRecord,
  verifyDeviceRetirement,
  type DeviceIdlePolicy,
  type DeviceKeyRecord,
  type DeviceKeyRetirement,
  type Signer,
} from "./deviceWire.js";
import { listDeviceCerts, postDeviceRevocation, registerDeviceCert } from "./devices.js";
import { DeviceDetachedError, HubError, HubUnavailableError, MasterChangedError, RecipientHasNoDevicesError } from "./errors.js";
import type { EventStream } from "./events.js";
import { homeHubListSigningBytes, getHomeHubDesignation, putHomeHubDesignation, type HomeHubList } from "./homeHub.js";
import { hubCall, type HubCallOptions } from "./hubHttp.js";
import type { RetryOptions } from "./retry.js";
import { revocationSigningBytes, type RevocationEntry } from "./identityWire.js";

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

/** A master's devices as every reachable home hub reported them, each chain verified here. */
export interface DeviceList {
  master: string;
  devices: LiveDevice[];
  detached: DetachedDevice[];
  /** Device ids retired by a verified retirement from any home hub. */
  retired: string[];
}

/** What the program shows as a notice; nothing here needs an answer except the two that block. */
export type DeviceEvent =
  /** A device appeared under a master already pinned (the user's own or a peer's): a notice, not a block. */
  | { type: "device_added"; master: string; own: boolean; record: DeviceKeyRecord }
  /** A device stopped being live: retired, detached for being unused, or gone from every list. */
  | { type: "device_removed"; master: string; own: boolean; deviceId: string; label: string; reason: "retired" | "detached" | "gone"; idleDays?: number }
  /** A known device id now carries another key: only that device is left out until `acceptDeviceKey`. */
  | { type: "device_key_changed"; master: string; own: boolean; deviceId: string; label: string; pinned: string; fetched: string }
  /** The devices of `pubkey` belong to another master: the whole conversation is blocked until `acceptMaster`. */
  | { type: "master_changed"; pubkey: string; pinned: string; fetched: string }
  /** This device was unlinked; its DM key is deleted. */
  | { type: "device_detached"; deviceId: string; mustRelink: boolean; idleDays?: number }
  /** One of the user's own devices will be detached soon unless it is used. */
  | { type: "device_idle_warning"; deviceId: string; label: string; detachesAt: number }
  /** A detached paired device's subkey was revoked by this install, which holds the phrase. */
  | { type: "device_revoked"; deviceId: string; label: string; subkeyPubkey: string }
  /** A master's device list changed (socket event or a send refused with `devices_changed`). */
  | { type: "devices_changed"; master: string };

export interface DevicesOptions {
  store?: KeyStore;
  /** This device's name in other devices' lists. Default "". */
  label?: string;
  /** The idle setting a newly published device carries, in days (0 = never). Default 90. */
  idleDays?: number;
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
}

interface WireList {
  devices?: { record: DeviceKeyRecord; idle_policy?: DeviceIdlePolicy; last_seen_at?: number }[];
  retirements?: DeviceKeyRetirement[];
  detached?: { record: DeviceKeyRecord; idle_policy?: DeviceIdlePolicy; detached_at: number }[];
}

const CACHE_MS = 10 * 60 * 1000;
const SEEN_EVERY_MS = 24 * 60 * 60 * 1000;
const WARN_BEFORE_S = 7 * 86400;

const isConflict = (e: unknown, what: string) => e instanceof HubError && e.status === 409 && e.body.includes(what);

export class Devices {
  readonly store: KeyStore;
  private readonly listeners = new Set<(e: DeviceEvent) => void>();
  private readonly cache = new Map<string, { at: number; list: DeviceList }>();
  private readonly masterOfKey = new Map<string, string>();
  private readonly warned = new Set<string>();
  private published: Promise<DeviceKeyRecord> | undefined;
  private lock: Promise<unknown> = Promise.resolve();
  private readonly now: () => number;

  /**
   * `client` is the program's home hub: where its record is published first,
   * its use reported, and every list asked for.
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

  /** The master this program belongs to. */
  get ownMaster(): string {
    const id = this.client.identity;
    const master = id.subkeyCert?.master_pubkey ?? id.master?.publicKey;
    if (!master) throw new TypeError("the identity has neither a subkey cert nor a master: build it with identityFromSeed or deviceIdentity");
    return master;
  }

  /** The cert that chains the signing key to the master: a paired device's own, or the self-cert, made and registered once. */
  async ownCert(): Promise<SubkeyCert> {
    const id = this.client.identity;
    if (id.subkeyCert) return id.subkeyCert;
    const stored = await this.load<SubkeyCert>("device/cert");
    if (stored && stored.subkey_pubkey === id.publicKey) return stored;
    const master = id.master!;
    const body = {
      master_pubkey: master.publicKey,
      subkey_pubkey: id.publicKey,
      device_label: this.opts.label ?? "",
      issued_at: this.now(),
      not_after: null,
      fallback_hubs: [this.client.hubUrl],
    };
    const cert: SubkeyCert = { ...body, signature: bytesToHex(master.sign(subkeyCertSigningBytes(body))) };
    await this.save("device/cert", cert);
    await registerDeviceCert(this.client, cert);
    return cert;
  }

  /** The hubs the master designated; the program's own hub becomes the first one when none is designated yet. */
  async homeHubs(): Promise<string[]> {
    const master = this.ownMaster;
    const list = await getHomeHubDesignation(this.client, master, this.http());
    if (list?.hubs.length) return list.hubs.map((h) => h.replace(/\/+$/, ""));
    const signer = this.client.identity.master;
    if (!list && signer) {
      const issuedAt = this.now();
      const fresh: HomeHubList = {
        master_pubkey: master,
        hubs: [this.client.hubUrl],
        issued_at: issuedAt,
        sequence: 1,
        signature: bytesToHex(signer.sign(homeHubListSigningBytes(master, [this.client.hubUrl], issuedAt, 1))),
      };
      await putHomeHubDesignation(this.client, fresh, this.http());
    }
    return [this.client.hubUrl];
  }

  private async storedKey(): Promise<StoredKey> {
    let k = await this.load<StoredKey>("device/self");
    if (!k) {
      k = { device_id: generateDeviceId(), secret_hex: generateDeviceDhSecret(), label: this.opts.label ?? "", issued_at: this.now() };
      await this.save("device/self", k);
    }
    return k;
  }

  /** This install's device id and DM public key, made on first use. */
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
      signer: this.client.identity,
      cert: await this.ownCert(),
      deviceId: k.device_id,
      dhPubkeyHex: deviceDhPublic(k.secret_hex),
      label: k.label,
      issuedAt: k.issued_at,
    });
  }

  // ---- publication and use ----

  /**
   * Makes sure the device is ready to seal and be sealed to: the self-cert and
   * the home hub designation where the program holds the phrase, the record
   * (with the default idle setting the first time) on every home hub, and a
   * `seen` report. Done once per `Devices`; `refresh` forces it again. Throws
   * `DeviceDetachedError` when the hubs say this device was unlinked.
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

  private async publish(): Promise<DeviceKeyRecord> {
    await this.client.requireCapability("dms.devices");
    const record = await this.ownRecord();
    const hubs = await this.homeHubs();
    let idle = await this.load<{ days: number; sequence: number; published?: true }>("device/idle");
    const policy = !idle?.published
      ? buildDeviceIdlePolicy(this.client.identity, record.master_pubkey, record.device_id, idle?.days ?? this.opts.idleDays ?? DEFAULT_IDLE_DAYS, idle?.sequence ?? 1, this.now())
      : undefined;
    const body = { record, ...(policy && { idle_policy: policy }) };
    for (const hub of this.withOwnHub(hubs)) {
      try {
        await hubCall(hub, `/identity/${record.master_pubkey}/device-keys`, { method: "PUT", body }, this.http());
      } catch (e) {
        if (isConflict(e, "device_detached") || isConflict(e, "device_retired")) await this.detached(record);
        if (hub === this.client.hubUrl) throw e;
      }
    }
    if (policy) {
      idle = { days: policy.max_idle_days, sequence: policy.sequence, published: true };
      await this.save("device/idle", idle);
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
      params: { path: { pubkey: record.master_pubkey, device_id: record.device_id } },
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
   * `dm_devices_changed` on `stream` when one is given. `stop` ends both.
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

  /** Follows `dm_devices_changed`: the list is fetched again and its notices emitted. Returns the unsubscribe. */
  watch(stream: EventStream): () => void {
    return stream.on("dm_devices_changed", (ev) => {
      this.invalidate(ev.master);
      this.emit({ type: "devices_changed", master: ev.master });
      this.list(ev.master).catch(() => undefined);
    });
  }

  /** Forgets the cached list of `master`, so the next use fetches it. */
  invalidate(master: string): void {
    this.cache.delete(master);
  }

  /**
   * This device was unlinked: it gives itself up with its own signature,
   * deletes its DM key and reports it. A paired device must be linked again;
   * an install with the phrase publishes a fresh device next time.
   */
  private async detached(record: DeviceKeyRecord, idleDays?: number): Promise<never> {
    const ret = buildDeviceRetirement(this.client.identity, record.master_pubkey, record.device_id, this.now());
    for (const hub of this.withOwnHub(await this.homeHubs().catch(() => [] as string[]))) {
      await hubCall(hub, `/identity/${ret.master_pubkey}/device-keys/${ret.device_id}/retire`, { method: "POST", body: ret }, this.http()).catch(() => undefined);
    }
    await this.drop("device/self");
    await this.drop("device/idle");
    this.published = undefined;
    const mustRelink = !this.client.identity.master;
    this.emit({ type: "device_detached", deviceId: record.device_id, mustRelink, idleDays });
    throw new DeviceDetachedError(record.device_id, mustRelink, idleDays);
  }

  // ---- settings of the user's own devices ----

  /**
   * Sets how long a device may go unused before its home hubs detach it (0 =
   * never). This device signs its own; another device's needs the phrase.
   */
  async setIdleDays(days: number, deviceId?: string): Promise<DeviceIdlePolicy> {
    const own = await this.ownKey();
    const target = deviceId ?? own.deviceId;
    const list = await this.list(this.ownMaster, { fresh: true });
    const current = list.devices.find((d) => d.record.device_id === target)?.idlePolicy?.sequence ?? 0;
    let signer: Signer;
    if (target === own.deviceId) signer = this.client.identity;
    else if (this.client.identity.master) signer = this.client.identity.master;
    else throw new TypeError("only the device itself or one that holds the phrase can change a device's idle setting");
    const stored = await this.load<{ sequence: number }>("device/idle");
    const sequence = Math.max(current, target === own.deviceId ? (stored?.sequence ?? 0) : 0) + 1;
    const policy = buildDeviceIdlePolicy(signer, this.ownMaster, target, days, sequence, this.now());
    const hubs = this.withOwnHub(await this.homeHubs());
    for (const hub of hubs) {
      try {
        await hubCall(hub, `/identity/${policy.master_pubkey}/device-keys/${target}/idle-policy`, { method: "PUT", body: policy }, this.http());
      } catch (e) {
        if (hub === this.client.hubUrl) throw e;
      }
    }
    if (target === own.deviceId) await this.save("device/idle", { days, sequence, published: true });
    this.invalidate(this.ownMaster);
    return policy;
  }

  /** The idle setting of a device in days (0 = never; a device without a policy is never detached). */
  async idleDays(deviceId?: string): Promise<number> {
    const target = deviceId ?? (await this.ownKey()).deviceId;
    const list = await this.list(this.ownMaster);
    return list.devices.find((d) => d.record.device_id === target)?.idlePolicy?.max_idle_days ?? 0;
  }

  /**
   * Retires a device for good. This device may always give itself up (its DM
   * key is then deleted); another device needs the phrase.
   */
  async retire(deviceId?: string): Promise<DeviceKeyRetirement> {
    const own = await this.ownKey();
    const target = deviceId ?? own.deviceId;
    const signer = target === own.deviceId ? this.client.identity : this.client.identity.master;
    if (!signer) throw new TypeError("only the device itself or one that holds the phrase can retire a device");
    const ret = buildDeviceRetirement(signer, this.ownMaster, target, this.now());
    const hubs = this.withOwnHub(await this.homeHubs());
    for (const hub of hubs) {
      try {
        await hubCall(hub, `/identity/${ret.master_pubkey}/device-keys/${target}/retire`, { method: "POST", body: ret }, this.http());
      } catch (e) {
        if (hub === this.client.hubUrl) throw e;
      }
    }
    if (target === own.deviceId) {
      await this.drop("device/self");
      await this.drop("device/idle");
      this.published = undefined;
    }
    this.invalidate(this.ownMaster);
    return ret;
  }

  /**
   * The upgrade step for an install that holds the phrase: every subkey it
   * paired before multi-device DMs is revoked, once, so the old pairings end
   * and those devices are linked again. A subkey that already published a
   * device record (paired since) is kept. Returns what was revoked.
   */
  async revokeLegacyPairings(): Promise<RevocationEntry[]> {
    const master = this.client.identity.master;
    if (!master) return [];
    if ((await this.store.get("upgrade/v3")) !== undefined) return [];
    const certs = await listDeviceCerts(this.client, master.publicKey, this.http());
    const list = await this.list(master.publicKey, { fresh: true });
    const current = new Set([...list.devices, ...list.detached].map((d) => d.record.signer_pubkey));
    const out: RevocationEntry[] = [];
    for (const cert of certs) {
      if (cert.subkey_pubkey === this.client.identity.publicKey || current.has(cert.subkey_pubkey)) continue;
      out.push(await this.revokeSubkey(cert.subkey_pubkey));
    }
    await this.store.set("upgrade/v3", "1");
    return out;
  }

  private async revokeSubkey(subkey: string): Promise<RevocationEntry> {
    const master = this.client.identity.master!;
    const revokedAt = this.now();
    const entry: RevocationEntry = {
      master_pubkey: master.publicKey,
      subkey_pubkey: subkey,
      revoked_at: revokedAt,
      signature: bytesToHex(master.sign(revocationSigningBytes(master.publicKey, subkey, revokedAt))),
    };
    const hubs = this.withOwnHub(await this.homeHubs());
    for (const hub of hubs) {
      try {
        await postDeviceRevocation(hub, entry, this.http());
      } catch (e) {
        if (hub === this.client.hubUrl) throw e;
      }
    }
    return entry;
  }

  // ---- lists ----

  /**
   * The verified device list of `pubkey`: a master, or a member's roster key,
   * which the hub resolves to its master. Every record chain is checked here,
   * so a hub can hide a device but never add one; retirements and detachments
   * are the union of every home hub that answers. `hub` names where a member
   * of another hub lives. Throws `RecipientHasNoDevicesError` when the hub
   * knows no device for it, `MasterChangedError` when the master differs from
   * the one pinned for `pubkey`.
   */
  async list(pubkey: string, opts: { hub?: string; fresh?: boolean } = {}): Promise<DeviceList> {
    const known = this.masterOfKey.get(pubkey) ?? pubkey;
    const hit = this.cache.get(known);
    if (hit && !opts.fresh && Date.now() - hit.at < CACHE_MS) {
      await this.checkMasterPin(pubkey, hit.list.master);
      return hit.list;
    }
    const hub = opts.hub ?? (await this.store.get(`hub/${pubkey}`));
    const res = await this.client.rest.GET("/identity/{pubkey}/device-keys", {
      params: { path: { pubkey }, query: hub ? { hub } : {} },
    });
    if (res.response.status === 404) throw new RecipientHasNoDevicesError(pubkey);
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""));
    return this.ingest(pubkey, res.data as WireList, hub);
  }

  /** @internal A list the hub sent with a 409 `devices_changed`, keyed by master. */
  async ingestFromConflict(masters: Record<string, WireList>): Promise<void> {
    for (const [master, list] of Object.entries(masters)) {
      this.invalidate(master);
      this.emit({ type: "devices_changed", master });
      await this.ingest(master, list, undefined);
    }
  }

  private async ingest(pubkey: string, primary: WireList, hint: string | undefined): Promise<DeviceList> {
    const own = this.ownMasterOrUndefined();
    const fetched = [...(primary.devices ?? []), ...(primary.detached ?? [])]
      .map((d) => d.record)
      .find((r) => verifyDeviceKeyRecord(r, 0))?.master_pubkey;
    let master: string;
    if (pubkey === own) master = own;
    else if (fetched) master = fetched;
    else {
      const pinned = await this.store.get(`master/${pubkey}`);
      if (pinned === undefined && !this.isMasterKey(pubkey)) throw new RecipientHasNoDevicesError(pubkey);
      master = pinned ?? pubkey;
    }
    if (pubkey !== master) await this.checkMasterPin(pubkey, master);

    const sources: WireList[] = [primary];
    for (const hub of await this.otherHomeHubs(master, hint)) {
      try {
        sources.push((await (await hubCall(hub, `/identity/${master}/device-keys`, {}, this.http({ maxAttempts: 2 }))).json()) as WireList);
      } catch {
        // another home hub only adds what it knows; one that does not answer hides nothing new
      }
    }

    const now = this.now();
    const records = new Map<string, DeviceKeyRecord>();
    const live = new Map<string, LiveDevice>();
    const detached = new Map<string, DetachedDevice>();
    const retired = new Set<string>();
    for (const src of sources) {
      for (const d of src.devices ?? []) {
        if (d.record?.master_pubkey !== master || !verifyDeviceKeyRecord(d.record, now)) continue;
        records.set(d.record.device_id, d.record);
        const prev = live.get(d.record.device_id);
        const policy = d.idle_policy && verifyDeviceIdlePolicy(d.idle_policy, d.record) ? d.idle_policy : undefined;
        if (!prev) live.set(d.record.device_id, { record: d.record, idlePolicy: policy, lastSeenAt: d.last_seen_at, blocked: false });
        else {
          if (policy && (!prev.idlePolicy || policy.sequence > prev.idlePolicy.sequence)) prev.idlePolicy = policy;
          if (d.last_seen_at !== undefined) prev.lastSeenAt = Math.max(prev.lastSeenAt ?? 0, d.last_seen_at);
        }
      }
      for (const d of src.detached ?? []) {
        if (d.record?.master_pubkey !== master || !verifyDeviceKeyRecord(d.record, 0)) continue;
        records.set(d.record.device_id, d.record);
        if (!detached.has(d.record.device_id)) detached.set(d.record.device_id, { record: d.record, idlePolicy: d.idle_policy, detachedAt: d.detached_at });
      }
    }
    for (const src of sources) {
      for (const r of src.retirements ?? []) {
        if (r?.master_pubkey === master && verifyDeviceRetirement(r, records.get(r.device_id))) retired.add(r.device_id);
      }
    }
    for (const id of [...retired, ...detached.keys()]) live.delete(id);
    for (const id of retired) detached.delete(id);

    if (pubkey !== master) this.masterOfKey.set(pubkey, master);
    const list: DeviceList = { master, devices: [...live.values()], detached: [...detached.values()], retired: [...retired] };
    await this.pinDevices(list);
    this.cache.set(master, { at: Date.now(), list });
    if (master === own) await this.ownHousekeeping(list);
    return list;
  }

  private ownMasterOrUndefined(): string | undefined {
    try {
      return this.ownMaster;
    } catch {
      return undefined;
    }
  }

  /** A pubkey already seen as some list's master. */
  private isMasterKey(pubkey: string): boolean {
    return this.cache.has(pubkey) || [...this.masterOfKey.values()].includes(pubkey);
  }

  private async otherHomeHubs(master: string, hint: string | undefined): Promise<string[]> {
    if (master === this.ownMasterOrUndefined()) return (await this.homeHubs().catch(() => [] as string[])).filter((h) => h !== this.client.hubUrl);
    let list: HomeHubList | null = null;
    for (const where of [this.client.hubUrl, hint].filter((h): h is string => !!h)) {
      try {
        list = await getHomeHubDesignation(where, master, this.http({ maxAttempts: 2 }));
      } catch {
        list = null;
      }
      if (list) break;
    }
    return (list?.hubs ?? []).map((h) => h.replace(/\/+$/, "")).filter((h) => h !== this.client.hubUrl);
  }

  private async checkMasterPin(pubkey: string, master: string): Promise<void> {
    if (pubkey === master || pubkey === this.ownMasterOrUndefined()) return;
    if (pubkey === this.client.canonicalPubkey || pubkey === this.client.identity.publicKey) {
      if (master !== this.ownMaster) throw new MasterChangedError(pubkey, this.ownMaster, master);
      return;
    }
    const key = `master/${pubkey}`;
    const pinned = await this.store.get(key);
    if (pinned === undefined) await this.store.set(key, master);
    else if (pinned !== master) {
      this.emit({ type: "master_changed", pubkey, pinned, fetched: master });
      throw new MasterChangedError(pubkey, pinned, master);
    }
  }

  private async pinDevices(list: DeviceList): Promise<void> {
    const key = `devs/${list.master}`;
    const own = list.master === this.ownMasterOrUndefined();
    const ownId = own ? (await this.load<StoredKey>("device/self"))?.device_id : undefined;
    const pins = await this.load<Record<string, PinnedDevice>>(key);
    const next: Record<string, PinnedDevice> = { ...(pins ?? {}) };
    for (const d of list.devices) {
      const id = d.record.device_id;
      const pin = next[id];
      if (!pin) {
        next[id] = { dh: d.record.dh_pubkey_hex, label: d.record.label, signer: d.record.signer_pubkey };
        if (pins && id !== ownId) this.emit({ type: "device_added", master: list.master, own, record: d.record });
      } else if (pin.dh !== d.record.dh_pubkey_hex) {
        d.blocked = true;
        if (pin.blocked !== d.record.dh_pubkey_hex) {
          next[id] = { ...pin, blocked: d.record.dh_pubkey_hex };
          this.emit({ type: "device_key_changed", master: list.master, own, deviceId: id, label: pin.label, pinned: pin.dh, fetched: d.record.dh_pubkey_hex });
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
        this.emit({ type: "device_removed", master: list.master, own, deviceId: id, label: pin.label, reason, idleDays: det?.idlePolicy?.max_idle_days });
      }
    }
    await this.save(key, next);
  }

  /** Own list: is this device still in it, should a detached paired subkey be revoked, is any device about to go. */
  private async ownHousekeeping(list: DeviceList): Promise<void> {
    const self = await this.load<StoredKey>("device/self");
    if (self) {
      const det = list.detached.find((d) => d.record.device_id === self.device_id);
      if (det || list.retired.includes(self.device_id)) {
        const record = det?.record ?? (await this.ownRecord());
        await this.detached(record, det?.idlePolicy?.max_idle_days).catch(() => undefined);
      }
    }
    const id = this.client.identity;
    if (id.master) {
      for (const d of list.detached) {
        const subkey = d.record.signer_pubkey;
        if (subkey === id.publicKey || (await this.store.get(`revoked/${subkey}`)) !== undefined) continue;
        try {
          await this.revokeSubkey(subkey);
          await this.store.set(`revoked/${subkey}`, "1");
          this.emit({ type: "device_revoked", deviceId: d.record.device_id, label: d.record.label, subkeyPubkey: subkey });
        } catch (e) {
          if (!(e instanceof HubUnavailableError) && !(e instanceof HubError)) throw e;
        }
      }
    }
    const now = this.now();
    for (const d of list.devices) {
      const days = d.idlePolicy?.max_idle_days ?? 0;
      if (!days || d.lastSeenAt === undefined || d.record.device_id === self?.device_id) continue;
      const detachesAt = d.lastSeenAt + days * 86400;
      const tag = `${d.record.device_id}/${detachesAt}`;
      if (detachesAt - now <= WARN_BEFORE_S && !this.warned.has(tag)) {
        this.warned.add(tag);
        this.emit({ type: "device_idle_warning", deviceId: d.record.device_id, label: d.record.label, detachesAt });
      }
    }
  }

  // ---- decisions the user makes ----

  /** The user checked and accepts the master now served for `pubkey`. */
  async acceptMaster(pubkey: string): Promise<void> {
    await this.drop(`master/${pubkey}`);
    this.masterOfKey.delete(pubkey);
    await this.list(pubkey, { fresh: true });
  }

  /** The user checked and accepts the new key of a known device of `master`. */
  async acceptDeviceKey(master: string, deviceId: string): Promise<void> {
    const key = `devs/${master}`;
    const pins = (await this.load<Record<string, PinnedDevice>>(key)) ?? {};
    const pin = pins[deviceId];
    if (pin?.blocked) pins[deviceId] = { dh: pin.blocked, label: pin.label };
    await this.save(key, pins);
    this.invalidate(master);
  }

  /** Where a member of another hub is reached, and (when the program knows it) the master it belongs to. */
  async rememberPeer(pubkey: string, hubUrl?: string, masterPubkey?: string): Promise<void> {
    if (hubUrl) await this.store.set(`hub/${pubkey}`, hubUrl.replace(/\/+$/, ""));
    if (masterPubkey && (await this.store.get(`master/${pubkey}`)) === undefined) await this.store.set(`master/${pubkey}`, masterPubkey);
  }

  /**
   * @internal The pinned key of a known device, for reading what it sent
   * after it left the list; undefined for a device never seen.
   */
  async pinnedDevice(master: string, deviceId: string): Promise<PinnedDevice | undefined> {
    return (await this.load<Record<string, PinnedDevice>>(`devs/${master}`))?.[deviceId];
  }

  /** The verified record of a device a peer presented inline (a voice roster), checked against the pins. */
  async checkPresented(pubkey: string, record: DeviceKeyRecord): Promise<"ok" | "blocked"> {
    if (!verifyDeviceKeyRecord(record, this.now())) throw new TypeError("the record does not verify");
    await this.checkMasterPin(pubkey, record.master_pubkey);
    const key = `devs/${record.master_pubkey}`;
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
