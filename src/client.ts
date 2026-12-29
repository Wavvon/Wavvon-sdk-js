import createClient, { type Client } from "openapi-fetch";
import { authenticate, identityFromSeed, type AuthenticateOptions, type Identity, type Session } from "./auth.js";
import { admitFarmToken, farmAuthUrl } from "./farm.js";
import { HubIdentityChangedError, rotationAppliesTo, type HubKeyRotation } from "./rotation.js";
import { HubError, ReplayUnavailableError, UnsupportedByHubError } from "./errors.js";
import { EventStream, type EventStreamOptions, type HubEvent, type WebSocketCtor } from "./events.js";
import type { components, paths } from "./generated/schema.js";
import { fetchWithRetry, IDEMPOTENT_METHODS, type RetryOptions } from "./retry.js";

import { joinVoice, type JoinVoiceOptions, type Voice } from "./voice.js";
import { Dms, type DmsOptions } from "./dm.js";
import type { HubCallOptions } from "./hubHttp.js";
import { Devices, type DevicesOptions, type KeyStore } from "./deviceKeys.js";

export type HubInfo = components["schemas"]["HubInfo"] & {
  /** Present while a key rotation's transition window is open. */
  rotation?: HubKeyRotation | null;
};
type Body<P extends keyof paths, M extends "put"> = paths[P][M] extends {
  requestBody?: { content: { "application/json": infer B } };
}
  ? B
  : never;
export type AppProfile = Body<"/me/app/profile", "put">;
export type AppCommand = Body<"/me/app/commands", "put">["commands"][number];
export type AppSubscription = Body<"/me/app/subscriptions", "put">["subscriptions"][number];
/** One permission a program says it needs to run. A declaration only: it grants nothing. */
export type AppNeed = components["schemas"]["AppNeed"];
/** A declared need as the hub reports it back, with whether the program already holds it. */
export type AppNeedStatus = components["schemas"]["AppNeedStatus"];
/** GET /me/app. `needs` is absent on a hub without the `apps.needs` capability. */
export type AppRegistration = Omit<components["schemas"]["AppRegistration"], "needs"> & {
  needs?: AppNeedStatus[];
};

export type SessionState = "signed-out" | "authenticating" | "ready";

/** A grant minted by `mintAllianceVoiceGrant`: the home hub's voucher and the hub that owns the channel. */
export interface AllianceVoiceGrant {
  grant: unknown;
  ownerHubUrl: string;
  ownerHubPubkey?: string;
}

export interface WavvonClientOptions {
  hubUrl: string;
  /** A 32-byte Ed25519 seed (hex or bytes), or an Identity you built. Never sent anywhere. */
  seed?: string | Uint8Array;
  identity?: Identity;
  /** Admits the program on an invite_only hub. */
  inviteCode?: string;
  /**
   * A session the program already holds (a stored token). The client adopts it
   * without logging in and re-authenticates with the identity only if the hub
   * answers 401.
   */
  session?: Session;
  /**
   * The hub's `/info` `capabilities` as the program already read them (kept
   * with a stored session, say). Capability checks use them instead of
   * reading `/info` until the hub announces a change (`hub_updated` on the
   * stream) or `info(true)` re-reads it.
   */
  capabilities?: readonly string[];
  /**
   * Fires with every session the client obtains by logging in (not for an
   * adopted one), so the program can persist the new token.
   */
  onSession?: (session: Session) => void;
  /** Certificates presented at every login; see `AuthenticateOptions.certifications`. */
  certifications?: AuthenticateOptions["certifications"];
  /** Proof of work for `/auth/verify`; see `solveSecurityLevel`. */
  securityNonce?: number;
  securityLevel?: number;
  /** Admission-challenge token (`challenge_mode`), presented at login. */
  challengeToken?: string;
  /** Alliance voice grant, presented at login; see `AuthenticateOptions.allianceVoiceGrant`. */
  allianceVoiceGrant?: unknown;
  /**
   * Log in at the origin `/info.farm_url` names when it shares the hub's
   * origin. Default true. A paired device (identity with a subkey cert) always
   * logs in at the hub itself: the farm cannot resolve a subkey.
   */
  authAtFarm?: boolean;
  /**
   * The key this hub is stored under. When `/info` presents another key the
   * client follows it only if the old key endorsed it (`rotation`), and
   * otherwise throws HubIdentityChangedError instead of talking to a stranger.
   */
  hubPublicKey?: string;
  /** Fires when the hub rotated its key and the endorsement checked out. */
  onHubKeyRotation?: (oldPubkey: string, newPubkey: string) => void;
  retry?: RetryOptions;
  fetch?: typeof fetch;
  /** Defaults to globalThis.WebSocket (Node >= 22, browsers). */
  WebSocket?: WebSocketCtor;
  /**
   * Where this install's device DM key, the identity and device pins and the
   * ratchet sessions live (DMs and voice). Default: in memory, so the program
   * is a new device on every start. Persist it to stay the same device.
   */
  keyStore?: KeyStore;
  /** The label and default idle setting this device publishes; see `Devices`. */
  device?: Omit<DevicesOptions, "store">;
  /** @internal The device layer of the client this one visits for (alliance voice). */
  devices?: Devices;
}

/** How long a refused login stands for the requests that come after it. */
const REFUSAL_STANDS_MS = 60_000;

/**
 * A program's connection to one hub: a session that renews itself, the
 * generated REST client (`rest`), capability checks, app registration and the
 * event stream.
 */
export class WavvonClient {
  readonly hubUrl: string;
  readonly identity: Identity;
  /** Typed REST client generated from openapi.yaml; bearer, retry and re-auth are built in. */
  readonly rest: Client<paths>;
  private _session: Session | undefined;
  private _hubPublicKey: string | undefined;
  private loggingIn: Promise<Session> | undefined;
  /** The hub's last definitive no to a fresh login, and when it was. */
  private refusal: { at: number; error: HubError } | undefined;
  private infoCache: HubInfo | undefined;
  private capsCache: readonly string[] | undefined;
  private infoStale = false;
  private _state: SessionState = "signed-out";
  private stateHandlers = new Set<(s: SessionState) => void>();
  private _devices: Devices | undefined;

  constructor(private readonly opts: WavvonClientOptions) {
    this.hubUrl = opts.hubUrl.replace(/\/+$/, "");
    if (opts.identity) this.identity = opts.identity;
    else if (opts.seed !== undefined) this.identity = identityFromSeed(opts.seed);
    else throw new TypeError("WavvonClient needs a seed or an identity");
    this._devices = opts.devices;
    this._hubPublicKey = opts.hubPublicKey;
    this.capsCache = opts.capabilities ? [...opts.capabilities] : undefined;
    if (opts.session) {
      this._session = { ...opts.session };
      this._state = "ready";
    }
    this.rest = createClient<paths>({ baseUrl: this.hubUrl, fetch: (req) => this.authedFetch(req) });
  }

  get state(): SessionState {
    return this._state;
  }

  /** The current session (token, scope, canonical pubkey), or undefined before the first login. */
  get session(): Readonly<Session> | undefined {
    return this._session;
  }

  /** The key this hub is known by: `hubPublicKey`, moved forward by an endorsed rotation. */
  get hubPublicKey(): string | undefined {
    return this._hubPublicKey;
  }

  /** "authenticating" after a dead session is the reconnecting state of REST. */
  onStateChange(fn: (s: SessionState) => void): () => void {
    this.stateHandlers.add(fn);
    return () => this.stateHandlers.delete(fn);
  }

  /** The current session, logging in if there is none, even when the hub has just refused to. */
  async login(): Promise<Session> {
    if (!this._session) this.refusal = undefined;
    return this.currentSession();
  }

  private async currentSession(): Promise<Session> {
    return this._session ?? this.relogin(undefined);
  }

  /** The identity the hub attributes this program's actions to. */
  get canonicalPubkey(): string | undefined {
    return this._session?.canonicalPubkey;
  }

  private relogin(staleToken: string | undefined): Promise<Session> {
    // Someone else already replaced the token this caller saw fail.
    if (this._session && this._session.token !== staleToken) return Promise.resolve(this._session);
    // A program that polls would otherwise log in on every call after a ban, and
    // use up the hub's login limit for everyone behind its address.
    if (this.refusal && Date.now() - this.refusal.at < REFUSAL_STANDS_MS) return Promise.reject(this.refusal.error);
    this.loggingIn ??= (async () => {
      this.setState("authenticating");
      try {
        const info = await this.info();
        const authUrl =
          this.opts.authAtFarm === false || this.identity.subkeyCert
            ? this.hubUrl
            : farmAuthUrl((info as { farm_url?: string | null }).farm_url, this.hubUrl);
        const session = await authenticate(authUrl, this.identity, {
          inviteCode: this.opts.inviteCode,
          certifications: this.opts.certifications,
          securityNonce: this.opts.securityNonce,
          securityLevel: this.opts.securityLevel,
          challengeToken: this.opts.challengeToken,
          allianceVoiceGrant: this.opts.allianceVoiceGrant,
          retry: this.opts.retry,
          fetch: this.opts.fetch,
        });
        if (authUrl !== this.hubUrl) {
          await admitFarmToken(this.hubUrl, session.token, this.opts.inviteCode, {
            fetch: this.opts.fetch,
            retry: this.opts.retry,
          });
        }
        this._session = session;
        this.refusal = undefined;
        this.setState("ready");
        this.opts.onSession?.(session);
        return session;
      } catch (e) {
        this._session = undefined;
        if (e instanceof HubError && (e.status === 401 || e.status === 403)) this.refusal = { at: Date.now(), error: e };
        this.setState("signed-out");
        throw e;
      } finally {
        this.loggingIn = undefined;
      }
    })();
    return this.loggingIn;
  }

  /** @internal The fetch and retry policy this client was built with, for the session-less identity calls. */
  get httpOptions(): HubCallOptions {
    return { fetch: this.opts.fetch, retry: this.opts.retry };
  }

  private setState(s: SessionState) {
    if (s === this._state) return;
    this._state = s;
    for (const fn of this.stateHandlers) fn(s);
  }

  private async authedFetch(input: Request): Promise<Response> {
    const doFetch = this.opts.fetch ?? fetch;
    const idempotent = IDEMPOTENT_METHODS.has(input.method.toUpperCase());
    // A file takes as long as the connection needs.
    const type = input.headers.get("content-type");
    const retry = type && !type.startsWith("application/json") ? { ...this.opts.retry, timeoutMs: Infinity } : this.opts.retry;
    const send = (token: string) =>
      fetchWithRetry((signal) => {
        const req = new Request(input.clone(), { signal });
        req.headers.set("Authorization", `Bearer ${token}`);
        return doFetch(req);
      }, retry, {}, { idempotent });
    const { token } = await this.currentSession();
    const res = await send(token);
    if (res.status !== 401) return res;
    await res.body?.cancel().catch(() => {});
    return send((await this.relogin(token)).token);
  }

  /** GET /info, cached until `hub_updated`; `refresh` re-reads it. */
  async info(refresh = false): Promise<HubInfo> {
    if (!this.infoCache || refresh || this.infoStale) {
      const doFetch = this.opts.fetch ?? fetch;
      const res = await fetchWithRetry((signal) => doFetch(`${this.hubUrl}/info`, { signal }), this.opts.retry);
      if (!res.ok) throw new HubError(res.status, await res.text(), res.headers);
      const info = (await res.json()) as HubInfo;
      this.followKeyRotation(info);
      this.infoCache = info;
      this.capsCache = info.capabilities ?? [];
      this.infoStale = false;
    }
    return this.infoCache;
  }

  private followKeyRotation(info: HubInfo): void {
    const known = this._hubPublicKey;
    if (!known || !info.public_key || info.public_key === known) return;
    if (!rotationAppliesTo(info.rotation, known) || info.rotation.new_pubkey !== info.public_key) {
      throw new HubIdentityChangedError(known, info.public_key);
    }
    this._hubPublicKey = info.public_key;
    this.opts.onHubKeyRotation?.(known, info.public_key);
  }

  /** Whether the hub advertises `name`. Capabilities, never versions. */
  async hasCapability(name: string): Promise<boolean> {
    if (this.capsCache && !this.infoStale) return this.capsCache.includes(name);
    return ((await this.info()).capabilities ?? []).includes(name);
  }

  /** Throws UnsupportedByHubError unless the hub advertises `name`. */
  async requireCapability(name: string): Promise<void> {
    if (!(await this.hasCapability(name))) throw new UnsupportedByHubError(name);
  }

  // ---- app registration (apps.md §2), gated on `apps.register` ----

  /**
   * Register or replace this identity's app profile. Do it before `connect()`.
   *
   * `needs` declares the permissions the program needs, so an admin sees what
   * is missing; it grants nothing. Omitted keeps the stored list, `[]` clears
   * it. On a hub without `apps.needs` the field is left out and the rest of
   * the profile is still registered.
   */
  async setAppProfile(profile: AppProfile): Promise<void> {
    await this.requireCapability("apps.register");
    const body = { ...profile };
    if (body.needs !== undefined && !(await this.hasCapability("apps.needs"))) delete body.needs;
    ok(await this.rest.PUT("/me/app/profile", { body }));
  }

  /** This identity's app profile and commands (GET /me/app), or undefined when none is registered. */
  async getAppRegistration(): Promise<AppRegistration | undefined> {
    await this.requireCapability("apps.register");
    const res = await this.rest.GET("/me/app");
    if (res.response.status === 404) return undefined;
    return ok(res);
  }

  async setAppCommands(commands: AppCommand[]): Promise<void> {
    await this.requireCapability("apps.register");
    ok(await this.rest.PUT("/me/app/commands", { body: { commands } }));
  }

  /** A `message.*` subscription must name its channels. */
  async setAppSubscriptions(subscriptions: AppSubscription[]): Promise<void> {
    await this.requireCapability("apps.register");
    ok(await this.rest.PUT("/me/app/subscriptions", { body: { subscriptions } }));
  }

  // ---- devices, DMs and voice (multi-device-dms.md, sdk-voice.md) ----

  /**
   * This install's device DM key and everyone's device lists, one per client.
   * Call `devices().start(stream)` on connect: it publishes the record to every
   * home hub, reports use every 24 hours and follows `dm_devices_changed`.
   */
  devices(): Devices {
    this._devices ??= new Devices(this, { ...this.opts.device, store: this.opts.keyStore });
    return this._devices;
  }

  /**
   * Publishes the device record, joins the channel's voice room on a socket of its
   * own and opens the audio session. Needs `channels.voice` and
   * `voice.webrtc`; on Node also the optional `werift` package, in a browser
   * the platform's RTCPeerConnection. Pass `stream` to ride the program's
   * main socket instead of opening one.
   */
  joinVoice(channelId: string, opts: JoinVoiceOptions = {}): Promise<Voice> {
    return joinVoice(this, channelId, this.devices(), opts);
  }

  /**
   * Joins a voice room on another hub of an alliance. This hub vouches for
   * its member with a short-lived grant; the owning hub re-checks it and
   * admits a voice-only visitor session, on a socket of its own. Needs
   * `voice.alliance` on both hubs. The returned `Voice` talks to the owning
   * hub: its REST calls (floor, pins) go there; the device record travels inline in the join, so nothing is published there.
   */
  async joinAllianceVoice(
    allianceId: string,
    channelId: string,
    opts: Omit<JoinVoiceOptions, "stream"> & { grant?: AllianceVoiceGrant } = {},
  ): Promise<Voice> {
    const { grant, ...joinOpts } = opts;
    const visitor = await this.visitAllianceRoom(allianceId, channelId, grant);
    return joinVoice(visitor, channelId, this.devices(), joinOpts);
  }

  /**
   * A session with the hub that owns an ally's voice room, for that room only,
   * without joining it: `connect()` it to watch the room's screen shares.
   */
  async visitAllianceRoom(allianceId: string, channelId: string, grant?: AllianceVoiceGrant): Promise<WavvonClient> {
    await this.requireCapability("voice.alliance");
    const minted = grant ?? (await this.mintAllianceVoiceGrant(allianceId, channelId));
    const ownerUrl = minted.ownerHubUrl.replace(/\/+$/, "");
    // Ask before signing anything: a hub without alliance voice gets no login from us.
    const doFetch = this.opts.fetch ?? fetch;
    const res = await fetchWithRetry((signal) => doFetch(`${ownerUrl}/info`, { signal }), this.opts.retry);
    if (!res.ok) throw new HubError(res.status, await res.text(), res.headers);
    if (!((await res.json()) as HubInfo).capabilities?.includes("voice.alliance")) {
      throw new UnsupportedByHubError("voice.alliance");
    }
    return new WavvonClient({
      hubUrl: ownerUrl,
      identity: this.identity,
      allianceVoiceGrant: minted.grant,
      hubPublicKey: minted.ownerHubPubkey,
      devices: this.devices(),
      fetch: this.opts.fetch,
      WebSocket: this.opts.WebSocket,
      retry: this.opts.retry,
      authAtFarm: this.opts.authAtFarm,
    });
  }

  /**
   * Mints the grant `joinAllianceVoice` presents to the owning hub, so an app
   * can show which hub it names before the user confirms and pass it back as
   * `{ grant }`. Short-lived: mint it close to joining.
   */
  async mintAllianceVoiceGrant(allianceId: string, channelId: string): Promise<AllianceVoiceGrant> {
    const minted = ok(
      await this.rest.POST("/alliances/{alliance_id}/voice-grant", {
        params: { path: { alliance_id: allianceId } },
        body: { channel_id: channelId },
      }),
    );
    if (!minted?.grant || !minted.owner_hub_url) throw new HubError(200, "voice-grant answered without a grant");
    return { grant: minted.grant, ownerHubUrl: minted.owner_hub_url, ownerHubPubkey: minted.owner_hub_pubkey };
  }

  /** E2E DMs on this hub; see `Dms`. */
  dms(opts: DmsOptions = {}): Dms {
    return new Dms(this, { devices: this.devices(), ...opts });
  }

  // ---- events ----

  /**
   * The hub WebSocket URL `connect()` opens: a single-use ticket when the hub
   * offers `ws.ticket`, else the session token. For a program that hands the
   * socket to another context and keeps the session here. A ticket is good for
   * one connection: ask again for each. On a hub that offers tickets a failed
   * ticket request throws (`HubError`, `HubUnavailableError`): the token is
   * never put in the URL there.
   */
  async socketUrl(): Promise<string> {
    const { token } = await this.currentSession();
    const base = `${this.hubUrl.replace(/^http/, "ws")}/ws`;
    // A single-use ticket keeps the session token out of URLs, and so out of
    // proxy logs. Only an older hub, without tickets, gets the token.
    if (await this.hasCapability("ws.ticket")) {
      const { ticket } = ok(await this.rest.POST("/ws/ticket"));
      return `${base}?ticket=${encodeURIComponent(ticket)}`;
    }
    return `${base}?token=${encodeURIComponent(token)}`;
  }

  /** Opens the hub WebSocket. Reconnects, re-authenticates and resumes on its own. */
  connect(opts: EventStreamOptions = {}): EventStream {
    const WS = this.opts.WebSocket ?? (globalThis as { WebSocket?: WebSocketCtor }).WebSocket;
    if (!WS) throw new TypeError("no global WebSocket here (Node < 22?); pass the `ws` package as options.WebSocket");
    return new EventStream(
      {
        url: () => this.socketUrl(),
        reauthenticate: async () => {
          await this.relogin(this._session?.token);
        },
        WebSocket: WS,
        retry: this.opts.retry,
        onEvent: (event) => {
          if (event.type === "hub_updated") this.infoStale = true;
        },
      },
      opts,
    );
  }

  /**
   * GET /me/events: the polling transport, for a program that holds no socket.
   * Returns the same hub_event envelopes the socket replays, oldest first.
   * Nothing is acknowledged: pass the last `seq` you handled as `cursor`.
   * No cursor starts at the beginning of the hub's 72-hour window. A cursor
   * older than the window throws ReplayUnavailableError.
   */
  async pollEvents(cursor?: number, limit?: number): Promise<HubEvent[]> {
    const query: { cursor?: number; limit?: number } = {};
    if (cursor !== undefined) query.cursor = cursor;
    if (limit !== undefined) query.limit = limit;
    const res = await this.rest.GET("/me/events", { params: { query } });
    if (res.response.status === 410 && res.error) {
      const gone = res.error as { earliest_seq: number; earliest_at: number };
      throw new ReplayUnavailableError(gone.earliest_seq, gone.earliest_at);
    }
    const rows = ok(res);
    if (!Array.isArray(rows)) throw new HubError(200, "GET /me/events answered without an array");
    return rows as HubEvent[];
  }
}

/** openapi-fetch result -> data, or a HubError carrying the hub's own words. */
export function ok<T>(result: { data?: T; error?: unknown; response: Response }): T {
  if (!result.response.ok) {
    const e = result.error;
    throw new HubError(result.response.status, typeof e === "string" ? e : JSON.stringify(e ?? ""), result.response.headers);
  }
  return result.data as T;
}
