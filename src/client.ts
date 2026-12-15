import createClient, { type Client } from "openapi-fetch";
import { acceptDhKey, peerDhKey, publishDhKey, type DhPinStore } from "./dh.js";
import { authenticate, identityFromSeed, type Identity, type Session } from "./auth.js";
import { HubError, ReplayUnavailableError, UnsupportedByHubError } from "./errors.js";
import { EventStream, type EventStreamOptions, type HubEvent, type WebSocketCtor } from "./events.js";
import type { components, paths } from "./generated/schema.js";
import { fetchWithRetry, type RetryOptions } from "./retry.js";

/** Methods a retry cannot turn into a second write (RFC 9110 §9.2.2). */
const IDEMPOTENT_METHODS = new Set(["GET", "HEAD", "PUT", "DELETE", "OPTIONS"]);
import { joinVoice, type Voice } from "./voice.js";

export type HubInfo = components["schemas"]["HubInfo"];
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

export interface WavvonClientOptions {
  hubUrl: string;
  /** A 32-byte Ed25519 seed (hex or bytes), or an Identity you built. Never sent anywhere. */
  seed?: string | Uint8Array;
  identity?: Identity;
  /** Admits the program on an invite_only hub. */
  inviteCode?: string;
  /** Certificates presented at every login; see `AuthenticateOptions.certifications`. */
  certifications?: unknown[];
  retry?: RetryOptions;
  fetch?: typeof fetch;
  /** Defaults to globalThis.WebSocket (Node >= 22, browsers). */
  WebSocket?: WebSocketCtor;
  /** Pinned peer DH keys (voice). Default: in memory, so pins last as long as the process. */
  dhPins?: DhPinStore;
}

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
  private session: Session | undefined;
  private loggingIn: Promise<Session> | undefined;
  private infoCache: HubInfo | undefined;
  private _state: SessionState = "signed-out";
  private stateHandlers = new Set<(s: SessionState) => void>();
  private readonly dhPins: DhPinStore;

  constructor(private readonly opts: WavvonClientOptions) {
    this.hubUrl = opts.hubUrl.replace(/\/+$/, "");
    if (opts.identity) this.identity = opts.identity;
    else if (opts.seed !== undefined) this.identity = identityFromSeed(opts.seed);
    else throw new TypeError("WavvonClient needs a seed or an identity");
    this.dhPins = opts.dhPins ?? new Map<string, string>();
    this.rest = createClient<paths>({ baseUrl: this.hubUrl, fetch: (req) => this.authedFetch(req) });
  }

  get state(): SessionState {
    return this._state;
  }

  /** "authenticating" after a dead session is the reconnecting state of REST. */
  onStateChange(fn: (s: SessionState) => void): () => void {
    this.stateHandlers.add(fn);
    return () => this.stateHandlers.delete(fn);
  }

  /** The current session, logging in if there is none. */
  async login(): Promise<Session> {
    return this.session ?? this.relogin(undefined);
  }

  /** The identity the hub attributes this program's actions to. */
  get canonicalPubkey(): string | undefined {
    return this.session?.canonicalPubkey;
  }

  private relogin(staleToken: string | undefined): Promise<Session> {
    // Someone else already replaced the token this caller saw fail.
    if (this.session && this.session.token !== staleToken) return Promise.resolve(this.session);
    this.loggingIn ??= (async () => {
      this.setState("authenticating");
      try {
        this.session = await authenticate(this.hubUrl, this.identity, {
          inviteCode: this.opts.inviteCode,
          certifications: this.opts.certifications,
          retry: this.opts.retry,
          fetch: this.opts.fetch,
        });
        this.setState("ready");
        return this.session;
      } catch (e) {
        this.session = undefined;
        this.setState("signed-out");
        throw e;
      } finally {
        this.loggingIn = undefined;
      }
    })();
    return this.loggingIn;
  }

  private setState(s: SessionState) {
    if (s === this._state) return;
    this._state = s;
    for (const fn of this.stateHandlers) fn(s);
  }

  private async authedFetch(input: Request): Promise<Response> {
    const doFetch = this.opts.fetch ?? fetch;
    const idempotent = IDEMPOTENT_METHODS.has(input.method.toUpperCase());
    const send = (token: string) =>
      fetchWithRetry((signal) => {
        const req = new Request(input.clone(), { signal });
        req.headers.set("Authorization", `Bearer ${token}`);
        return doFetch(req);
      }, this.opts.retry, {}, { idempotent });
    const { token } = await this.login();
    const res = await send(token);
    if (res.status !== 401) return res;
    await res.body?.cancel().catch(() => {});
    return send((await this.relogin(token)).token);
  }

  /** GET /info, cached; `refresh` re-reads it. */
  async info(refresh = false): Promise<HubInfo> {
    if (!this.infoCache || refresh) {
      const doFetch = this.opts.fetch ?? fetch;
      const res = await fetchWithRetry((signal) => doFetch(`${this.hubUrl}/info`, { signal }), this.opts.retry);
      if (!res.ok) throw new HubError(res.status, await res.text());
      this.infoCache = (await res.json()) as HubInfo;
    }
    return this.infoCache;
  }

  /** Whether the hub advertises `name`. Capabilities, never versions. */
  async hasCapability(name: string): Promise<boolean> {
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

  // ---- DH key and voice (sdk-voice.md) ----

  /**
   * Publishes this program's DH key on this hub. Without it nobody can wrap a
   * voice key to the program and it cannot unwrap theirs. Returns false when
   * the hub already held exactly this key.
   */
  publishDhKey(): Promise<boolean> {
    return publishDhKey(this);
  }

  /**
   * A peer's verified, pinned X25519 key. The first key seen is pinned; a
   * different validly signed one throws DhKeyChangedError and is not used. No
   * key throws RecipientHasNoKeyError; a transient failure is never either.
   */
  peerDhKey(pubkey: string): Promise<Uint8Array> {
    return peerDhKey(this, this.dhPins, pubkey);
  }

  /** The program checked a changed key and accepts it: re-pins what the hub now holds. */
  acceptDhKey(pubkey: string): Promise<void> {
    return acceptDhKey(this, this.dhPins, pubkey);
  }

  /**
   * Publishes the DH key, joins the channel's voice room on a socket of its
   * own and opens the audio session. Needs `channels.voice` and
   * `voice.webrtc`, and the optional `werift` package on Node.
   */
  joinVoice(channelId: string): Promise<Voice> {
    return joinVoice(this, channelId, this.dhPins);
  }

  // ---- events ----

  /** Opens the hub WebSocket. Reconnects, re-authenticates and resumes on its own. */
  connect(opts: EventStreamOptions = {}): EventStream {
    const WS = this.opts.WebSocket ?? (globalThis as { WebSocket?: WebSocketCtor }).WebSocket;
    if (!WS) throw new TypeError("no global WebSocket here (Node < 22?); pass the `ws` package as options.WebSocket");
    return new EventStream(
      {
        url: async () => {
          const { token } = await this.login();
          const base = `${this.hubUrl.replace(/^http/, "ws")}/ws`;
          // A single-use ticket keeps the session token out of URLs, and so
          // out of proxy logs. An older hub only takes the token, and a ticket
          // request that fails falls back to it: the socket then answers 401
          // and the stream re-authenticates as before.
          if (await this.hasCapability("ws.ticket")) {
            const { data } = await this.rest.POST("/ws/ticket");
            if (data) return `${base}?ticket=${encodeURIComponent(data.ticket)}`;
          }
          return `${base}?token=${encodeURIComponent(token)}`;
        },
        reauthenticate: async () => {
          await this.relogin(this.session?.token);
        },
        WebSocket: WS,
        retry: this.opts.retry,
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
    throw new HubError(result.response.status, typeof e === "string" ? e : JSON.stringify(e ?? ""));
  }
  return result.data as T;
}
