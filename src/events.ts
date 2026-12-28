import type { components } from "./generated/schema.js";
import type { DeviceKeyRecord } from "./deviceWire.js";
import type { ControlRecord } from "./control.js";
import { HubError } from "./errors.js";
import { pushSample, rttStats, type RttStats } from "./connectionStats.js";
import { backoffDelay, type RetryOptions } from "./retry.js";

// ---------------------------------------------------------------------------
// Server -> client frames this SDK knows (ws-protocol.md, checked against
// Wavvon-server crates/hub/src/routes/chat_models.rs). Every other `type`
// arrives as UnknownEvent with the raw frame.
// ---------------------------------------------------------------------------

export type Message = components["schemas"]["Message"];

/** One envelope for live push, replay and outgoing webhooks (apps.md §5). */
export interface HubEvent {
  type: "hub_event";
  seq: number;
  /** e.g. `member.joined`, `message.created`. */
  event: string;
  hub_url: string;
  at: number;
  payload: Record<string, unknown>;
  /** Present on live pushes, webhooks and replay alike, when the event has them; absent, never null, otherwise. */
  actor_pubkey?: string;
  target_pubkey?: string;
  channel_id?: string;
  replayed?: true;
}

export interface Reaction {
  emoji: string;
  count: number;
  me: boolean;
}

export interface VoiceParticipantInfo {
  public_key: string;
  display_name: string | null;
  sender_id?: number | null;
  /** Alliance-voice visitor: the vouching hub's name. Hub-asserted, never a local member. */
  visiting_from?: string;
  muted?: boolean;
  deafened?: boolean;
  /** The record this participant joined with, verified by the hub; peers wrap the voice key to it. Absent for a keyless join. */
  device_record?: DeviceKeyRecord;
  /** The control chain the joiner presented with the record, when it did; peers check the record against it and their pin. */
  device_chain?: ControlRecord[];
}

export interface VoiceRosterEntry {
  sender_id: number;
  public_key: string;
  display_name?: string;
}

export interface AttenuationConfig {
  model: string;
  max_radius: number;
  ref_dist: number;
  rolloff: number;
}

export interface VoiceZoneSnapshot {
  zone_id: string;
  name: string;
  coordinate_system: string;
  attenuation: AttenuationConfig;
  /** pubkey -> position */
  positions: Record<string, number[]>;
}

export interface HubStreamInfo {
  channel_id: string;
  stream_id: string;
  sharer_pubkey: string;
  kind: string;
  mime: string;
  has_audio: boolean;
}

export interface VoiceKeyBundle {
  recipient_pubkey: string;
  /** The device the key is wrapped to: the one the recipient joined with. */
  recipient_device_id: string;
  ciphertext_hex: string;
  nonce_hex: string;
}

export type KnownEvent =
  | { type: "hello"; live_seq: number }
  | { type: "error"; context: string; message: string }
  | { type: "pong"; nonce: number; outbound_loss_pct?: number }
  | { type: "access_changed" }
  | { type: "message"; channel_id: string; message: Message }
  | { type: "message_edited"; channel_id: string; message: Message }
  | { type: "message_deleted"; channel_id: string; message_id: string }
  | { type: "message_pinned"; channel_id: string; message_id: string }
  | { type: "message_unpinned"; channel_id: string; message_id: string }
  | { type: "reactions_updated"; channel_id: string; message_id: string; reactions: Reaction[] }
  | { type: "typing"; channel_id: string; public_key: string; display_name: string | null; typing: boolean }
  /** `message_id` is missing from a hub before 0.13. A home hub may get an older message late: `timestamp` is when it was sent. */
  | { type: "dm"; conversation_id: string; message_id?: string; sender: string; sender_name: string | null; content: string; timestamp: number }
  /** No home hub of the recipient took a DM of yours, after about 35 minutes of tries. */
  | { type: "dm_delivery_failed"; conversation_id: string; message_id: string }
  | { type: "dm_typing"; conversation_id: string; sender: string; sender_name: string | null; typing: boolean }
  | { type: "dm_member_changed"; conversation_id: string; added: string[]; removed: string[] }
  /** An identity's list of device DM keys changed: refetch it. `master` is the identity id (the hub keeps the old field name). */
  | { type: "dm_devices_changed"; master: string }
  /** The identity's control chain moved (a transfer, a recovery or a new controller): re-read it from the home hubs. Sent to the identity's own sessions. */
  | { type: "identity_control_changed"; identity_id: string; sequence: number }
  /** A recovery request exists for this identity: the master shows Cancel, a linked device shows the request and who can cancel it. */
  | {
      type: "identity_recovery_requested";
      identity_id: string;
      request_id: string;
      request_hash: string;
      running_hub: string;
      device_label: string;
      opened_at: number;
      wait_ends_at: number | null;
    }
  /** This member is a recovery guardian of `identity_id` and a request needs their approval. A hint: fetch the request from the running hub first. */
  | {
      type: "recovery_approval_requested";
      friend_id: string;
      identity_id: string;
      request_id: string;
      request_hash: string;
      factor_id: string;
      salt: string;
      running_hub_url: string;
      device_label: string;
      opened_at: number;
    }
  /** A recovery names this hub's admin as a guardian and waits for a decision, sent to every member holding `identity.recovery.approve`. A hint: the queue is `listAdminRecoveryRequests`. */
  | {
      type: "recovery_admin_decision_needed";
      identity_id: string;
      request_id: string;
      request_hash: string;
      factor_id: string;
      device_label: string;
      opened_at: number;
    }
  | { type: "channel_members_changed"; channel_id: string }
  /** Events of an ally's channel were missed: read it again. */
  | { type: "channel_resync"; channel_id: string }
  | { type: "forum_event"; channel_id: string; event: Record<string, unknown> }
  /** The card message stays, with no poll to show. */
  | { type: "poll_deleted"; channel_id: string; poll_id: string }
  | { type: "poll_vote_updated"; channel_id: string; poll_id: string; totals: Record<string, number> }
  | {
      type: "soundboard_played";
      channel_id: string;
      clip_id: string;
      clip_name: string;
      emoji: string | null;
      public_key: string;
    }
  | { type: "member_online"; public_key: string }
  /** `left`: no longer a member (left, kicked or banned). */
  | { type: "member_offline"; public_key: string; left?: boolean }
  | {
      type: "member_updated";
      public_key: string;
      display_name: string | null;
      avatar: string | null;
      name_color?: string | null;
      /** The worn crest, null when the member took it off; absent from a hub that does not send it (leave it as it was). */
      crest?: components["schemas"]["WornCrest"] | null;
    }
  | { type: "member_status"; public_key: string; status: string | null; custom: string | null }
  | { type: "channels_updated" }
  | { type: "hub_updated" }
  | { type: "roles_updated" }
  | { type: "lagged"; count: number }
  | { type: "recovery_attestation_requested"; request_id: string }
  | { type: "webhook_disabled"; webhook_id: string; reason: string; last_error?: string }
  | {
      type: "voice_joined";
      channel_id: string;
      sender_id: number;
      participants: VoiceParticipantInfo[];
      voice_token: string;
      /** Absent on a hub without `voice.talk`: do not read that as "muted". */
      may_speak?: boolean;
    }
  | { type: "voice_participant_joined"; channel_id: string; participant: VoiceParticipantInfo }
  | { type: "voice_participant_left"; channel_id: string; public_key: string }
  | { type: "voice_participant_speaking"; channel_id: string; public_key: string; speaking: boolean }
  | { type: "voice_participant_self_state"; channel_id: string; public_key: string; muted: boolean; deafened: boolean; camera?: boolean }
  | { type: "voice_roster_update"; channel_id: string; participants: VoiceRosterEntry[] }
  | { type: "voice_hands"; channel_id: string; public_keys: string[] }
  | { type: "voice_pins"; channel_id: string; public_keys: string[] }
  | { type: "voice_talk_granted"; channel_id: string; public_key: string }
  | { type: "voice_kicked"; channel_id: string }
  | { type: "voice_rtc_answer"; sdp: string }
  | {
      type: "voice_key_received";
      channel_id: string;
      from_sender_id: number;
      from_pubkey: string;
      sender_device_id: string;
      recipient_device_id: string;
      ciphertext_hex: string;
      nonce_hex: string;
    }
  | { type: "voice_key_request"; channel_id: string; new_sender_id: number; new_pubkey: string; new_device_id?: string }
  | {
      type: "voice_move";
      target_channel_id: string;
      target_channel_name: string;
      source_channel_id: string | null;
      event_id: string | null;
      auto: boolean;
    }
  | { type: "voice_whisper_started"; sender_pubkey: string }
  | { type: "voice_whisper_stopped"; sender_pubkey: string }
  | {
      type: "voice_zone_created";
      channel_id: string;
      zone_id: string;
      name: string;
      coordinate_system: string;
      attenuation: AttenuationConfig;
    }
  | { type: "voice_zone_destroyed"; channel_id: string; zone_id: string }
  | { type: "voice_position_updated"; channel_id: string; zone_id: string; pubkey: string; position: number[] }
  | { type: "voice_zone_state"; channel_id: string; zones: VoiceZoneSnapshot[] }
  | { type: "video_participant_enabled"; channel_id: string; pubkey: string }
  | { type: "video_participant_disabled"; channel_id: string; pubkey: string }
  | { type: "video_participants"; channel_id: string; pubkeys: string[] }
  | { type: "video_request_in"; channel_id: string; from_pubkey: string; to_pubkey: string; watch: boolean }
  | { type: "video_offer_in"; channel_id: string; from_pubkey: string; to_pubkey: string; sdp: string }
  | { type: "video_answer_in"; channel_id: string; from_pubkey: string; to_pubkey: string; sdp: string }
  | { type: "video_ice_in"; channel_id: string; from_pubkey: string; to_pubkey: string; candidate: string }
  | {
      type: "screen_share_started";
      channel_id: string;
      stream_id: string;
      sharer_pubkey: string;
      kind: string;
      mime: string;
      has_audio: boolean;
    }
  | { type: "screen_share_stopped"; channel_id: string; stream_id: string; sharer_pubkey: string }
  | { type: "hub_streams"; streams: HubStreamInfo[] }
  | { type: "stream_publish_answer"; stream_id: string; sdp: string }
  | { type: "stream_view_answer"; stream_id: string; sdp: string }
  | { type: "stream_rtc_error"; stream_id: string; message: string }
  | HubEvent
  | { type: "replay_complete"; replayed: number; live_from_seq: number }
  | { type: "replay_unavailable"; earliest_seq: number; earliest_at: number }
  | { type: "app_launch"; app_id: string; title: string; description: string; channel_id: string }
  | {
      type: "app_open";
      app_id: string;
      channel_id: string;
      mini_app_url: string;
      session_token: string;
      requires_camera: boolean;
    }
  | { type: "app_close"; app_id: string; channel_id: string }
  | { type: "mini_app_message"; app_id: string; channel_id: string; payload: string; from_pubkey?: string };

/** A frame of a type this SDK does not model (or not JSON at all). Never swallowed. */
export interface UnknownEvent {
  type: "unknown";
  /** The frame's own `type`, `"binary"` for a binary frame, `""` if unparseable. */
  rawType: string;
  raw: unknown;
}

export type WsEvent = KnownEvent | UnknownEvent;

const KNOWN_TYPES = new Set<string>([
  "hello",
  "error",
  "pong",
  "access_changed",
  "message",
  "message_edited",
  "message_deleted",
  "message_pinned",
  "message_unpinned",
  "reactions_updated",
  "typing",
  "dm",
  "dm_delivery_failed",
  "dm_typing",
  "dm_member_changed",
  "dm_devices_changed",
  "identity_control_changed",
  "identity_recovery_requested",
  "recovery_approval_requested",
  "recovery_admin_decision_needed",
  "channel_members_changed",
  "channel_resync",
  "forum_event",
  "poll_deleted",
  "poll_vote_updated",
  "soundboard_played",
  "member_online",
  "member_offline",
  "member_updated",
  "member_status",
  "channels_updated",
  "hub_updated",
  "roles_updated",
  "lagged",
  "recovery_attestation_requested",
  "webhook_disabled",
  "voice_joined",
  "voice_participant_joined",
  "voice_participant_left",
  "voice_participant_speaking",
  "voice_participant_self_state",
  "voice_roster_update",
  "voice_hands",
  "voice_pins",
  "voice_talk_granted",
  "voice_kicked",
  "voice_rtc_answer",
  "voice_key_received",
  "voice_key_request",
  "voice_move",
  "voice_whisper_started",
  "voice_whisper_stopped",
  "voice_zone_created",
  "voice_zone_destroyed",
  "voice_position_updated",
  "voice_zone_state",
  "video_participant_enabled",
  "video_participant_disabled",
  "video_participants",
  "video_request_in",
  "video_offer_in",
  "video_answer_in",
  "video_ice_in",
  "screen_share_started",
  "screen_share_stopped",
  "hub_streams",
  "stream_publish_answer",
  "stream_view_answer",
  "stream_rtc_error",
  "replay_complete",
  "replay_unavailable",
  "app_launch",
  "app_open",
  "app_close",
  "mini_app_message",
  "hub_event",
]);

/** Turns one WebSocket frame into a typed event. Exported for tests. */
export function parseFrame(data: unknown): WsEvent {
  if (typeof data !== "string") return { type: "unknown", rawType: "binary", raw: data };
  let frame: unknown;
  try {
    frame = JSON.parse(data);
  } catch {
    return { type: "unknown", rawType: "", raw: data };
  }
  const t = (frame as { type?: unknown } | null)?.type;
  if (typeof t === "string" && KNOWN_TYPES.has(t)) return frame as KnownEvent;
  return { type: "unknown", rawType: typeof t === "string" ? t : "", raw: frame };
}

/** Client -> server frames the hub accepts (WsClientMessage). */
export type ClientMessage =
  | { type: "subscribe"; channel_id: string }
  | { type: "unsubscribe"; channel_id: string }
  | { type: "typing"; channel_id: string; typing: boolean }
  | { type: "dm_typing"; conversation_id: string; typing: boolean }
  /** `online` clears it; `invisible` reads as offline to everyone else. */
  | { type: "set_status"; status: "online" | "away" | "dnd" | "invisible" | (string & {}); custom?: string }
  | { type: "ping"; nonce: number }
  | { type: "resume"; since_seq: number }
  | { type: "component_interaction"; message_id: string; custom_id: string; values?: string[] }
  | { type: "app_announce"; channel_id: string; title: string; description: string }
  | { type: "app_join"; app_id: string; channel_id: string }
  | { type: "app_dismiss"; channel_id: string }
  | { type: "mini_app_message"; app_id: string; channel_id: string; payload: string; to_pubkey?: string }
  | { type: "voice_join"; channel_id: string; device_record?: DeviceKeyRecord; device_chain?: ControlRecord[] }
  | { type: "voice_leave"; channel_id: string }
  | { type: "voice_watch"; channel_id: string }
  | { type: "voice_unwatch" }
  | { type: "voice_rtc_offer"; token: string; sdp: string }
  | { type: "voice_speaking"; channel_id: string; speaking: boolean }
  | { type: "voice_self_state"; channel_id: string; muted: boolean; deafened: boolean }
  | { type: "voice_key_offer"; channel_id: string; bundles: VoiceKeyBundle[] }
  | { type: "voice_whisper_start"; targets: { type: "user" | "channel" | "role" | (string & {}); id: string }[] }
  | { type: "voice_whisper_stop" }
  | { type: "voice_whisper_optout"; enabled: boolean }
  | { type: "voice_move"; target_pubkey: string; target_channel_id: string; event_id?: string }
  | { type: "voice_position_update"; zone_id: string; position: number[] }
  | {
      type: "voice_zone_create";
      zone_id: string;
      name: string;
      coordinate_system: string;
      attenuation: Record<string, unknown>;
      auth_mode: string;
      session_id?: string;
    }
  | { type: "voice_zone_destroy"; zone_id: string }
  | { type: "video_enable"; channel_id: string }
  | { type: "video_disable"; channel_id: string }
  | { type: "video_request"; channel_id: string; to_pubkey: string; watch: boolean }
  | { type: "video_offer"; channel_id: string; to_pubkey: string; sdp: string }
  | { type: "video_answer"; channel_id: string; to_pubkey: string; sdp: string }
  | { type: "video_ice"; channel_id: string; to_pubkey: string; candidate: string }
  | {
      type: "screen_share_start";
      channel_id: string;
      stream_id: string;
      kind: string;
      mime: string;
      has_audio: boolean;
      width?: number;
      height?: number;
      fps?: number;
      kbps?: number;
      /** `room`: only the voice room sees it; anything else, the whole hub. */
      audience?: string;
    }
  | { type: "screen_share_stop"; channel_id: string; stream_id: string }
  | { type: "stream_list" }
  | { type: "stream_publish_offer"; stream_id: string; sdp: string }
  | { type: "stream_view_offer"; stream_id: string; sdp: string }
  | { type: "stream_view_close"; stream_id: string };

/** Forward-compatibility escape hatch: any frame, for a message type newer than this SDK. */
export interface RawClientMessage {
  type: string;
  [key: string]: unknown;
}

// ---------------------------------------------------------------------------
// The socket
// ---------------------------------------------------------------------------

export type ConnectionState = "connecting" | "open" | "reconnecting" | "closed";

/** The subset of the WHATWG WebSocket this SDK uses. */
export interface WebSocketLike {
  readonly readyState: number;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  send(data: string): void;
  close(): void;
}
export type WebSocketCtor = new (url: string) => WebSocketLike;

export interface EventStreamDeps {
  /** A ws(s):// URL carrying a current token. */
  url: () => Promise<string>;
  /** Called when a connection dies before `hello`: the token may be dead. */
  reauthenticate: () => Promise<void>;
  WebSocket: WebSocketCtor;
  retry?: RetryOptions;
  /** Sees every event before the subscribers do. */
  onEvent?: (event: WsEvent) => void;
}

export interface EventStreamOptions {
  /**
   * Replay hub events after this seq on the first connect (an app persisting
   * its position across restarts). Without it the stream starts from now.
   */
  sinceSeq?: number;
  /**
   * Send an app-level `ping` this often (ms) while open, which feeds
   * `connectionStats()`. Wavvon's own clients use 2000. Default 0: no probes.
   */
  pingIntervalMs?: number;
}

type Handler<E> = (event: E) => void;

/**
 * One hub WebSocket that reconnects on its own. Tracks the last hub_event seq
 * and sends `resume` after every reconnect, so an app misses nothing inside
 * the hub's 72-hour window; `replay_unavailable` is delivered like any other
 * event when it falls outside. The hub only honours `resume` (and only pushes
 * hub_event) for an identity whose app profile existed when the socket
 * connected: register the profile first.
 */
export class EventStream {
  private ws: WebSocketLike | undefined;
  private handlers = new Map<string, Set<Handler<never>>>();
  private stateHandlers = new Set<Handler<ConnectionState>>();
  private attempt = 0;
  private stopped = false;
  private _state: ConnectionState = "connecting";
  private rttSamples: number[] = [];
  private lossPct: number | null = null;
  private pingTimer: ReturnType<typeof setInterval> | undefined;
  private wake: (() => void) | undefined;
  private readonly pingIntervalMs: number;
  /**
   * Why the stream closed on its own: the hub refused a fresh login (401/403),
   * which is what a kick, a ban or leaving the hub looks like. Undefined while
   * running and after `close()`.
   */
  endedBy: HubError | undefined;
  /** Highest hub_event seq seen (or the hub's live seq at first connect). */
  lastSeq: number | undefined;

  constructor(
    private readonly deps: EventStreamDeps,
    opts: EventStreamOptions = {},
  ) {
    this.lastSeq = opts.sinceSeq;
    this.pingIntervalMs = opts.pingIntervalMs ?? 0;
    void this.open();
  }

  get state(): ConnectionState {
    return this._state;
  }

  onStateChange(fn: Handler<ConnectionState>): () => void {
    this.stateHandlers.add(fn);
    return () => this.stateHandlers.delete(fn);
  }

  /** Subscribe to one event type, `"unknown"`, or `"*"` for everything. Returns an unsubscribe. */
  on<T extends WsEvent["type"] | "*">(
    type: T,
    fn: Handler<T extends "*" ? WsEvent : Extract<WsEvent, { type: T }>>,
  ): () => void {
    let set = this.handlers.get(type);
    if (!set) this.handlers.set(type, (set = new Set()));
    set.add(fn as Handler<never>);
    return () => set.delete(fn as Handler<never>);
  }

  send(message: ClientMessage): void {
    this.sendRaw(message);
  }

  /** Sends any frame, for a message type newer than `ClientMessage`. */
  sendRaw(message: RawClientMessage): void {
    if (!this.ws || this._state !== "open") throw new Error(`socket is ${this._state}, not open`);
    this.ws.send(JSON.stringify(message));
  }

  /** One round-trip probe now. The nonce is the send time, so the hub keeps no state. */
  ping(): void {
    this.send({ type: "ping", nonce: Date.now() });
  }

  /** Round trip (median, jitter) from the last probes; nulls before the first pong. */
  connectionStats(): RttStats {
    return rttStats(this.rttSamples);
  }

  /**
   * Outbound voice loss the hub reported on the last pong, or null when the
   * hub does not report it or this identity is not sending voice. Null is
   * "no number", never 0.
   */
  outboundLossPercent(): number | null {
    return this.lossPct;
  }

  /** Resolves once the socket is open; rejects if the stream closes or `timeoutMs` passes first. */
  whenOpen(timeoutMs = 15_000): Promise<void> {
    if (this._state === "open") return Promise.resolve();
    if (this._state === "closed") return Promise.reject(new Error("stream is closed"));
    return new Promise<void>((resolve, reject) => {
      const done = (fn: () => void) => {
        clearTimeout(timer);
        off();
        fn();
      };
      const off = this.onStateChange((s) => {
        if (s === "open") done(resolve);
        else if (s === "closed") done(() => reject(new Error("stream closed before it opened")));
      });
      const timer = setTimeout(() => done(() => reject(new Error("socket did not open in time"))), timeoutMs);
    });
  }

  /** Skips the backoff wait and reconnects now. Does nothing while open, opening or closed. */
  reconnectNow(): void {
    if (this.stopped || this._state !== "reconnecting" || !this.wake) return;
    this.attempt = 0;
    this.wake();
  }

  /** Mini-app host: show a launch card in a channel. */
  announceApp(channelId: string, title: string, description: string): void {
    this.send({ type: "app_announce", channel_id: channelId, title, description });
  }

  /** Mini-app host: close the session; clients dismiss their webviews. */
  dismissApp(channelId: string): void {
    this.send({ type: "app_dismiss", channel_id: channelId });
  }

  /**
   * Mini-app host: relay an opaque payload to one joined player's mini-app.
   * Players' messages arrive as `mini_app_message` events with `from_pubkey`.
   */
  sendMiniAppMessage(appId: string, channelId: string, toPubkey: string, payload: string): void {
    this.send({ type: "mini_app_message", app_id: appId, channel_id: channelId, payload, to_pubkey: toPubkey });
  }

  close(): void {
    this.stopped = true;
    this.stopProbing();
    this.wake?.();
    this.ws?.close();
    this.setState("closed");
  }

  private startProbing() {
    this.stopProbing();
    if (this.pingIntervalMs <= 0) return;
    const probe = () => {
      try {
        this.ping();
      } catch {
        // not open any more; the close handler stops the timer
      }
    };
    probe();
    this.pingTimer = setInterval(probe, this.pingIntervalMs);
    (this.pingTimer as { unref?: () => void }).unref?.();
  }

  private stopProbing() {
    if (this.pingTimer !== undefined) clearInterval(this.pingTimer);
    this.pingTimer = undefined;
  }

  private setState(s: ConnectionState) {
    if (s === this._state) return;
    this._state = s;
    for (const fn of this.stateHandlers) fn(s);
  }

  private emit(event: WsEvent) {
    this.deps.onEvent?.(event);
    for (const key of [event.type, "*"]) {
      for (const fn of this.handlers.get(key) ?? []) (fn as Handler<WsEvent>)(event);
    }
  }

  private async open(): Promise<void> {
    let url: string;
    try {
      url = await this.deps.url();
    } catch (e) {
      if (this.membershipEnded(e)) return;
      return this.scheduleReconnect(false);
    }
    if (this.stopped) return;
    const ws = new this.deps.WebSocket(url);
    this.ws = ws;
    let greeted = false;
    ws.onmessage = (ev) => {
      const event = parseFrame(ev.data);
      if (event.type === "hello") {
        greeted = true;
        this.attempt = 0;
        this.setState("open");
        this.startProbing();
        if (this.lastSeq === undefined) this.lastSeq = event.live_seq;
        else ws.send(JSON.stringify({ type: "resume", since_seq: this.lastSeq }));
      } else if (event.type === "pong") {
        // A pong for a probe sent before a reconnect reads as one large
        // sample and ages out of the window.
        this.rttSamples = pushSample(this.rttSamples, Date.now() - event.nonce);
        this.lossPct = typeof event.outbound_loss_pct === "number" ? event.outbound_loss_pct : null;
      } else if (event.type === "hub_event") {
        // Live events that arrived during a replay are flushed after it and
        // can repeat what the replay already carried.
        if (this.lastSeq !== undefined && event.seq <= this.lastSeq) return;
        this.lastSeq = event.seq;
      }
      this.emit(event);
    };
    ws.onclose = () => {
      if (this.ws === ws) this.stopProbing();
      if (this.ws === ws) this.scheduleReconnect(!greeted);
    };
    ws.onerror = () => {
      // onclose follows and does the work.
    };
  }

  /** Closes for good on a refused login: reconnecting would only knock on a closed door. */
  private membershipEnded(e: unknown): boolean {
    if (!(e instanceof HubError) || (e.status !== 401 && e.status !== 403)) return false;
    this.endedBy = e;
    this.close();
    return true;
  }

  private async scheduleReconnect(diedBeforeHello: boolean) {
    if (this.stopped) return;
    this.setState("reconnecting");
    this.attempt++;
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, backoffDelay(this.attempt, this.deps.retry));
      this.wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
    this.wake = undefined;
    if (this.stopped) return;
    if (diedBeforeHello) {
      // A refused upgrade is indistinguishable from a dropped one in the
      // browser API; a fresh session costs one login and rules out the token.
      try {
        await this.deps.reauthenticate();
      } catch (e) {
        if (this.membershipEnded(e)) return;
      }
    }
    void this.open();
  }
}
