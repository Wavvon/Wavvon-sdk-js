/** Base class: every error this SDK throws on purpose is one of these. */
export class WavvonError extends Error {
  override name = "WavvonError";
}

/** The hub does not advertise a capability the call needs. Never a version check. */
export class UnsupportedByHubError extends WavvonError {
  override name = "UnsupportedByHubError";
  constructor(readonly capability: string) {
    super(`this hub does not advertise the "${capability}" capability`);
  }
}

/**
 * The hub could not be reached or kept saying "not now" (429, 5xx, timeout,
 * network) until the retry budget ran out. This is not an answer: the request
 * may succeed later, and nothing about the resource can be concluded from it.
 */
export class HubUnavailableError extends WavvonError {
  override name = "HubUnavailableError";
  constructor(
    message: string,
    readonly lastStatus?: number,
    options?: { cause?: unknown },
    /** What the hub said with `lastStatus`: a slowmode 429 names the wait here. */
    readonly lastBody?: string,
  ) {
    super(message, options);
  }
}

/** A definitive refusal from the hub (4xx other than 429). */
export class HubError extends WavvonError {
  override name = "HubError";
  /**
   * The refusal's fixed code (`x-wavvon-error-code`, on a hub advertising
   * `errors.codes`): translate by it, and show `body` for a code you do not
   * know. Absent from older hubs and from refusals that carry none.
   */
  readonly code?: string;
  /** The values the refusal names, in the order the English text has them (`x-wavvon-error-args`). */
  readonly args: string[];
  constructor(
    readonly status: number,
    readonly body: string,
    headers?: Headers,
  ) {
    super(`hub answered ${status}: ${body}`);
    this.code = headers?.get("x-wavvon-error-code") ?? undefined;
    this.args = parseArgs(headers?.get("x-wavvon-error-args"));
  }
}

function parseArgs(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const v: unknown = JSON.parse(raw);
    return Array.isArray(v) ? v.map(String) : [];
  } catch {
    return [];
  }
}

/** The challenge could not be answered safely (missing or unknown scheme). */
export class AuthSchemeError extends WavvonError {
  override name = "AuthSchemeError";
}

/**
 * A poll cursor is older than the hub's 72-hour window: events after it were
 * missed and cannot be replayed. Resynchronise from REST, then poll from
 * `earliestSeq - 1` or without a cursor.
 */
export class ReplayUnavailableError extends WavvonError {
  override name = "ReplayUnavailableError";
  constructor(
    readonly earliestSeq: number,
    readonly earliestAt: number,
  ) {
    super(`events before seq ${earliestSeq} are outside the hub's replay window`);
  }
}

/** A webhook request failed verification; answer it with 401 and do nothing. */
export class WebhookVerificationError extends WavvonError {
  override name = "WebhookVerificationError";
}

/** The peer has no live device record: there is no device a message could be sealed to. */
export class RecipientHasNoDevicesError extends WavvonError {
  override name = "RecipientHasNoDevicesError";
  constructor(readonly pubkey: string) {
    super(`${pubkey} has no device that can receive encrypted messages`);
  }
}

/**
 * This device was unlinked: its home hubs detached it after it went unused for
 * longer than its idle limit, it was retired or unlinked, or a recovery ended
 * its era. Its DM key stays until the program calls `devices.retire()`; after
 * that a master publishes a new device key on its next start, while a linked
 * device (`mustRelink`) has to be linked again from the master.
 */
export class DeviceDetachedError extends WavvonError {
  override name = "DeviceDetachedError";
  constructor(
    readonly deviceId: string,
    readonly mustRelink: boolean,
    readonly idleDays?: number,
  ) {
    super(idleDays ? `this device was unlinked after ${idleDays} days without use` : "this device was unlinked");
  }
}

export type VoiceErrorKind =
  | "transport"
  | "refused"
  | "bad_frame"
  | "not_in_room"
  | "may_not_speak"
  | "packet_too_large"
  | "unknown_zone"
  | "bad_position";

export class VoiceError extends WavvonError {
  override name = "VoiceError";
  constructor(
    readonly kind: VoiceErrorKind,
    message: string,
  ) {
    super(message);
  }
}

export type DmErrorKind =
  | "not_signed_by_sender"
  | "not_for_this_device"
  | "unknown_device"
  | "device_blocked"
  | "identity_conflict"
  | "devices_changed"
  | "malformed"
  | "decryption_failed"
  | "no_session"
  | "too_many_skipped"
  | "not_direct"
  | "no_peer"
  | "peer_changed";

/** Why one DM could not be read or sent. Per message: a program keeps going. */
export class DmError extends WavvonError {
  override name = "DmError";
  constructor(
    readonly kind: DmErrorKind,
    message?: string,
  ) {
    super(message ?? kind.replaceAll("_", " "));
  }
}

export type BackupErrorKind = "unsupported_backup_format" | "decrypt_failed" | "unsupported_archive_format" | "archive_too_new";

/** A backup or archive file that is not ours, is too new, or did not open (wrong passphrase or damaged). */
export class BackupError extends WavvonError {
  override name = "BackupError";
  constructor(readonly kind: BackupErrorKind) {
    super(kind);
  }
}
