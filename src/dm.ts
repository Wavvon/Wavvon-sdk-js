// E2E DMs for a program (sdk-dm.md, multi-device-dms.md): every linked device
// reads and writes every conversation. A message is sealed once under a fresh
// key K, and K is wrapped in one slot per device of the peer and of this
// program's own other devices, each through a double ratchet between the two
// device keys. Nothing here falls back to plaintext when encryption is
// impossible: that is the separate, explicit `sendPlaintext`.

import { bytesToHex, hexToBytes } from "./bytes.js";
import type { WavvonClient } from "./client.js";
import { Devices, type DeviceEvent, type DeviceList, type KeyStore, type WireList } from "./deviceKeys.js";
import {
  decodeDmPlaintext,
  dmV3BodyOpen,
  dmV3BodySeal,
  dmV3SigningBytes,
  dmV3SlotOpen,
  dmV3SlotSeal,
  drInitiator,
  drNextSendKey,
  drReceive,
  drResponder,
  encodeDmPlaintext,
  federatedPlaintextDmSigningBytes,
  federatedPlaintextDmV2SigningBytes,
  generateMessageKey,
  verifyDmEnvelopeV3,
  type Attachment,
  type DmEnvelopeV3,
  type DmPlaintext,
  type DmSlot,
  type DrSession,
} from "./dmCrypto.js";
import { DmError, HubError, RecipientHasNoDevicesError, type WavvonError } from "./errors.js";
import { ControlRollbackError, IdentityConflictError, type ControlChain } from "./control.js";
import type { HistoryMessage } from "./history.js";
import { nowFrom } from "./hubHttp.js";
import { paginate } from "./pager.js";

/**
 * Where the device key, pins, ratchet sessions and the plaintext this device
 * has read or sent live. See `KeyStore`.
 */
export type DmStore = KeyStore;

export interface Conversation {
  id: string;
  /** `"dm"`: direct messages are 1:1 only. */
  conv_type: string;
  members: string[];
  /** The name of each member the hub knows one for, by key. An older hub sends none. */
  member_names?: Record<string, string>;
  created_at?: number;
  last_activity_at?: number;
}

/**
 * One message as read. `content` is per message: a program keeps going past
 * one it cannot read, and `error` says why (`not_for_this_device` for a
 * message sealed before this device was linked). A row the hub stored in the
 * clear has `encrypted === false`; what to do about that is the program's call.
 */
export interface DmMessage {
  id: string;
  conversationId: string;
  sender: string;
  senderName: string | null;
  createdAt: number;
  encrypted: boolean;
  /** The device that sent it, for an encrypted message. */
  senderDeviceId: string | null;
  content: DmPlaintext | null;
  error: WavvonError | null;
  deliveryFailed: boolean;
}

export interface Sent {
  id: string;
  createdAt: number;
  /** False when the message went out but our readable copy could not be stored. */
  stashed: boolean;
  /** How many devices the message was sealed to (the peer's and this program's other ones). */
  devices: number;
}

export interface SendOptions {
  /**
   * The message's id, a UUID the caller made. Keep it for every attempt at the
   * same message: the hub stores it once and answers a repeat with what is
   * stored. Absent: a new one for each call.
   */
  id?: string;
}

export interface MessagesPage {
  /** 1..=100, the hub's default when unset. */
  limit?: number;
  /** Page backwards: the `id` of the oldest message already held. */
  cursor?: string;
}

export interface DmsOptions {
  /** The device layer; default `client.devices()`. */
  devices?: Devices;
  /**
   * The key conversations know this program by. Default: what the hub's
   * session says.
   */
  canonicalPubkey?: string;
}

interface Row {
  id: string;
  conversation_id: string;
  sender: string;
  sender_name: string | null;
  content: string | null;
  created_at: number;
  attachments?: Attachment[];
  is_encrypted?: boolean;
  delivery_failed?: boolean;
  encrypted_envelope?: unknown;
}

const PLAIN_CACHE = 2048;
const SEEN_CAP = 4096;
const SEND_ATTEMPTS = 4;
const PLAINTEXT_SIGNER_CERT_CAP = "dms.plaintext.signercert";
const PLAINTEXT_V2_CAP = "dms.plaintext.v2";

interface Shared {
  chain: Promise<void>;
  plain: Map<string, DmPlaintext>;
  seen: Set<string>;
}
const shared = new WeakMap<object, Shared>();

function sharedFor(store: object): Shared {
  let s = shared.get(store);
  if (!s) shared.set(store, (s = { chain: Promise.resolve(), plain: new Map(), seen: new Set() }));
  return s;
}

function bounded<T>(set: Set<T>, v: T, cap: number): void {
  set.add(v);
  if (set.size > cap) set.delete(set.values().next().value as T);
}

/** Errors that belong to one message, not to the call that read it. */
function perMessage(e: unknown): e is WavvonError {
  return e instanceof DmError || e instanceof RecipientHasNoDevicesError || e instanceof IdentityConflictError || e instanceof ControlRollbackError;
}

const sessionKey = (conv: string, mine: string, theirs: string) => `dr3/${conv}/${mine}/${theirs}`;
const prevKey = (conv: string, mine: string, theirs: string) => `dr3prev/${conv}/${mine}/${theirs}`;

export class Dms {
  readonly devices: Devices;
  private readonly store: DmStore;

  /**
   * `client` is the hub the DMs live on: the program's home hub, not
   * whichever hub it is looking at. Several `Dms` over one store share their
   * locks and caches.
   */
  constructor(
    private readonly client: WavvonClient,
    private readonly opts: DmsOptions = {},
  ) {
    this.devices = opts.devices ?? client.devices();
    this.store = this.devices.store;
  }

  /** Device notices for the app to render; see `DeviceEvent`. */
  onEvent(fn: (e: DeviceEvent) => void): () => void {
    return this.devices.onEvent(fn);
  }

  private async me(): Promise<string> {
    return this.opts.canonicalPubkey ?? (await this.client.login()).canonicalPubkey;
  }

  private async locked<T>(fn: () => Promise<T>): Promise<T> {
    const s = sharedFor(this.store);
    const prev = s.chain;
    let release!: () => void;
    s.chain = new Promise<void>((r) => (release = r));
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private async load<T>(key: string): Promise<T | undefined> {
    const raw = await this.store.get(key);
    return raw === undefined ? undefined : (JSON.parse(raw) as T);
  }

  // ---- conversations ----

  async conversation(id: string): Promise<Conversation> {
    const res = await this.client.rest.GET("/conversations/{conversation_id}", {
      params: { path: { conversation_id: id } },
    });
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""), res.response.headers);
    return res.data as Conversation;
  }

  /** Every direct conversation, paged to exhaustion where the hub pages (`list.cursor.lists`). */
  async conversations(): Promise<Conversation[]> {
    const out: Conversation[] = [];
    const pages = paginate<Conversation>(
      async (cursor, limit) => {
        const res = await this.client.rest.GET("/conversations", {
          params: { query: { limit, cursor } as { limit?: number } },
        });
        if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""), res.response.headers);
        return (res.data ?? []) as Conversation[];
      },
      (c) => c.id,
      500,
      { supported: () => this.client.hasCapability("list.cursor.lists") },
    );
    for await (const c of pages) out.push(c);
    return out.filter(isDirect);
  }

  /**
   * A direct conversation with `member`; the hub adds the caller, and returns
   * the existing one rather than a duplicate. `via` is for a person on another
   * hub: where to reach them. `member` is their identity id.
   */
  async createConversation(member: string, via?: { hubUrl: string }): Promise<Conversation> {
    const res = await this.client.rest.POST("/conversations", {
      body: {
        members: [member],
        ...(via && { member_hubs: { [member]: via.hubUrl } }),
      },
    });
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""), res.response.headers);
    if (via) await this.devices.rememberPeer(member, via.hubUrl);
    return res.data as Conversation;
  }

  /** The other member of a direct conversation, held to the one first seen. */
  private async peerOf(c: Conversation, me: string): Promise<string> {
    const others = [...new Set(c.members)].filter((m) => m !== me);
    if (others.length !== 1) throw new DmError("no_peer", "the conversation does not name exactly one other member");
    const key = `peer/${c.id}`;
    const pinned = await this.store.get(key);
    if (pinned !== undefined && pinned !== others[0]) throw new DmError("peer_changed", "the conversation's other member changed");
    if (pinned === undefined) await this.store.set(key, others[0]!);
    return others[0]!;
  }

  /**
   * Whether the conversation is blocked by an identity conflict (two
   * transfers of the peer's identity: the whole-conversation warning); null
   * when it is not. A failed lookup is not a conflict: sending checks again
   * and refuses then.
   */
  async peerIdentityConflict(c: Conversation): Promise<IdentityConflictError | null> {
    const me = await this.me();
    const peer = c.members.find((m) => m !== me);
    if (!peer) return null;
    try {
      await this.devices.list(peer);
      return null;
    } catch (e) {
      return e instanceof IdentityConflictError ? e : null;
    }
  }

  /** The user checked with the peer out of band and accepts the identity chain served now. */
  acceptIdentityHead(identityId: string): Promise<void> {
    return this.devices.acceptIdentityHead(identityId);
  }

  /** The user checked and accepts the new key of one known device. */
  acceptDeviceKey(identityId: string, deviceId: string): Promise<void> {
    return this.devices.acceptDeviceKey(identityId, deviceId);
  }

  // ---- send ----

  sendText(conv: string, text: string, opts: SendOptions = {}): Promise<Sent> {
    return this.send(conv, { content: text }, opts);
  }

  /**
   * Seals the message once and wraps its key for every live device of the
   * peer and of this program's other devices, then sends, naming the blocked
   * devices (a known device id whose key changed) as left out so the hub
   * accepts the send without a slot for them. A `devices_changed`
   * answer refreshes the lists and seals again. Throws
   * `RecipientHasNoDevicesError`, `IdentityConflictError` or a hub error rather
   * than ever sending in the clear.
   */
  async send(conv: string, message: DmPlaintext, opts: SendOptions = {}): Promise<Sent> {
    await this.client.requireCapability("dms.devices");
    await this.devices.ensurePublished();
    const me = await this.me();
    const c = await this.conversation(conv);
    if (!isDirect(c)) throw new DmError("not_direct", "not a direct conversation");
    const peer = await this.peerOf(c, me);
    await this.dropLegacy(conv);
    const id = this.client.identity;
    const cert = this.devices.ownCert();
    let messageId: string = opts.id ?? crypto.randomUUID();
    let fresh = false;
    for (let attempt = 0; attempt < SEND_ATTEMPTS; attempt++) {
      const mine = await this.devices.list(this.devices.ownIdentity, { fresh });
      const theirs = await this.devices.list(peer, { fresh });
      const { envelope, leftOut } = await this.locked(() => this.seal(c.id, me, messageId, message, mine, theirs, peer));
      envelope.signer_cert = cert;
      envelope.signature_hex = bytesToHex(
        id.sign(dmV3SigningBytes(envelope.conv_id, envelope.message_id, envelope.sender_device_id, envelope.body_nonce_hex, envelope.body_ct_hex, envelope.slots)),
      );
      // A ratchet cannot read its own output: keep what we send, and before
      // the hub is asked, since the answer may be what gets lost.
      const own = `own/${messageId}`;
      let stashed = true;
      let isNew = false;
      try {
        isNew = !(await this.store.get(own));
        await this.store.set(own, new TextDecoder().decode(encodeDmPlaintext(message)));
      } catch {
        stashed = false;
      }
      const res = await this.client.rest.POST("/conversations/{conversation_id}/messages", {
        params: { path: { conversation_id: conv } },
        body: { encrypted_envelope: envelope, left_out_devices: leftOut } as never,
        parseAs: "text",
      });
      if (res.response.status === 409) {
        // openapi-fetch hands back a JSON error body already parsed.
        const body = typeof res.error === "string" ? res.error : JSON.stringify(res.error ?? "");
        // `message_id_taken` on a hub before 0.13.
        if (body.includes("id_taken")) {
          // The id is another message's: ours must not be read in its place.
          if (isNew) await this.store.delete?.(own);
          if (!opts.id) {
            messageId = crypto.randomUUID();
            continue;
          }
        }
        let parsed: { error?: string; masters?: Record<string, WireList> } = {};
        try {
          parsed = ((typeof res.error === "string" ? JSON.parse(res.error) : res.error) ?? {}) as typeof parsed;
        } catch {
          // not the devices_changed shape
        }
        if (parsed.error === "devices_changed") {
          await this.devices.ingestFromConflict(parsed.masters ?? {});
          fresh = true;
          continue;
        }
        throw new HubError(409, body, res.response.headers);
      }
      if (!res.response.ok) throw new HubError(res.response.status, String(res.error ?? ""), res.response.headers);
      const m = JSON.parse(String(res.data)) as { id: string; created_at: number };
      return { id: m.id, createdAt: m.created_at, stashed, devices: envelope.slots.length };
    }
    throw new DmError("devices_changed", "the device lists kept changing while sending");
  }

  private async seal(
    conv: string,
    me: string,
    messageId: string,
    message: DmPlaintext,
    mine: DeviceList,
    theirs: DeviceList,
    peer: string,
  ): Promise<{ envelope: DmEnvelopeV3; leftOut: string[] }> {
    const own = await this.devices.ownKey();
    const secret = await this.devices.ownSecret();
    const peerTargets = theirs.devices.filter((d) => !d.blocked);
    if (!peerTargets.length) throw new RecipientHasNoDevicesError(peer);
    const ownOthers = mine.devices.filter((d) => d.record.device_id !== own.deviceId);
    const targets = [...peerTargets, ...ownOthers.filter((d) => !d.blocked)];
    const leftOut = [...theirs.devices, ...ownOthers].filter((d) => d.blocked).map((d) => d.record.device_id);
    const key = generateMessageKey();
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const body = dmV3BodySeal(key, nonce, conv, messageId, encodeDmPlaintext(message));
    const slots: DmSlot[] = [];
    for (const t of targets) {
      const theirId = t.record.device_id;
      const sk = sessionKey(conv, own.deviceId, theirId);
      let session = await this.load<DrSession>(sk);
      session ??= drInitiator(secret, hexToBytes(t.record.dh_pubkey_hex), conv);
      const step = drNextSendKey(session);
      // Persisted before the POST: a key is never used twice, and a failed
      // send leaves a gap the receiver skips over.
      await this.store.set(sk, JSON.stringify(step.session));
      slots.push({
        device_id: theirId,
        dh_pubkey_hex: session.dhsPub,
        message_index: step.index,
        prev_count: step.prev,
        key_ct_hex: bytesToHex(dmV3SlotSeal(step.messageKey, key)),
      });
    }
    const envelope: DmEnvelopeV3 = {
      v: 3,
      conv_id: conv,
      message_id: messageId,
      sender_pubkey: me,
      sender_device_id: own.deviceId,
      body_nonce_hex: bytesToHex(nonce),
      body_ct_hex: bytesToHex(body),
      slots,
      signature_hex: "",
    };
    return { envelope, leftOut };
  }

  /** Sessions of the shared-key model are deleted: they can never be read again. */
  private async dropLegacy(conv: string): Promise<void> {
    if (!this.store.delete) return;
    await this.store.delete(`dr/${conv}`);
    await this.store.delete(`dr-alt/${conv}`);
  }

  /**
   * The explicit, signed plaintext DM. Whether to ever call it is the
   * program's decision; `send` never does. A device signing with a key other
   * than the canonical one sends its cert where the hub takes it, and
   * otherwise sends unsigned (a recipient on another hub refuses that).
   */
  async sendPlaintext(conv: string, content: string, attachments?: Attachment[], opts: SendOptions = {}): Promise<Sent> {
    const me = await this.me();
    const c = await this.conversation(conv);
    const id = this.client.identity;
    const v2 = await this.client.hasCapability(PLAINTEXT_V2_CAP);
    const asSelf = id.publicKey === me;
    const cert = id.subkeyCert;
    const certOk = !asSelf && !!cert && (await this.client.hasCapability(PLAINTEXT_SIGNER_CERT_CAP));
    const messageId = opts.id ?? crypto.randomUUID();
    const signs = asSelf || certOk;
    // The hub refuses a time far from its own clock, and this device's may be off.
    const createdAt = v2 && signs ? nowFrom(await this.client.info(true)) : 0;
    const signed = v2
      ? federatedPlaintextDmV2SigningBytes(conv, c.conv_type, content, messageId, createdAt, c.members)
      : federatedPlaintextDmSigningBytes(conv, c.conv_type, content);
    const signature = signs ? bytesToHex(id.sign(signed)) : undefined;
    const res = await this.client.rest.POST("/conversations/{conversation_id}/messages", {
      params: { path: { conversation_id: conv } },
      body: {
        content,
        attachments,
        plaintext_signature: signature,
        plaintext_signer_cert: certOk ? cert : undefined,
        message_id: messageId,
        ...(signature && v2 ? { created_at: createdAt } : {}),
      } as never,
    });
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""), res.response.headers);
    const m = res.data as { id: string; created_at: number };
    return { id: m.id, createdAt: m.created_at, stashed: false, devices: 0 };
  }

  // ---- receive ----

  /**
   * A page of a conversation, oldest first, each message decrypted. A
   * transient hub failure is the call's error; a message that cannot be read
   * carries its `error`.
   */
  async messages(conv: string, page: MessagesPage = {}): Promise<DmMessage[]> {
    const rows = await this.rows(conv, page);
    const me = await this.me();
    const out: DmMessage[] = [];
    for (const row of rows) out.push(await this.read(conv, row, me));
    return out;
  }

  /**
   * Messages this handle has not returned yet, oldest first. The first call
   * for a conversation returns its newest page, so a program that wants only
   * what arrives from now on calls `skipExisting` first. The hub's `dm` event
   * says a message arrived; this fetches it.
   */
  async poll(conv: string): Promise<DmMessage[]> {
    const seen = sharedFor(this.store).seen;
    const me = await this.me();
    const out: DmMessage[] = [];
    for (const row of await this.rows(conv, { limit: 100 })) {
      if (seen.has(row.id)) continue;
      out.push(await this.read(conv, row, me));
      bounded(seen, row.id, SEEN_CAP);
    }
    return out;
  }

  /** Marks what is in the conversation now as delivered, without decrypting it. */
  async skipExisting(conv: string): Promise<void> {
    const seen = sharedFor(this.store).seen;
    for (const row of await this.rows(conv, { limit: 100 })) bounded(seen, row.id, SEEN_CAP);
  }

  /**
   * History handed over at pairing (`PairedDevice.history`): each message is
   * kept by `message_id`, and the rows the hub lists render from it where
   * this device has no slot.
   */
  async importHistory(messages: HistoryMessage[]): Promise<number> {
    let n = 0;
    for (const m of messages) {
      await this.store.set(`hist/${m.message_id}`, JSON.stringify({ content: m.content, attachments: m.attachments }));
      n++;
    }
    return n;
  }

  /**
   * What this device can show of its conversations, for "Transfer message
   * history" when pairing a new device (`approvePairing({ history })`). Pages
   * through every direct conversation (or `convs`); a message this device
   * cannot read is left out.
   */
  async exportHistory(convs?: string[]): Promise<HistoryMessage[]> {
    const ids = convs ?? (await this.conversations()).map((c) => c.id);
    const me = await this.me();
    const out: HistoryMessage[] = [];
    for (const conv of ids) {
      let cursor: string | undefined;
      for (;;) {
        const rows = await this.rows(conv, { limit: 100, cursor });
        if (!rows.length) break;
        for (const row of rows) {
          const m = await this.read(conv, row, me);
          if (!m.content) continue;
          const h: HistoryMessage = { conv_id: conv, message_id: m.id, sender: m.sender, created_at: m.createdAt, content: m.content.content };
          if (m.content.attachments?.length) h.attachments = m.content.attachments;
          out.push(h);
        }
        if (rows.length < 100) break;
        cursor = rows.reduce((a, r) => (r.created_at < a.created_at ? r : a)).id;
      }
    }
    return out;
  }

  private async rows(conv: string, page: MessagesPage): Promise<Row[]> {
    const res = await this.client.rest.GET("/conversations/{conversation_id}/messages", {
      params: { path: { conversation_id: conv }, query: { limit: page.limit, cursor: page.cursor } },
    });
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""), res.response.headers);
    return (res.data ?? []) as unknown as Row[];
  }

  private async read(conv: string, row: Row, me: string): Promise<DmMessage> {
    const encrypted = !!row.is_encrypted || !!row.encrypted_envelope;
    const env = row.encrypted_envelope as Partial<DmEnvelopeV3> | null | undefined;
    let content: DmPlaintext | null = null;
    let error: WavvonError | null = null;
    try {
      content = await this.open(conv, row, me, encrypted);
    } catch (e) {
      if (!perMessage(e)) throw e;
      error = e;
    }
    return {
      id: row.id,
      conversationId: row.conversation_id,
      sender: row.sender,
      senderName: row.sender_name,
      createdAt: row.created_at,
      encrypted,
      senderDeviceId: typeof env?.sender_device_id === "string" ? env.sender_device_id : null,
      content,
      error,
      deliveryFailed: !!row.delivery_failed,
    };
  }

  private async stored(key: string): Promise<DmPlaintext | undefined> {
    const raw = await this.store.get(key);
    return raw === undefined ? undefined : decodeDmPlaintext(new TextEncoder().encode(raw));
  }

  private async open(conv: string, row: Row, me: string, encrypted: boolean): Promise<DmPlaintext> {
    if (!encrypted) return { content: row.content ?? "", attachments: row.attachments?.length ? row.attachments : undefined };
    const hit = await this.alreadyRead(row.id);
    if (hit) return hit;
    try {
      return await this.decrypt(conv, row, me);
    } catch (e) {
      // Sent before this device was linked: the history handed over at pairing has it.
      const imported = await this.stored(`hist/${row.id}`);
      if (imported) return imported;
      throw e;
    }
  }

  private async alreadyRead(id: string): Promise<DmPlaintext | undefined> {
    return sharedFor(this.store).plain.get(id) ?? (await this.stored(`own/${id}`)) ?? (await this.stored(`rx/${id}`));
  }

  private async keepRead(id: string, plain: DmPlaintext): Promise<void> {
    const { plain: cache } = sharedFor(this.store);
    cache.set(id, plain);
    if (cache.size > PLAIN_CACHE) cache.delete(cache.keys().next().value as string);
    try {
      await this.store.set(`rx/${id}`, JSON.stringify(plain));
    } catch {
      // the in-memory copy still serves this run
    }
  }

  private async decrypt(conv: string, row: Row, me: string): Promise<DmPlaintext> {
    const env = row.encrypted_envelope as DmEnvelopeV3 | null | undefined;
    if (!env) throw new DmError("malformed", "the hub sent an encrypted message without its envelope");
    if (env.v !== 3) throw new DmError("malformed", "not an envelope v3");
    if (env.message_id !== row.id) throw new DmError("not_signed_by_sender");
    const senderChain = env.signer_cert ? await this.senderChain(row.sender, me) : undefined;
    if (!verifyDmEnvelopeV3(conv, env, row.sender, senderChain)) throw new DmError("not_signed_by_sender");
    const own = await this.devices.ownKey();
    if (row.sender === me && env.sender_device_id === own.deviceId) {
      throw new DmError("not_for_this_device", "sent from this device, and its copy is gone");
    }
    const sender = await this.senderDevice(row.sender, me, env);
    const slot = env.slots.find((x) => x.device_id === own.deviceId);
    if (!slot) throw new DmError("not_for_this_device");
    let ct: Uint8Array, nonce: Uint8Array;
    try {
      ct = hexToBytes(env.body_ct_hex);
      nonce = hexToBytes(env.body_nonce_hex);
    } catch {
      throw new DmError("malformed", "body hex");
    }
    // A ratchet message key is spent by its first read, so the plaintext is
    // kept before the lock goes: a second read at the same moment finds it.
    return this.locked(async () => {
      const read = await this.alreadyRead(row.id);
      if (read) return read;
      const k = await this.openSlot(conv, own.deviceId, env.sender_device_id, sender.dh, slot);
      const plain = decodeDmPlaintext(dmV3BodyOpen(k, nonce, conv, env.message_id, ct));
      await this.keepRead(row.id, plain);
      return plain;
    });
  }

  /** The sender's chain as pinned (refreshed through its device list), to check an envelope's cert against. */
  private async senderChain(sender: string, me: string): Promise<ControlChain> {
    const id = sender === me ? this.devices.ownIdentity : sender;
    try {
      return (await this.devices.list(id)).chain;
    } catch (e) {
      if (e instanceof IdentityConflictError) throw new DmError("identity_conflict", e.message);
      if (!(e instanceof RecipientHasNoDevicesError) && !(e instanceof ControlRollbackError)) throw e;
    }
    const pinned = await this.devices.pinnedChain(id);
    if (!pinned) throw new DmError("unknown_device");
    return pinned;
  }

  /**
   * The sending device's DM key: it must be a device of the sender's identity,
   * signed for by the key that signed the envelope, and not one whose key
   * changed. A device that has left the list since is read from its pin.
   */
  private async senderDevice(sender: string, me: string, env: DmEnvelopeV3): Promise<{ dh: string }> {
    const identityId = sender === me ? this.devices.ownIdentity : sender;
    let list: DeviceList | undefined;
    try {
      list = await this.devices.list(identityId);
    } catch (e) {
      if (e instanceof IdentityConflictError) throw new DmError("identity_conflict", e.message);
      if (!(e instanceof RecipientHasNoDevicesError)) throw e;
    }
    const signer = env.signer_cert?.subkey_pubkey ?? sender;
    if (env.signer_cert && env.signer_cert.identity_id !== identityId) throw new DmError("not_signed_by_sender", "the envelope is certified for another identity");
    const live = list?.devices.find((d) => d.record.device_id === env.sender_device_id);
    if (live) {
      if (live.blocked) throw new DmError("device_blocked", "the sending device's key changed");
      if (live.record.signer_pubkey !== signer) throw new DmError("not_signed_by_sender", "signed by a key that is not the sending device's");
      return { dh: live.record.dh_pubkey_hex };
    }
    const gone = list?.detached.find((d) => d.record.device_id === env.sender_device_id)?.record;
    const pin = await this.devices.pinnedDevice(identityId, env.sender_device_id);
    if (gone && (!pin || pin.dh === gone.dh_pubkey_hex) && gone.signer_pubkey === signer) return { dh: gone.dh_pubkey_hex };
    if (pin && !pin.blocked && (pin.signer === undefined || pin.signer === signer)) return { dh: pin.dh };
    throw new DmError("unknown_device");
  }

  private async openSlot(conv: string, mine: string, theirs: string, theirDh: string, slot: DmSlot): Promise<Uint8Array> {
    const secret = await this.devices.ownSecret();
    let keyCt: Uint8Array;
    try {
      keyCt = hexToBytes(slot.key_ct_hex);
    } catch {
      throw new DmError("malformed", "key_ct_hex");
    }
    const open = (mk: Uint8Array) => dmV3SlotOpen(mk, keyCt);
    const sk = sessionKey(conv, mine, theirs);
    const pk = prevKey(conv, mine, theirs);
    const current = await this.load<DrSession>(sk);
    const previous = await this.load<DrSession>(pk);
    let failure: DmError | undefined;
    const attempt = (s: DrSession) => {
      try {
        return drReceive(s, slot.dh_pubkey_hex, slot.message_index, slot.prev_count, open);
      } catch (e) {
        if (!(e instanceof DmError)) throw e;
        failure ??= e;
        return undefined;
      }
    };
    if (current) {
      const r = attempt(current);
      if (r) {
        await this.store.set(sk, JSON.stringify(r.session));
        return r.value;
      }
    }
    if (previous) {
      const r = attempt(previous);
      if (r) {
        await this.store.set(pk, JSON.stringify(r.session));
        return r.value;
      }
    }
    // A chain that never took a DH-ratchet step is a fresh start from the two
    // device keys: the first message of this pair, or both sides starting at
    // once, where the incoming session is adopted and ours kept for what is in flight.
    if (slot.prev_count === 0 && current?.dhr !== slot.dh_pubkey_hex && previous?.dhr !== slot.dh_pubkey_hex) {
      const r = attempt(drResponder(secret, hexToBytes(theirDh), conv, slot.dh_pubkey_hex));
      if (r) {
        if (current) await this.store.set(pk, JSON.stringify(current));
        await this.store.set(sk, JSON.stringify(r.session));
        return r.value;
      }
    }
    throw failure ?? new DmError("decryption_failed");
  }
}

function isDirect(c: Pick<Conversation, "conv_type" | "members">): boolean {
  return c.conv_type === "dm" && c.members.length === 2;
}
