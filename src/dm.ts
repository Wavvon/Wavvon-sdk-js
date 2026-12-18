// E2E DMs for a program (sdk-dm.md): 1:1 double ratchet (v2 send, v2 and v1
// receive). Nothing here falls back to plaintext when encryption is
// impossible: that is the separate, explicit `sendPlaintext`.

import { bytesToHex, hexToBytes } from "./bytes.js";
import type { WavvonClient } from "./client.js";
import { acceptDhKey, peerDhKey, type DhPinStore } from "./dh.js";
import {
  decodeDmPlaintext,
  drInitiator,
  drOpen,
  drResponder,
  drSeal,
  drEnvelopeSigningBytes,
  encodeDmPlaintext,
  federatedPlaintextDmSigningBytes,
  federatedPlaintextDmV2SigningBytes,
  openDmV1,
  verifyDmEnvelope,
  type Attachment,
  type DhFn,
  type DmEnvelope,
  type DmPlaintext,
  type DrSession,
} from "./dmCrypto.js";
import {
  DhKeyChangedError,
  DhKeyUnsignedError,
  DmError,
  HubError,
  RecipientHasNoKeyError,
  type WavvonError,
} from "./errors.js";
import { paginate } from "./pager.js";

/**
 * Where ratchet sessions, pinned peer DH keys, each conversation's pinned peer
 * and the program's own sent plaintext live (keys `dr/<conv>`, `dh-pin/<pubkey>`,
 * `peer/<conv>`, `own/<messageId>`). A `Map` is the in-memory default and
 * loses every conversation on restart; a program that wants to keep reading
 * passes a persistent one. Writes of one session are serialised by the SDK.
 */
export interface DmStore extends DhPinStore {
  delete?(key: string): unknown;
}

export interface Conversation {
  id: string;
  /** `"dm"`: direct messages are 1:1 only. */
  conv_type: string;
  members: string[];
  created_at?: number;
  last_activity_at?: number;
}

/**
 * One message as read. `content` is per message: a program keeps going past
 * one it cannot read, and `error` says why. A row the hub stored in the clear
 * has `encrypted === false`; what to do about that is the program's call.
 */
export interface DmMessage {
  id: string;
  conversationId: string;
  sender: string;
  senderName: string | null;
  createdAt: number;
  encrypted: boolean;
  content: DmPlaintext | null;
  error: WavvonError | null;
  deliveryFailed: boolean;
}

export interface Sent {
  id: string;
  createdAt: number;
  /** False when the message went out but our readable copy could not be stored. */
  stashed: boolean;
}

export interface MessagesPage {
  /** 1..=100, the hub's default when unset. */
  limit?: number;
  /** Page backwards: the `id` of the oldest message already held. */
  cursor?: string;
}

export interface DmsOptions {
  store?: DmStore;
  /**
   * The key conversations know this program by (a paired device's master).
   * Default: what the hub's session says.
   */
  canonicalPubkey?: string;
  /** Where peers' DH keys are looked up. Default: the DM hub's own client. */
  keyClient?: WavvonClient;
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
const PLAINTEXT_SIGNER_CERT_CAP = "dms.plaintext.signercert";
const PLAINTEXT_V2_CAP = "dms.plaintext.v2";

// A ratchet message key is used once, so reading a message twice needs the
// plaintext kept from the first read; bounded, and a restart forgets it.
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
  return (
    e instanceof DmError ||
    e instanceof RecipientHasNoKeyError ||
    e instanceof DhKeyChangedError ||
    e instanceof DhKeyUnsignedError
  );
}

export class Dms {
  private readonly store: DmStore;
  private readonly keyClient: WavvonClient;

  /**
   * `client` is the hub the DMs live on: the program's home hub, not
   * whichever hub it is looking at. Several `Dms` over one store share their
   * locks and caches.
   */
  constructor(
    private readonly client: WavvonClient,
    private readonly opts: DmsOptions = {},
  ) {
    this.store = opts.store ?? new Map<string, string>();
    this.keyClient = opts.keyClient ?? client;
  }

  private async me(): Promise<string> {
    return this.opts.canonicalPubkey ?? (await this.client.login()).canonicalPubkey;
  }

  private dh(): DhFn {
    const dh = this.client.identity.dh;
    if (!dh) throw new TypeError("this Identity has no DH key; build it with identityFromSeed or deviceIdentity");
    return dh;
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
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""));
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
        if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""));
        return (res.data ?? []) as Conversation[];
      },
      (c) => c.id,
      500,
      { supported: () => this.client.hasCapability("list.cursor.lists") },
    );
    for await (const c of pages) out.push(c);
    // Direct messages are 1:1 only: a group an older hub still holds is not listed.
    return out.filter(isDirect);
  }

  /**
   * A direct conversation with `member`; the hub adds the caller, and returns
   * the existing one rather than a duplicate. `via` is for a person on another
   * hub: where to reach them and, when known, their master key.
   */
  async createConversation(member: string, via?: { hubUrl: string; masterPubkey?: string }): Promise<Conversation> {
    const res = await this.client.rest.POST("/conversations", {
      body: {
        members: [member],
        ...(via && { member_hubs: { [member]: via.hubUrl } }),
        ...(via?.masterPubkey && { member_masters: { [member]: via.masterPubkey } }),
      },
    });
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""));
    return res.data as Conversation;
  }

  // ---- peer keys ----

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
   * The peer of `c` when their DH key changed since it was pinned, for a
   * warning on opening a conversation; null otherwise. A failed lookup is not
   * a change: sending checks again and refuses then.
   */
  async peerKeyChanged(c: Conversation): Promise<string | null> {
    const me = await this.me();
    const peer = c.members.find((m) => m !== me);
    if (!peer) return null;
    try {
      await peerDhKey(this.keyClient, this.store, peer);
      return null;
    } catch (e) {
      return e instanceof DhKeyChangedError ? peer : null;
    }
  }

  /** The user checked with `pubkey` and accepts the key the hub now holds. */
  acceptDhKey(pubkey: string): Promise<void> {
    return acceptDhKey(this.keyClient, this.store, pubkey);
  }

  // ---- send ----

  sendText(conv: string, text: string): Promise<Sent> {
    return this.send(conv, { content: text });
  }

  /**
   * Encrypts with the double ratchet and sends. Throws `RecipientHasNoKeyError`,
   * `DhKeyChangedError` or a hub error rather than ever sending in the clear.
   */
  async send(conv: string, message: DmPlaintext): Promise<Sent> {
    const me = await this.me();
    const c = await this.conversation(conv);
    if (!isDirect(c)) throw new DmError("not_direct", "not a direct conversation");
    const body = await this.locked(async () => this.sealDr(c, me, message));
    const sent = await this.post(conv, { encrypted_envelope: body });
    // A ratchet cannot read its own output: keep what we sent.
    let stashed = true;
    try {
      await this.store.set(`own/${sent.id}`, JSON.stringify({ content: message.content, attachments: message.attachments }));
    } catch {
      stashed = false;
    }
    return { ...sent, stashed };
  }

  /**
   * The explicit, signed plaintext DM. Whether to ever call it is the
   * program's decision; `send` never does. A device signing with a key other
   * than the canonical one sends its cert where the hub takes it, and
   * otherwise sends unsigned (a recipient on another hub refuses that).
   */
  async sendPlaintext(conv: string, content: string, attachments?: Attachment[]): Promise<Sent> {
    const me = await this.me();
    const c = await this.conversation(conv);
    const id = this.client.identity;
    const v2 = await this.client.hasCapability(PLAINTEXT_V2_CAP);
    const asSelf = id.publicKey === me;
    const cert = id.subkeyCert;
    const certOk = !asSelf && !!cert && (await this.client.hasCapability(PLAINTEXT_SIGNER_CERT_CAP));
    const messageId = v2 ? crypto.randomUUID() : undefined;
    const createdAt = v2 ? Math.floor(Date.now() / 1000) : undefined;
    const signed = v2
      ? federatedPlaintextDmV2SigningBytes(conv, c.conv_type, content, messageId!, createdAt!, c.members)
      : federatedPlaintextDmSigningBytes(conv, c.conv_type, content);
    const signature = asSelf || certOk ? bytesToHex(id.sign(signed)) : undefined;
    const sent = await this.post(conv, {
      content,
      attachments,
      plaintext_signature: signature,
      plaintext_signer_cert: certOk ? cert : undefined,
      ...(signature && v2 ? { message_id: messageId, created_at: createdAt } : {}),
    });
    return { ...sent, stashed: false };
  }

  private async post(conv: string, body: object): Promise<{ id: string; createdAt: number }> {
    const res = await this.client.rest.POST("/conversations/{conversation_id}/messages", {
      params: { path: { conversation_id: conv } },
      body: body as never,
    });
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""));
    const m = res.data as { id: string; created_at: number };
    return { id: m.id, createdAt: m.created_at };
  }

  private async sealDr(c: Conversation, me: string, message: DmPlaintext): Promise<object> {
    const peer = await this.peerOf(c, me);
    const key = `dr/${c.id}`;
    let session = await this.load<DrSession>(key);
    if (!session) {
      const their = await peerDhKey(this.keyClient, this.store, peer);
      session = drInitiator(this.dh(), their, c.id);
    } else {
      // The session no longer needs the key, but the pin still decides whether
      // anything may be sent: a changed key refuses here as on the first send.
      // A key that is gone is not a change; the session goes on.
      try {
        await peerDhKey(this.keyClient, this.store, peer);
      } catch (e) {
        if (!(e instanceof RecipientHasNoKeyError)) throw e;
      }
    }
    const id = this.client.identity;
    if (id.publicKey !== me && !id.subkeyCert) {
      throw new TypeError("the signing key is not the canonical key and the identity has no subkey cert");
    }
    const dhPub = session.dhsPub;
    const sealed = drSeal(session, encodeDmPlaintext(message));
    // Persisted before the POST: a key is never used twice, and a failed send
    // leaves a gap the receiver skips over.
    await this.store.set(key, JSON.stringify(sealed.session));
    const ctHex = bytesToHex(sealed.ciphertext);
    const envelope: DmEnvelope = {
      sender_pubkey: me,
      conv_id: c.id,
      ciphertext_hex: ctHex,
      nonce_hex: "",
      dh_pubkey_hex: dhPub,
      signature_hex: bytesToHex(id.sign(drEnvelopeSigningBytes(c.id, sealed.index, sealed.prev, ctHex, dhPub))),
      v: 2,
      message_index: sealed.index,
      prev_count: sealed.prev,
    };
    if (id.publicKey !== me && id.subkeyCert) envelope.signer_cert = id.subkeyCert;
    return envelope;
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

  private async rows(conv: string, page: MessagesPage): Promise<Row[]> {
    const res = await this.client.rest.GET("/conversations/{conversation_id}/messages", {
      params: { path: { conversation_id: conv }, query: { limit: page.limit, cursor: page.cursor } },
    });
    if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""));
    return (res.data ?? []) as unknown as Row[];
  }

  private async read(conv: string, row: Row, me: string): Promise<DmMessage> {
    const encrypted = !!row.is_encrypted || !!row.encrypted_envelope;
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
      content,
      error,
      deliveryFailed: !!row.delivery_failed,
    };
  }

  private async open(conv: string, row: Row, me: string, encrypted: boolean): Promise<DmPlaintext> {
    if (!encrypted) return { content: row.content ?? "", attachments: row.attachments?.length ? row.attachments : undefined };
    const s = sharedFor(this.store);
    const hit = s.plain.get(row.id);
    if (hit) return hit;
    if (row.sender === me) {
      const own = await this.store.get(`own/${row.id}`);
      if (own === undefined) throw new DmError("own_message", "sent from another device, or this store was cleared");
      return decodeDmPlaintext(new TextEncoder().encode(own));
    }
    const env = row.encrypted_envelope as DmEnvelope | null | undefined;
    if (!env) throw new DmError("malformed", "the hub sent an encrypted message without its envelope");
    const masterKey = `master/${row.sender}`;
    const pinnedMaster = await this.store.get(masterKey);
    if (!verifyDmEnvelope(conv, env, row.sender, pinnedMaster)) throw new DmError("not_signed_by_sender");
    const certMaster = env.signer_cert?.master_pubkey;
    if (certMaster && certMaster !== row.sender && pinnedMaster === undefined) await this.store.set(masterKey, certMaster);
    const plain = await this.locked(async () => {
      const bytes = env.v === 2 ? await this.openDr(conv, env, row.sender) : this.openV1(conv, env);
      return decodeDmPlaintext(bytes);
    });
    s.plain.set(row.id, plain);
    if (s.plain.size > PLAIN_CACHE) s.plain.delete(s.plain.keys().next().value as string);
    return plain;
  }

  private openV1(conv: string, env: DmEnvelope): Uint8Array {
    let their: Uint8Array;
    try {
      their = hexToBytes(env.dh_pubkey_hex);
    } catch {
      throw new DmError("malformed", "dh_pubkey_hex");
    }
    if (their.length !== 32) throw new DmError("malformed", "dh_pubkey_hex");
    return openDmV1(this.dh()(their), conv, env.nonce_hex, env.ciphertext_hex);
  }

  private async openDr(conv: string, env: DmEnvelope, sender: string): Promise<Uint8Array> {
    const key = `dr/${conv}`;
    let session = await this.load<DrSession>(key);
    if (!session) {
      // First inbound message of a conversation this side never sent in.
      const their = await peerDhKey(this.keyClient, this.store, sender);
      session = drResponder(this.dh(), their, conv, env.dh_pubkey_hex);
    }
    let ct: Uint8Array;
    try {
      ct = hexToBytes(env.ciphertext_hex);
    } catch {
      throw new DmError("malformed", "ciphertext_hex");
    }
    const opened = drOpen(session, env.dh_pubkey_hex, env.message_index ?? -1, env.prev_count ?? 0, ct);
    await this.store.set(key, JSON.stringify(opened.session));
    return opened.plaintext;
  }
}

function isDirect(c: Pick<Conversation, "conv_type" | "members">): boolean {
  return c.conv_type === "dm" && c.members.length === 2;
}
