// Recovery by guardians over REST (identity-recovery-guardians.md,
// identity-recovery-flow.md): the master sets up the guardians and signs the
// policy; a recovering device opens a request, proves factors, waits, and
// completes it with a recovery record; the master can cancel; a friend
// approves; a hub admin decides. The SDK exposes the actions; the program
// decides when to take them.

import { bytesToHex } from "./bytes.js";
import { ok, type WavvonClient } from "./client.js";
import {
  ControlChainError,
  buildRecoveryRecord,
  seedSigner,
  type ControlChain,
  type ControlRecord,
} from "./control.js";
import { getControlChain, postControlChain, type ControlAnswer } from "./controlRest.js";
import { toEveryHub, type FanOut } from "./devices.js";
import { WavvonError } from "./errors.js";
import { getHomeHubDesignation, homeHubListHash, type HomeHubList } from "./homeHub.js";
import { fromEveryHub, hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { IdentityKeys } from "./identityKeys.js";
import {
  buildGuardianAcceptance,
  buildGuardianApproval,
  buildRecoveryRequest,
  friendCommitment,
  recoveryEvidenceHash,
  recoveryPolicyHash,
  recoveryRequestHash,
  recoveryCancelSigningBytes,
  verifyGuardianAcceptance,
  type Factor,
  type FactorProof,
  type GuardianAcceptance,
  type GuardianApproval,
  type PolicyHub,
  type RecoveryCancel,
  type RecoveryEvidence,
  type RecoveryPhrase,
  type RecoveryPolicy,
  type RecoveryRequest,
  type RecoveryVouch,
} from "./recoveryWire.js";
import { parsePasskeyDatum, type PasskeyCredential } from "./webauthn.js";

const now = () => Math.floor(Date.now() / 1000);
const trim = (u: string) => u.replace(/\/+$/, "");
const random32 = () => crypto.getRandomValues(new Uint8Array(32));

// ---- reading ----

export interface RecoveryLookupHit {
  identity_id: string;
  policy_sequence: number;
}

/** The identities whose policy holds this recovery phrase (by its public key). For a device that has only the words. */
export async function lookupRecoveryPhrase(hub: HubTarget, phrase: RecoveryPhrase | string, opts?: HubCallOptions): Promise<RecoveryLookupHit[]> {
  const key = typeof phrase === "string" ? phrase : phrase.publicKey;
  return (await hubCall(hub, `/identity/recovery-lookup?phrase_pubkey=${key}`, {}, opts)).json() as Promise<RecoveryLookupHit[]>;
}

/** The policy a hub holds, or `null`. Verify it with the chain: `chain.verifySignedRecord(p.control_seq, recoveryPolicySigningBytes(p), p.signature)`. */
export async function getRecoveryPolicy(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<RecoveryPolicy | null> {
  const res = await hubCall(hub, `/identity/${identityId}/recovery-policy`, { allow: [404] }, opts);
  return res.status === 404 ? null : ((await res.json()) as RecoveryPolicy);
}

/**
 * Stores a signed policy (`IdentityKeys.signRecoveryPolicy`) on one hub. `publishRecoveryPolicy`
 * signs and stores on every home hub it names; this is for a caller that picks the hubs itself,
 * such as one that skips a hub it knows is down and sends it the policy later.
 */
export async function putRecoveryPolicy(hub: HubTarget, policy: RecoveryPolicy, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, `/identity/${policy.identity_id}/recovery-policy`, { method: "PUT", body: policy }, opts);
}

/** A hub's key, from `GET /info`: what a policy names for each home hub. */
export async function hubPubkey(hub: HubTarget, opts?: HubCallOptions): Promise<string> {
  const info = (await (await hubCall(hub, "/info", {}, opts)).json()) as { public_key?: string };
  if (!info.public_key) throw new WavvonError(`${hubUrlOf(hub)} does not say its key`);
  return info.public_key;
}

/** `{url, hub_pubkey}` for each home hub, read from each hub's `/info`. */
export async function policyHubs(urls: readonly string[], opts?: HubCallOptions): Promise<PolicyHub[]> {
  // Every key is needed, but a hub that is silent fails within the grace.
  return (await fromEveryHub(urls, (url) => hubPubkey(url, opts))).map((a) => {
    if (!a.ok) throw a.error;
    return { url: trim(a.hubUrl), hub_pubkey: a.value };
  });
}

export interface RecoveryRequestView {
  request: RecoveryRequest;
  request_hash: string;
  state: "open" | "cancelled" | "void" | "completed" | "expired";
  /** Every guardian proven: no cancel, transfer or new policy until it completes or expires. */
  locked: boolean;
  threshold: number;
  factor_count: number;
  wait_seconds: number;
  clock_started_at?: number | null;
  wait_ends_at?: number | null;
  expires_at?: number | null;
  proven_factor_ids: string[];
  webauthn_challenge: string;
  vouch?: RecoveryVouch | null;
  /** Present once the running hub vouched. */
  proofs?: FactorProof[] | null;
}

/** The open requests a hub holds for an identity (at most three). */
export async function listRecoveryRequests(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<RecoveryRequestView[]> {
  return (await hubCall(hub, `/identity/${identityId}/recovery/requests`, {}, opts)).json() as Promise<RecoveryRequestView[]>;
}

export async function getRecoveryRequest(hub: HubTarget, identityId: string, requestId: string, opts?: HubCallOptions): Promise<RecoveryRequestView> {
  return (await hubCall(hub, `/identity/${identityId}/recovery/requests/${encodeURIComponent(requestId)}`, {}, opts)).json() as Promise<RecoveryRequestView>;
}

/** Posts one factor proof to a home hub (the running hub, or any: hubs forward). */
export async function submitRecoveryProof(hub: HubTarget, identityId: string, requestId: string, proof: FactorProof, opts?: HubCallOptions): Promise<RecoveryRequestView> {
  return (await hubCall(hub, `/identity/${identityId}/recovery/requests/${encodeURIComponent(requestId)}/proofs`, { method: "POST", body: proof }, opts)).json() as Promise<RecoveryRequestView>;
}

/** An authenticator code for a TOTP factor, sent to the hub running the request. Five wrong codes close it (429). */
export async function submitRecoveryTotpCode(
  hub: HubTarget,
  identityId: string,
  requestId: string,
  factorId: string,
  code: string,
  opts?: HubCallOptions,
): Promise<RecoveryRequestView> {
  return (
    await hubCall(hub, `/identity/${identityId}/recovery/requests/${encodeURIComponent(requestId)}/totp`, { method: "POST", body: { factor_id: factorId, code } }, opts)
  ).json() as Promise<RecoveryRequestView>;
}

export interface PasskeyProofOptions {
  rp_id: string;
  hub_pubkey: string;
  /** base64url of the request's WebAuthn challenge. */
  challenge: string;
  allow_credentials: { factor_id: string; credential_id_hex: string }[];
}

/** What a browser needs to prove a passkey at `hub` for a request. */
export async function getPasskeyProofOptions(hub: HubTarget, identityId: string, requestId: string, opts?: HubCallOptions): Promise<PasskeyProofOptions> {
  return (await hubCall(hub, `/identity/${identityId}/recovery/requests/${encodeURIComponent(requestId)}/passkey-options`, {}, opts)).json() as Promise<PasskeyProofOptions>;
}

/**
 * The page of `hub` that runs the passkey ceremony for a request: open it in a
 * browser on the device that holds the passkey. The page posts the proof
 * itself; watch the request for the factor to appear among the proven ones.
 */
export function passkeyProofPageUrl(hub: HubTarget, identityId: string, requestId: string): string {
  return `${hubUrlOf(hub)}/recovery/passkey?identity=${identityId}&request=${encodeURIComponent(requestId)}`;
}

/** A passkey lookup started at a hub (`startPasskeyLookup`). */
export interface PasskeyLookupStart {
  lookup_id: string;
  /** Open it in a browser on the device that holds the passkey. */
  page_url: string;
  rp_id: string;
  expires_at: number;
}

/** A passkey lookup: `identity_ids` is null until the hub's page has reported. */
export interface PasskeyLookup {
  rp_id: string;
  challenge: string;
  expires_at: number;
  identity_ids: string[] | null;
}

/**
 * Starts finding an identity by a discoverable passkey at `hub`, for a device
 * that has nothing else (identity-recovery-flow.md §1). No session. Open
 * `page_url` in a browser, then read the result with `getPasskeyLookup`.
 * Capability `recovery.passkey.lookup`.
 */
export async function startPasskeyLookup(hub: HubTarget, opts?: HubCallOptions): Promise<PasskeyLookupStart> {
  return (await hubCall(hub, "/recovery/passkey/lookups", { method: "POST" }, opts)).json() as Promise<PasskeyLookupStart>;
}

/** The state of a passkey lookup; `identity_ids` is filled once the page ran with a passkey that names someone (a wrong one leaves it open for another try). */
export async function getPasskeyLookup(hub: HubTarget, lookupId: string, opts?: HubCallOptions): Promise<PasskeyLookup> {
  return (await hubCall(hub, `/recovery/passkey/lookups/${encodeURIComponent(lookupId)}`, {}, opts)).json() as Promise<PasskeyLookup>;
}

// ---- the recovering device ----

/** What the recovering device keeps while a request runs. It holds secrets: persist it as privately as a key file. */
export interface RecoveryAttemptState {
  format: "wavvon.recovery-attempt";
  v: 1;
  identity_id: string;
  request: RecoveryRequest;
  request_hash: string;
  running_hub_url: string;
  home_hub_urls: string[];
  policy: RecoveryPolicy;
  controller_seed_hex: string;
  subkey_seed_hex: string;
  device_label: string;
}

export interface StartRecoveryOptions extends HubCallOptions {
  /** The home hub to run the request at. Default: the first home hub of the policy that takes it. */
  runningHub?: string;
  /** Any hub that knows the identity, to read the chain, home hubs and policy from. Default: the policy's own. */
  via?: string;
  deviceLabel?: string;
  requestId?: string;
  now?: number;
}

/**
 * The recovering device, step 1 (identity-recovery-flow.md §1): reads the
 * chain, the live home hub list and policy, makes a new controller key and
 * subkey, and opens a request signed by the new controller at one home hub.
 * Returns the attempt: persist `attempt.toJSON()` until it completes.
 */
export async function startRecovery(identityId: string, hubs: readonly string[], opts: StartRecoveryOptions = {}): Promise<RecoveryAttempt> {
  const where = [...(opts.via ? [opts.via] : []), ...hubs].map(trim);
  let chain: ControlChain | null = null;
  let policy: RecoveryPolicy | null = null;
  let list: HomeHubList | null = null;
  for (const answer of await fromEveryHub(where, (hub) => getControlChain(hub, identityId, opts))) {
    // another hub may serve it
    const c = answer.ok ? answer.value : null;
    if (c && (!chain || c.sequence > chain.sequence)) chain = c;
  }
  if (!chain) throw new ControlChainError("no hub served the identity's control chain");
  const known = chain;
  const held = await fromEveryHub(where, (hub) =>
    Promise.all([getRecoveryPolicy(hub, identityId, opts).catch(() => null), getHomeHubDesignation(hub, identityId, { ...opts, chain: known }).catch(() => null)]),
  );
  for (const answer of held) {
    if (!answer.ok) continue;
    const [p, l] = answer.value;
    if (p && (!policy || p.sequence > policy.sequence)) policy = p;
    if (l && (!list || l.sequence > list.sequence)) list = l;
  }
  if (!policy) throw new WavvonError("this identity has no recovery policy");
  if (!list) throw new WavvonError("no hub served the identity's home hub list");
  const controllerSeed = random32();
  const subkeySeed = random32();
  const controller = seedSigner(controllerSeed);
  const subkey = seedSigner(subkeySeed);
  const label = opts.deviceLabel ?? "";
  const candidates = opts.runningHub ? [policy.home_hubs.find((h) => trim(h.url) === trim(opts.runningHub!)) ?? { url: trim(opts.runningHub), hub_pubkey: "" }] : policy.home_hubs;
  // The request opens at one hub: try those that answer first, so a home hub
  // that is down is not the one waited on.
  const up = await fromEveryHub(
    candidates.map((h) => h.url),
    (url) => hubPubkey(url, opts),
  );
  const ordered = [...candidates.filter((_, i) => up[i]?.ok), ...candidates.filter((_, i) => !up[i]?.ok)];
  let lastError: unknown;
  for (const hub of ordered) {
    const running = hub.hub_pubkey || (await hubPubkey(hub.url, opts));
    const request = buildRecoveryRequest(controller, {
      identity_id: identityId,
      request_id: opts.requestId ?? bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
      running_hub: running,
      based_on_seq: chain.sequence,
      policy_hash: recoveryPolicyHash(policy),
      home_hubs_hash: homeHubListHash(list),
      new_subkey: subkey.publicKey,
      device_label: label,
      opened_at: opts.now ?? now(),
    });
    try {
      await hubCall(hub.url, `/identity/${identityId}/recovery/requests`, { method: "POST", body: request }, opts);
    } catch (e) {
      lastError = e;
      continue;
    }
    return new RecoveryAttempt({
      format: "wavvon.recovery-attempt",
      v: 1,
      identity_id: identityId,
      request,
      request_hash: recoveryRequestHash(request),
      running_hub_url: trim(hub.url),
      home_hub_urls: policy.home_hubs.map((h) => trim(h.url)),
      policy,
      controller_seed_hex: bytesToHex(controllerSeed),
      subkey_seed_hex: bytesToHex(subkeySeed),
      device_label: label,
    });
  }
  throw lastError ?? new WavvonError("no home hub took the request");
}

/** A recovery in progress on the recovering device. */
export class RecoveryAttempt {
  constructor(readonly state: RecoveryAttemptState) {
    if (state?.format !== "wavvon.recovery-attempt" || state.v !== 1) throw new TypeError("not a recovery attempt");
  }

  static fromJSON(json: RecoveryAttemptState | string): RecoveryAttempt {
    return new RecoveryAttempt(typeof json === "string" ? (JSON.parse(json) as RecoveryAttemptState) : json);
  }

  toJSON(): RecoveryAttemptState {
    return this.state;
  }

  get identityId(): string {
    return this.state.identity_id;
  }

  get requestId(): string {
    return this.state.request.request_id;
  }

  get requestHash(): string {
    return this.state.request_hash;
  }

  /** The new controller key's public half: show its fingerprint. */
  get newController(): string {
    return this.state.request.new_controller;
  }

  /** The factors of the policy the request runs against. */
  get factors(): Factor[] {
    return this.state.policy.factors;
  }

  /** The request as the running hub sees it now. */
  status(opts?: HubCallOptions): Promise<RecoveryRequestView> {
    return getRecoveryRequest(this.state.running_hub_url, this.identityId, this.requestId, opts);
  }

  /** Proves the recovery phrase factor. */
  provePhrase(phrase: RecoveryPhrase, opts?: HubCallOptions): Promise<RecoveryRequestView> {
    const factor = this.factors.find((f) => f.kind === "phrase" && f.public_data[0] === phrase.publicKey);
    if (!factor) throw new WavvonError("this phrase is not a guardian in the policy");
    return submitRecoveryProof(this.state.running_hub_url, this.identityId, this.requestId, phrase.prove(this.requestHash, factor.factor_id), opts);
  }

  /** Proves an authenticator-app factor with a current code. */
  proveTotp(factorId: string, code: string, opts?: HubCallOptions): Promise<RecoveryRequestView> {
    return submitRecoveryTotpCode(this.state.running_hub_url, this.identityId, this.requestId, factorId, code, opts);
  }

  /**
   * Where to prove a passkey: the ceremony page of each home hub the passkey
   * is registered at. Open one in a browser that holds the passkey; the page
   * posts the proof.
   */
  passkeyPages(factorId: string): string[] {
    const factor = this.factors.find((f) => f.factor_id === factorId && f.kind === "passkey");
    if (!factor) throw new WavvonError("no such passkey guardian");
    const urls: string[] = [];
    for (const d of factor.public_data) {
      const hub = this.state.policy.home_hubs.find((h) => h.hub_pubkey === parsePasskeyDatum(d).hub_pubkey);
      if (hub) urls.push(passkeyProofPageUrl(hub.url, this.identityId, this.requestId));
    }
    return urls;
  }

  /** Any proof made elsewhere (a passkey assertion from a program's own WebAuthn, a friend's approval handed over). */
  submit(proof: FactorProof, opts?: HubCallOptions): Promise<RecoveryRequestView> {
    return submitRecoveryProof(this.state.running_hub_url, this.identityId, this.requestId, proof, opts);
  }

  /**
   * The recovering device, last step: once the running hub vouched (K factors
   * proven, the wait over), builds the recovery record with its evidence,
   * checks it against the chain, posts it to every home hub, and returns this
   * device's keys as the new master. Throws while there is no vouch yet.
   */
  async complete(opts: HubCallOptions & { now?: number } = {}): Promise<{ keys: IdentityKeys; record: ControlRecord } & FanOut> {
    const view = await this.status(opts);
    if (view.state !== "open" && view.state !== "completed") throw new WavvonError(`the request is ${view.state}`);
    if (!view.vouch || !view.proofs) throw new WavvonError("the running hub has not vouched yet: the wait is not over, or too few guardians are proven");
    const chain = await this.headChain(opts);
    if (chain.sequence !== this.state.request.based_on_seq) throw new ControlChainError("the identity moved on since the request was opened");
    const evidence: RecoveryEvidence = { request: this.state.request, policy: this.state.policy, proofs: view.proofs, vouch: view.vouch };
    const controller = seedSigner(this.state.controller_seed_hex);
    const record = buildRecoveryRecord({
      prev: chain.head,
      incoming: controller,
      newSubkey: this.state.request.new_subkey,
      evidence,
      evidenceHash: recoveryEvidenceHash(evidence),
      issuedAt: Math.max(opts.now ?? now(), view.vouch.vouched_at),
    });
    const next = chain.clone();
    await next.push(record);
    const out = await toEveryHub(this.state.home_hub_urls, async (hub) => {
      const answer: ControlAnswer = await postControlChain(hub, this.identityId, [record], opts);
      if (answer.sequence < record.sequence) throw new ControlChainError(`${hub} did not take the recovery (${answer.outcome})`);
    });
    if (!out.accepted.length) throw out.failed[0]?.error ?? new ControlChainError("no home hub took the recovery");
    const keys = await IdentityKeys.fromRecovery({
      controllerSeed: this.state.controller_seed_hex,
      subkeySeed: this.state.subkey_seed_hex,
      control: next.records,
      deviceLabel: this.state.device_label,
    });
    return { keys, record, ...out };
  }

  private async headChain(opts?: HubCallOptions): Promise<ControlChain> {
    let best: ControlChain | undefined;
    for (const answer of await fromEveryHub(this.state.home_hub_urls, (hub) => getControlChain(hub, this.identityId, opts))) {
      // another home hub may serve it
      const c = answer.ok ? answer.value : null;
      if (c && (!best || c.sequence > best.sequence)) best = c;
    }
    if (!best) throw new ControlChainError("no home hub served the chain");
    return best;
  }
}

// ---- the master ----

export interface CancelRecoveryResult extends FanOut {
  cancel: RecoveryCancel;
}

/**
 * The master stops a request: signed by the head's controller, sent to every
 * home hub (any one forwards it). A locked request (every guardian proven)
 * cannot be cancelled: the hubs answer 409.
 */
export async function cancelRecovery(keys: IdentityKeys, requestHash: string, homeHubs: readonly string[], opts: HubCallOptions & { now?: number } = {}): Promise<CancelRecoveryResult> {
  const cancel = keys.signRecoveryCancel(requestHash, opts.now);
  const out = await toEveryHub(homeHubs, (hub) => hubCall(hub, `/identity/${keys.identityId}/recovery/cancel`, { method: "POST", body: cancel }, opts));
  return { cancel, ...out };
}

/** Checks a cancel a hub relayed against the chain: only the head's controller cancels. */
export function isMasterCancel(cancel: RecoveryCancel, chain: ControlChain): boolean {
  return cancel.identity_id === chain.identityId && chain.verifyControllerSignature(chain.sequence, recoveryCancelSigningBytes(cancel), cancel.signature);
}

/**
 * The master signs a policy and stores it on every home hub. Every hub
 * refuses one whose home hubs are not the live home hub list, that a single
 * home hub could satisfy alone, or with fewer than 2 guardians; a higher
 * sequence voids every open request. Show `recoveryPolicyWarnings` first.
 */
export async function publishRecoveryPolicy(
  keys: IdentityKeys,
  body: Omit<RecoveryPolicy, "identity_id" | "control_seq" | "signature" | "sequence" | "issued_at"> & { sequence?: number; issued_at?: number },
  opts: HubCallOptions = {},
): Promise<{ policy: RecoveryPolicy } & FanOut> {
  let sequence = body.sequence;
  if (sequence === undefined) {
    let current = 0;
    for (const answer of await fromEveryHub(body.home_hubs.map((h) => h.url), (hub) => getRecoveryPolicy(hub, keys.identityId, opts))) {
      if (answer.ok) current = Math.max(current, answer.value?.sequence ?? 0);
    }
    sequence = current + 1;
  }
  const policy = keys.signRecoveryPolicy({ ...body, sequence, issued_at: body.issued_at ?? now() });
  const out = await toEveryHub(
    policy.home_hubs.map((h) => h.url),
    (hub) => putRecoveryPolicy(hub, policy, opts),
  );
  return { policy, ...out };
}

// ---- guardian setup on the master (each call needs the master device's session at that hub) ----

export interface TotpEnrolment {
  factor_id: string;
  secret_base32: string;
  otpauth_uri: string;
  /** Always true: every home hub will hold the secret. Say so to the user. */
  shared_with_every_home_hub: boolean;
  home_hubs: string[];
}

export interface TotpStatus {
  factor_id: string;
  state: "pending" | "active";
  shared_with_every_home_hub: boolean;
  holders: string[];
  every_home_hub_holds_secret: boolean;
}

/** Starts an authenticator-app guardian at the hub `client` is on. The factor id is the hub's. */
export async function enrolRecoveryTotp(client: WavvonClient, identityId: string): Promise<TotpEnrolment> {
  return ok(await client.rest.POST("/identity/{pubkey}/recovery/totp", { params: { path: { pubkey: identityId } } })) as TotpEnrolment;
}

/** Confirms the enrolment with a first code; the hub then copies the secret to every other home hub. */
export async function confirmRecoveryTotp(client: WavvonClient, identityId: string, factorId: string, code: string): Promise<TotpStatus> {
  return ok(
    await client.rest.POST("/identity/{pubkey}/recovery/totp/{factor_id}/confirm", { params: { path: { pubkey: identityId, factor_id: factorId } }, body: { code } }),
  ) as TotpStatus;
}

/** Copies the secret again to home hubs that lack it (one was down, or was added later). */
export async function replicateRecoveryTotp(client: WavvonClient, identityId: string, factorId: string): Promise<TotpStatus> {
  return ok(await client.rest.POST("/identity/{pubkey}/recovery/totp/{factor_id}/replicate", { params: { path: { pubkey: identityId, factor_id: factorId } } })) as TotpStatus;
}

/** A TOTP factor for the policy. */
export function totpFactor(factorId: string): Factor {
  return { factor_id: factorId, kind: "totp", admin_hub: null, public_data: [] };
}

export interface PasskeyRegistration {
  registration_id: string;
  /** Open it in a browser (the hand-off: on whatever device holds the passkey). Valid ten minutes. */
  page_url: string;
  rp_id: string;
  expires_at: number;
}

/** Begins a passkey registration at the hub `client` is on. Run it at every home hub the passkey should prove at. */
export async function startPasskeyRegistration(client: WavvonClient, identityId: string): Promise<PasskeyRegistration> {
  return ok(await client.rest.POST("/identity/{pubkey}/recovery/passkeys/registrations", { params: { path: { pubkey: identityId } } })) as unknown as PasskeyRegistration;
}

export interface RegisteredPasskey {
  credential: PasskeyCredential;
  /** What goes in the policy factor's `public_data`. */
  datum: string;
}

/** The passkeys registered at the hub `client` is on. */
export async function listRecoveryPasskeys(client: WavvonClient, identityId: string): Promise<RegisteredPasskey[]> {
  return ok(await client.rest.GET("/identity/{pubkey}/recovery/passkeys", { params: { path: { pubkey: identityId } } })) as unknown as RegisteredPasskey[];
}

/** A passkey factor for the policy: one datum per home hub it is registered at. */
export function passkeyFactor(factorId: string, data: readonly (RegisteredPasskey | string)[]): Factor {
  return { factor_id: factorId, kind: "passkey", admin_hub: null, public_data: data.map((d) => (typeof d === "string" ? d : d.datum)) };
}

export interface FriendGuardian {
  friend_id: string;
  salt: string;
  friend_hubs?: string[];
  acceptance: GuardianAcceptance;
}

/**
 * A friend guardian the master can name: checks the friend's acceptance and
 * picks a fresh salt. Write every friend with `putRecoveryFriends` on every
 * home hub, then use `friendFactor` in the policy.
 */
export async function friendGuardian(identityId: string, acceptance: GuardianAcceptance, friendHubs: string[] = []): Promise<FriendGuardian> {
  if (acceptance.identity_id !== identityId || !(await verifyGuardianAcceptance(acceptance))) throw new WavvonError("the friend's acceptance does not verify");
  return { friend_id: acceptance.friend_id, salt: bytesToHex(random32()), friend_hubs: friendHubs, acceptance };
}

/** The friend factor for the policy: only the commitment is public. */
export function friendFactor(factorId: string, friend: Pick<FriendGuardian, "salt" | "friend_id">): Factor {
  return { factor_id: factorId, kind: "friend", admin_hub: null, public_data: [friendCommitment(friend.salt, friend.friend_id)] };
}

/** Replaces the private friend table at the hub `client` is on (master device only). */
export async function putRecoveryFriends(client: WavvonClient, identityId: string, friends: FriendGuardian[]): Promise<void> {
  const res = await client.rest.PUT("/identity/{pubkey}/recovery/friends", {
    params: { path: { pubkey: identityId } },
    body: { friends } as never,
    parseAs: "text",
  });
  ok(res);
}

/** An admin guardian: the admin of one home hub (which must offer it: `guardians.offers_admin_guardian`). */
export function adminFactor(factorId: string, hubPubkey: string): Factor {
  return { factor_id: factorId, kind: "admin", admin_hub: hubPubkey, public_data: [] };
}

export interface RecoveryGuardians {
  policy: RecoveryPolicy | null;
  totp: TotpStatus[];
  passkeys: RegisteredPasskey[];
  friends: { friend_id: string; salt: string; commitment: string; friend_hubs: string[]; accepted_at: number }[];
  offers_admin_guardian: boolean;
  /** The hub admins' own words on how they decide as a guardian; null when unset, absent from a hub without `recovery.admin.guardiantext`. */
  admin_guardian_text?: string | null;
  hub_pubkey: string;
}

/** What the hub `client` is on holds for the identity's guardians (own sessions only). */
export async function getRecoveryGuardians(client: WavvonClient, identityId: string): Promise<RecoveryGuardians> {
  return ok(await client.rest.GET("/identity/{pubkey}/recovery/guardians", { params: { path: { pubkey: identityId } } })) as unknown as RecoveryGuardians;
}

// ---- the friend ----

/**
 * The friend side, on `recovery_approval_requested`: after the user confirmed
 * with the person (out of band), signs an approval with this device and posts
 * it to the running hub. Read the request from the running hub first
 * (`getRecoveryRequest`) and show its device label and opening time.
 */
export async function approveAsFriend(
  keys: IdentityKeys,
  ev: { identity_id: string; request_id: string; request_hash: string; factor_id: string; salt: string; running_hub_url: string },
  opts: HubCallOptions & { now?: number } = {},
): Promise<{ approval: GuardianApproval; view: RecoveryRequestView }> {
  const view = await getRecoveryRequest(ev.running_hub_url, ev.identity_id, ev.request_id, opts);
  if (view.request_hash !== ev.request_hash || recoveryRequestHash(view.request) !== ev.request_hash) throw new WavvonError("the running hub serves another request");
  const approval = buildGuardianApproval(keys.deviceSigner, keys.subkeyCert, keys.controlChain, {
    identity_id: ev.identity_id,
    request_hash: ev.request_hash,
    factor_id: ev.factor_id,
    salt: ev.salt,
    approved_at: opts.now ?? now(),
  });
  const after = await submitRecoveryProof(ev.running_hub_url, ev.identity_id, ev.request_id, { kind: "friend", factor_id: ev.factor_id, approval }, opts);
  return { approval, view: after };
}

/** The friend side of setup: consent to be a guardian of `identityId`. Hand the result to that identity's master. */
export function acceptGuardianRole(keys: IdentityKeys, identityId: string, acceptedAt = now()): GuardianAcceptance {
  return buildGuardianAcceptance(keys.deviceSigner, keys.subkeyCert, keys.controlChain, identityId, acceptedAt);
}

// ---- the hub admin ----

export interface AdminRecoveryItem {
  identity_id: string;
  request_id: string;
  request_hash: string;
  factor_id: string;
  device_label: string;
  opened_at: number;
  wait_ends_at: number | null;
  proven_factor_ids: string[];
  decision: "approve" | "decline" | null;
}

/** The open requests this hub's admin is a guardian for (needs `identity.recovery.approve`). */
export async function listAdminRecoveryRequests(client: WavvonClient): Promise<AdminRecoveryItem[]> {
  return ok(await client.rest.GET("/admin/identity-recovery", {})) as unknown as AdminRecoveryItem[];
}

/** The admin decides. An approval becomes a hub-signed attestation forwarded to the other home hubs. */
export async function decideAdminRecovery(
  client: WavvonClient,
  requestHash: string,
  factorId: string,
  decision: "approve" | "decline",
): Promise<{ decision: string; request: RecoveryRequestView | null }> {
  return ok(
    await client.rest.POST("/admin/identity-recovery/{request_hash}/decision", {
      params: { path: { request_hash: requestHash } },
      body: { factor_id: factorId, decision },
    }),
  ) as unknown as { decision: string; request: RecoveryRequestView | null };
}

