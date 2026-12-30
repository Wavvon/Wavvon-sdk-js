// Recovery by guardians over REST (identity-recovery-guardians.md,
// identity-recovery-flow.md): the master sets up the guardians and signs the
// policy; a recovering device opens a request, proves factors, waits, and
// completes it with a recovery record; the master can cancel; a friend
// approves; a hub admin decides. The SDK exposes the actions; the program
// decides when to take them.

import { bytesToHex, hexToBytes } from "./bytes.js";
import { ok, type WavvonClient } from "./client.js";
import {
  ControlChainError,
  buildRecoveryRecord,
  controlRecordHash,
  preferredChain,
  seedSigner,
  type ControlChain,
  type ControlRecord,
} from "./control.js";
import { getControlChain, postControlChain, type ControlAnswer } from "./controlRest.js";
import { toEveryHub, type FanOut } from "./devices.js";
import { WavvonError } from "./errors.js";
import { deviceIdlePolicyHash } from "./deviceWire.js";
import { getHomeHubDesignation, homeHubListHash, verifyHomeHubList, type HomeHubList } from "./homeHub.js";
import { fromEveryHub, hubCall, hubNow, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { NoHomeHubError, liveState, refreshControl } from "./identityControl.js";
import { IdentityKeys, type ChainChange } from "./identityKeys.js";
import {
  buildGuardianAcceptance,
  buildGuardianApproval,
  buildRecoveryRequest,
  friendCommitment,
  recoveryEvidenceHash,
  recoveryPolicyHash,
  recoveryPolicySigningBytes,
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
  totpCodeSigningBytes,
} from "./recoveryWire.js";
import { parsePasskeyDatum, type PasskeyCredential } from "./webauthn.js";

const now = () => Math.floor(Date.now() / 1000);
/** One spelling per hub: scheme and host in lower case, no slash at the end. */
const trim = (u: string) => u.trim().replace(/\/+$/, "").replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, (origin) => origin.toLowerCase());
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

/** A policy a recovery may still start from after a change, with every guardian proven. */
export interface EarlierRecoveryPolicy {
  based_on_seq: number;
  policy: RecoveryPolicy;
  home_hubs: HomeHubList;
  /** Unix seconds: a request must be opened before this. */
  until: number;
}

/** What a hub's way back offers (identity-recovery-flow.md §4), newest first. Empty on a hub without `recovery.anchored`. */
export async function getEarlierRecoveryPolicies(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<EarlierRecoveryPolicy[]> {
  const res = await hubCall(hub, `/identity/${identityId}/recovery/earlier`, { allow: [404] }, opts);
  return res.status === 404 ? [] : ((await res.json()) as EarlierRecoveryPolicy[]);
}

/** A policy a recovery can start from now. */
export interface RecoveryStart {
  /** The chain up to the record the recovery will extend. */
  chain: ControlChain;
  policy: RecoveryPolicy;
  homeHubs: HomeHubList;
  /** Set on a policy replaced since: when its way back ends. Every guardian is needed then, not the threshold. */
  until?: number;
}

/**
 * Every policy a recovery of `identityId` can start from, as `hubs` serve
 * them and the chain confirms them: the live one first, then the earlier ones,
 * newest first.
 */
export async function recoveryPolicies(identityId: string, hubs: readonly HubTarget[], opts: HubCallOptions = {}): Promise<RecoveryStart[]> {
  const chains: ControlChain[] = [];
  for (const answer of await fromEveryHub(hubs, (hub) => getControlChain(hub, identityId, opts))) {
    // another hub may serve it
    if (answer.ok && answer.value) chains.push(answer.value);
  }
  if (!chains.length) throw new ControlChainError("no hub served the identity's control chain");
  const head = chains.reduce(preferredChain);
  const found = new Map<string, RecoveryStart>();
  const add = (chain: ControlChain | undefined, seq: number, policy: RecoveryPolicy, homeHubs: HomeHubList, until?: number) => {
    const hash = recoveryPolicyHash(policy);
    if (!chain || !chain.anchorsPolicy(hash, seq)) return;
    const base = chain.upTo(seq);
    if (!base.verifySignedRecord(policy.control_seq, recoveryPolicySigningBytes(policy), policy.signature) || !verifyHomeHubList(homeHubs, base)) return;
    const key = `${base.headHash}|${hash}|${homeHubListHash(homeHubs)}`;
    const known = found.get(key);
    if (!known || (known.until !== undefined && (until === undefined || until > known.until))) found.set(key, { chain: base, policy, homeHubs, until });
  };
  const held = await fromEveryHub(hubs, (hub) =>
    Promise.all([
      getRecoveryPolicy(hub, identityId, opts).catch(() => null),
      getHomeHubDesignation(hub, identityId, { ...opts, chain: head }).catch(() => null),
      getEarlierRecoveryPolicies(hub, identityId, opts).catch(() => []),
    ]),
  );
  let list: HomeHubList | null = null;
  for (const answer of held) if (answer.ok && answer.value[1] && (!list || answer.value[1].sequence > list.sequence)) list = answer.value[1];
  for (const answer of held) {
    if (!answer.ok) continue;
    const [policy, , earlier] = answer.value;
    if (policy && list) add(head, head.sequence, policy, list);
    for (const e of earlier) add(chains.find((c) => c.anchorsPolicy(recoveryPolicyHash(e.policy), e.based_on_seq)), e.based_on_seq, e.policy, e.home_hubs, e.until);
  }
  return [...found.values()].sort(
    (a, b) => Number(a.until !== undefined) - Number(b.until !== undefined) || b.chain.sequence - a.chain.sequence || b.policy.sequence - a.policy.sequence,
  );
}

/** The policy a hub holds, or `null`. Verify it with the chain: `chain.verifySignedRecord(p.control_seq, recoveryPolicySigningBytes(p), p.signature)`. */
export async function getRecoveryPolicy(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<RecoveryPolicy | null> {
  const res = await hubCall(hub, `/identity/${identityId}/recovery-policy`, { allow: [404] }, opts);
  return res.status === 404 ? null : ((await res.json()) as RecoveryPolicy);
}

/**
 * Stores a signed policy (`IdentityKeys.signRecoveryPolicy`) on one hub. `publishRecoveryPolicy`
 * does the whole of it; this is for a caller that picks the hubs itself, such as one that skips a
 * hub it knows is down and sends it the policy later. A hub refuses a policy its control chain
 * does not carry: `anchorRecoveryPolicy` first.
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
  /** The policy was replaced since: every guardian is needed. Absent on a hub without `recovery.anchored`. */
  earlier?: boolean;
  /** The master may still cancel it. Absent on a hub without `recovery.simple`, where it is `!locked && !earlier`: use `recoveryCancellable`. */
  cancellable?: boolean;
  /** How many guardians this request needs. */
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

/** Whether the master may still cancel this request, on any hub. */
export const recoveryCancellable = (v: Pick<RecoveryRequestView, "state" | "locked" | "earlier" | "cancellable">): boolean =>
  v.cancellable ?? (v.state === "open" && !v.locked && !v.earlier);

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
  /** Hex, by the request's new controller key over `totpCodeSigningBytes`. */
  signature: string,
  opts?: HubCallOptions,
): Promise<RecoveryRequestView> {
  return (
    await hubCall(hub, `/identity/${identityId}/recovery/requests/${encodeURIComponent(requestId)}/totp`, { method: "POST", body: { factor_id: factorId, code, signature } }, opts)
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
  /** The policy was already replaced when the request was opened. */
  earlier?: boolean;
  /** The hubs the identity was read from, to look for its other policies. */
  read_from?: string[];
  controller_seed_hex: string;
  subkey_seed_hex: string;
  device_label: string;
}

export interface StartRecoveryOptions extends HubCallOptions {
  /** The home hub to run the request at. Default: the first home hub of the policy that takes it. */
  runningHub?: string;
  /** The policy to recover under, one of `recoveryPolicies`. Default: the first of them. */
  from?: RecoveryStart;
  /**
   * An attempt of this device that the new one takes the place of: the same
   * keys sign it, and the hubs close the older request.
   */
  replaces?: RecoveryAttempt;
  /** Any hub that knows the identity, to read the chain, home hubs and policy from. Default: the policy's own. */
  via?: string;
  deviceLabel?: string;
  requestId?: string;
  /** When it opens, unix seconds. Default: the running hub's clock. */
  now?: number;
}

/**
 * The recovering device, step 1 (identity-recovery-flow.md §1): reads the
 * chain and the policies it can start from (`recoveryPolicies`), makes a new
 * controller key and subkey, and opens a request signed by the new controller
 * at one home hub. A policy replaced less than 30 days ago can still be used,
 * and then needs every guardian: `attempt.guardiansNeeded`.
 * Returns the attempt: persist `attempt.toJSON()` until it completes.
 */
export async function startRecovery(identityId: string, hubs: readonly string[], opts: StartRecoveryOptions = {}): Promise<RecoveryAttempt> {
  const where = [...(opts.via ? [opts.via] : []), ...hubs].map(trim);
  const start = opts.from ?? (await recoveryPolicies(identityId, where, opts))[0];
  if (!start) throw new WavvonError("this identity has no recovery policy");
  const { chain, policy, homeHubs: list } = start;
  const before = opts.replaces?.state;
  if (before && before.identity_id !== identityId) throw new TypeError("the attempt to replace is for another identity");
  const controllerSeed = before ? hexToBytes(before.controller_seed_hex) : random32();
  const subkeySeed = before ? hexToBytes(before.subkey_seed_hex) : random32();
  const controller = seedSigner(controllerSeed);
  const subkey = seedSigner(subkeySeed);
  const label = opts.deviceLabel ?? "";
  // The hub the user went to comes first (identity-recovery-flow.md §1).
  const rank = (url: string) => {
    const at = where.indexOf(trim(url));
    return at < 0 ? where.length : at;
  };
  const candidates = opts.runningHub ? [policy.home_hubs.find((h) => trim(h.url) === trim(opts.runningHub!)) ?? { url: trim(opts.runningHub), hub_pubkey: "" }] : [...policy.home_hubs].sort((a, b) => rank(a.url) - rank(b.url));
  // The request opens at one hub: try those that answer first, so a home hub
  // that is down is not the one waited on.
  const up = await fromEveryHub(
    candidates.map((h) => h.url),
    (url) => hubPubkey(url, opts),
  );
  const ordered = [...candidates.filter((_, i) => up[i]?.ok), ...candidates.filter((_, i) => !up[i]?.ok)];
  let lastError: unknown;
  for (const hub of ordered) {
    let request: RecoveryRequest;
    try {
      const running = hub.hub_pubkey || (await hubPubkey(hub.url, opts));
      const openedAt = opts.now ?? (await hubNow(hub.url, opts));
      request = buildRecoveryRequest(controller, {
        identity_id: identityId,
        request_id: opts.requestId ?? bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
        running_hub: running,
        based_on_seq: chain.sequence,
        policy_hash: recoveryPolicyHash(policy),
        home_hubs_hash: homeHubListHash(list),
        new_subkey: subkey.publicKey,
        device_label: label,
        // Later than the one it replaces, so every hub agrees on the newest.
        opened_at: Math.max(openedAt, before ? before.request.opened_at + 1 : 0),
      });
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
      ...(start.until !== undefined && { earlier: true }),
      read_from: where,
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

  /** How many guardians have to be proven, as known at the start: a change made since raises it to all of them (`status().threshold`). */
  get guardiansNeeded(): number {
    return this.state.earlier ? this.factors.length : this.state.policy.threshold;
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
    const signed = totpCodeSigningBytes(this.requestHash, factorId, code.trim());
    const signature = bytesToHex(seedSigner(this.state.controller_seed_hex).sign(signed));
    return submitRecoveryTotpCode(this.state.running_hub_url, this.identityId, this.requestId, factorId, code.trim(), signature, opts);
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
    const chain = await this.baseChain(opts);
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
      const answer: ControlAnswer = await postControlChain(hub, this.identityId, [...next.records], opts);
      if (answer.head_hash !== next.headHash) throw new ControlChainError(`${hub} did not take the recovery (${answer.outcome})`);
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

  /** The chain up to the record the request extends, wherever the head went since. */
  private async baseChain(opts?: HubCallOptions): Promise<ControlChain> {
    const { based_on_seq: seq, policy_hash: hash } = this.state.request;
    let served = false;
    for (const answer of await fromEveryHub(this.state.home_hub_urls, (hub) => getControlChain(hub, this.identityId, opts))) {
      // another home hub may serve it
      if (!answer.ok || !answer.value) continue;
      served = true;
      if (answer.value.anchorsPolicy(hash, seq)) return answer.value.upTo(seq);
    }
    throw new ControlChainError(served ? "the identity's chain no longer goes through the record the request was made on" : "no home hub served the chain");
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
 * Puts a signed policy into the control chain (identity-recovery-guardians.md
 * §3): the master moves to a new controller key on this same device, in a
 * record that carries the policy with every live device and record. The key
 * file changes twice (`onChange`): once with the new key, before anything is
 * sent, and once when `hubs` took the record. Throws when none did; the old
 * key is kept then, and `refreshControl` settles it if one took it after all.
 */
export async function anchorRecoveryPolicy(
  keys: IdentityKeys,
  policy: RecoveryPolicy,
  hubs: readonly HubTarget[],
  opts: HubCallOptions & { now?: number } = {},
): Promise<{ change: ChainChange } & FanOut> {
  // A hub may hold a record of an earlier try whose answer was lost, and the
  // key it names is only in this key file: take it up before making another.
  const { change } = await refreshControl(keys, hubs, opts);
  if (change.verdict !== "same") throw new ControlChainError("the control chain moved meanwhile: sign the policy again");
  const state = await liveState(keys, hubs, opts);
  if (!state.homeHubs) throw new NoHomeHubError();
  const records = [homeHubListHash(state.homeHubs), recoveryPolicyHash(policy), ...state.idlePolicies.map(deviceIdlePolicyHash)];
  const record = keys.signPolicyTransfer(state.subkeys, records, opts.now);
  const chain = [...keys.controlChain, record];
  const hash = controlRecordHash(record);
  // Lost now, the new key would take the identity with it.
  await keys.saved();
  const out = await toEveryHub(hubs, async (hub) => {
    const answer = await postControlChain(hub, keys.identityId, chain, opts);
    if (answer.head_hash !== hash) throw new ControlChainError(`${hubUrlOf(hub)} did not take the new record (${answer.outcome})`);
  });
  if (!out.accepted.length) throw out.failed[0]?.error ?? new ControlChainError("no home hub took the new record");
  return { change: await keys.adoptChain(chain), ...out };
}

/**
 * The master signs a policy, puts it into the control chain
 * (`anchorRecoveryPolicy`) and stores it on every home hub. Every hub
 * refuses one whose home hubs are not the live home hub list, that a single
 * home hub could satisfy alone, or with fewer than 2 guardians. For 30 days a
 * recovery can still start from the policy this one replaces, with all of its
 * guardians. Show `recoveryPolicyWarnings` first. The key file changes: save
 * it on `onChange`.
 */
export async function publishRecoveryPolicy(
  keys: IdentityKeys,
  body: Omit<RecoveryPolicy, "identity_id" | "control_seq" | "signature" | "sequence" | "issued_at"> & { sequence?: number; issued_at?: number },
  opts: HubCallOptions = {},
): Promise<{ policy: RecoveryPolicy } & FanOut> {
  const hubs = body.home_hubs.map((h) => h.url);
  let sequence = body.sequence;
  if (sequence === undefined) {
    let current = 0;
    for (const answer of await fromEveryHub(hubs, (hub) => getRecoveryPolicy(hub, keys.identityId, opts))) {
      if (answer.ok) current = Math.max(current, answer.value?.sequence ?? 0);
    }
    sequence = current + 1;
  }
  await refreshControl(keys, hubs, opts);
  const policy = keys.signRecoveryPolicy({ ...body, sequence, issued_at: body.issued_at ?? now() });
  await anchorRecoveryPolicy(keys, policy, hubs, opts);
  const out = await toEveryHub(hubs, (hub) => putRecoveryPolicy(hub, policy, opts));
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

/** Takes back an enrolment, confirmed or not, that no policy names: a setup the user dropped. The hub
 *  tells the other home hubs, and refuses while a recovery can still ask for the code. */
export async function dropRecoveryTotp(client: WavvonClient, identityId: string, factorId: string): Promise<void> {
  ok(await client.rest.DELETE("/identity/{pubkey}/recovery/totp/{factor_id}", { params: { path: { pubkey: identityId, factor_id: factorId } } }));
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
  /** `acceptance` is what `putRecoveryFriends` asks for; absent on hubs before 0.13. */
  friends: { friend_id: string; salt: string; commitment: string; friend_hubs: string[]; accepted_at: number; acceptance?: GuardianAcceptance }[];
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

