// The master's and the linked devices' actions on the identity itself
// (identity-control.md §6-§9, identity-control-ux.md §1, §5): choosing the
// home hubs, keeping the chain fresh on this device and on every home hub,
// and the transfer of the master role. The SDK exposes the actions; when to
// take them is the program's decision. Nothing here picks a home hub by itself.

import { ControlChainError, type ControlChain, type ControllerCandidate } from "./control.js";
import { listControllerCandidates, postControlChain, postControllerCandidate, readControlChain, type ControlSource } from "./controlRest.js";
import { listDeviceCerts, listDeviceRevocations, toEveryHub, type FanOut } from "./devices.js";
import { deviceIdlePolicyHash, verifyDeviceIdlePolicy, type DeviceIdlePolicy } from "./deviceWire.js";
import { HubUnavailableError, WavvonError } from "./errors.js";
import { getHomeHubDesignation, homeHubListHash, putHomeHubDesignation, type HomeHubList } from "./homeHub.js";
import { fromEveryHub, hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import type { ChainChange, IdentityKeys } from "./identityKeys.js";
import { revocationSigningBytes } from "./identityWire.js";
import { recoveryPolicyHash, recoveryPolicySigningBytes, type RecoveryPolicy } from "./recoveryWire.js";

/** The identity has no home hub yet: DMs, linking a device, synced preferences and recovery wait for one. */
export class NoHomeHubError extends WavvonError {
  override name = "NoHomeHubError";
  constructor() {
    super("Choose a home hub first: this identity has none");
  }
}

const trim = (u: string) => u.replace(/\/+$/, "");

/**
 * The newest home hub list any of `hubs` holds for the identity, verified
 * against `chain`; `null` when none holds one. A hub that cannot be read is
 * skipped; when none answered at all this throws the last error.
 */
export async function readHomeHubs(hubs: readonly HubTarget[], chain: ControlChain, opts: HubCallOptions = {}): Promise<HomeHubList | null> {
  let best: HomeHubList | null = null;
  let answered = false;
  let last: unknown;
  for (const answer of await fromEveryHub(hubs, (hub) => getHomeHubDesignation(hub, chain.identityId, { ...opts, chain }))) {
    if (!answer.ok) {
      last = answer.error;
      continue;
    }
    answered = true;
    const list = answer.value;
    if (list && (!best || list.sequence > best.sequence)) best = list;
  }
  if (!answered && hubs.length) throw last;
  return best;
}

export interface PublishHomeHubsResult extends FanOut {
  list: HomeHubList;
}

/**
 * The master signs the home hub list the user (or the program's operator)
 * chose and writes it to every hub in it, after the chain, which a hub needs
 * to check the signature. Each hub must have met the identity (signed in
 * once). An existing recovery policy names the home hubs too: publish it again
 * after changing the list (`publishRecoveryPolicy`), or the hubs refuse it.
 */
export async function publishHomeHubs(
  keys: IdentityKeys,
  hubs: readonly string[],
  opts: HubCallOptions & { now?: number; previous?: readonly string[] } = {},
): Promise<PublishHomeHubsResult> {
  const urls = [...new Set(hubs.map(trim))];
  if (!urls.length) throw new TypeError("name at least one home hub");
  let current: HomeHubList | null;
  try {
    current = await readHomeHubs([...new Set([...urls, ...(opts.previous ?? []).map(trim)])], keys.chain, opts);
  } catch {
    current = null;
  }
  const list = keys.signHomeHubList(urls, (current?.sequence ?? 0) + 1, opts.now);
  const out = await toEveryHub(urls, async (hub) => {
    await postControlChain(hub, keys.identityId, keys.controlChain, opts);
    await putHomeHubDesignation(hub, list, opts);
  });
  return { list, ...out };
}

export interface RefreshControlResult {
  change: ChainChange;
  sources: ControlSource[];
  /** Hubs that were behind and were sent the chain again. */
  republished: string[];
}

/**
 * Reads the chain from every hub given (the home hubs, plus any hub the
 * program is on), adopts the one the fork rule prefers, and re-publishes it to the
 * hubs that are behind. Call it on `identity_control_changed` and on connect.
 * A chain below this device's pin is refused (`ControlRollbackError` when
 * every hub is behind).
 */
export async function refreshControl(keys: IdentityKeys, hubs: readonly HubTarget[], opts: HubCallOptions = {}): Promise<RefreshControlResult> {
  const read = await readControlChain(hubs, keys.identityId, { ...opts, known: keys.chain });
  const change = read.chain && read.verdict !== "loses" ? await keys.adoptChain(read.chain.records) : ({ verdict: "same" } as ChainChange);
  // a hub that never met the identity, or is down: nothing to fix there now
  // A hub that did not answer the read is not written to: it would only hold
  // the call up.
  const behind = read.sources.filter((s) => s.behind || (s.sequence === undefined && !(s.error instanceof HubUnavailableError))).map((s) => s.hubUrl);
  const republished = (await toEveryHub(behind, (hub) => postControlChain(hub, keys.identityId, keys.controlChain, opts))).accepted;
  return { change, sources: read.sources, republished };
}

/** What a transfer carries: every live subkey and the hashes of the live signed records. */
export interface LiveState {
  subkeys: string[];
  records: string[];
  homeHubs?: HomeHubList;
  policy?: RecoveryPolicy;
  idlePolicies: DeviceIdlePolicy[];
}

/**
 * Gathers what is live under the head from the home hubs: device certs that
 * verify and are not revoked, the home hub list, the recovery policy and
 * every device's idle policy. A transfer carries all of it, so nothing has
 * to be re-signed. Throws when no hub says which devices are linked: a
 * transfer made without that would unlink them.
 */
export async function liveState(keys: IdentityKeys, hubs: readonly HubTarget[], opts: HubCallOptions = {}): Promise<LiveState> {
  const chain = keys.chain;
  const id = keys.identityId;
  const subkeys = new Set<string>();
  const revoked = new Set<string>();
  const idle = new Map<string, DeviceIdlePolicy>();
  let policy: RecoveryPolicy | undefined;
  type Idle = { devices?: { idle_policy?: DeviceIdlePolicy }[] };
  const readPolicy = async (hub: HubTarget): Promise<RecoveryPolicy | null> => {
    const res = await hubCall(hub, `/identity/${id}/recovery-policy`, { allow: [404] }, opts);
    return res.status === 404 ? null : ((await res.json()) as RecoveryPolicy);
  };
  const answers = await fromEveryHub(hubs, async (hub) => {
    const [certs, revocations, keys, held] = await Promise.all([
      listDeviceCerts(hub, id, opts),
      listDeviceRevocations(hub, id, opts),
      hubCall(hub, `/identity/${id}/device-keys`, {}, opts)
        .then((res) => res.json() as Promise<Idle>)
        // a hub that is down only hides what it knows
        .catch(() => null),
      readPolicy(hub).catch(() => null),
    ]);
    return { certs, revocations, keys, held };
  });
  const failed = answers.find((a) => !a.ok);
  if (failed && !failed.ok && !answers.some((a) => a.ok)) throw failed.error;
  for (const answer of answers) {
    if (!answer.ok) continue;
    const { certs, revocations, keys, held } = answer.value;
    for (const cert of certs) if (chain.verifyCert(cert)) subkeys.add(cert.subkey_pubkey);
    for (const r of revocations) {
      if (r.identity_id === id && chain.verifyControllerSignature(r.control_seq, revocationSigningBytes(r), r.signature)) revoked.add(r.subkey_pubkey);
    }
    for (const d of keys?.devices ?? []) {
      const p = d.idle_policy;
      if (p && verifyDeviceIdlePolicy(p, chain) && (idle.get(p.device_id)?.sequence ?? -1) < p.sequence) idle.set(p.device_id, p);
    }
    const p = held;
    if (
      p &&
      p.identity_id === id &&
      chain.verifySignedRecord(p.control_seq, recoveryPolicySigningBytes(p), p.signature) &&
      (!policy || p.sequence > policy.sequence)
    ) {
      policy = p;
    }
  }
  for (const s of revoked) subkeys.delete(s);
  subkeys.add(keys.publicKey);
  const homeHubs = (await readHomeHubs(hubs, chain, opts).catch(() => null)) ?? undefined;
  const records = [
    ...(homeHubs ? [homeHubListHash(homeHubs)] : []),
    ...(policy ? [recoveryPolicyHash(policy)] : []),
    ...[...idle.values()].map(deviceIdlePolicyHash),
  ];
  return { subkeys: [...subkeys], records, homeHubs, policy, idlePolicies: [...idle.values()] };
}

/**
 * On a linked device: offers to become the master. Makes a fresh controller
 * key (kept in `keys` until the transfer names it) and posts the candidate to
 * every home hub. Show `deviceFingerprint(candidate.candidate_pubkey)`; the
 * master shows the same.
 */
export async function offerToBecomeMaster(keys: IdentityKeys, hubs: readonly HubTarget[], opts: HubCallOptions = {}): Promise<{ candidate: ControllerCandidate } & FanOut> {
  const candidate = keys.offerControllerCandidate();
  return { candidate, ...(await toEveryHub(hubs, (hub) => postControllerCandidate(hub, candidate, opts))) };
}

/** On the master: the candidates waiting at the home hubs, made against the current head by a live device. */
export async function controllerCandidates(keys: IdentityKeys, hubs: readonly HubTarget[], opts: HubCallOptions = {}): Promise<ControllerCandidate[]> {
  const seen = new Map<string, ControllerCandidate>();
  const answers = await fromEveryHub(hubs, (hub) => listControllerCandidates(hub, keys.identityId, opts));
  for (const answer of answers) {
    for (const c of answer.ok ? answer.value : []) {
      if (c.head_hash === keys.chain.headHash && c.subkey !== keys.publicKey) seen.set(c.candidate_pubkey, c);
    }
  }
  return [...seen.values()];
}

/**
 * On the master, after the user confirmed the fingerprint on both screens:
 * signs the transfer to `candidate`, carrying every live subkey and record,
 * posts it to every home hub, and once at least one accepted, drops this
 * device's controller key. The candidate's device must be a live linked
 * device. Throws when no hub accepted (the key is kept then).
 */
export async function transferControl(
  keys: IdentityKeys,
  candidate: ControllerCandidate,
  hubs: readonly HubTarget[],
  opts: HubCallOptions & { now?: number } = {},
): Promise<{ change: ChainChange } & FanOut> {
  if (candidate.subkey === keys.publicKey) throw new ControlChainError("the candidate is this device");
  const state = await liveState(keys, hubs, opts);
  if (!state.subkeys.includes(candidate.subkey)) throw new ControlChainError("the candidate's device is not a live linked device");
  const record = keys.signTransfer(candidate, state.subkeys, state.records, opts.now);
  const out = await toEveryHub(hubs, async (hub) => {
    const answer = await postControlChain(hub, keys.identityId, [record], opts);
    if (answer.sequence < record.sequence) throw new ControlChainError(`${hubUrlOf(hub)} did not take the transfer (${answer.outcome})`);
  });
  if (!out.accepted.length) throw new ControlChainError("no home hub accepted the transfer");
  const change = await keys.adoptChain([...keys.controlChain, record]);
  return { change, ...out };
}
