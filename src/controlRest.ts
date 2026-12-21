// The control chain over REST (identity-control.md §6, §7, §9): read it from
// every home hub and keep the longest valid one, refuse rollback, publish new
// records, and the short-lived controller candidates of a transfer.

import {
  ControlChainError,
  ControlRollbackError,
  compareChains,
  controlRecordHash,
  verifyControlChain,
  verifyControllerCandidate,
  type ChainComparison,
  type ControlChain,
  type ControlRecord,
  type ControllerCandidate,
} from "./control.js";
import { HubError } from "./errors.js";
import { fromEveryHub, hubCall, type HubCallOptions, type HubTarget } from "./hubHttp.js";

/** What a hub answers to a published chain. */
export interface ControlAnswer {
  /** The control sequence this hub now holds. */
  sequence: number;
  head_hash: string;
  outcome: "unchanged" | "advanced" | "replaced" | "conflict";
}

/** The raw records a hub holds for an identity, genesis first; `null` when it holds none (404). */
export async function getControlRecords(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<ControlRecord[] | null> {
  const res = await hubCall(hub, `/identity/${identityId}/control`, { allow: [404] }, opts);
  return res.status === 404 ? null : ((await res.json()) as ControlRecord[]);
}

/** The chain a hub holds, verified here; `null` when it holds none. A chain that does not verify throws `ControlChainError`. */
export async function getControlChain(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<ControlChain | null> {
  const records = await getControlRecords(hub, identityId, opts);
  return records ? verifyControlChain(identityId, records) : null;
}

/**
 * Publishes a chain (from genesis) or the records after what the hub holds.
 * The hub verifies, applies the fork rule and forwards an advance to the
 * other home hubs. 403 when the hub has never met the identity.
 */
export async function postControlChain(hub: HubTarget, identityId: string, records: readonly ControlRecord[], opts?: HubCallOptions): Promise<ControlAnswer> {
  return (await hubCall(hub, `/identity/${identityId}/control`, { method: "POST", body: records }, opts)).json() as Promise<ControlAnswer>;
}

/** What one hub served when the chain was read from several. */
export interface ControlSource {
  hubUrl: string;
  /** The sequence it served; absent when it served nothing usable. */
  sequence?: number;
  /** Its chain is below what is known, or below the chain kept: behind, or hiding newer records. Show it as such. */
  behind?: boolean;
  /** Why nothing usable came from it (unreachable, 404, a chain that does not verify). */
  error?: unknown;
}

export interface ReadControlChainResult {
  /** The chain to use: the longest valid one, after the fork rule. Absent when no hub served one. */
  chain?: ControlChain;
  /** How it compares with `known`; absent without one. */
  verdict?: ChainComparison["verdict"];
  sources: ControlSource[];
}

/**
 * Reads the chain from every hub given and keeps the longest valid one
 * (identity-control.md §6). A fork between hubs is settled by the fork rule
 * (two transfers throw `IdentityConflictError`). Against `known` (the chain
 * this reader already holds): a hub serving less is marked `behind`, and when
 * every hub that answered is behind this throws `ControlRollbackError`. A
 * `loses` verdict means the hubs serve a losing fork; `known` stays.
 */
export async function readControlChain(
  hubs: readonly HubTarget[],
  identityId: string,
  opts: HubCallOptions & { known?: ControlChain } = {},
): Promise<ReadControlChainResult> {
  const sources: ControlSource[] = [];
  const valid: { chain: ControlChain; source: ControlSource }[] = [];
  const answers = await fromEveryHub(hubs, (hub) => getControlChain(hub, identityId, opts));
  for (const answer of answers) {
    const source: ControlSource = { hubUrl: answer.hubUrl };
    sources.push(source);
    try {
      if (!answer.ok) throw answer.error;
      const chain = answer.value;
      if (!chain) {
        source.error = new HubError(404, "no chain");
        continue;
      }
      source.sequence = chain.sequence;
      valid.push({ chain, source });
    } catch (e) {
      source.error = e;
    }
  }
  let best: ControlChain | undefined;
  for (const { chain, source } of valid) {
    if (!best) {
      best = chain;
      continue;
    }
    try {
      const c = compareChains(best, chain, source.hubUrl);
      if (c.verdict === "advances" || c.verdict === "replaced") best = chain;
    } catch (e) {
      if (!(e instanceof ControlRollbackError)) throw e;
    }
  }
  if (!best) return { sources };
  const mark = (pred: (c: ControlChain) => boolean) => {
    for (const { chain, source } of valid) if (pred(chain)) source.behind = true;
  };
  const isPrefixOf = (short: ControlChain, long: ControlChain) =>
    short.sequence < long.sequence && controlRecordHash(long.records[short.sequence]!) === short.headHash;
  mark((c) => c !== best && isPrefixOf(c, best!));
  if (!opts.known) return { chain: best, sources };
  let verdict: ChainComparison["verdict"];
  try {
    verdict = compareChains(opts.known, best, sources.find((s) => s.sequence === best!.sequence)?.hubUrl).verdict;
  } catch (e) {
    if (e instanceof ControlRollbackError) for (const v of valid) v.source.behind = true;
    throw e;
  }
  if (verdict === "loses") {
    for (const v of valid) v.source.behind = true;
    return { chain: opts.known, verdict, sources };
  }
  return { chain: best, verdict, sources };
}

export async function listControllerCandidates(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<ControllerCandidate[]> {
  const list = (await (await hubCall(hub, `/identity/${identityId}/controller-candidates`, {}, opts)).json()) as ControllerCandidate[];
  return list.filter((c) => c.identity_id === identityId && verifyControllerCandidate(c));
}

/** Posts a candidate. 409 when it was made against another head, 403 when its device is not linked. */
export async function postControllerCandidate(hub: HubTarget, candidate: ControllerCandidate, opts?: HubCallOptions): Promise<void> {
  if (!verifyControllerCandidate(candidate)) throw new ControlChainError("the candidate is not signed by its device");
  await hubCall(hub, `/identity/${candidate.identity_id}/controller-candidates`, { method: "POST", body: candidate }, opts);
}
