import { concatBytes, u64le, utf8, writeStr, writeStrVec } from "./bytes.js";
import { signHex, signedRecordHash, type ControlChain, type Signer } from "./control.js";
import { getControlChain } from "./controlRest.js";
import { HubError } from "./errors.js";
import { hubCall, type HubCallOptions, type HubTarget } from "./hubHttp.js";

/**
 * The hubs the user chose as home, ordered by preference, signed by the
 * controller key (home-hub.md). An identity has none until the user or the
 * program picks them: nothing here designates a hub by itself.
 */
export interface HomeHubList {
  identity_id: string;
  control_seq: number;
  hubs: string[];
  issued_at: number;
  /** Strictly increasing; a consumer rejects a lower one than it has seen. */
  sequence: number;
  signature: string;
}

export function homeHubListSigningBytes(l: Omit<HomeHubList, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/home-hub-list/v2\0"),
    writeStr(l.identity_id),
    u64le(BigInt(l.control_seq)),
    writeStrVec(l.hubs),
    u64le(BigInt(l.issued_at)),
    u64le(BigInt(l.sequence)),
  );
}

/** The hash a control record carries to keep this list alive across a transfer. */
export function homeHubListHash(l: HomeHubList): string {
  return signedRecordHash(homeHubListSigningBytes(l), l.signature);
}

/** A controller-signed HomeHubList (`home_hub_list` vector). */
export function buildHomeHubList(controller: Signer, body: Omit<HomeHubList, "signature">): HomeHubList {
  return { ...body, signature: signHex(controller, homeHubListSigningBytes(body)) };
}

/** Signed by the controller of its era, and live at the chain's head (signed in its era, or carried). */
export function verifyHomeHubList(list: HomeHubList, chain: ControlChain): boolean {
  return list.identity_id === chain.identityId && chain.verifySignedRecord(list.control_seq, homeHubListSigningBytes(list), list.signature);
}

/**
 * The list `hub` holds for an identity, or `null` when it holds none (404). It
 * is checked against `chain` (or the chain the same hub serves): a list that
 * is not live under it throws, the hub is not trusted with it.
 */
export async function getHomeHubDesignation(
  hub: HubTarget,
  identityId: string,
  opts: HubCallOptions & { chain?: ControlChain } = {},
): Promise<HomeHubList | null> {
  const res = await hubCall(hub, `/identity/${identityId}/designation`, { allow: [404] }, opts);
  if (res.status === 404) return null;
  const list = (await res.json()) as HomeHubList;
  const chain = opts.chain ?? (await getControlChain(hub, identityId, opts));
  if (!chain || list.identity_id !== identityId || !verifyHomeHubList(list, chain)) {
    throw new HubError(res.status, "the home hub list is not live under the identity's control chain");
  }
  return list;
}

/** Publishes a signed HomeHubList to one hub. The hub must hold the identity's chain (409 otherwise) and have met it (403). */
export async function putHomeHubDesignation(hub: HubTarget, list: HomeHubList, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, `/identity/${list.identity_id}/designation`, { method: "POST", body: list }, opts);
}
