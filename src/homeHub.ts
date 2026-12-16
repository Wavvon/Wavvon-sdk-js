import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, concatBytes, hexToBytes, seedBytes, u64le, utf8, writeStr, writeStrVec } from "./bytes.js";
import { HubError } from "./errors.js";
import { hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { masterSeedFromEntropy } from "./master.js";

/** The hubs an identity designated as home, signed by its master (home-hub.md, "The designation"). */
export interface HomeHubList {
  master_pubkey: string;
  hubs: string[];
  issued_at: number;
  /** Strictly increasing; a consumer rejects a lower one than it has seen. */
  sequence: number;
  signature: string;
}

export function homeHubListSigningBytes(masterPubkey: string, hubs: string[], issuedAt: number, sequence: number): Uint8Array {
  return concatBytes(
    utf8("wavvon/home-hub-list/v1\0"),
    writeStr(masterPubkey),
    writeStrVec(hubs),
    u64le(BigInt(issuedAt)),
    u64le(BigInt(sequence)),
  );
}

/** A master-signed HomeHubList ready to publish (`home_hub_list` vector). */
export function buildHomeHubList(masterSeed: string | Uint8Array, hubs: string[], issuedAt: number, sequence: number): HomeHubList {
  const secret = seedBytes(masterSeed, "master seed");
  const master = bytesToHex(ed25519.getPublicKey(secret));
  const signature = bytesToHex(ed25519.sign(homeHubListSigningBytes(master, hubs, issuedAt, sequence), secret));
  return { master_pubkey: master, hubs, issued_at: issuedAt, sequence, signature };
}

export function verifyHomeHubList(list: HomeHubList): boolean {
  try {
    return ed25519.verify(
      hexToBytes(list.signature),
      homeHubListSigningBytes(list.master_pubkey, list.hubs, list.issued_at, list.sequence),
      hexToBytes(list.master_pubkey),
    );
  } catch {
    return false;
  }
}

/**
 * The designation `hub` holds for a master, or `null` when it holds none (404).
 * A list whose signature does not verify throws: the hub is not trusted with it.
 */
export async function getHomeHubDesignation(hub: HubTarget, masterPubkey: string, opts?: HubCallOptions): Promise<HomeHubList | null> {
  const res = await hubCall(hub, `/identity/${masterPubkey}/designation`, { allow: [404] }, opts);
  if (res.status === 404) return null;
  const list = (await res.json()) as HomeHubList;
  if (list.master_pubkey !== masterPubkey || !verifyHomeHubList(list)) {
    throw new HubError(res.status, "the designation is not signed by the master it was asked for");
  }
  return list;
}

/** Publishes a master-signed HomeHubList to one hub. */
export async function putHomeHubDesignation(hub: HubTarget, list: HomeHubList, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, `/identity/${list.master_pubkey}/designation`, { method: "POST", body: list }, opts);
}

/**
 * The first hub an account signs in to becomes its home hub: personal state
 * (the prefs blob, the DM inbox) needs a published list to live in. A no-op
 * once a designation exists, including a deliberately emptied one, so it never
 * overrides the user's choice. Needs the entropy the master derives from, so a
 * paired device (which holds a subkey only) cannot call it. Returns the list it
 * published, or `undefined` when one already existed.
 */
export async function ensureHomeHubDesignation(
  hub: HubTarget,
  entropy: string | Uint8Array,
  opts: HubCallOptions & { now?: number } = {},
): Promise<HomeHubList | undefined> {
  const masterSeed = masterSeedFromEntropy(entropy);
  const master = bytesToHex(ed25519.getPublicKey(masterSeed));
  if (await getHomeHubDesignation(hub, master, opts)) return undefined;
  const list = buildHomeHubList(masterSeed, [hubUrlOf(hub)], opts.now ?? Math.floor(Date.now() / 1000), 1);
  await putHomeHubDesignation(hub, list, opts);
  return list;
}
