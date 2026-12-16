import type { SubkeyCert } from "./auth.js";
import { bytesToHex, seedBytes } from "./bytes.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { HubError } from "./errors.js";
import type { WavvonClient } from "./client.js";
import { hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { buildRevocation, buildSubkeyCert, type RevocationEntry } from "./identityWire.js";
import { masterSeedFromEntropy } from "./master.js";

/** The device certs a master has registered on this hub. */
export async function listDeviceCerts(hub: HubTarget, masterPubkey: string, opts?: HubCallOptions): Promise<SubkeyCert[]> {
  return (await hubCall(hub, `/identity/${masterPubkey}/devices`, {}, opts)).json() as Promise<SubkeyCert[]>;
}

/**
 * Registers a master-signed device cert on this hub. Unlike the other identity
 * writes this one needs a session: the hub accepts only a cert whose subkey is
 * the key of the authenticated caller, so `client` must be logged in (it logs
 * in on its own) as `cert.subkey_pubkey`.
 */
export async function registerDeviceCert(client: WavvonClient, cert: SubkeyCert): Promise<void> {
  const res = await client.rest.POST("/identity/{pubkey}/devices", {
    params: { path: { pubkey: cert.master_pubkey } },
    body: cert as never,
    parseAs: "text",
  });
  if (!res.response.ok) throw new HubError(res.response.status, String(res.error ?? ""));
}

export async function listDeviceRevocations(hub: HubTarget, masterPubkey: string, opts?: HubCallOptions): Promise<RevocationEntry[]> {
  return (await hubCall(hub, `/identity/${masterPubkey}/revocations`, {}, opts)).json() as Promise<RevocationEntry[]>;
}

/** Publishes a master-signed revocation of a device subkey on this hub. */
export async function postDeviceRevocation(hub: HubTarget, entry: RevocationEntry, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, `/identity/${entry.master_pubkey}/revocations`, { method: "POST", body: entry }, opts);
}

/** Signs and publishes the revocation of one of this master's devices. Returns the entry. */
export async function revokeDevice(
  hub: HubTarget,
  entropy: string | Uint8Array,
  subkeyPubkey: string,
  opts?: HubCallOptions & { now?: number },
): Promise<RevocationEntry> {
  const entry = buildRevocation(masterSeedFromEntropy(entropy), subkeyPubkey, opts?.now ?? Math.floor(Date.now() / 1000));
  await postDeviceRevocation(hub, entry, opts);
  return entry;
}

export interface EnsureSelfDeviceCertOptions {
  /** The cert the device already holds; if set nothing is done and it is returned. A paired device holds one and no master seed to issue another. */
  existing?: SubkeyCert;
  /** Empty stays empty; a client words an unnamed device itself. */
  deviceLabel?: string;
  now?: number;
  /**
   * Called with the new cert before it is registered, so the program can
   * persist it first: a hub that rejects the cert must not leave the device
   * without one, since login presents it from here on.
   */
  persist?: (cert: SubkeyCert) => unknown;
}

/**
 * Gives a plain single-device identity its device cert the first time it
 * authenticates on a hub. The cert is the only link between the key a hub
 * knows and the master a home hub list is signed by; without it no hub can
 * find the designation and DM mirroring silently skips the identity.
 * `client` is logged in as that identity (its session registers the cert).
 * `entropy` is the identity's seed. Returns the cert (the existing one, or the new).
 */
export async function ensureSelfDeviceCert(
  client: WavvonClient,
  entropy: string | Uint8Array,
  opts: EnsureSelfDeviceCertOptions = {},
): Promise<SubkeyCert> {
  if (opts.existing) return opts.existing;
  const seed = seedBytes(entropy, "seed");
  const cert = buildSubkeyCert({
    masterSeed: masterSeedFromEntropy(seed),
    subkeyPubkey: bytesToHex(ed25519.getPublicKey(seed)),
    deviceLabel: opts.deviceLabel?.trim() ?? "",
    issuedAt: opts.now ?? Math.floor(Date.now() / 1000),
    notAfter: null,
    fallbackHubs: [hubUrlOf(client)],
  });
  await opts.persist?.(cert);
  await registerDeviceCert(client, cert);
  return cert;
}
