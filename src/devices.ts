import type { SubkeyCert } from "./auth.js";
import type { WavvonClient } from "./client.js";
import { HubError } from "./errors.js";
import { hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import type { IdentityKeys } from "./identityKeys.js";
import type { RevocationEntry } from "./identityWire.js";

/** The device certs an identity has registered on this hub (unverified: check each with `chain.verifyCert`). */
export async function listDeviceCerts(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<SubkeyCert[]> {
  return (await hubCall(hub, `/identity/${identityId}/devices`, {}, opts)).json() as Promise<SubkeyCert[]>;
}

/**
 * Registers a controller-signed device cert on this hub. The hub accepts only
 * a cert from the identity's own session, so `client` must be logged in as a
 * device of `cert.identity_id`. (A device's own cert is recorded at login
 * anyway; this is for a cert issued on another device's behalf.)
 */
export async function registerDeviceCert(client: WavvonClient, cert: SubkeyCert): Promise<void> {
  const res = await client.rest.POST("/identity/{pubkey}/devices", {
    params: { path: { pubkey: cert.identity_id } },
    body: cert as never,
    parseAs: "text",
  });
  if (!res.response.ok) throw new HubError(res.response.status, String(res.error ?? ""));
}

export async function listDeviceRevocations(hub: HubTarget, identityId: string, opts?: HubCallOptions): Promise<RevocationEntry[]> {
  return (await hubCall(hub, `/identity/${identityId}/revocations`, {}, opts)).json() as Promise<RevocationEntry[]>;
}

/** Publishes a controller-signed revocation of a device subkey on this hub. */
export async function postDeviceRevocation(hub: HubTarget, entry: RevocationEntry, opts?: HubCallOptions): Promise<void> {
  await hubCall(hub, `/identity/${entry.identity_id}/revocations`, { method: "POST", body: entry }, opts);
}

/** Where a write to every home hub landed. */
export interface FanOut {
  accepted: string[];
  failed: { hubUrl: string; error: unknown }[];
}

/**
 * Runs `write` against every hub at once; never stops at the first failure.
 * It takes as long as the slowest hub, not the sum of them.
 */
export async function toEveryHub(hubs: readonly HubTarget[], write: (hub: string) => Promise<unknown>): Promise<FanOut> {
  const results = await Promise.all(
    hubs.map(hubUrlOf).map(async (hubUrl) => {
      try {
        await write(hubUrl);
        return { hubUrl, error: undefined, ok: true };
      } catch (error) {
        return { hubUrl, error, ok: false };
      }
    }),
  );
  const out: FanOut = { accepted: [], failed: [] };
  for (const r of results) {
    if (r.ok) out.accepted.push(r.hubUrl);
    else out.failed.push({ hubUrl: r.hubUrl, error: r.error });
  }
  return out;
}

/**
 * Unlinks one device (master only): signs the revocation in the head's era and
 * posts it to every hub given (the home hubs). Hubs refuse the subkey at once.
 */
export async function revokeDevice(
  keys: IdentityKeys,
  subkeyPubkey: string,
  hubs: readonly HubTarget[],
  opts?: HubCallOptions & { now?: number },
): Promise<{ entry: RevocationEntry } & FanOut> {
  const entry = keys.signRevocation(subkeyPubkey, opts?.now);
  return { entry, ...(await toEveryHub(hubs, (hub) => postDeviceRevocation(hub, entry, opts))) };
}
