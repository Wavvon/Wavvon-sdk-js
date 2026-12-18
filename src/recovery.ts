import { ok, type WavvonClient } from "./client.js";
import { WavvonError } from "./errors.js";
import { hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { signRecoveryAttestation, signRecoveryRequest } from "./identityWire.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, seedBytes } from "./bytes.js";

// identity-recovery.md, recovery-attestation.md.

export interface RecoveryContact {
  pubkey: string;
  added_at: number;
  display_name?: string | null;
}

export interface RecoverySettings {
  owner_pubkey: string;
  threshold: number;
  contacts: RecoveryContact[];
}

/** The bundle a contact signs, plus progress (`GET /recovery/rotation-request/{id}`). */
export interface RecoveryRequestBundle {
  id: string;
  hub_pubkey: string;
  old_pubkey: string;
  new_pubkey: string;
  nonce: string;
  status: string;
  attestation_count: number;
  threshold: number;
}

/** An open request naming the caller as a contact (`GET /recovery/requests/to-attest`). */
export interface RecoveryRequestToAttest {
  id: string;
  old_pubkey: string;
  new_pubkey: string;
  reason: string | null;
  created_at: number;
  attestation_count: number;
  threshold: number;
}

// --- Member side (a session on the hub) ---

export async function getRecoveryContacts(client: WavvonClient): Promise<RecoverySettings> {
  return ok(await client.rest.GET("/recovery/contacts")) as RecoverySettings;
}

export async function setRecoveryContacts(client: WavvonClient, threshold: number, contactPubkeys: string[]): Promise<void> {
  ok(await client.rest.PUT("/recovery/contacts", { body: { threshold, contacts: contactPubkeys } }));
}

export async function removeRecoveryContact(client: WavvonClient, pubkey: string): Promise<void> {
  ok(await client.rest.DELETE("/recovery/contacts/{pubkey}", { params: { path: { pubkey } } }));
}

/** Open requests naming this account as a contact; `null` on a hub without `recovery.attest.requests`, so a caller keeps asking for the request id by hand. */
export async function listRecoveryRequestsToAttest(client: WavvonClient): Promise<RecoveryRequestToAttest[] | null> {
  if (!(await client.hasCapability("recovery.attest.requests"))) return null;
  return ok(await client.rest.GET("/recovery/requests/to-attest")) as RecoveryRequestToAttest[];
}

// --- Unauthenticated: the requester and a contact may hold no session on the hub at all ---

async function hubPublicKey(hub: HubTarget, opts?: HubCallOptions): Promise<string> {
  return ((await (await hubCall(hub, "/info", {}, opts)).json()) as { public_key: string }).public_key;
}

export async function getRotationRequestBundle(hub: HubTarget, id: string, opts?: HubCallOptions): Promise<RecoveryRequestBundle> {
  return (await hubCall(hub, `/recovery/rotation-request/${encodeURIComponent(id)}`, {}, opts)).json() as Promise<RecoveryRequestBundle>;
}

/**
 * Requester: opens a rotation request as the NEW key, naming the lost
 * `oldPubkey`. `newKeySeed` is the seed of the identity the hub knows this
 * account by (the roster key), not a derived master: contacts are designated
 * and requests approved against hub-known keys.
 */
export async function openRotationRequest(
  hub: HubTarget,
  newKeySeed: string | Uint8Array,
  oldPubkey: string,
  reason?: string,
  opts?: HubCallOptions,
): Promise<RecoveryRequestBundle> {
  const newPubkey = bytesToHex(ed25519.getPublicKey(seedBytes(newKeySeed)));
  const hubPubkey = await hubPublicKey(hub, opts);
  const created = await (
    await hubCall(
      hub,
      "/recovery/rotate-key",
      {
        method: "POST",
        body: {
          old_pubkey: oldPubkey,
          new_pubkey: newPubkey,
          reason,
          new_key_signature: signRecoveryRequest(newKeySeed, hubPubkey, oldPubkey, newPubkey),
        },
      },
      opts,
    )
  ).json() as { id: string };
  return getRotationRequestBundle(hub, created.id, opts);
}

/**
 * The hub key a vouch signs: the key of the hub this program authenticated to,
 * never the one the request carries. The request is hub-supplied, so trusting
 * its field would let a hostile hub collect a vouch that verifies on another
 * hub. A request naming a different hub is refused.
 */
export function vouchHubKey(knownHubKey: string | undefined, requestHubKey: string): string {
  if (!knownHubKey) throw new WavvonError("not connected to this hub: cannot vouch for a request on it");
  if (knownHubKey.toLowerCase() !== requestHubKey.toLowerCase()) {
    throw new WavvonError("this recovery request names a different hub than the one it came from");
  }
  return knownHubKey;
}

/**
 * Contact: signs the bundle and submits the attestation. `contactSeed` is the
 * roster key the hub knows the contact by; `knownHubKey` is this hub's own
 * `/info` public key (see `vouchHubKey`).
 */
export async function attestRotationRequest(
  hub: HubTarget,
  contactSeed: string | Uint8Array,
  knownHubKey: string | undefined,
  bundle: RecoveryRequestBundle,
  opts?: HubCallOptions,
): Promise<void> {
  const signature = signRecoveryAttestation(
    contactSeed,
    vouchHubKey(knownHubKey, bundle.hub_pubkey),
    bundle.old_pubkey,
    bundle.new_pubkey,
    bundle.nonce,
  );
  const attester = bytesToHex(ed25519.getPublicKey(seedBytes(contactSeed)));
  await hubCall(hubUrlOf(hub), `/recovery/rotation-request/${encodeURIComponent(bundle.id)}/attest`, { method: "POST", body: { attester, signature } }, opts);
}
