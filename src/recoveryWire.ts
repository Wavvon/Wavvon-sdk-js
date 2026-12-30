// Recovery by guardians (identity-recovery-guardians.md,
// identity-recovery-flow.md): the policy, the request signed by the new
// controller, the five kinds of proof, the hub's vouch, the master's cancel,
// and the evidence a recovery record carries so every peer can re-check it.
// Pinned by `recovery_policy`, `recovery_request`, `factor_attestation`,
// `recovery_phrase`, `recovery_vouch`, `recovery_cancel`,
// `guardian_acceptance`, `guardian_approval` and `control_recovery`;
// `crates/identity/src/recovery.rs` is the reference.

import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import type { SubkeyCert } from "./auth.js";
import { bytesToHex, concatBytes, hexToBytes, seedBytes, u32le, u64le, utf8, writeStr } from "./bytes.js";
import {
  ControlChainError,
  compareStr,
  isPubkeyHex,
  signHex,
  signedRecordHash,
  verifyControlChain,
  verifySig,
  writeSortedStrVec,
  type ControlChain,
  type ControlRecord,
  type Signer,
} from "./control.js";
import { assertionDigestBytes, parsePasskeyDatum, verifyWebAuthnAssertion, webauthnChallenge, type WebAuthnAssertion } from "./webauthn.js";

/** The shortest waiting period a policy may carry: one day. */
export const MIN_WAIT_SECONDS = 86_400;
/** Hubs refuse more than this many open requests for one identity. */
export const MAX_OPEN_REQUESTS = 3;
/** A request expires this long after its wait has ended. */
export const REQUEST_EXPIRY_SECONDS = 14 * 86_400;
/** The waiting periods the design offers, in days. */
export const WAIT_DAY_CHOICES = [1, 3, 7, 14, 30] as const;

export type FactorKind = "phrase" | "totp" | "passkey" | "friend" | "admin";

/** A home hub named in a policy: where to find it and the key whose vouch counts. */
export interface PolicyHub {
  url: string;
  hub_pubkey: string;
}

/**
 * One guardian. `public_data` by kind: `phrase` its two public keys
 * (Ed25519, X25519); `totp` nothing; `passkey` one `passkeyDatum` per hub;
 * `friend` one `friendCommitment`; `admin` nothing, `admin_hub` names the hub.
 */
export interface Factor {
  factor_id: string;
  kind: FactorKind;
  admin_hub?: string | null;
  public_data: string[];
}

export interface RecoveryPolicy {
  identity_id: string;
  control_seq: number;
  sequence: number;
  threshold: number;
  wait_seconds: number;
  home_hubs: PolicyHub[];
  factors: Factor[];
  issued_at: number;
  signature: string;
}

/** A policy the client refuses before signing, and every hub on PUT. */
export class RecoveryPolicyError extends Error {
  override name = "RecoveryPolicyError";
}

/** `SHA-256(salt || friend_id)`, lowercase hex, over the raw bytes of both hex strings. */
export function friendCommitment(saltHex: string, friendIdHex: string): string {
  return bytesToHex(sha256(concatBytes(hexToBytes(saltHex), hexToBytes(friendIdHex))));
}

export function recoveryPolicySigningBytes(p: Omit<RecoveryPolicy, "signature">): Uint8Array {
  const hubs = [...p.home_hubs].sort((a, b) => compareStr(a.hub_pubkey, b.hub_pubkey));
  const factors = [...p.factors].sort((a, b) => compareStr(a.factor_id, b.factor_id));
  return concatBytes(
    utf8("wavvon/recovery-policy/v1\0"),
    writeStr(p.identity_id),
    u64le(BigInt(p.control_seq)),
    u64le(BigInt(p.sequence)),
    u32le(p.threshold),
    u64le(BigInt(p.wait_seconds)),
    u32le(hubs.length),
    ...hubs.flatMap((h) => [writeStr(h.url), writeStr(h.hub_pubkey)]),
    u32le(factors.length),
    ...factors.flatMap((f) => [
      writeStr(f.factor_id),
      writeStr(f.kind),
      f.admin_hub != null ? concatBytes(new Uint8Array([1]), writeStr(f.admin_hub)) : new Uint8Array([0]),
      writeSortedStrVec(f.public_data ?? []),
    ]),
    u64le(BigInt(p.issued_at)),
  );
}

export function recoveryPolicyHash(p: RecoveryPolicy): string {
  return signedRecordHash(recoveryPolicySigningBytes(p), p.signature);
}

/**
 * The rules every hub applies on PUT and the SDK before signing: at least 1
 * guardian, K in `1..=guardians`, a wait of at least a day and well-formed
 * factor data. Throws `RecoveryPolicyError` with the reason. What a policy
 * allows but the user should know is in `recoveryPolicyWarnings`. A hub
 * without the capability `recovery.simple` refuses fewer than 2 guardians, K = 1
 * and a policy with `policyHubAlone`.
 */
export function validateRecoveryPolicy(p: Omit<RecoveryPolicy, "signature">): void {
  const no = (m: string): never => {
    throw new RecoveryPolicyError(m);
  };
  if (!p.factors.length) no("a policy needs at least 1 guardian");
  if (!Number.isInteger(p.threshold) || p.threshold < 1 || p.threshold > p.factors.length) no("the threshold must be between 1 and the number of guardians");
  if (p.wait_seconds < MIN_WAIT_SECONDS) no("the waiting period is at least one day");
  if (!p.home_hubs.length) no("a policy names at least one home hub");
  const hubs = new Set<string>();
  for (const h of p.home_hubs) {
    if (!isPubkeyHex(h.hub_pubkey) || hubs.has(h.hub_pubkey)) no("home hub keys must be distinct 64 hex strings");
    hubs.add(h.hub_pubkey);
  }
  const ids = new Set<string>();
  for (const f of p.factors) {
    if (!f.factor_id || ids.has(f.factor_id)) no("factor ids must be distinct and non-empty");
    ids.add(f.factor_id);
    if (f.kind !== "admin" && f.admin_hub != null) no("only an admin guardian names a hub");
    const data = f.public_data ?? [];
    switch (f.kind) {
      case "phrase":
        if (data.length !== 2 || !data.every(isPubkeyHex)) no("a phrase guardian carries its two public keys");
        break;
      case "totp":
        if (data.length) no("a TOTP guardian carries no public data");
        break;
      case "passkey": {
        if (!data.length) no("a passkey guardian carries at least one credential");
        const at = new Set<string>();
        for (const d of data) {
          let hub: string;
          try {
            hub = parsePasskeyDatum(d).hub_pubkey;
          } catch (e) {
            return no((e as Error).message);
          }
          if (!hubs.has(hub) || at.has(hub)) no("a passkey has one credential per home hub");
          at.add(hub);
        }
        break;
      }
      case "friend":
        if (data.length !== 1 || !isPubkeyHex(data[0])) no("a friend guardian carries one commitment");
        break;
      case "admin":
        if (!f.admin_hub) no("an admin guardian names a home hub");
        if (!hubs.has(f.admin_hub!) || data.length) no("an admin guardian is the admin of one of the home hubs");
        break;
      default:
        no(`unknown guardian kind ${String(f.kind)}`);
    }
  }
}

type Guardians = Pick<RecoveryPolicy, "threshold" | "factors" | "home_hubs">;

/** The first home hub that could prove `needed` guardians by itself: a hub produces every TOTP attestation and its own admin factors. */
const hubProving = (p: Omit<Guardians, "threshold">, needed: number): PolicyHub | undefined =>
  p.home_hubs.find((h) => p.factors.filter((f) => f.kind === "totp" || (f.kind === "admin" && f.admin_hub === h.hub_pubkey)).length >= needed);

/** The home hub whose operator could complete a recovery alone, if any. Allowed: warn the user before signing. */
export const policyHubAlone = (p: Guardians): PolicyHub | undefined => hubProving(p, p.threshold);

/**
 * Whether a recovery that proves every guardian can no longer be cancelled. Not
 * with a single guardian, nor when one home hub could prove them all.
 */
export const policyLocks = (p: Omit<Guardians, "threshold">): boolean => p.factors.length >= 2 && !hubProving(p, p.factors.length);

/** Where the user said a factor is kept (a password manager by name, "phone", "paper"...). Lives in the prefs blob. */
export type FactorPlaces = Record<string, string | undefined>;

export type PolicyWarning =
  | { kind: "same_place"; factorIds: string[]; place: string }
  /** The hub could complete a recovery alone: `policyHubAlone`. */
  | { kind: "hub_alone"; hub: PolicyHub }
  /** Losing it leaves no recovery. */
  | { kind: "single_guardian" }
  /** The master can cancel every recovery, and so can whoever steals it: `policyLocks`. */
  | { kind: "never_locks" }
  /** Every recovery proves every guardian, so the master can never cancel one. */
  | { kind: "every_guardian_needed" };

/**
 * The warnings the design shows at setup and on every change, never blocking:
 * factors kept in the same place, a home hub that could recover the identity by
 * itself, a single guardian, K equal to the number of guardians (the master
 * could then never cancel a recovery), or guardians that never lock (whoever
 * steals the master could cancel every recovery).
 */
export function recoveryPolicyWarnings(p: Guardians, places: FactorPlaces = {}): PolicyWarning[] {
  const out: PolicyWarning[] = [];
  const byPlace = new Map<string, string[]>();
  for (const f of p.factors) {
    const place = places[f.factor_id]?.trim().toLowerCase();
    if (!place) continue;
    byPlace.set(place, [...(byPlace.get(place) ?? []), f.factor_id]);
  }
  for (const [place, ids] of byPlace) if (ids.length > 1) out.push({ kind: "same_place", factorIds: ids, place });
  const alone = policyHubAlone(p);
  if (alone) out.push({ kind: "hub_alone", hub: alone });
  if (p.factors.length === 1) out.push({ kind: "single_guardian" });
  if (!policyLocks(p)) out.push({ kind: "never_locks" });
  else if (p.threshold === p.factors.length) out.push({ kind: "every_guardian_needed" });
  return out;
}

/** Signs a policy with the controller key of era `control_seq`, after validating it. */
export function buildRecoveryPolicy(controller: Signer, body: Omit<RecoveryPolicy, "signature">): RecoveryPolicy {
  validateRecoveryPolicy(body);
  return { ...body, signature: signHex(controller, recoveryPolicySigningBytes(body)) };
}

/** Opens a recovery: signed by the new controller key. */
export interface RecoveryRequest {
  identity_id: string;
  request_id: string;
  /** Key of the home hub the request runs at. */
  running_hub: string;
  based_on_seq: number;
  policy_hash: string;
  home_hubs_hash: string;
  new_controller: string;
  new_subkey: string;
  device_label: string;
  opened_at: number;
  signature: string;
}

export function recoveryRequestSigningBytes(r: Omit<RecoveryRequest, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/recovery-request/v2\0"),
    writeStr(r.identity_id),
    writeStr(r.request_id),
    writeStr(r.running_hub),
    u64le(BigInt(r.based_on_seq)),
    writeStr(r.policy_hash),
    writeStr(r.home_hubs_hash),
    writeStr(r.new_controller),
    writeStr(r.new_subkey),
    writeStr(r.device_label),
    u64le(BigInt(r.opened_at)),
  );
}

/** Signs a request with the new controller key (`newController.publicKey` becomes `new_controller`). */
export function buildRecoveryRequest(newController: Signer, body: Omit<RecoveryRequest, "signature" | "new_controller">): RecoveryRequest {
  const full = { ...body, new_controller: newController.publicKey };
  return { ...full, signature: signHex(newController, recoveryRequestSigningBytes(full)) };
}

export function verifyRecoveryRequest(r: RecoveryRequest): boolean {
  return verifySig(r.new_controller, recoveryRequestSigningBytes(r), r.signature);
}

/** What every proof and vouch refers to. */
export function recoveryRequestHash(r: RecoveryRequest): string {
  return signedRecordHash(recoveryRequestSigningBytes(r), r.signature);
}

/** The challenge a passkey ceremony for this request signs. */
export function recoveryWebAuthnChallenge(r: Omit<RecoveryRequest, "signature">): Uint8Array {
  return webauthnChallenge(recoveryRequestSigningBytes(r));
}

/** A hub's signed word that a TOTP code or an admin decision was good. */
export interface FactorAttestation {
  identity_id: string;
  request_hash: string;
  factor_id: string;
  kind: FactorKind;
  hub_pubkey: string;
  attested_at: number;
  signature: string;
}

export function factorAttestationSigningBytes(a: Omit<FactorAttestation, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/factor-attestation/v1\0"),
    writeStr(a.identity_id),
    writeStr(a.request_hash),
    writeStr(a.factor_id),
    writeStr(a.kind),
    writeStr(a.hub_pubkey),
    u64le(BigInt(a.attested_at)),
  );
}

export function verifyFactorAttestation(a: FactorAttestation): boolean {
  return (a.kind === "totp" || a.kind === "admin") && verifySig(a.hub_pubkey, factorAttestationSigningBytes(a), a.signature);
}

const attestationHash = (a: FactorAttestation) => signedRecordHash(factorAttestationSigningBytes(a), a.signature);

/** A friend's consent to be a guardian, signed by one of the friend's device subkeys. */
export interface GuardianAcceptance {
  /** The identity that wants the friend as a guardian. */
  identity_id: string;
  friend_id: string;
  accepted_at: number;
  signer_pubkey: string;
  signer_cert: SubkeyCert;
  /** The friend's control chain, so a peer can check the cert is live. */
  signer_chain: ControlRecord[];
  signature: string;
}

export function guardianAcceptanceSigningBytes(identityId: string, friendId: string, acceptedAt: number): Uint8Array {
  return concatBytes(utf8("wavvon/guardian-acceptance/v1\0"), writeStr(identityId), writeStr(friendId), u64le(BigInt(acceptedAt)));
}

/** The friend side: accept being a guardian of `identityId`. `device` signs; `cert` and `chain` are the friend's own. */
export function buildGuardianAcceptance(device: Signer, cert: SubkeyCert, chain: readonly ControlRecord[], identityId: string, acceptedAt: number): GuardianAcceptance {
  return {
    identity_id: identityId,
    friend_id: cert.identity_id,
    accepted_at: acceptedAt,
    signer_pubkey: device.publicKey,
    signer_cert: cert,
    signer_chain: [...chain],
    signature: signHex(device, guardianAcceptanceSigningBytes(identityId, cert.identity_id, acceptedAt)),
  };
}

async function friendSignatureOk(friendId: string, signer: string, cert: SubkeyCert, chain: readonly ControlRecord[], bytes: Uint8Array, sig: string): Promise<boolean> {
  if (!cert || cert.identity_id !== friendId || cert.subkey_pubkey !== signer) return false;
  try {
    const c = await verifyControlChain(friendId, chain);
    return c.verifyCert(cert) && verifySig(signer, bytes, sig);
  } catch {
    return false;
  }
}

export function verifyGuardianAcceptance(a: GuardianAcceptance): Promise<boolean> {
  return friendSignatureOk(a.friend_id, a.signer_pubkey, a.signer_cert, a.signer_chain, guardianAcceptanceSigningBytes(a.identity_id, a.friend_id, a.accepted_at), a.signature);
}

/** A friend's approval of one request, signed by one of the friend's device subkeys; it reveals salt and friend id. */
export interface GuardianApproval {
  identity_id: string;
  request_hash: string;
  factor_id: string;
  salt: string;
  approved_at: number;
  signer_pubkey: string;
  signer_cert: SubkeyCert;
  signer_chain: ControlRecord[];
  signature: string;
}

export function guardianApprovalSigningBytes(a: Pick<GuardianApproval, "identity_id" | "request_hash" | "factor_id" | "salt" | "approved_at">): Uint8Array {
  return concatBytes(
    utf8("wavvon/guardian-approval/v1\0"),
    writeStr(a.identity_id),
    writeStr(a.request_hash),
    writeStr(a.factor_id),
    writeStr(a.salt),
    u64le(BigInt(a.approved_at)),
  );
}

/** The friend side: approve one request. `salt` and `factorId` come from the `recovery_approval_requested` event. */
export function buildGuardianApproval(
  device: Signer,
  cert: SubkeyCert,
  chain: readonly ControlRecord[],
  body: Pick<GuardianApproval, "identity_id" | "request_hash" | "factor_id" | "salt" | "approved_at">,
): GuardianApproval {
  return {
    ...body,
    signer_pubkey: device.publicKey,
    signer_cert: cert,
    signer_chain: [...chain],
    signature: signHex(device, guardianApprovalSigningBytes(body)),
  };
}

/** The signature, the friend's chain and cert, and that the revealed salt and id match the commitment. */
export async function verifyGuardianApproval(a: GuardianApproval, commitment: string): Promise<boolean> {
  try {
    if (friendCommitment(a.salt, a.signer_cert.identity_id) !== commitment) return false;
  } catch {
    return false;
  }
  return friendSignatureOk(a.signer_cert.identity_id, a.signer_pubkey, a.signer_cert, a.signer_chain, guardianApprovalSigningBytes(a), a.signature);
}

const approvalHash = (a: GuardianApproval) => signedRecordHash(guardianApprovalSigningBytes(a), a.signature);

/** A home hub's visible vouch: K factors proven and the wait elapsed. Signed by the hub key. */
export interface RecoveryVouch {
  hub_pubkey: string;
  request_hash: string;
  factor_ids: string[];
  opened_at: number;
  vouched_at: number;
  signature: string;
}

export function recoveryVouchSigningBytes(v: Omit<RecoveryVouch, "signature">): Uint8Array {
  return concatBytes(
    utf8("wavvon/recovery-vouch/v1\0"),
    writeStr(v.hub_pubkey),
    writeStr(v.request_hash),
    writeSortedStrVec(v.factor_ids),
    u64le(BigInt(v.opened_at)),
    u64le(BigInt(v.vouched_at)),
  );
}

export function verifyRecoveryVouch(v: RecoveryVouch): boolean {
  return verifySig(v.hub_pubkey, recoveryVouchSigningBytes(v), v.signature);
}

const vouchHash = (v: RecoveryVouch) => signedRecordHash(recoveryVouchSigningBytes(v), v.signature);

/** The master stops a recovery: signed by the head's controller key. */
export interface RecoveryCancel {
  identity_id: string;
  request_hash: string;
  cancelled_at: number;
  signature: string;
}

export function recoveryCancelSigningBytes(c: Omit<RecoveryCancel, "signature">): Uint8Array {
  return concatBytes(utf8("wavvon/recovery-cancel/v1\0"), writeStr(c.identity_id), writeStr(c.request_hash), u64le(BigInt(c.cancelled_at)));
}

export function buildRecoveryCancel(controller: Signer, identityId: string, requestHash: string, cancelledAt: number): RecoveryCancel {
  const body = { identity_id: identityId, request_hash: requestHash, cancelled_at: cancelledAt };
  return { ...body, signature: signHex(controller, recoveryCancelSigningBytes(body)) };
}

/** Signed by the head's controller: only the master cancels. */
export function verifyRecoveryCancel(c: RecoveryCancel, chain: ControlChain): boolean {
  return c.identity_id === chain.identityId && verifySig(chain.headController, recoveryCancelSigningBytes(c), c.signature);
}

/** What the phrase key signs for a request. */
export function phraseProofSigningBytes(requestHash: string, factorId: string): Uint8Array {
  return concatBytes(utf8("wavvon/recovery-phrase-proof/v1\0"), writeStr(requestHash), writeStr(factorId));
}

/** What the request's new controller key signs with an authenticator code: only the device that opened the request can spend its tries. */
export function totpCodeSigningBytes(requestHash: string, factorId: string, code: string): Uint8Array {
  return concatBytes(utf8("wavvon/recovery-totp-code/v1\0"), writeStr(requestHash), writeStr(factorId), writeStr(code));
}

/** One proof of one factor, tagged by `kind`. */
export type FactorProof =
  | { kind: "phrase"; factor_id: string; signature: string }
  | { kind: "totp"; attestation: FactorAttestation }
  | { kind: "admin"; attestation: FactorAttestation }
  | { kind: "passkey"; factor_id: string; hub_pubkey: string; assertion: WebAuthnAssertion }
  | { kind: "friend"; factor_id: string; approval: GuardianApproval };

export function proofFactorId(p: FactorProof): string {
  return p.kind === "totp" || p.kind === "admin" ? p.attestation.factor_id : p.factor_id;
}

/** The stable digest the evidence hash binds, lowercase hex. */
export function factorProofDigest(p: FactorProof): string {
  let body: Uint8Array;
  switch (p.kind) {
    case "phrase":
      body = concatBytes(new Uint8Array([1]), writeStr(p.factor_id), writeStr(p.signature));
      break;
    case "totp":
      body = concatBytes(new Uint8Array([2]), writeStr(attestationHash(p.attestation)));
      break;
    case "admin":
      body = concatBytes(new Uint8Array([3]), writeStr(attestationHash(p.attestation)));
      break;
    case "passkey":
      body = concatBytes(new Uint8Array([4]), writeStr(p.factor_id), writeStr(p.hub_pubkey), assertionDigestBytes(p.assertion));
      break;
    case "friend":
      body = concatBytes(new Uint8Array([5]), writeStr(p.factor_id), writeStr(approvalHash(p.approval)));
      break;
    default:
      throw new TypeError(`unknown proof kind ${String((p as { kind: unknown }).kind)}`);
  }
  return bytesToHex(sha256(body));
}

/**
 * Checks one proof against the policy's factor for one request.
 * `vouchingHub` signs every TOTP attestation; an admin attestation is signed
 * by the factor's own hub.
 */
export async function verifyFactorProof(p: FactorProof, request: RecoveryRequest, requestHash: string, policy: RecoveryPolicy, vouchingHub: string): Promise<boolean> {
  const factor = policy.factors.find((f) => f.factor_id === proofFactorId(p));
  if (!factor || factor.kind !== p.kind) return false;
  switch (p.kind) {
    case "phrase":
      return verifySig(factor.public_data[0]!, phraseProofSigningBytes(requestHash, p.factor_id), p.signature);
    case "totp":
    case "admin": {
      const a = p.attestation;
      const expected = p.kind === "totp" ? vouchingHub : (factor.admin_hub ?? "");
      return a.kind === p.kind && a.request_hash === requestHash && a.identity_id === request.identity_id && a.hub_pubkey === expected && verifyFactorAttestation(a);
    }
    case "passkey": {
      const credential = factor.public_data
        .map((d) => {
          try {
            return parsePasskeyDatum(d);
          } catch {
            return undefined;
          }
        })
        .find((c) => c?.hub_pubkey === p.hub_pubkey);
      return !!credential && verifyWebAuthnAssertion(credential, recoveryWebAuthnChallenge(request), p.assertion);
    }
    case "friend": {
      const a = p.approval;
      if (a.identity_id !== request.identity_id || a.request_hash !== requestHash || a.factor_id !== factor.factor_id) return false;
      return verifyGuardianApproval(a, factor.public_data[0]!);
    }
    default:
      return false;
  }
}

/** Everything a peer needs to re-check a recovery; it rides beside the recovery record. */
export interface RecoveryEvidence {
  request: RecoveryRequest;
  /** The policy the request was made against, alive in the previous era. */
  policy: RecoveryPolicy;
  proofs: FactorProof[];
  vouch: RecoveryVouch;
}

/** The record's `evidence_hash`. */
export function recoveryEvidenceHash(e: RecoveryEvidence): string {
  return bytesToHex(
    sha256(
      concatBytes(
        utf8("wavvon/recovery-evidence/v1\0"),
        writeStr(recoveryRequestHash(e.request)),
        writeStr(recoveryPolicyHash(e.policy)),
        writeStr(vouchHash(e.vouch)),
        writeSortedStrVec(e.proofs.map(factorProofDigest)),
      ),
    ),
  );
}

/** Checks a recovery record against the chain it extends. Throws `ControlChainError` with the reason. */
export async function verifyRecoveryEvidence(e: RecoveryEvidence, record: ControlRecord, prev: ControlChain): Promise<void> {
  const no = (m: string): never => {
    throw new ControlChainError(m);
  };
  try {
    if (recoveryEvidenceHash(e) !== record.evidence_hash) no("evidence does not match the record's evidence_hash");
  } catch (err) {
    if (err instanceof ControlChainError) throw err;
    no("malformed evidence");
  }
  const { request, policy, vouch } = e;
  if (!verifyRecoveryRequest(request)) no("the request is not signed by its new controller");
  if (
    request.identity_id !== record.identity_id ||
    request.new_controller !== record.controller_pubkey ||
    request.new_subkey !== record.controller_subkey ||
    request.based_on_seq !== prev.sequence
  ) {
    no("request does not match the record");
  }
  const policyHash = recoveryPolicyHash(policy);
  if (policy.identity_id !== record.identity_id || request.policy_hash !== policyHash) no("policy is not the one the request was made against");
  const carried = [...(record.carried_records ?? [])].sort(compareStr);
  const expected = [request.home_hubs_hash, policyHash].sort(compareStr);
  if (carried.length !== 2 || carried[0] !== expected[0] || carried[1] !== expected[1]) no("a recovery carries exactly the home hub list and the policy it used");
  try {
    validateRecoveryPolicy(policy);
  } catch (err) {
    no((err as Error).message);
  }
  if (!prev.anchorsPolicy(policyHash)) no("the record it extends does not carry that policy");
  if (!prev.verifySignedRecord(policy.control_seq, recoveryPolicySigningBytes(policy), policy.signature)) no("the policy is not live in the era the request was made in");
  const requestHash = recoveryRequestHash(request);
  if (!policy.home_hubs.some((h) => h.hub_pubkey === vouch.hub_pubkey) || vouch.hub_pubkey !== request.running_hub) no("the vouch is not from the hub the request ran at");
  if (!verifyRecoveryVouch(vouch)) no("the vouch is not signed by its hub");
  if (vouch.request_hash !== requestHash || vouch.opened_at !== request.opened_at) no("vouch is for another request");
  if (vouch.vouched_at < vouch.opened_at + policy.wait_seconds || record.issued_at < vouch.vouched_at) no("the waiting period had not elapsed");
  const vouched = new Set(vouch.factor_ids);
  if (vouched.size !== vouch.factor_ids.length || vouched.size < policy.threshold) no("the vouch names fewer than K distinct factors");
  const proven = new Set<string>();
  for (const p of e.proofs) {
    const id = proofFactorId(p);
    if (proven.has(id)) no("two proofs for one factor");
    proven.add(id);
    if (!(await verifyFactorProof(p, request, requestHash, policy, vouch.hub_pubkey))) no(`the proof of ${id} does not verify`);
  }
  for (const id of vouched) if (!proven.has(id)) no("a vouched factor has no proof");
}

// Rust's Hkdf::new(None, ..): an all-zero salt of the hash length.
const ZERO_SALT = new Uint8Array(32);

/**
 * The recovery phrase guardian: 24 BIP39 words, made when the user adds this
 * guardian and never at identity creation. It derives an Ed25519 key and an
 * X25519 key and nothing else; regenerating it makes the old words worthless.
 */
export class RecoveryPhrase {
  private constructor(private readonly entropy: Uint8Array) {}

  static generate(): RecoveryPhrase {
    return new RecoveryPhrase(crypto.getRandomValues(new Uint8Array(32)));
  }

  /** Throws on a bad word, a bad checksum or a phrase that is not 24 words. */
  static fromWords(words: string): RecoveryPhrase {
    const entropy = mnemonicToEntropy(words.trim().toLowerCase().split(/\s+/).join(" "), wordlist);
    if (entropy.length !== 32) throw new TypeError("a recovery phrase is 24 words");
    return new RecoveryPhrase(entropy);
  }

  /** From raw entropy, for the vectors. */
  static fromEntropy(entropy: string | Uint8Array): RecoveryPhrase {
    return new RecoveryPhrase(seedBytes(entropy, "phrase entropy"));
  }

  get words(): string {
    return entropyToMnemonic(this.entropy, wordlist);
  }

  private derive(info: string): Uint8Array {
    return hkdf(sha256, this.entropy, ZERO_SALT, utf8(info), 32);
  }

  /** The Ed25519 public key, the policy's first `public_data` entry and the recovery lookup key. */
  get publicKey(): string {
    return bytesToHex(ed25519.getPublicKey(this.derive("wavvon/recovery-phrase/v1")));
  }

  get dhPublicKey(): string {
    return bytesToHex(x25519.getPublicKey(this.derive("wavvon/recovery-phrase-dh/v1")));
  }

  sign(message: Uint8Array): Uint8Array {
    return ed25519.sign(message, this.derive("wavvon/recovery-phrase/v1"));
  }

  /** The factor for a policy. */
  factor(factorId: string): Factor {
    return { factor_id: factorId, kind: "phrase", admin_hub: null, public_data: [this.publicKey, this.dhPublicKey] };
  }

  /** The proof for a request. */
  prove(requestHash: string, factorId: string): FactorProof {
    return { kind: "phrase", factor_id: factorId, signature: bytesToHex(this.sign(phraseProofSigningBytes(requestHash, factorId))) };
  }
}
