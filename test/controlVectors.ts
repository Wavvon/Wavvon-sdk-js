// The identity of wire-vectors.json rebuilt from its vectors: a genesis, a
// transfer, and a recovery with its full evidence, plus the records they carry.
// Only call when `vectorsPresent`.

import { hexToBytes } from "../src/bytes.js";
import {
  passkeyDatum,
  signedRecordHash,
  type ControlRecord,
  type Factor,
  type FactorAttestation,
  type FactorProof,
  type RecoveryEvidence,
  type RecoveryPolicy,
  type RecoveryRequest,
  type RecoveryVouch,
} from "../src/index.js";
import { vector } from "./vectors.js";

/** SHA-256(signing_bytes || signature) of a vector. */
export const vectorHash = (name: string): string => {
  const v = vector(name);
  return signedRecordHash(hexToBytes(v.signing_bytes), v.signature);
};

export function record(name: string, prevHash: string, evidence?: RecoveryEvidence): ControlRecord {
  const v = vector(name);
  const i = v.inputs;
  return {
    identity_id: i.identity_id,
    sequence: i.sequence,
    prev_hash: prevHash,
    kind: i.kind,
    controller_pubkey: i.controller_pubkey,
    controller_subkey: i.controller_subkey,
    carried_subkeys: i.carried_subkeys,
    carried_records: (i.carried_record_vectors as string[]).map(vectorHash),
    issued_at: i.issued_at,
    evidence_hash: v.evidence_hash ?? "",
    signature: v.signature,
    ...(evidence && { evidence }),
  };
}

export function vectorPolicy(): RecoveryPolicy {
  const v = vector("recovery_policy");
  const i = v.inputs;
  const factors: Factor[] = (i.factors as { factor_id: string; kind: Factor["kind"]; public_data?: string[]; passkeys?: { hub_pubkey: string; rp_id: string; credential_id: string; alg: number; public_key: string }[] }[]).map((f) => ({
    factor_id: f.factor_id,
    kind: f.kind,
    admin_hub: null,
    public_data:
      f.public_data ??
      (f.passkeys ?? []).map((p) => passkeyDatum({ hub_pubkey: p.hub_pubkey, rp_id: p.rp_id, credential_id_hex: p.credential_id, alg: p.alg, public_key_hex: p.public_key })),
  }));
  return {
    identity_id: i.identity_id,
    control_seq: i.control_seq,
    sequence: i.sequence,
    threshold: i.threshold,
    wait_seconds: i.wait_seconds,
    home_hubs: i.home_hubs,
    factors,
    issued_at: i.issued_at,
    signature: v.signature,
  };
}

export function vectorRequest(): RecoveryRequest {
  const v = vector("recovery_request");
  const i = v.inputs;
  return {
    identity_id: i.identity_id,
    request_id: i.request_id,
    running_hub: i.running_hub,
    based_on_seq: i.based_on_seq,
    policy_hash: vectorHash(i.policy_hash_of),
    home_hubs_hash: vectorHash(i.home_hubs_hash_of),
    new_controller: i.new_controller,
    new_subkey: i.new_subkey,
    device_label: i.device_label,
    opened_at: i.opened_at,
    signature: v.signature,
  };
}

export function vectorAttestation(): FactorAttestation {
  const v = vector("factor_attestation");
  const i = v.inputs;
  return {
    identity_id: i.identity_id,
    request_hash: vector(i.request_hash_of).request_hash,
    factor_id: i.factor_id,
    kind: i.kind,
    hub_pubkey: i.hub_pubkey,
    attested_at: i.attested_at,
    signature: v.signature,
  };
}

export function vectorVouch(): RecoveryVouch {
  const v = vector("recovery_vouch");
  const i = v.inputs;
  return {
    hub_pubkey: i.hub_pubkey,
    request_hash: vector(i.request_hash_of).request_hash,
    factor_ids: i.factor_ids,
    opened_at: i.opened_at,
    vouched_at: i.vouched_at,
    signature: v.signature,
  };
}

export function vectorEvidence(): RecoveryEvidence {
  const phrase = vector("recovery_phrase");
  const proofs: FactorProof[] = [
    { kind: "phrase", factor_id: phrase.inputs.factor_id, signature: phrase.proof_signature },
    { kind: "totp", attestation: vectorAttestation() },
  ];
  return { request: vectorRequest(), policy: vectorPolicy(), proofs, vouch: vectorVouch() };
}

/** Genesis, transfer, recovery: the records of the vectors' identity. */
export function vectorChain(): ControlRecord[] {
  const genesis = record("control_genesis", "");
  const transfer = record("control_transfer", vector("control_genesis").record_hash);
  const recovery = record("control_recovery", vector("control_transfer").record_hash, vectorEvidence());
  return [genesis, transfer, recovery];
}
