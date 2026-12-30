import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes } from "../src/bytes.js";
import {
  ControlChain,
  ControlChainError,
  RecoveryPhrase,
  buildControllerCandidate,
  buildGenesisRecord,
  buildGuardianAcceptance,
  buildGuardianApproval,
  buildPairingClaim,
  buildPairingOffer,
  buildRecoveryCancel,
  buildRecoveryPolicy,
  validateRecoveryPolicy,
  RecoveryPolicyError,
  type Factor,
  buildRecoveryRequest,
  buildRevocation,
  buildSubkeyCert,
  controlRecordHash,
  controlRecordSigningBytes,
  controllerCandidateSigningBytes,
  factorAttestationSigningBytes,
  forkWinner,
  friendCommitment,
  guardianAcceptanceSigningBytes,
  guardianApprovalSigningBytes,
  pairingClaimSigningBytes,
  pairingOfferSigningBytes,
  phraseProofSigningBytes,
  totpCodeSigningBytes,
  publicKeyOfSeed,
  recoveryCancelSigningBytes,
  recoveryEvidenceHash,
  policyHubAlone,
  policyLocks,
  recoveryPolicyHash,
  recoveryPolicySigningBytes,
  recoveryRequestHash,
  recoveryRequestSigningBytes,
  recoveryVouchSigningBytes,
  recoveryWebAuthnChallenge,
  revocationSigningBytes,
  seedSigner,
  subkeyCertSigningBytes,
  unwrapBlobKey,
  verifyControlChain,
  verifyControllerCandidate,
  verifyFactorAttestation,
  verifyGuardianAcceptance,
  verifyGuardianApproval,
  verifyPairingClaim,
  verifyPairingOffer,
  verifyRecoveryCancel,
  verifyRecoveryEvidence,
  verifyRecoveryRequest,
  verifyRecoveryVouch,
  verifyRevocation,
  verifySubkeyCert,
  verifyWebAuthnAssertion,
  wrapBlobKeyWith,
  type ControlRecord,
  type SubkeyCert,
} from "../src/index.js";
import { record, vectorAttestation, vectorChain, vectorEvidence, vectorPolicy, vectorRequest, vectorVouch } from "./controlVectors.js";
import { fixture, vector, vectorsPresent } from "./vectors.js";

function cert(): SubkeyCert {
  const v = vector("subkey_cert");
  const i = v.inputs;
  return buildSubkeyCert({
    controller: seedSigner(i.signer_seed),
    identityId: i.identity_id,
    controlSeq: i.control_seq,
    subkeyPubkey: i.subkey_pubkey,
    deviceLabel: i.device_label,
    issuedAt: i.issued_at,
    notAfter: i.not_after,
    fallbackHubs: i.fallback_hubs,
  });
}

describe.runIf(vectorsPresent)("identity control vectors (wire-vectors.json)", () => {
  it("genesis, controller, subkey and new-key public keys", () => {
    for (const name of ["genesis_pubkey", "controller_pubkey", "subkey_pubkey", "new_key_pubkey"]) {
      const v = vector(name);
      expect(publicKeyOfSeed(v.inputs.seed)).toBe(v.public_key);
    }
  });

  it("control_genesis", async () => {
    const v = vector("control_genesis");
    const i = v.inputs;
    const rec = buildGenesisRecord(seedSigner(i.signer_seed), i.controller_pubkey, i.controller_subkey, i.issued_at);
    expect(rec.identity_id).toBe(i.identity_id);
    expect(bytesToHex(controlRecordSigningBytes(rec))).toBe(v.signing_bytes);
    expect(rec.signature).toBe(v.signature);
    expect(controlRecordHash(rec)).toBe(v.record_hash);
    const chain = await verifyControlChain(i.identity_id, [rec]);
    expect(chain.headController).toBe(i.controller_pubkey);
    await expect(verifyControlChain(i.identity_id, [{ ...rec, issued_at: 1 }])).rejects.toBeInstanceOf(ControlChainError);
  });

  it("control_transfer and control_recovery: the whole chain verifies, evidence included", async () => {
    const [g, t, r] = vectorChain();
    for (const [rec, name] of [
      [t, "control_transfer"],
      [r, "control_recovery"],
    ] as [ControlRecord, string][]) {
      const v = vector(name);
      expect(bytesToHex(controlRecordSigningBytes(rec))).toBe(v.signing_bytes);
      expect(controlRecordHash(rec)).toBe(v.record_hash);
    }
    expect(recoveryEvidenceHash(r!.evidence!)).toBe(vector("control_recovery").evidence_hash);
    const chain = await verifyControlChain(g!.identity_id, [g!, t!, r!]);
    expect(chain.sequence).toBe(2);
    expect(chain.headController).toBe(vector("new_key_pubkey").public_key);
    // The era-0 cert is live through the transfer (carried) and dead after the recovery (it carries no subkey).
    const twoRecords = await verifyControlChain(g!.identity_id, [g!, t!]);
    expect(twoRecords.verifyCert(cert())).toBe(true);
    expect(chain.verifyCert(cert())).toBe(false);
  });

  it("control_transfer_fork: the recovery wins against a transfer with a lower hash", () => {
    const v = vector("control_transfer_fork");
    const fork = record("control_transfer_fork", vector("control_transfer").record_hash);
    expect(controlRecordHash(fork)).toBe(v.record_hash);
    const recovery = vectorChain()[2]!;
    expect(controlRecordHash(fork) < controlRecordHash(recovery)).toBe(true);
    expect(v.winner).toBe("control_recovery");
    expect(forkWinner(fork, recovery)).toBe("keep_second");
    expect(forkWinner(recovery, fork)).toBe("keep_first");
  });

  it("rejects a recovery under a policy the record before it does not carry", async () => {
    const [g, t, r] = vectorChain();
    const bare = ControlChain.fromGenesis(g!);
    await bare.push(t!);
    (bare.head as ControlRecord).carried_records = [];
    await expect(verifyRecoveryEvidence(vectorEvidence(), r!, bare)).rejects.toThrow(/does not carry that policy/);
  });

  it("rejects a recovery whose evidence does not hold", async () => {
    const [g, t, r] = vectorChain();
    const bad = async (evidence: NonNullable<ControlRecord["evidence"]>) =>
      expect(verifyControlChain(g!.identity_id, [g!, t!, { ...r!, evidence }])).rejects.toBeInstanceOf(ControlChainError);
    const e = vectorEvidence();
    await bad({ ...e, proofs: e.proofs.slice(0, 1) });
    await bad({ ...e, vouch: { ...e.vouch, vouched_at: e.vouch.vouched_at - 1 } });
    await bad({ ...e, request: { ...e.request, device_label: "other" } });
    await expect(verifyControlChain(g!.identity_id, [g!, t!, { ...r!, evidence: undefined }])).rejects.toBeInstanceOf(ControlChainError);
  });

  it("subkey_cert", async () => {
    const v = vector("subkey_cert");
    const c = cert();
    expect(bytesToHex(subkeyCertSigningBytes(c))).toBe(v.signing_bytes);
    expect(c.signature).toBe(v.signature);
    const chain = await verifyControlChain(v.inputs.identity_id, vectorChain().slice(0, 1));
    expect(verifySubkeyCert(c, chain)).toBe(true);
    expect(verifySubkeyCert({ ...c, device_label: "other" }, chain)).toBe(false);
  });

  it("revocation: good only in the era it was signed in", async () => {
    const v = vector("revocation");
    const i = v.inputs;
    const entry = buildRevocation(seedSigner(i.signer_seed), i.identity_id, i.control_seq, i.subkey_pubkey, i.revoked_at);
    expect(bytesToHex(revocationSigningBytes(entry))).toBe(v.signing_bytes);
    expect(entry.signature).toBe(v.signature);
    const [g, t, r] = vectorChain();
    expect(verifyRevocation(entry, await verifyControlChain(i.identity_id, [g!, t!]))).toBe(true);
    expect(verifyRevocation({ ...entry, revoked_at: entry.revoked_at + 1 }, await verifyControlChain(i.identity_id, [g!, t!]))).toBe(false);
    expect(verifyRevocation(entry, await verifyControlChain(i.identity_id, [g!, t!, r!]))).toBe(false);
  });

  it("pairing_offer: names the head it was made against", async () => {
    const v = vector("pairing_offer");
    const i = v.inputs;
    const offer = buildPairingOffer(seedSigner(i.signer_seed), {
      identity_id: i.identity_id,
      control_seq: i.control_seq,
      head_hash: vector(i.head_hash_of).record_hash,
      home_hubs: i.home_hubs,
      pairing_token: i.pairing_token,
      issued_at: i.issued_at,
      expires_at: i.expires_at,
    });
    expect(bytesToHex(pairingOfferSigningBytes(offer))).toBe(v.signing_bytes);
    expect(offer.signature).toBe(v.signature);
    const [g, t] = vectorChain();
    const chain = await verifyControlChain(i.identity_id, [g!, t!]);
    expect(verifyPairingOffer(offer, chain)).toBe(true);
    expect(verifyPairingOffer({ ...offer, home_hubs: ["https://evil.example"] }, chain)).toBe(false);
    expect(verifyPairingOffer(offer, await verifyControlChain(i.identity_id, [g!]))).toBe(false);
  });

  it("pairing_claim", () => {
    const v = vector("pairing_claim");
    const claim = buildPairingClaim(v.inputs.signer_seed, v.inputs.pairing_token, v.inputs.subkey_pubkey, v.inputs.device_label);
    expect(bytesToHex(pairingClaimSigningBytes(claim.pairing_token, claim.subkey_pubkey, claim.device_label))).toBe(v.signing_bytes);
    expect(claim.proof).toBe(v.proof);
    expect(verifyPairingClaim(claim)).toBe(true);
  });

  it("ecies_wrap", () => {
    const v = vector("ecies_wrap");
    const wrapped = wrapBlobKeyWith(hexToBytes(v.inputs.blob_key), v.inputs.recipient_pubkey, hexToBytes(v.inputs.eph_secret), hexToBytes(v.inputs.nonce));
    expect(wrapped).toBe(v.wrapped);
    const subkeySeed: string = vector("subkey_pubkey").inputs.seed;
    expect(bytesToHex(unwrapBlobKey(v.wrapped, subkeySeed))).toBe(v.inputs.blob_key);
  });

  it("controller_candidate", async () => {
    const v = vector("controller_candidate");
    const i = v.inputs;
    const c = buildControllerCandidate(seedSigner(i.signer_seed), i.identity_id, vector(i.head_hash_of).record_hash, i.candidate_pubkey);
    expect(c.subkey).toBe(i.subkey);
    expect(bytesToHex(controllerCandidateSigningBytes(c))).toBe(v.signing_bytes);
    expect(c.signature).toBe(v.signature);
    expect(verifyControllerCandidate(c)).toBe(true);
    expect(verifyControllerCandidate({ ...c, candidate_pubkey: i.subkey })).toBe(false);
  });

  it("recovery_policy", () => {
    const v = vector("recovery_policy");
    const p = vectorPolicy();
    expect(bytesToHex(recoveryPolicySigningBytes(p))).toBe(v.signing_bytes);
    expect(recoveryPolicyHash(p)).toBe(v.record_hash);
    const { signature, ...body } = p;
    expect(buildRecoveryPolicy(seedSigner(v.inputs.signer_seed), body).signature).toBe(signature);
  });

  it("recovery_policy_rules", () => {
    const base = vectorPolicy();
    const cases = vector("recovery_policy_rules").cases as { name: string; threshold: number; factors: Factor[]; valid: boolean; hub_alone?: string | null; locks?: boolean }[];
    expect(cases.length).toBeGreaterThan(0);
    for (const c of cases) {
      const p = { ...base, threshold: c.threshold, factors: c.factors };
      if (!c.valid) {
        expect(() => validateRecoveryPolicy(p), c.name).toThrow(RecoveryPolicyError);
        continue;
      }
      expect(() => validateRecoveryPolicy(p), c.name).not.toThrow();
      expect(policyHubAlone(p)?.url ?? null, c.name).toBe(c.hub_alone);
      expect(policyLocks(p), c.name).toBe(c.locks);
    }
  });

  it("recovery_request and its WebAuthn challenge", () => {
    const v = vector("recovery_request");
    const r = vectorRequest();
    expect(bytesToHex(recoveryRequestSigningBytes(r))).toBe(v.signing_bytes);
    expect(recoveryRequestHash(r)).toBe(v.request_hash);
    expect(bytesToHex(recoveryWebAuthnChallenge(r))).toBe(v.webauthn_challenge);
    expect(verifyRecoveryRequest(r)).toBe(true);
    const { signature, new_controller, ...body } = r;
    void new_controller;
    expect(buildRecoveryRequest(seedSigner(v.inputs.signer_seed), body).signature).toBe(signature);
  });

  it("factor_attestation", () => {
    const v = vector("factor_attestation");
    const a = vectorAttestation();
    expect(bytesToHex(factorAttestationSigningBytes(a))).toBe(v.signing_bytes);
    expect(verifyFactorAttestation(a)).toBe(true);
    expect(verifyFactorAttestation({ ...a, kind: "phrase" })).toBe(false);
  });

  it("recovery_phrase: words, both keys, and the proof", () => {
    const v = vector("recovery_phrase");
    const phrase = RecoveryPhrase.fromEntropy(v.inputs.entropy);
    expect(phrase.words).toBe(v.words);
    expect(RecoveryPhrase.fromWords(`  ${v.words.toUpperCase()} `).publicKey).toBe(v.ed_public_key);
    expect(phrase.publicKey).toBe(v.ed_public_key);
    expect(phrase.dhPublicKey).toBe(v.dh_public_key);
    const requestHash = vector(v.inputs.request_hash_of).request_hash;
    expect(bytesToHex(phraseProofSigningBytes(requestHash, v.inputs.factor_id))).toBe(v.proof_signing_bytes);
    expect(phrase.prove(requestHash, v.inputs.factor_id)).toEqual({ kind: "phrase", factor_id: v.inputs.factor_id, signature: v.proof_signature });
    expect(() => RecoveryPhrase.fromWords("abandon abandon")).toThrow();
  });

  it("recovery_vouch", () => {
    const v = vector("recovery_vouch");
    const vouch = vectorVouch();
    expect(bytesToHex(recoveryVouchSigningBytes(vouch))).toBe(v.signing_bytes);
    expect(verifyRecoveryVouch(vouch)).toBe(true);
    expect(verifyRecoveryVouch({ ...vouch, factor_ids: ["f-phrase"] })).toBe(false);
  });

  it("recovery_totp_code: signed by the new controller", () => {
    const v = vector("recovery_totp_code");
    const i = v.inputs;
    const bytes = totpCodeSigningBytes(vector(i.request_hash_of).request_hash, i.factor_id, i.code);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(bytesToHex(seedSigner(i.signer_seed).sign(bytes))).toBe(v.signature);
  });

  it("recovery_cancel: only the head's controller", async () => {
    const v = vector("recovery_cancel");
    const i = v.inputs;
    const c = buildRecoveryCancel(seedSigner(i.signer_seed), i.identity_id, vector(i.request_hash_of).request_hash, i.cancelled_at);
    expect(bytesToHex(recoveryCancelSigningBytes(c))).toBe(v.signing_bytes);
    expect(c.signature).toBe(v.signature);
    const [g, t] = vectorChain();
    expect(verifyRecoveryCancel(c, await verifyControlChain(i.identity_id, [g!, t!]))).toBe(true);
    expect(verifyRecoveryCancel(c, await verifyControlChain(i.identity_id, [g!]))).toBe(false);
  });

  it("guardian_acceptance and guardian_approval, through the friend's own chain", async () => {
    const acc = vector("guardian_acceptance");
    const app = vector("guardian_approval");
    const friendGenesis = seedSigner(fixture("friend_genesis_seed"));
    const friendController = seedSigner(fixture("friend_controller_seed"));
    const friendDevice = seedSigner(acc.inputs.signer_seed);
    const genesis = buildGenesisRecord(friendGenesis, friendController.publicKey, friendDevice.publicKey, 1700000000);
    expect(genesis.identity_id).toBe(acc.inputs.friend_id);
    const friendCert = buildSubkeyCert({ controller: friendController, identityId: genesis.identity_id, controlSeq: 0, subkeyPubkey: friendDevice.publicKey, deviceLabel: "friend phone", issuedAt: 1700000000 });

    const a = buildGuardianAcceptance(friendDevice, friendCert, [genesis], acc.inputs.identity_id, acc.inputs.accepted_at);
    expect(bytesToHex(guardianAcceptanceSigningBytes(acc.inputs.identity_id, acc.inputs.friend_id, acc.inputs.accepted_at))).toBe(acc.signing_bytes);
    expect(a.signature).toBe(acc.signature);
    expect(await verifyGuardianAcceptance(a)).toBe(true);
    expect(await verifyGuardianAcceptance({ ...a, signer_chain: [] })).toBe(false);

    const i = app.inputs;
    expect(friendCommitment(i.salt, i.friend_id)).toBe(app.commitment);
    const body = { identity_id: i.identity_id, request_hash: vector(i.request_hash_of).request_hash, factor_id: i.factor_id, salt: i.salt, approved_at: i.approved_at };
    expect(bytesToHex(guardianApprovalSigningBytes(body))).toBe(app.signing_bytes);
    const approval = buildGuardianApproval(friendDevice, friendCert, [genesis], body);
    expect(approval.signature).toBe(app.signature);
    expect(await verifyGuardianApproval(approval, app.commitment)).toBe(true);
    expect(await verifyGuardianApproval(approval, friendCommitment("00", i.friend_id))).toBe(false);
  });

  it.each(["webauthn_es256", "webauthn_rs256", "webauthn_eddsa"])("%s", async (name) => {
    const i = vector(name).inputs;
    const credential = { hub_pubkey: "aa".repeat(32), rp_id: i.rp_id, credential_id_hex: i.credential_id, alg: i.alg, public_key_hex: i.public_key };
    const assertion = { credential_id_hex: i.credential_id, authenticator_data_hex: i.authenticator_data, client_data_json: i.client_data_json, signature_hex: i.signature };
    const challenge = hexToBytes(i.challenge);
    expect(await verifyWebAuthnAssertion(credential, challenge, assertion)).toBe(true);
    expect(await verifyWebAuthnAssertion(credential, new Uint8Array(32), assertion)).toBe(false);
    expect(await verifyWebAuthnAssertion({ ...credential, rp_id: "evil.example" }, challenge, assertion)).toBe(false);
    expect(await verifyWebAuthnAssertion(credential, challenge, { ...assertion, credential_id_hex: "00" })).toBe(false);
  });
});

