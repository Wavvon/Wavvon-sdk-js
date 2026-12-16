import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes } from "../src/bytes.js";
import {
  buildPairingClaim,
  buildPairingOffer,
  buildRevocation,
  buildSubkeyCert,
  masterPublicKey,
  pairingClaimSigningBytes,
  pairingOfferSigningBytes,
  recoveryAttestationSigningBytes,
  recoveryRequestSigningBytes,
  revocationSigningBytes,
  signRecoveryAttestation,
  signRecoveryRequest,
  subkeyCertSigningBytes,
  unwrapBlobKey,
  verifyPairingClaim,
  verifyPairingOffer,
  verifyRevocation,
  verifySubkeyCert,
  wrapBlobKeyWith,
} from "../src/index.js";
import { vector, vectorsPresent } from "./vectors.js";

describe.runIf(vectorsPresent)("tier-2 identity vectors (wire-vectors.json)", () => {
  it("master_from_entropy", () => {
    const v = vector("master_from_entropy");
    expect(masterPublicKey(v.inputs.entropy)).toBe(v.public_key);
  });

  it("subkey_cert", () => {
    const v = vector("subkey_cert");
    const cert = buildSubkeyCert({
      masterSeed: v.inputs.signer_seed,
      subkeyPubkey: v.inputs.subkey_pubkey,
      deviceLabel: v.inputs.device_label,
      issuedAt: v.inputs.issued_at,
      notAfter: v.inputs.not_after,
      fallbackHubs: v.inputs.fallback_hubs,
    });
    expect(cert.master_pubkey).toBe(v.inputs.master_pubkey);
    expect(bytesToHex(subkeyCertSigningBytes(cert))).toBe(v.signing_bytes);
    expect(cert.signature).toBe(v.signature);
    expect(verifySubkeyCert(cert)).toBe(true);
    expect(verifySubkeyCert({ ...cert, device_label: "other" })).toBe(false);
  });

  it("revocation", () => {
    const v = vector("revocation");
    const entry = buildRevocation(v.inputs.signer_seed, v.inputs.subkey_pubkey, v.inputs.revoked_at);
    expect(bytesToHex(revocationSigningBytes(entry.master_pubkey, entry.subkey_pubkey, entry.revoked_at))).toBe(v.signing_bytes);
    expect(entry.signature).toBe(v.signature);
    expect(verifyRevocation(entry)).toBe(true);
    expect(verifyRevocation({ ...entry, revoked_at: entry.revoked_at + 1 })).toBe(false);
  });

  it("pairing_offer", () => {
    const v = vector("pairing_offer");
    const offer = buildPairingOffer(v.inputs.signer_seed, v.inputs.home_hubs, v.inputs.pairing_token, v.inputs.issued_at, v.inputs.expires_at);
    expect(offer.master_pubkey).toBe(v.inputs.master_pubkey);
    expect(bytesToHex(pairingOfferSigningBytes(offer))).toBe(v.signing_bytes);
    expect(offer.signature).toBe(v.signature);
    expect(verifyPairingOffer(offer)).toBe(true);
    expect(verifyPairingOffer({ ...offer, home_hubs: ["https://evil.example"] })).toBe(false);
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
    const wrapped = wrapBlobKeyWith(
      hexToBytes(v.inputs.blob_key),
      v.inputs.recipient_pubkey,
      hexToBytes(v.inputs.eph_secret),
      hexToBytes(v.inputs.nonce),
    );
    expect(wrapped).toBe(v.wrapped);
    const subkeySeed: string = vector("subkey_pubkey").inputs.seed;
    expect(bytesToHex(unwrapBlobKey(v.wrapped, subkeySeed))).toBe(v.inputs.blob_key);
  });

  it("recovery_request", () => {
    const v = vector("recovery_request");
    const { hub_pubkey, old_pubkey, new_pubkey, signer_seed } = v.inputs;
    expect(bytesToHex(recoveryRequestSigningBytes(hub_pubkey, old_pubkey, new_pubkey))).toBe(v.signing_bytes);
    expect(signRecoveryRequest(signer_seed, hub_pubkey, old_pubkey, new_pubkey)).toBe(v.proof);
  });

  it("recovery_attestation", () => {
    const v = vector("recovery_attestation");
    const { hub_pubkey, old_pubkey, new_pubkey, request_nonce, signer_seed } = v.inputs;
    expect(bytesToHex(recoveryAttestationSigningBytes(hub_pubkey, old_pubkey, new_pubkey, request_nonce))).toBe(v.signing_bytes);
    expect(signRecoveryAttestation(signer_seed, hub_pubkey, old_pubkey, new_pubkey, request_nonce)).toBe(v.signature);
  });
});
