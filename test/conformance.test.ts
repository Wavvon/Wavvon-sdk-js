// Asserts the tier-1 vectors from Wavvon-server's wire-vectors.json, the one
// authority for every signed byte sequence (sdk.md §4). The file is read, never
// copied in: point WAVVON_WIRE_VECTORS at a pinned copy, or keep the default
// sibling checkout.

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes, utf8 } from "../src/bytes.js";
import {
  authChallengeSigningBytes,
  buildDeviceIdlePolicy,
  buildDeviceKeyRecord,
  buildDeviceRetirement,
  deriveNonce,
  deviceDhPublic,
  deviceIdlePolicySigningBytes,
  deviceKeyRecordSigningBytes,
  deviceRetirementSigningBytes,
  dmV3BodyOpen,
  dmV3BodySeal,
  dmV3SigningBytes,
  dmV3SlotOpen,
  dmV3SlotSeal,
  drInitiator,
  drNextSendKey,
  drReceive,
  drResponder,
  drRootKey,
  federatedPlaintextDmSigningBytes,
  federatedPlaintextDmV2SigningBytes,
  kdfRk,
  ratchetKeyFrom,
  unwrapBlobKey,
  verifyDeviceIdlePolicy,
  verifyDeviceKeyRecord,
  verifyDeviceRetirement,
  verifyDmEnvelopeV3,
  wrapBlobKeyWith,
  voiceKeyUnwrap,
  voiceKeyWrap,
  voicePacketOpen,
  voicePacketSeal,
  identityFromSeed,
  outgoingWebhookSigningKey,
  subkeyCertSigningBytes,
  verifyControlChain,
  verifyDispatch,
  type SubkeyCert,
  verifyOutgoingWebhook,
  webhookDeliverySigningBytes,
} from "../src/index.js";
import { vectorChain } from "./controlVectors.js";

const path = resolve(process.env.WAVVON_WIRE_VECTORS ?? "../../server/crates/identity/wire-vectors.json");
const present = existsSync(path);

type Json = string | number | boolean | null | Json[] | { [k: string]: Json };
interface VectorFile {
  format: number;
  fixtures: Record<string, string>;
  vectors: Record<string, Record<string, Json>>;
}

/** "@name" anywhere in the file means fixtures[name]. */
function resolveRefs(v: Json, fixtures: Record<string, string>): Json {
  if (typeof v === "string" && v.startsWith("@")) {
    const f = fixtures[v.slice(1)];
    if (f === undefined) throw new Error(`unknown fixture ${v}`);
    return f;
  }
  if (Array.isArray(v)) return v.map((x) => resolveRefs(x, fixtures));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveRefs(x, fixtures)]));
  return v;
}

if (!present) {
  console.error(
    `\n${"!".repeat(72)}\n!! CONFORMANCE VECTORS NOT FOUND at ${path}\n` +
      `!! The tier-1 wire vectors were NOT checked. Set WAVVON_WIRE_VECTORS.\n${"!".repeat(72)}\n`,
  );
}

describe("conformance vectors file", () => {
  it.runIf(!present && !!process.env.CI)("must be present in CI", () => {
    expect.fail(`wire vectors missing at ${path}`);
  });
});

describe.runIf(present)("tier-1 conformance (wire-vectors.json)", () => {
  const file = present ? (JSON.parse(readFileSync(path, "utf8")) as VectorFile) : undefined;
  const vector = (name: string) => {
    const v = file!.vectors[name];
    if (!v) throw new Error(`vector ${name} missing from ${path}`);
    return resolveRefs(v, file!.fixtures) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  };

  it("speaks format 1", () => {
    expect(file!.format).toBe(1);
  });

  it("auth_challenge: tagged-v1 signing bytes and signature", () => {
    const v = vector("auth_challenge");
    const bytes = authChallengeSigningBytes(hexToBytes(v.inputs.challenge), "tagged-v1");
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(bytesToHex(identityFromSeed(v.inputs.signer_seed).sign(bytes))).toBe(v.signature);
  });

  it("bound_auth_challenge: tagged-v2 signing bytes and signature", () => {
    const v = vector("bound_auth_challenge");
    const bytes = authChallengeSigningBytes(hexToBytes(v.inputs.challenge), "tagged-v2", v.inputs.server_pubkey);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(bytesToHex(identityFromSeed(v.inputs.signer_seed).sign(bytes))).toBe(v.signature);
  });

  it("webhook_delivery_hub: Ed25519 dispatch signature verifies", () => {
    const v = vector("webhook_delivery_hub");
    const body = utf8(v.inputs.body);
    const bytes = webhookDeliverySigningBytes(v.inputs.timestamp, body);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(identityFromSeed(v.inputs.hub_seed).publicKey).toBe(v.hub_pubkey);
    expect(bytesToHex(ed25519.sign(bytes, hexToBytes(v.inputs.hub_seed)))).toBe(v.signature_v1);

    const headers = {
      [v.headers.hub_pubkey]: v.hub_pubkey,
      [v.headers.signature_v1]: v.signature_v1,
      [v.headers.timestamp]: String(v.inputs.timestamp),
    };
    expect(verifyDispatch(headers, body, v.hub_pubkey, { now: v.inputs.timestamp }).type).toBe("slash_command");
  });

  it("webhook_delivery_outgoing: HKDF key and HMAC signatures", () => {
    const v = vector("webhook_delivery_outgoing");
    expect(v.inputs.hkdf_salt).toBe("wavvon-webhook-signing");
    expect(v.inputs.hkdf_info).toBe("");
    const key = outgoingWebhookSigningKey(v.inputs.secret_as_shown);
    expect(bytesToHex(key)).toBe(v.signing_key);
    expect(bytesToHex(outgoingWebhookSigningKey(hexToBytes(v.inputs.raw_secret)))).toBe(v.signing_key);

    const body = utf8(v.inputs.body);
    const bytes = webhookDeliverySigningBytes(v.inputs.timestamp, body);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(bytesToHex(hmac(sha256, key, bytes))).toBe(v.signature_v1);

    const headers = {
      [v.headers.signature_v1]: v.signature_v1,
      [v.headers.timestamp]: String(v.inputs.timestamp),
      [v.headers.webhook_id]: "wh_test",
    };
    const event = verifyOutgoingWebhook(headers, body, v.inputs.secret_as_shown, { now: v.inputs.timestamp });
    expect(event.type).toBe("hub_event");
  });

  it("voice_key_wrap_v2: wrap between two device keys, and unwrap on the recipient device", () => {
    const v = vector("voice_key_wrap_v2");
    const a = hexToBytes(v.inputs.sender_device_scalar);
    const b = hexToBytes(v.inputs.recipient_device_scalar);
    const ct = voiceKeyWrap(
      x25519.getSharedSecret(a, x25519.getPublicKey(b)),
      v.inputs.channel_id,
      hexToBytes(v.inputs.sender_key),
      hexToBytes(v.inputs.nonce_salt),
      v.inputs.key_id,
      hexToBytes(v.inputs.wrap_nonce),
    );
    expect(bytesToHex(ct)).toBe(v.ciphertext);
    const k = voiceKeyUnwrap(x25519.getSharedSecret(b, x25519.getPublicKey(a)), v.inputs.channel_id, hexToBytes(v.ciphertext), hexToBytes(v.inputs.wrap_nonce));
    expect(bytesToHex(k.senderKey)).toBe(v.inputs.sender_key);
    expect(bytesToHex(k.nonceSalt)).toBe(v.inputs.nonce_salt);
    expect(k.keyId).toBe(v.inputs.key_id);
  });

  it.each(["voice_packet_ctr0", "voice_packet_ctr7"])("%s: seal and open", (name) => {
    const v = vector(name);
    const key = hexToBytes(v.inputs.sender_key);
    const salt = hexToBytes(v.inputs.nonce_salt);
    const sealed = voicePacketSeal(key, salt, v.inputs.key_id, BigInt(v.inputs.counter), v.inputs.timestamp, hexToBytes(v.inputs.opus));
    expect(bytesToHex(sealed)).toBe(v.packet);
    const opened = voicePacketOpen(key, salt, hexToBytes(v.packet));
    expect(opened).toEqual({ keyId: v.inputs.key_id, ctr: BigInt(v.inputs.counter), ts: v.inputs.timestamp, opus: hexToBytes(v.inputs.opus) });
    const tampered = hexToBytes(v.packet);
    tampered[tampered.length - 1]! ^= 1;
    expect(() => voicePacketOpen(key, salt, tampered)).toThrow();
  });
});

describe.runIf(present)("full-client conformance (wire-vectors.json)", () => {
  it("subkey_cert: signing bytes and the controller signature", () => {
    const file = JSON.parse(readFileSync(path, "utf8")) as VectorFile;
    const v = resolveRefs(file.vectors.subkey_cert!, file.fixtures) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
    const bytes = subkeyCertSigningBytes(v.inputs);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(bytesToHex(identityFromSeed(v.inputs.signer_seed).sign(bytes))).toBe(v.signature);
  });

  const vector = (name: string) => {
    const file = JSON.parse(readFileSync(path, "utf8")) as VectorFile;
    return resolveRefs(file.vectors[name]!, file.fixtures) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  };
  const sign = (seed: string, bytes: Uint8Array) => bytesToHex(identityFromSeed(seed).sign(bytes));

  it("federated_plaintext_dm and v2: signing bytes and signature", () => {
    const v1 = vector("federated_plaintext_dm");
    const b1 = federatedPlaintextDmSigningBytes(v1.inputs.conversation_id, v1.inputs.kind, v1.inputs.content);
    expect(bytesToHex(b1)).toBe(v1.signing_bytes);
    expect(sign(v1.inputs.signer_seed, b1)).toBe(v1.signature);
    const v2 = vector("federated_plaintext_dm_v2");
    const i = v2.inputs;
    const b2 = federatedPlaintextDmV2SigningBytes(i.conversation_id, i.kind, i.content, i.message_id, i.created_at, i.members);
    expect(bytesToHex(b2)).toBe(v2.signing_bytes);
    expect(sign(i.signer_seed, b2)).toBe(v2.signature);
  });

  const chainOf = (n: number) => verifyControlChain(vector("control_genesis").inputs.identity_id, vectorChain().slice(0, n));
  const cert = () => {
    const c = vector("subkey_cert");
    const body = { ...c.inputs };
    delete body.signer_seed;
    return { ...body, signature: c.signature } as SubkeyCert;
  };
  const deviceRecord = () => {
    const d = vector("device_dh_key");
    return {
      identity_id: d.inputs.identity_id,
      device_id: d.inputs.device_id,
      signer_pubkey: d.inputs.signer_pubkey,
      dh_pubkey_hex: d.inputs.dh_pubkey,
      label: d.inputs.label,
      issued_at: d.inputs.issued_at,
      signer_cert: cert(),
      signature: d.signature,
    };
  };

  it("device_dh_key: signing bytes, signature, and the record verifies through its cert and the chain", async () => {
    const v = vector("device_dh_key");
    const i = v.inputs;
    const bytes = deviceKeyRecordSigningBytes(i.identity_id, i.device_id, i.signer_pubkey, i.dh_pubkey, i.label, i.issued_at);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(sign(i.signer_seed, bytes)).toBe(v.signature);
    const record = buildDeviceKeyRecord({
      signer: identityFromSeed(i.signer_seed),
      cert: cert(),
      deviceId: i.device_id,
      dhPubkeyHex: i.dh_pubkey,
      label: i.label,
      issuedAt: i.issued_at,
    });
    expect(record.signature).toBe(v.signature);
    const era1 = await chainOf(2);
    expect(verifyDeviceKeyRecord(record, era1)).toBe(true);
    expect(verifyDeviceKeyRecord({ ...record, label: "phone" }, era1)).toBe(false);
    expect(verifyDeviceKeyRecord({ ...record, signer_cert: { ...cert(), signature: v.signature } }, era1)).toBe(false);
    // A recovery leaves every old record without a valid cert.
    expect(verifyDeviceKeyRecord(record, await chainOf(3))).toBe(false);
    expect(deviceDhPublic(vector("dr_session_v3").inputs.alice_device_scalar)).toBe(i.dh_pubkey);
  });

  it("device_retire: signing bytes, the head controller's and the device's own signature", async () => {
    const v = vector("device_retire");
    const i = v.inputs;
    const bytes = deviceRetirementSigningBytes(i.identity_id, i.control_seq, i.device_id, i.retired_at);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(sign(i.signer_seed, bytes)).toBe(v.signature);
    expect(sign(i.device_signer_seed, bytes)).toBe(v.signature_by_device);
    const byController = buildDeviceRetirement(identityFromSeed(i.signer_seed), i.identity_id, i.control_seq, i.device_id, i.retired_at);
    const byDevice = buildDeviceRetirement(identityFromSeed(i.device_signer_seed), i.identity_id, i.control_seq, i.device_id, i.retired_at);
    const era1 = await chainOf(2);
    expect(byController.signature).toBe(v.signature);
    expect(verifyDeviceRetirement(byController, era1)).toBe(true);
    expect(verifyDeviceRetirement(byDevice, era1, deviceRecord())).toBe(true);
    expect(verifyDeviceRetirement(byDevice, era1)).toBe(false);
    expect(verifyDeviceRetirement(byController, await chainOf(3))).toBe(false);
  });

  it("device_idle: signing bytes and the controller's signature, live while carried", async () => {
    const v = vector("device_idle");
    const i = v.inputs;
    const bytes = deviceIdlePolicySigningBytes(i.identity_id, i.control_seq, i.device_id, i.max_idle_days, i.sequence, i.issued_at);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    const policy = buildDeviceIdlePolicy(identityFromSeed(i.signer_seed), i.identity_id, i.control_seq, i.device_id, i.max_idle_days, i.sequence, i.issued_at);
    expect(policy.signature).toBe(v.signature);
    expect(verifyDeviceIdlePolicy(policy, await chainOf(1))).toBe(true);
    // The transfer carries it; the recovery does not.
    expect(verifyDeviceIdlePolicy(policy, await chainOf(2))).toBe(true);
    expect(verifyDeviceIdlePolicy(policy, await chainOf(3))).toBe(false);
    expect(verifyDeviceIdlePolicy({ ...policy, max_idle_days: 7 }, await chainOf(1))).toBe(false);
  });

  it("dm_envelope_v3: body, slots, signing bytes (slots sorted) and signature", () => {
    const v = vector("dm_envelope_v3");
    const i = v.inputs;
    const k = hexToBytes(i.message_key);
    const body = dmV3BodySeal(k, hexToBytes(i.body_nonce), i.conversation_id, i.message_id, utf8(i.plaintext));
    expect(bytesToHex(body)).toBe(v.body_ciphertext);
    expect(new TextDecoder().decode(dmV3BodyOpen(k, hexToBytes(i.body_nonce), i.conversation_id, i.message_id, body))).toBe(i.plaintext);
    expect(() => dmV3BodyOpen(k, hexToBytes(i.body_nonce), i.conversation_id, "another-id", body)).toThrow();
    const slots = (i.slots as { device_id: string; dh_pubkey: string; message_index: number; prev_count: number; message_key: string }[]).map((s, n) => {
      const ct = dmV3SlotSeal(hexToBytes(s.message_key), k);
      expect(bytesToHex(ct)).toBe(v.slot_key_ciphertexts[n]);
      expect(bytesToHex(dmV3SlotOpen(hexToBytes(s.message_key), ct))).toBe(i.message_key);
      return { device_id: s.device_id, dh_pubkey_hex: s.dh_pubkey, message_index: s.message_index, prev_count: s.prev_count, key_ct_hex: bytesToHex(ct) };
    });
    const bytes = dmV3SigningBytes(i.conversation_id, i.message_id, i.sender_device_id, i.body_nonce, v.body_ciphertext, slots);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(bytesToHex(dmV3SigningBytes(i.conversation_id, i.message_id, i.sender_device_id, i.body_nonce, v.body_ciphertext, [...slots].reverse()))).toBe(v.signing_bytes);
    expect(sign(i.signer_seed, bytes)).toBe(v.signature);
    const signer = identityFromSeed(i.signer_seed).publicKey;
    const env = {
      v: 3 as const,
      conv_id: i.conversation_id,
      message_id: i.message_id,
      sender_pubkey: signer,
      sender_device_id: i.sender_device_id,
      body_nonce_hex: i.body_nonce,
      body_ct_hex: v.body_ciphertext,
      slots,
      signature_hex: v.signature,
    };
    expect(verifyDmEnvelopeV3(i.conversation_id, env, signer)).toBe(true);
    expect(verifyDmEnvelopeV3(i.conversation_id, { ...env, slots: slots.slice(1) }, signer)).toBe(false);
  });

  describe("dr_session_v3", () => {
    const v = vector("dr_session_v3");
    const i = v.inputs;
    const a = hexToBytes(i.alice_device_scalar);
    const b = hexToBytes(i.bob_device_scalar);
    const aliceEph = ratchetKeyFrom(hexToBytes(i.alice_eph_secret));
    const bobEph = ratchetKeyFrom(hexToBytes(i.bob_eph_secret));

    it("the initiator derives the vector's keys", () => {
      expect(bytesToHex(drRootKey(a, x25519.getPublicKey(b), i.conversation_id))).toBe(v.rk0);
      expect(bytesToHex(drRootKey(b, x25519.getPublicKey(a), i.conversation_id))).toBe(v.rk0);
      const s = drInitiator(a, x25519.getPublicKey(b), i.conversation_id, aliceEph);
      expect(s.rk).toBe(v.alice_rk);
      expect(s.cks).toBe(v.alice_cks);
      expect(s.dhsPub).toBe(v.alice_eph_pub);
      const step = drNextSendKey(s);
      expect(bytesToHex(step.messageKey)).toBe(v.message_key);
      expect(bytesToHex(deriveNonce(step.messageKey))).toBe(v.nonce);
      expect(step.session.cks).toBe(v.next_cks);
      expect(bytesToHex(gcm(step.messageKey, deriveNonce(step.messageKey)).encrypt(utf8(i.plaintext)))).toBe(v.ciphertext);
    });

    it("the responder opens message 0, then its reply is opened by the initiator", () => {
      const openWith = (ct: string) => (mk: Uint8Array) => new TextDecoder().decode(gcm(mk, deriveNonce(mk)).decrypt(hexToBytes(ct)));
      const sBob = drResponder(b, x25519.getPublicKey(a), i.conversation_id, v.alice_eph_pub, bobEph);
      expect(sBob.rk).toBe(v.bob_rk);
      expect(sBob.ckr).toBe(v.bob_ckr);
      expect(sBob.cks).toBe(v.bob_cks);
      const r = drReceive(sBob, v.alice_eph_pub, 0, 0, openWith(v.ciphertext));
      expect(r.value).toBe(i.plaintext);
      expect(r.session.ckr).toBe(v.next_cks);
      const reply = drNextSendKey(sBob);
      expect(bytesToHex(reply.messageKey)).toBe(v.reply_message_key);

      const sAlice = drInitiator(a, x25519.getPublicKey(b), i.conversation_id, aliceEph);
      const back = drReceive(sAlice, v.bob_eph_pub, 0, 0, openWith(v.reply_ciphertext));
      expect(back.value).toBe(i.reply_plaintext);
      const [stepRk, stepCkr] = kdfRk(hexToBytes(v.alice_rk), x25519.getSharedSecret(aliceEph.priv, hexToBytes(v.bob_eph_pub)));
      expect(bytesToHex(stepRk)).toBe(v.reply_step_rk);
      expect(bytesToHex(stepCkr)).toBe(v.reply_step_ckr);
    });
  });

  it("history_wrap: the history key wrapped like the prefs key, and the bundle hash", () => {
    const v = vector("history_wrap");
    const i = v.inputs;
    expect(wrapBlobKeyWith(hexToBytes(i.history_key), i.recipient_pubkey, hexToBytes(i.eph_secret), hexToBytes(i.nonce))).toBe(v.wrapped_history_key_hex);
    expect(bytesToHex(sha256(hexToBytes(i.bundle_ciphertext)))).toBe(v.history_sha256);
    const subkeySeed = (JSON.parse(readFileSync(path, "utf8")) as VectorFile).fixtures.subkey_seed!;
    expect(bytesToHex(unwrapBlobKey(v.wrapped_history_key_hex, subkeySeed))).toBe(i.history_key);
  });
});
