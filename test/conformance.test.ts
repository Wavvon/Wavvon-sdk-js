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
  dhKeySigningBytes,
  verifyDhKeyRecord,
  deriveNonce,
  dmEnvelopeSigningBytes,
  dmKeyV1,
  drEnvelopeSigningBytes,
  drInitiator,
  drOpen,
  drResponder,
  federatedPlaintextDmSigningBytes,
  federatedPlaintextDmV2SigningBytes,
  kdfCk,
  kdfRk,
  openDmV1,
  verifyDmEnvelope,
  voiceKeyUnwrap,
  voiceKeyWrap,
  voicePacketOpen,
  voicePacketSeal,
  identityFromSeed,
  outgoingWebhookSigningKey,
  subkeyCertSigningBytes,
  verifyDispatch,
  verifyOutgoingWebhook,
  webhookDeliverySigningBytes,
} from "../src/index.js";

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

  it("master_dh_pubkey: seed to X25519", () => {
    const v = vector("master_dh_pubkey");
    expect(identityFromSeed(v.inputs.seed).dhPublicKey).toBe(v.dh_pubkey);
  });

  it("dh_key_record: signing bytes, signature, verification", () => {
    const v = vector("dh_key_record");
    const bytes = dhKeySigningBytes(v.inputs.pubkey, v.inputs.dh_pubkey);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(bytesToHex(identityFromSeed(v.inputs.signer_seed).sign(bytes))).toBe(v.signature);
    expect(verifyDhKeyRecord(v.inputs.pubkey, v.inputs.dh_pubkey, v.signature)).toBe(true);
    expect(verifyDhKeyRecord(v.inputs.pubkey, v.inputs.pubkey, v.signature)).toBe(false);
  });

  it("voice_key_wrap: wrap, and unwrap on the recipient side", () => {
    const v = vector("voice_key_wrap");
    const sender = identityFromSeed(v.inputs.sender_seed);
    const recipient = identityFromSeed(v.inputs.recipient_seed);
    const ct = voiceKeyWrap(
      sender.dh!(hexToBytes(recipient.dhPublicKey!)),
      v.inputs.channel_id,
      hexToBytes(v.inputs.sender_key),
      hexToBytes(v.inputs.nonce_salt),
      v.inputs.key_id,
      hexToBytes(v.inputs.wrap_nonce),
    );
    expect(bytesToHex(ct)).toBe(v.ciphertext);
    const k = voiceKeyUnwrap(
      recipient.dh!(hexToBytes(sender.dhPublicKey!)),
      v.inputs.channel_id,
      hexToBytes(v.ciphertext),
      hexToBytes(v.inputs.wrap_nonce),
    );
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
  it("subkey_cert: signing bytes and master signature", () => {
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

  it("dm_envelope: signing bytes and signature", () => {
    const v = vector("dm_envelope");
    const i = v.inputs;
    const bytes = dmEnvelopeSigningBytes(i.conversation_id, i.ciphertext, i.nonce, i.sender_dh_pubkey);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(sign(i.signer_seed, bytes)).toBe(v.signature);
  });

  it("dr_envelope: signing bytes and signature, and verification", () => {
    const v = vector("dr_envelope");
    const i = v.inputs;
    const bytes = drEnvelopeSigningBytes(i.conversation_id, i.message_index, i.prev_count, i.ciphertext, i.dh_pubkey);
    expect(bytesToHex(bytes)).toBe(v.signing_bytes);
    expect(sign(i.signer_seed, bytes)).toBe(v.signature);
    const env = {
      sender_pubkey: identityFromSeed(i.signer_seed).publicKey,
      conv_id: i.conversation_id,
      ciphertext_hex: i.ciphertext,
      nonce_hex: "",
      dh_pubkey_hex: i.dh_pubkey,
      signature_hex: v.signature,
      v: 2,
      message_index: i.message_index,
      prev_count: i.prev_count,
    };
    expect(verifyDmEnvelope(i.conversation_id, env, env.sender_pubkey)).toBe(true);
    expect(verifyDmEnvelope(i.conversation_id, { ...env, message_index: 8 }, env.sender_pubkey)).toBe(false);
    expect(verifyDmEnvelope("other", env, env.sender_pubkey)).toBe(false);
  });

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

  it("dm_key_v1: key, ciphertext and receive", () => {
    const v = vector("dm_key_v1");
    const alice = identityFromSeed(v.inputs.alice_seed);
    const bob = identityFromSeed(v.inputs.bob_seed);
    const shared = bob.dh!(hexToBytes(alice.dhPublicKey!));
    expect(bytesToHex(dmKeyV1(shared, v.inputs.conversation_id))).toBe(v.key);
    expect(bytesToHex(gcm(hexToBytes(v.key), hexToBytes(v.inputs.nonce)).encrypt(utf8(v.inputs.plaintext)))).toBe(v.ciphertext);
    const opened = openDmV1(shared, v.inputs.conversation_id, v.inputs.nonce, v.ciphertext);
    expect(new TextDecoder().decode(opened)).toBe(v.inputs.plaintext);
  });

  describe("dr_session", () => {
    const v = vector("dr_session");
    const i = v.inputs;
    const alice = identityFromSeed(i.alice_seed);
    const bob = identityFromSeed(i.bob_seed);
    const aliceEph = hexToBytes(i.alice_eph_secret);
    const bobEph = hexToBytes(i.bob_eph_secret);
    const key = (priv: Uint8Array) => ({ priv, pub: x25519.getPublicKey(priv) });

    it("the initiator derives the vector's keys", () => {
      const s = drInitiator(alice.dh!, hexToBytes(bob.dhPublicKey!), i.conversation_id, key(aliceEph));
      expect(s.rk).toBe(v.alice_rk);
      expect(s.cks).toBe(v.alice_cks);
      expect(s.dhsPub).toBe(v.alice_eph_pub);
      const [mk, next] = kdfCk(hexToBytes(s.cks!));
      expect(bytesToHex(mk)).toBe(v.message_key);
      expect(bytesToHex(deriveNonce(mk))).toBe(v.nonce);
      expect(bytesToHex(next)).toBe(v.next_cks);
      expect(bytesToHex(gcm(mk, deriveNonce(mk)).encrypt(utf8(i.plaintext)))).toBe(v.ciphertext);
    });

    it("the responder opens message 0, then its reply is opened by the initiator", () => {
      const sBob = drResponder(bob.dh!, hexToBytes(alice.dhPublicKey!), i.conversation_id, v.alice_eph_pub, key(bobEph));
      expect(sBob.rk).toBe(v.bob_rk);
      expect(sBob.ckr).toBe(v.bob_ckr);
      expect(sBob.cks).toBe(v.bob_cks);
      const r = drOpen(sBob, v.alice_eph_pub, 0, 0, hexToBytes(v.ciphertext));
      expect(new TextDecoder().decode(r.plaintext)).toBe(i.plaintext);
      expect(r.session.ckr).toBe(v.next_cks);

      const sAlice = drInitiator(alice.dh!, hexToBytes(bob.dhPublicKey!), i.conversation_id, key(aliceEph));
      const reply = drOpen(sAlice, v.bob_eph_pub, 0, 0, hexToBytes(v.reply_ciphertext));
      expect(new TextDecoder().decode(reply.plaintext)).toBe(i.reply_plaintext);
      const [stepRk, stepCkr] = kdfRk(hexToBytes(v.alice_rk), x25519.getSharedSecret(aliceEph, hexToBytes(v.bob_eph_pub)));
      expect(bytesToHex(stepRk)).toBe(v.reply_step_rk);
      expect(bytesToHex(stepCkr)).toBe(v.reply_step_ckr);
    });
  });
});
