// WebAuthn assertion verification for passkey guardians
// (identity-recovery-guardians.md §2): every peer re-checks a passkey proof
// itself. ES256 and RS256 run on WebCrypto, EdDSA on noble (WebCrypto Ed25519
// is not in every browser). Pinned by `webauthn_es256`, `webauthn_rs256` and
// `webauthn_eddsa`; `crates/identity/src/webauthn.rs` is the reference.

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8, writeStr } from "./bytes.js";

export const COSE_ES256 = -7;
export const COSE_EDDSA = -8;
export const COSE_RS256 = -257;

const ED25519_SPKI_PREFIX = "302a300506032b6570032100";
const FLAG_USER_PRESENT = 0x01;

/** One passkey registered at one home hub; a passkey factor lists one per hub. */
export interface PasskeyCredential {
  hub_pubkey: string;
  rp_id: string;
  credential_id_hex: string;
  /** COSE algorithm: -7 (ES256), -8 (EdDSA) or -257 (RS256). */
  alg: number;
  /** SubjectPublicKeyInfo DER, hex. */
  public_key_hex: string;
}

/** A WebAuthn `get()` response as the browser returns it. */
export interface WebAuthnAssertion {
  credential_id_hex: string;
  authenticator_data_hex: string;
  /** `clientDataJSON` exactly as returned: its bytes are hashed. */
  client_data_json: string;
  signature_hex: string;
}

/** The policy's `public_data` entry: `hub_pubkey|rp_id|credential_id_hex|alg|public_key_hex`. */
export function passkeyDatum(c: PasskeyCredential): string {
  return `${c.hub_pubkey}|${c.rp_id}|${c.credential_id_hex}|${c.alg}|${c.public_key_hex}`;
}

export function parsePasskeyDatum(datum: string): PasskeyCredential {
  const parts = datum.split("|");
  if (parts.length !== 5) throw new TypeError("a passkey datum has five parts");
  const [hub_pubkey, rp_id, credential_id_hex, alg, public_key_hex] = parts as [string, string, string, string, string];
  const n = Number(alg);
  if (!/^-?\d+$/.test(alg) || !Number.isSafeInteger(n)) throw new TypeError("alg is not an integer");
  return { hub_pubkey, rp_id, credential_id_hex, alg: n, public_key_hex };
}

/** The challenge a passkey guardian signs: SHA-256 of the recovery request's signing bytes. */
export function webauthnChallenge(requestSigningBytes: Uint8Array): Uint8Array {
  return sha256(requestSigningBytes);
}

/** @internal The bytes `FactorProof::digest` folds in for a passkey proof. */
export function assertionDigestBytes(a: WebAuthnAssertion): Uint8Array {
  return concatBytes(writeStr(a.credential_id_hex), writeStr(a.authenticator_data_hex), writeStr(a.client_data_json), writeStr(a.signature_hex));
}

function b64urlDecode(s: string): Uint8Array {
  const t = s.replace(/=+$/, "");
  if (!/^[A-Za-z0-9_-]*$/.test(t)) throw new TypeError("not base64url");
  const b64 = t.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((t.length + 3) % 4);
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function originMatchesRp(origin: string, rpId: string): boolean {
  const at = origin.indexOf("://");
  if (at < 0) return false;
  const scheme = origin.slice(0, at);
  const authority = origin.slice(at + 3).split("/")[0] ?? "";
  const host = authority.split(":")[0] ?? "";
  const schemeOk = scheme === "https" || (scheme === "http" && host === "localhost");
  return schemeOk && rpId !== "" && (host === rpId || host.endsWith(`.${rpId}`));
}

const subtle = () => globalThis.crypto.subtle;

/** DER `SEQUENCE { INTEGER r, INTEGER s }` to the 64-byte `r || s` WebCrypto takes. */
function derToP1363(der: Uint8Array): Uint8Array {
  let i = 0;
  const take = () => {
    if (i >= der.length) throw new TypeError("short DER");
    return der[i++]!;
  };
  const len = () => {
    let n = take();
    if (n & 0x80) {
      const bytes = n & 0x7f;
      if (bytes > 2) throw new TypeError("DER length");
      n = 0;
      for (let k = 0; k < bytes; k++) n = (n << 8) | take();
    }
    return n;
  };
  if (take() !== 0x30) throw new TypeError("not a DER sequence");
  if (len() !== der.length - i) throw new TypeError("DER sequence length");
  const int = () => {
    if (take() !== 0x02) throw new TypeError("not a DER integer");
    const n = len();
    let v = der.slice(i, i + n);
    if (v.length !== n) throw new TypeError("short DER integer");
    i += n;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) throw new TypeError("DER integer too long");
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  const r = int();
  const s = int();
  if (i !== der.length) throw new TypeError("trailing DER bytes");
  return concatBytes(r, s);
}

const buf = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;

async function verifyEs256(spki: Uint8Array, message: Uint8Array, sigDer: Uint8Array): Promise<boolean> {
  const key = await subtle().importKey("spki", buf(spki), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return subtle().verify({ name: "ECDSA", hash: "SHA-256" }, key, buf(derToP1363(sigDer)), buf(message));
}

async function verifyRs256(spki: Uint8Array, message: Uint8Array, sig: Uint8Array): Promise<boolean> {
  const key = await subtle().importKey("spki", buf(spki), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  return subtle().verify("RSASSA-PKCS1-v1_5", key, buf(sig), buf(message));
}

function verifyEdDsa(spki: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  if (spki.length !== 44 || bytesToHex(spki.slice(0, 12)) !== ED25519_SPKI_PREFIX) return false;
  return ed25519.verify(sig, message, spki.slice(12));
}

/**
 * Whether an assertion verifies against one registered credential: the client
 * data names this challenge and a page served from the relying party, the
 * authenticator data is for the relying party with the user-present flag, and
 * the signature over `authenticatorData || SHA-256(clientDataJSON)` verifies
 * under the credential's key. Never throws.
 */
export async function verifyWebAuthnAssertion(
  credential: PasskeyCredential,
  expectedChallenge: Uint8Array,
  assertion: WebAuthnAssertion,
): Promise<boolean> {
  try {
    if (assertion.credential_id_hex !== credential.credential_id_hex) return false;
    const client = JSON.parse(assertion.client_data_json) as { type?: unknown; challenge?: unknown; origin?: unknown };
    if (client.type !== "webauthn.get" || typeof client.challenge !== "string" || typeof client.origin !== "string") return false;
    if (bytesToHex(b64urlDecode(client.challenge)) !== bytesToHex(expectedChallenge)) return false;
    if (!originMatchesRp(client.origin, credential.rp_id)) return false;
    const authData = hexToBytes(assertion.authenticator_data_hex);
    if (authData.length < 37) return false;
    if (bytesToHex(authData.slice(0, 32)) !== bytesToHex(sha256(utf8(credential.rp_id)))) return false;
    if ((authData[32]! & FLAG_USER_PRESENT) === 0) return false;
    const signed = concatBytes(authData, sha256(utf8(assertion.client_data_json)));
    const signature = hexToBytes(assertion.signature_hex);
    const spki = hexToBytes(credential.public_key_hex);
    switch (credential.alg) {
      case COSE_ES256:
        return await verifyEs256(spki, signed, signature);
      case COSE_RS256:
        return await verifyRs256(spki, signed, signature);
      case COSE_EDDSA:
        return verifyEdDsa(spki, signed, signature);
      default:
        return false;
    }
  } catch {
    return false;
  }
}
