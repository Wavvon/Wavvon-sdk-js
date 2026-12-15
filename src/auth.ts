import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, u64le, utf8 } from "./bytes.js";
import { AuthSchemeError, HubError } from "./errors.js";
import { fetchWithRetry, isTransientStatus, type RetryOptions } from "./retry.js";

export const AUTH_CHALLENGE_SCHEME = "tagged-v1";
export const BOUND_AUTH_CHALLENGE_SCHEME = "tagged-v2";
const AUTH_CHALLENGE_LEN = 32;

/** A master-signed certificate naming a device subkey (wire-format.md, SubkeyCert). */
export interface SubkeyCert {
  master_pubkey: string;
  subkey_pubkey: string;
  device_label: string;
  issued_at: number;
  not_after: number | null;
  fallback_hubs: string[];
  signature: string;
}

/** A keypair the program holds. The seed never leaves this object. */
export interface Identity {
  /** Ed25519 public key, lowercase hex. */
  readonly publicKey: string;
  sign(message: Uint8Array): Uint8Array;
  /** X25519 public key derived from the seed, lowercase hex. Needed for voice. */
  readonly dhPublicKey?: string;
  /** X25519 shared secret with a peer's DH public key. Needed for voice. */
  dh?(peerDhPublicKey: Uint8Array): Uint8Array;
  /**
   * Present for a paired device: `publicKey` is then the device subkey and
   * this cert, signed by the master, lets the hub resolve it to the shared
   * canonical identity. Sent with every login.
   */
  readonly subkeyCert?: SubkeyCert;
}

/**
 * Builds an Identity from a 32-byte Ed25519 seed (hex or bytes) that the
 * operator keeps in a file or environment variable. The SDK never sends the
 * seed anywhere; only signatures leave the process.
 */
export function identityFromSeed(seed: string | Uint8Array): Identity {
  const secret = typeof seed === "string" ? hexToBytes(seed.trim()) : Uint8Array.from(seed);
  if (secret.length !== 32) throw new TypeError("an Ed25519 seed is 32 bytes");
  const publicKey = bytesToHex(ed25519.getPublicKey(secret));
  // SHA-512(seed)[0..32], clamped: the scalar every Wavvon client derives.
  const scalar = sha512(secret).slice(0, 32);
  scalar[0]! &= 248;
  scalar[31]! &= 127;
  scalar[31]! |= 64;
  return {
    publicKey,
    sign: (message) => ed25519.sign(message, secret),
    dhPublicKey: bytesToHex(x25519.getPublicKey(scalar)),
    dh: (peer) => x25519.getSharedSecret(scalar, peer),
  };
}

const writeStr = (s: string): Uint8Array => {
  const b = utf8(s);
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, b.length, true);
  return concatBytes(len, b);
};

/** The bytes the master signs for a SubkeyCert (wire-format.md; pinned by the `subkey_cert` vector). */
export function subkeyCertSigningBytes(cert: Omit<SubkeyCert, "signature">): Uint8Array {
  const count = new Uint8Array(4);
  new DataView(count.buffer).setUint32(0, cert.fallback_hubs.length, true);
  return concatBytes(
    utf8("wavvon/subkey-cert/v1\0"),
    writeStr(cert.master_pubkey),
    writeStr(cert.subkey_pubkey),
    writeStr(cert.device_label),
    u64le(BigInt(cert.issued_at)),
    cert.not_after === null ? new Uint8Array([0]) : concatBytes(new Uint8Array([1]), u64le(BigInt(cert.not_after))),
    count,
    ...cert.fallback_hubs.map(writeStr),
  );
}

export interface DeviceIdentityOptions {
  /** The device subkey's 32-byte Ed25519 seed (hex or bytes). Never sent anywhere. */
  seed: string | Uint8Array;
  /** The cert the master signed for this device's subkey. */
  subkeyCert: SubkeyCert;
  /**
   * The 32-byte X25519 DH secret scalar, hex or bytes. A paired device's DH
   * key is not derived from its own seed: it is the master's, which the
   * pairing flow hands over wrapped. Unwrap it and pass it here; omit it and
   * the identity has no DH key (no voice).
   */
  dhScalar?: string | Uint8Array;
}

/**
 * An Identity for a paired device: signs the challenge with the device
 * subkey and presents `subkeyCert`. The cert must name this seed's key and
 * carry a valid master signature; anything else is refused here rather than
 * left for the hub to turn into a silently different user.
 */
export function deviceIdentity(opts: DeviceIdentityOptions): Identity {
  const base = identityFromSeed(opts.seed);
  const cert = opts.subkeyCert;
  if (cert.subkey_pubkey !== base.publicKey) throw new TypeError("the subkey cert names a different device key");
  let valid: boolean;
  try {
    valid = ed25519.verify(hexToBytes(cert.signature), subkeyCertSigningBytes(cert), hexToBytes(cert.master_pubkey));
  } catch {
    valid = false;
  }
  if (!valid) throw new TypeError("the subkey cert's master signature does not verify");
  const out: Identity = { publicKey: base.publicKey, sign: base.sign, subkeyCert: cert };
  if (opts.dhScalar === undefined) return out;
  const scalar = typeof opts.dhScalar === "string" ? hexToBytes(opts.dhScalar.trim()) : Uint8Array.from(opts.dhScalar);
  if (scalar.length !== 32) throw new TypeError("an X25519 scalar is 32 bytes");
  return {
    ...out,
    dhPublicKey: bytesToHex(x25519.getPublicKey(scalar)),
    dh: (peer) => x25519.getSharedSecret(scalar, peer),
  };
}

/**
 * The bytes a client signs to answer a challenge (wire-format.md, "Auth
 * challenge answer"). `tagged-v2` binds the answer to the server signed in to:
 * the tag, the server public key (u32 LE length, lowercase hex), then the
 * challenge. `serverPubkey` must come from that server's own `/info`, never
 * from the challenge response, or a hostile hub could relay another hub's
 * challenge and sign in there as this identity. `tagged-v1` (older hubs) is
 * the tag plus the challenge. A missing or unknown scheme is refused rather
 * than guessed at.
 */
export function authChallengeSigningBytes(
  challenge: Uint8Array,
  scheme?: string | null,
  serverPubkey?: string,
): Uint8Array {
  if (scheme === BOUND_AUTH_CHALLENGE_SCHEME || scheme === AUTH_CHALLENGE_SCHEME) {
    if (challenge.length !== AUTH_CHALLENGE_LEN) {
      throw new AuthSchemeError(`auth challenge is ${challenge.length} bytes, expected ${AUTH_CHALLENGE_LEN}`);
    }
  }
  if (scheme === BOUND_AUTH_CHALLENGE_SCHEME) {
    if (!serverPubkey) throw new TypeError("tagged-v2 needs the server public key");
    const key = utf8(serverPubkey);
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, key.length, true);
    return concatBytes(utf8("wavvon/auth-challenge/v2\0"), len, key, challenge);
  }
  if (scheme === AUTH_CHALLENGE_SCHEME) {
    return concatBytes(utf8("wavvon/auth-challenge/v1\0"), challenge);
  }
  throw new AuthSchemeError(
    scheme == null ? "the hub named no auth challenge scheme" : `unknown auth challenge scheme "${scheme}"`,
  );
}

export interface Session {
  token: string;
  /** "member", or "lobby" on a hub that holds newcomers back. */
  scope: string;
  /** The identity the hub attributes this session's actions to. */
  canonicalPubkey: string;
}

/** What a certifications callback is told about the login it is gathering for. */
export interface CertificationContext {
  /** The key `/auth/verify` presents: the device key for a paired device. */
  publicKey: string;
  /** The master a paired device belongs to, else the key itself. Certificates are issued to it. */
  masterPubkey: string;
  /** The origin the login goes to (the hub, or its farm). */
  authUrl: string;
}

export interface AuthenticateOptions {
  /** Needed once, on an invite_only hub, to be admitted. Ignored for members. */
  inviteCode?: string;
  /**
   * Certificates to present, from issuers the hub trusts, for its fast lane
   * past the lobby and approval. The hub confirms each one with its issuer.
   * A function is called once per login, before the challenge is requested
   * (the challenge's clock is short), so a program can gather fresh copies.
   */
  certifications?: unknown[] | ((ctx: CertificationContext) => unknown[] | Promise<unknown[]>);
  /** Proof of work (`solveSecurityLevel`) for a hub with a minimum security level. */
  securityNonce?: number;
  securityLevel?: number;
  /** The anti-spam token from the hub's admission challenge (`challenge_mode`). */
  challengeToken?: string;
  /**
   * A grant signed by the identity's own hub, redeemed on another hub for an
   * alliance voice-only session (alliances.md). Ignored by a hub that already
   * has the identity as a member.
   */
  allianceVoiceGrant?: unknown;
  retry?: RetryOptions;
  fetch?: typeof fetch;
}

/**
 * Challenge, sign, verify. A transient failure at either step restarts from a
 * fresh challenge, because the hub drops a pending challenge as soon as verify
 * reads it. `hubUrl` is where `/auth/*` lives: the hub, or the farm origin its
 * `/info.farm_url` names (see `farmAuthUrl`).
 */
export async function authenticate(
  hubUrl: string,
  identity: Identity,
  opts: AuthenticateOptions = {},
): Promise<Session> {
  const doFetch = opts.fetch ?? fetch;
  const base = hubUrl.replace(/\/+$/, "");
  const post = (path: string, body: unknown, signal: AbortSignal) =>
    doFetch(`${base}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });

  const certifications =
    typeof opts.certifications === "function"
      ? await opts.certifications({
          publicKey: identity.publicKey,
          masterPubkey: identity.subkeyCert?.master_pubkey ?? identity.publicKey,
          authUrl: base,
        })
      : opts.certifications;

  let serverPubkey: string | undefined;
  const res = await fetchWithRetry(async (signal) => {
    const ch = await post("/auth/challenge", { public_key: identity.publicKey }, signal);
    if (!ch.ok) return ch;
    const { challenge, scheme } = (await ch.json()) as { challenge: string; scheme?: string | null };
    if (scheme === BOUND_AUTH_CHALLENGE_SCHEME && serverPubkey === undefined) {
      // A farm answers /farm/info, a hub /info; the key is the one the server
      // at this address presents, never one from the challenge.
      let info = await doFetch(`${base}/info`, { signal });
      if (isTransientStatus(info.status)) return info;
      if (!info.ok) {
        info = await doFetch(`${base}/farm/info`, { signal });
        if (!info.ok) return info;
      }
      serverPubkey = ((await info.json()) as { public_key: string }).public_key;
    }
    const signature = identity.sign(authChallengeSigningBytes(hexToBytes(challenge), scheme, serverPubkey));
    const verifyBody: Record<string, unknown> = {
      public_key: identity.publicKey,
      challenge,
      signature: bytesToHex(signature),
    };
    if (opts.inviteCode !== undefined) verifyBody.invite_code = opts.inviteCode;
    if (certifications?.length) verifyBody.certifications = certifications;
    if (opts.securityLevel !== undefined) {
      verifyBody.security_level = opts.securityLevel;
      verifyBody.security_nonce = opts.securityNonce ?? 0;
    }
    if (identity.subkeyCert) verifyBody.subkey_cert = identity.subkeyCert;
    if (opts.challengeToken !== undefined) verifyBody.challenge_token = opts.challengeToken;
    if (opts.allianceVoiceGrant !== undefined) verifyBody.alliance_voice_grant = opts.allianceVoiceGrant;
    return post("/auth/verify", verifyBody, signal);
  }, opts.retry);

  if (!res.ok || isTransientStatus(res.status)) throw new HubError(res.status, await res.text());
  const body = (await res.json()) as { token: string; scope?: string; canonical_pubkey?: string };
  return {
    token: body.token,
    scope: body.scope ?? "member",
    canonicalPubkey: body.canonical_pubkey || identity.publicKey,
  };
}
