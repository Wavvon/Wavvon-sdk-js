import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes, utf8 } from "../src/bytes.js";
import {
  HubIdentityChangedError,
  PowAbortedError,
  WavvonClient,
  admitFarmToken,
  authenticate,
  deviceIdentity,
  farmAuthUrl,
  hubRotationSigningBytes,
  identityFromSeed,
  rotationAppliesTo,
  securityLevelOf,
  solveSecurityLevel,
  subkeyCertSigningBytes,
  verifySecurityLevel,
  type SubkeyCert,
} from "../src/index.js";

const masterSeed = "01".repeat(32);
const deviceSeed = "02".repeat(32);

function makeCert(over: Partial<SubkeyCert> = {}): SubkeyCert {
  const master = identityFromSeed(masterSeed);
  const body = {
    master_pubkey: master.publicKey,
    subkey_pubkey: identityFromSeed(deviceSeed).publicKey,
    device_label: "phone",
    issued_at: 1700000000,
    not_after: null,
    fallback_hubs: [],
    ...over,
  };
  return { ...body, signature: bytesToHex(master.sign(subkeyCertSigningBytes(body))) };
}

describe("deviceIdentity", () => {
  it("signs as the subkey, presents the cert and takes the DH key from the scalar", () => {
    const dh = "07".repeat(32);
    const id = deviceIdentity({ seed: deviceSeed, subkeyCert: makeCert(), dhScalar: dh });
    expect(id.publicKey).toBe(identityFromSeed(deviceSeed).publicKey);
    expect(id.subkeyCert?.device_label).toBe("phone");
    expect(id.dhPublicKey).not.toBe(identityFromSeed(deviceSeed).dhPublicKey);
    expect(id.dh!(hexToBytes(identityFromSeed(masterSeed).dhPublicKey!))).toHaveLength(32);
    expect(deviceIdentity({ seed: deviceSeed, subkeyCert: makeCert() }).dh).toBeUndefined();
  });

  it("refuses a cert for another device or with a bad master signature", () => {
    expect(() => deviceIdentity({ seed: "09".repeat(32), subkeyCert: makeCert() })).toThrow(TypeError);
    expect(() => deviceIdentity({ seed: deviceSeed, subkeyCert: makeCert({ device_label: "x" }) })).not.toThrow();
    const forged = { ...makeCert(), device_label: "tampered" };
    expect(() => deviceIdentity({ seed: deviceSeed, subkeyCert: forged })).toThrow(/signature/);
  });

  it("encodes not_after and fallback hubs", () => {
    const b = subkeyCertSigningBytes({ ...makeCert(), not_after: 5, fallback_hubs: ["h"] });
    expect(bytesToHex(b.slice(-(1 + 8 + 4 + 4 + 1)))).toBe("01" + "0500000000000000" + "01000000" + "01000000" + "68");
  });
});

function verifyHub(captured: Record<string, unknown>[], extra: (body: Record<string, unknown>) => Response | undefined = () => undefined) {
  return (async (url: string, init?: RequestInit) => {
    if (url.endsWith("/auth/challenge")) return Response.json({ challenge: "11".repeat(32), scheme: "tagged-v1" });
    if (url.endsWith("/auth/verify")) {
      const body = JSON.parse(init!.body as string);
      captured.push(body);
      return extra(body) ?? Response.json({ token: "tok", scope: "lobby", canonical_pubkey: "canon" });
    }
    return new Response("no", { status: 404 });
  }) as typeof fetch;
}

describe("authenticate extensions", () => {
  it("sends subkey_cert, security proof, challenge token and alliance grant", async () => {
    const seen: Record<string, unknown>[] = [];
    const id = deviceIdentity({ seed: deviceSeed, subkeyCert: makeCert() });
    const grant = { origin: "h" };
    const s = await authenticate("http://hub", id, {
      fetch: verifyHub(seen),
      securityNonce: 7,
      securityLevel: 3,
      challengeToken: "ct",
      allianceVoiceGrant: grant,
    });
    expect(s).toEqual({ token: "tok", scope: "lobby", canonicalPubkey: "canon" });
    expect(seen[0]).toMatchObject({
      public_key: id.publicKey,
      subkey_cert: id.subkeyCert,
      security_nonce: 7,
      security_level: 3,
      challenge_token: "ct",
      alliance_voice_grant: grant,
    });
  });

  it("sends none of the optional fields when unset", async () => {
    const seen: Record<string, unknown>[] = [];
    await authenticate("http://hub", identityFromSeed(deviceSeed), { fetch: verifyHub(seen) });
    expect(Object.keys(seen[0]!).sort()).toEqual(["challenge", "public_key", "signature"]);
  });

  it("calls a certifications function once, with the master, before the challenge", async () => {
    const seen: Record<string, unknown>[] = [];
    const order: string[] = [];
    const inner = verifyHub(seen);
    const fetchImpl = ((url: string, init?: RequestInit) => {
      order.push(url.split("/").pop()!);
      return inner(url, init);
    }) as typeof fetch;
    const id = deviceIdentity({ seed: deviceSeed, subkeyCert: makeCert() });
    let calls = 0;
    await authenticate("http://hub", id, {
      fetch: fetchImpl,
      certifications: (ctx) => {
        calls++;
        order.push("certs");
        expect(ctx).toEqual({ publicKey: id.publicKey, masterPubkey: id.subkeyCert!.master_pubkey, authUrl: "http://hub" });
        return [{ c: 1 }];
      },
    });
    expect(calls).toBe(1);
    expect(order.slice(0, 2)).toEqual(["certs", "challenge"]);
    expect(seen[0]!.certifications).toEqual([{ c: 1 }]);
  });

  it("falls back to /farm/info for the server key on a farm", async () => {
    const key = "ab".repeat(32);
    const seen: string[] = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      seen.push(url);
      if (url.endsWith("/auth/challenge")) return Response.json({ challenge: "11".repeat(32), scheme: "tagged-v2" });
      if (url.endsWith("/farm/info")) return Response.json({ public_key: key });
      if (url.endsWith("/info")) return new Response("nf", { status: 404 });
      const body = JSON.parse(init!.body as string);
      const ok = ed25519.verify(
        hexToBytes(body.signature),
        utf8("wavvon/auth-challenge/v2\0").length ? new Uint8Array([...utf8("wavvon/auth-challenge/v2\0"), 64, 0, 0, 0, ...utf8(key), ...hexToBytes(body.challenge)]) : new Uint8Array(),
        hexToBytes(body.public_key),
      );
      return ok ? Response.json({ token: "farm" }) : new Response("bad", { status: 401 });
    }) as typeof fetch;
    const s = await authenticate("http://f.example", identityFromSeed(deviceSeed), { fetch: fetchImpl });
    expect(s.token).toBe("farm");
    expect(seen).toContain("http://f.example/farm/info");
  });
});

describe("proof of work", () => {
  it("solves and verifies the hub's rule", async () => {
    const pk = identityFromSeed(deviceSeed).publicKey;
    const proof = await solveSecurityLevel(pk, 10, { chunk: 500 });
    expect(proof.level).toBeGreaterThanOrEqual(10);
    expect(securityLevelOf(pk, proof.nonce)).toBe(proof.level);
    expect(verifySecurityLevel(pk, proof.nonce, 10)).toBe(true);
    expect(verifySecurityLevel(pk, proof.nonce, 40)).toBe(false);
    expect(verifySecurityLevel("other", proof.nonce, 0)).toBe(true);
  });

  it("matches SHA-256(pubkey ascii || nonce u64 LE) for a fixed pair", () => {
    // Independently hashed with node:crypto.
    
    const nonce = 123456;
    const buf = Buffer.concat([Buffer.from("ab".repeat(32)), Buffer.from(new BigUint64Array([BigInt(nonce)]).buffer)]);
    const h = createHash("sha256").update(buf).digest();
    let bits = 0;
    for (const b of h) {
      if (b === 0) bits += 8;
      else {
        bits += Math.clz32(b) - 24;
        break;
      }
    }
    expect(securityLevelOf("ab".repeat(32), nonce)).toBe(bits);
  });

  it("returns at once for level 0 and can be aborted", async () => {
    expect(await solveSecurityLevel("x", 0)).toEqual({ nonce: 0, level: 0 });
    const ac = new AbortController();
    ac.abort();
    await expect(solveSecurityLevel("x", 200, { chunk: 10, signal: ac.signal })).rejects.toBeInstanceOf(PowAbortedError);
  });
});

describe("farm auth url", () => {
  it("accepts a same-origin farm url and ignores a foreign one", () => {
    expect(farmAuthUrl("http://h.example/", "http://h.example/hub/x")).toBe("http://h.example");
    expect(farmAuthUrl("http://evil.example", "http://h.example/hub/x")).toBe("http://h.example/hub/x");
    expect(farmAuthUrl(null, "http://h")).toBe("http://h");
    expect(farmAuthUrl("not a url", "http://h")).toBe("http://h");
  });

  it("redeems the invite only when the hub refuses a farm token for lacking one", async () => {
    const calls: string[] = [];
    const mk = (me: Response) =>
      (async (url: string, init?: RequestInit) => {
        calls.push(`${init?.method ?? "GET"} ${new URL(url).pathname}`);
        return url.endsWith("/me") ? me.clone() : new Response("{}");
      }) as typeof fetch;
    await admitFarmToken("http://hub", "t", "inv", { fetch: mk(new Response("ok")) });
    expect(calls).toEqual(["GET /me"]);
    calls.length = 0;
    const refuse = new Response("This hub requires an invite code", { status: 403 });
    await admitFarmToken("http://hub", "t", "inv", { fetch: mk(refuse) });
    expect(calls).toEqual(["GET /me", "POST /join/inv"]);
    await expect(admitFarmToken("http://hub", "t", undefined, { fetch: mk(refuse) })).rejects.toMatchObject({ status: 403 });
  });
});

function sessionHub(opts: { info?: Record<string, unknown> } = {}) {
  const log: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const u = new URL(req.url.replace("/hub/x", ""));
    const prefix = req.url.includes("/hub/x") ? "/hub/x" : "";
    log.push(`${req.method} ${u.origin}${prefix}${u.pathname}`);
    if (u.pathname === "/info") return Response.json({ public_key: "aa", capabilities: [], ...opts.info });
    if (u.pathname === "/auth/challenge") return Response.json({ challenge: "00".repeat(32), scheme: "tagged-v1" });
    if (u.pathname === "/auth/verify") return Response.json({ token: "fresh", canonical_pubkey: "me" });
    if (req.headers.get("authorization") === "Bearer stored") return Response.json([{ id: "c" }]);
    if (req.headers.get("authorization") === "Bearer fresh") return Response.json([{ id: "c" }]);
    return new Response("expired", { status: 401 });
  }) as typeof fetch;
  return { fetchImpl, log };
}

describe("WavvonClient sessions", () => {
  it("adopts a stored session without logging in and exposes it", async () => {
    const hub = sessionHub();
    const fired: unknown[] = [];
    const client = new WavvonClient({
      hubUrl: "http://hub",
      seed: deviceSeed,
      session: { token: "stored", scope: "lobby", canonicalPubkey: "canon" },
      onSession: (s) => fired.push(s),
      fetch: hub.fetchImpl,
    });
    expect(client.state).toBe("ready");
    expect(client.session).toEqual({ token: "stored", scope: "lobby", canonicalPubkey: "canon" });
    expect(client.canonicalPubkey).toBe("canon");
    expect((await client.rest.GET("/channels")).response.status).toBe(200);
    expect(hub.log.some((l) => l.includes("/auth/"))).toBe(false);
    expect(fired).toEqual([]);
  });

  it("re-authenticates when the adopted token is dead and reports the new one", async () => {
    const hub = sessionHub();
    const fired: string[] = [];
    const client = new WavvonClient({
      hubUrl: "http://hub",
      seed: deviceSeed,
      session: { token: "dead", scope: "member", canonicalPubkey: "canon" },
      onSession: (s) => fired.push(s.token),
      fetch: hub.fetchImpl,
    });
    expect((await client.rest.GET("/channels")).response.status).toBe(200);
    expect(fired).toEqual(["fresh"]);
    expect(client.session?.token).toBe("fresh");
    expect(client.canonicalPubkey).toBe("me");
  });

  it("logs in at the farm origin when /info names one, then admits the token at the hub", async () => {
    const hub = sessionHub({ info: { farm_url: "http://hub" } });
    const client = new WavvonClient({ hubUrl: "http://hub/hub/x", seed: deviceSeed, inviteCode: "i", fetch: hub.fetchImpl });
    await client.login();
    expect(hub.log).toContain("POST http://hub/auth/verify");
    expect(hub.log).toContain("GET http://hub/hub/x/me");
  });

  it("logs a paired device in at the hub, not the farm", async () => {
    const hub = sessionHub({ info: { farm_url: "http://hub" } });
    const client = new WavvonClient({
      hubUrl: "http://hub/hub/x",
      identity: deviceIdentity({ seed: deviceSeed, subkeyCert: makeCert() }),
      fetch: hub.fetchImpl,
    });
    await client.login();
    expect(hub.log).toContain("POST http://hub/hub/x/auth/verify");
  });
});

describe("hub key rotation", () => {
  const oldSeed = "0a".repeat(32);
  const old = identityFromSeed(oldSeed).publicKey;
  const rotation = (newKey: string, signer = oldSeed) => {
    const old = identityFromSeed(signer).publicKey;
    return {
      old_pubkey: old,
      new_pubkey: newKey,
      effective_at: 1700000000,
      signature: bytesToHex(ed25519.sign(hubRotationSigningBytes(old, newKey, 1700000000), hexToBytes(signer))),
    };
  };

  it("signs the colon-joined UTF-8 triple", () => {
    expect(new TextDecoder().decode(hubRotationSigningBytes("a", "b", 5))).toBe("a:b:5");
  });

  it("applies only to the key we hold", () => {
    const r = rotation("bb");
    expect(rotationAppliesTo(r, old)).toBe(true);
    expect(rotationAppliesTo(r, "cc")).toBe(false);
    expect(rotationAppliesTo({ ...r, new_pubkey: "dd" }, old)).toBe(false);
    expect(rotationAppliesTo(null, old)).toBe(false);
  });

  it("follows an endorsed rotation and says so", async () => {
    const hub = sessionHub({ info: { public_key: "bb", rotation: rotation("bb") } });
    const moved: string[][] = [];
    const client = new WavvonClient({
      hubUrl: "http://hub",
      seed: deviceSeed,
      hubPublicKey: old,
      onHubKeyRotation: (a, b) => moved.push([a, b]),
      fetch: hub.fetchImpl,
    });
    await client.info();
    expect(client.hubPublicKey).toBe("bb");
    expect(moved).toEqual([[old, "bb"]]);
  });

  it("refuses an unendorsed key instead of adopting it", async () => {
    const hub = sessionHub({ info: { public_key: "bb" } });
    const client = new WavvonClient({ hubUrl: "http://hub", seed: deviceSeed, hubPublicKey: old, fetch: hub.fetchImpl });
    await expect(client.login()).rejects.toBeInstanceOf(HubIdentityChangedError);
    expect(client.hubPublicKey).toBe(old);
  });
});
