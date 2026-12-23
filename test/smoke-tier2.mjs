// Tier-2 smoke against a real hub, through the built package only (`npm run build` first).
//
//   WAVVON_SMOKE_HUB   hub URL (default http://localhost:3300)
//
// Fresh random identities; prints PASS/FAIL per step. Needs a hub that is not
// invite_only (or WAVVON_SMOKE_INVITE).

import { randomBytes } from "node:crypto";
import {
  HubError,
  IdentityKeys,
  NoHomeHubError,
  PrefsBlobSync,
  RecoveryPhrase,
  WavvonClient,
  approvePairing,
  awaitPairingClaim,
  awaitPairingComplete,
  cancelRecovery,
  claimPairing,
  controllerCandidates,
  createPairingOffer,
  generateSubkeySeed,
  getControlChain,
  getHomeHubDesignation,
  identityFromSeed,
  listDeviceCerts,
  listDeviceRevocations,
  offerToBecomeMaster,
  ok,
  parsePairingCode,
  policyHubs,
  publishHomeHubs,
  publishRecoveryPolicy,
  refreshControl,
  revokeDevice,
  securityLevelOf,
  solveSecurityLevel,
  startRecovery,
  transferControl,
} from "../dist/index.js";

const HUB = (process.env.WAVVON_SMOKE_HUB ?? "http://localhost:3300").replace(/\/+$/, "");
const inviteCode = process.env.WAVVON_SMOKE_INVITE;

// Every HTTP request goes through here: at most one every 150 ms, under the
// hub's per-IP limiter (burst 30, then 10/s).
let last = 0;
let requests = 0;
const throttled = async (input, init) => {
  const wait = last + 150 - Date.now();
  last = Math.max(Date.now(), last + 150);
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  requests++;
  return fetch(input, init);
};
const http = { fetch: throttled };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = () => randomBytes(32).toString("hex");
const within = (ms, what, p) =>
  Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`timed out waiting for ${what}`)), ms))]);

const results = [];
class Fail extends Error {}
const must = (cond, msg) => {
  if (!cond) throw new Fail(msg);
};
const describeErr = (e) =>
  e instanceof HubError ? `HubError ${e.status}: ${e.body ?? e.message}` : (e?.stack ?? String(e));
async function step(name, fn) {
  try {
    const note = await fn();
    results.push([name, "PASS", note ?? ""]);
    console.log(`PASS ${name}${note ? ` - ${note}` : ""}`);
    return true;
  } catch (e) {
    results.push([name, "FAIL", describeErr(e)]);
    console.log(`FAIL ${name}\n     ${describeErr(e).split("\n").join("\n     ")}`);
    return false;
  }
}
const client = (opts) => new WavvonClient({ hubUrl: HUB, inviteCode, fetch: throttled, ...opts });

const info = await (await fetch(`${HUB}/info`)).json();
console.log(`hub ${info.name} ${info.version}, invite_only=${info.invite_only}, min_security_level=${info.min_security_level}`);

// Identity A: a person's identity, created on this "device" (its master). B and C: peers.
// Steps 1-2 use a bare key, the shape a client gets from `seed`.
const seedA = hex();
const keysA = await IdentityKeys.create({ deviceLabel: "smoke A" });
const idA = keysA.identityId;
let A; // WavvonClient for A's master device
let paired; // PairedDevice
let D; // WavvonClient for the paired device

// 1. Session adoption
await step("1 login + session adoption", async () => {
  const sessions = [];
  A = client({ seed: seedA, onSession: (s) => sessions.push(s) });
  const s = await A.login();
  must(sessions.length === 1, `onSession fired ${sessions.length} times after login`);
  must(A.session?.token === s.token, "client.session is not the login's session");
  let authCalls = 0;
  let adoptedSessions = 0;
  const A2 = new WavvonClient({
    hubUrl: HUB,
    seed: seedA,
    session: A.session,
    onSession: () => adoptedSessions++,
    fetch: (input, init) => {
      if (String(input.url ?? input).includes("/auth/")) authCalls++;
      return throttled(input, init);
    },
  });
  must(A2.state === "ready", `adopted client state ${A2.state}`);
  const me = ok(await A2.rest.GET("/me"));
  must(authCalls === 0, `adopted client called /auth ${authCalls} times`);
  must(adoptedSessions === 0, "onSession fired for an adopted session");
  must(sessions.length === 1, `original onSession fired ${sessions.length} times`);
  must(me.public_key === s.canonicalPubkey, `GET /me answered ${JSON.stringify(me).slice(0, 200)}`);
  return `canonical ${s.canonicalPubkey.slice(0, 12)}, scope ${s.scope}`;
});
await sleep(300);

// 2. Proof of work
await step("2 proof of work", async () => {
  const required = info.min_security_level ?? 0;
  const level = required > 0 ? required : 8;
  const seed = hex();
  const pub = identityFromSeed(seed).publicKey;
  const proof = await solveSecurityLevel(pub, level);
  must(proof.level >= level, `solved level ${proof.level} < ${level}`);
  must(securityLevelOf(pub, proof.nonce) >= level, "securityLevelOf disagrees with the solver");
  const c = client({ seed, securityLevel: proof.level, securityNonce: proof.nonce });
  const s = await c.login();
  ok(await c.rest.GET("/me"));
  return `${required > 0 ? "required" : "voluntary"} level ${level}, solved ${proof.level} at nonce ${proof.nonce}, scope ${s.scope}`;
});
await sleep(300);

// 3. The identity's chain, its master and home hubs
await step("3a master login presents the chain", async () => {
  A = client({ identity: keysA });
  const s = await A.login();
  must(s.canonicalPubkey === idA, `canonical ${s.canonicalPubkey}, expected the identity id ${idA}`);
  const chain = await getControlChain(HUB, idA, http);
  must(chain && chain.sequence === 0 && chain.headController === keysA.chain.headController, "the hub does not serve the genesis chain");
  const certs = await listDeviceCerts(HUB, idA, http);
  must(certs.some((c) => c.subkey_pubkey === keysA.publicKey), `certs: ${JSON.stringify(certs)}`);
  return `identity ${idA.slice(0, 12)}, master device ${keysA.publicKey.slice(0, 12)}`;
});
await step("3b nothing is chosen for the user: no home hub until the master names one", async () => {
  must((await getHomeHubDesignation(HUB, idA, { ...http, chain: keysA.chain })) === null, "a home hub list exists before anyone chose one");
  try {
    await createPairingOffer(keysA, [], http);
    throw new Fail("pairing started with no home hub");
  } catch (e) {
    must(e instanceof NoHomeHubError, `expected NoHomeHubError, got ${e}`);
  }
});
await step("3c master names this hub as home hub", async () => {
  const out = await publishHomeHubs(keysA, [HUB], http);
  must(out.accepted.length === 1, `failed: ${out.failed.map((f) => f.error?.message)}`);
  const got = await getHomeHubDesignation(HUB, idA, { ...http, chain: keysA.chain });
  must(got && got.signature === out.list.signature && got.control_seq === 0, `read back ${JSON.stringify(got)}`);
  return `hubs ${JSON.stringify(got.hubs)}`;
});
await sleep(300);

// 4. Pairing
await step("4a pairing flow", async () => {
  const host = await createPairingOffer(keysA, [HUB], http);
  const offer = parsePairingCode(host.code);
  must(offer.identity_id === idA && offer.control_seq === 0, "the offer names the wrong identity or era");
  const poll = { ...http, intervalMs: 500, timeoutMs: 30_000 };
  const existing = (async () => {
    const claim = await awaitPairingClaim(host, poll);
    const history = [{ conv_id: "smoke", message_id: "m1", sender: idA, created_at: 1, content: "carried over" }];
    await approvePairing(host, keysA, claim, { ...http, blobKey: keysA.blobKey, history });
    return claim;
  })();
  const claimed = await claimPairing(offer, "smoke device D", { ...http, subkeySeed: generateSubkeySeed() });
  const [claim, done] = await Promise.all([existing, awaitPairingComplete(claimed, poll)]);
  must(claim.fingerprint === claimed.fingerprint, "fingerprints differ");
  must(done.history?.[0]?.content === "carried over", `history: ${JSON.stringify(done.history)} ${done.historyError?.message ?? ""}`);
  must(done.blobKey, "no blob key handed over");
  must(!done.keys.isMaster && done.keys.identityId === idA, "the paired device is not a linked device of A");
  paired = done;
  return `fingerprint ${claim.fingerprint}`;
});
await step("4b paired device login", async () => {
  must(paired, "no paired device");
  D = client({ identity: paired.keys });
  const s = await D.login();
  must(s.canonicalPubkey === idA, `canonical ${s.canonicalPubkey}; identity ${idA}`);
  const certs = await listDeviceCerts(HUB, idA, http);
  must(certs.some((c) => c.subkey_pubkey === paired.keys.publicKey), "the paired device is not in the device list");
  return "canonical = the identity id";
});
const revokedSub = identityFromSeed(hex()).publicKey;
await step("4c revocation by the master only", async () => {
  const out = await revokeDevice(keysA, revokedSub, [HUB], http);
  must(out.accepted.length === 1, `failed: ${out.failed.map((f) => f.error?.message)}`);
  const revs = await listDeviceRevocations(HUB, idA, http);
  must(revs.some((r) => r.subkey_pubkey === revokedSub && r.signature === out.entry.signature), `list: ${JSON.stringify(revs)}`);
  let refused = false;
  try {
    await revokeDevice(paired.keys, revokedSub, [HUB], http);
  } catch {
    refused = true;
  }
  must(refused, "a linked device signed a revocation");
  return `${revs.length} revocation(s)`;
});
await sleep(300);

// 5. Recovery, as far as one hub and no day-long wait allow: a policy of two
// phrases, a request from a "lost device" proving one, the master cancelling it.
await step("5 recovery policy, request, a proof, master cancel", async () => {
  const phrases = [RecoveryPhrase.generate(), RecoveryPhrase.generate()];
  const { policy, accepted } = await publishRecoveryPolicy(
    keysA,
    { threshold: 2, wait_seconds: 86400, home_hubs: await policyHubs([HUB], http), factors: phrases.map((p, i) => p.factor(`phrase-${i}`)) },
    http,
  );
  must(accepted.length === 1, "the hub refused the policy");
  const attempt = await startRecovery(idA, [HUB], { ...http, deviceLabel: "smoke recovery" });
  // One proof of two: a request with every factor proven is locked, and the
  // hub refuses its cancel by design.
  await attempt.provePhrase(phrases[0], http);
  const view = await attempt.status(http);
  must(view.proven_factor_ids.length === 1, `proven: ${JSON.stringify(view.proven_factor_ids)}`);
  must(!view.vouch, "the hub vouched before the wait was over");
  const out = await cancelRecovery(keysA, attempt.requestHash, [HUB], http);
  must(out.accepted.length === 1, "the cancel was refused");
  must((await attempt.status(http)).state === "cancelled", "the request is still open");
  return `policy v${policy.sequence}, request ${attempt.requestId.slice(0, 8)} proven then cancelled`;
});
await sleep(300);

// 6. Prefs blob
await step("6 prefs blob sync, any linked device", async () => {
  const targets = [HUB];
  const stale = new PrefsBlobSync({ ...http, keys: keysA, targets });
  const p1 = new PrefsBlobSync({ ...http, keys: keysA, targets });
  await p1.pull();
  must(await p1.push({ settings: { smoke: "v1" }, blocked_users: [] }), "first push refused");
  const p2 = new PrefsBlobSync({ ...http, keys: keysA, targets });
  const snap = await p2.pull();
  must(snap?.contents.settings?.smoke === "v1", `second client pulled ${JSON.stringify(snap)}`);
  const first = await stale.push({ settings: { smoke: "stale" } });
  must(first === false, "a stale push was accepted");
  must(await stale.push({ settings: { smoke: "v2" } }), "the retry after a stale push was refused");
  const again = await p2.pull();
  must(again?.version === snap.version + 1 && again.contents.settings?.smoke === "v2", `after retry: ${JSON.stringify(again)}`);
  let pairedNote = "";
  if (paired?.blobKey) {
    const pd = new PrefsBlobSync({ ...http, keys: paired.keys, targets });
    const p = await pd.pull();
    must(p?.contents.settings?.smoke === "v2", `paired device pulled ${JSON.stringify(p)}`);
    must(await pd.push({ settings: { smoke: "v3" } }), "the paired device could not write");
    pairedNote = ", the paired device reads and writes it";
  }
  return `v${snap.version} -> stale refused -> v${again.version}${pairedNote}`;
});
await sleep(300);

// 7. DMs. A DM goes between devices of controlled identities, each with a
// home hub where its devices are published: B and C are made like A.
async function peer(label) {
  const keys = await IdentityKeys.create({ deviceLabel: label });
  const c = client({ identity: keys });
  await c.login();
  const out = await publishHomeHubs(keys, [HUB], http);
  must(out.accepted.length === 1, `${label}: home hub refused: ${out.failed.map((f) => f.error?.message)}`);
  return { c, id: keys.identityId };
}
const peerB = await peer("smoke B");
const B = peerB.c;
const pubB = peerB.id;
const pubA = idA;
const dmsA = A.dms();
const dmsB = B.dms();
let conv;
await step("7a publish device keys (the paired device's too)", async () => {
  await B.login();
  await A.devices().start();
  await B.devices().start();
  if (D) await D.devices().start();
  const own = await A.devices().list(idA, { fresh: true });
  must(own.devices.length === (D ? 2 : 1), `A's account lists ${own.devices.length} devices`);
});
await step("7b A -> B, 3 ratchet messages", async () => {
  conv = await dmsA.createConversation(pubB);
  for (const t of ["one", "two", "three"]) await dmsA.sendText(conv.id, t);
  const got = await dmsB.messages(conv.id);
  const texts = got.map((m) => m.content?.content ?? `ERR(${m.error?.message})`);
  // Order-independent: the hub stores created_at in whole seconds and breaks
  // ties by a random UUID, so three sends in one second come back shuffled.
  must(JSON.stringify([...texts].sort()) === JSON.stringify(["one", "three", "two"]), `B read ${JSON.stringify(texts)}`);
  must(got.every((m) => m.encrypted && m.sender === pubA), "not encrypted or wrong sender");
  return `hub order ${JSON.stringify(texts)}`;
});
await step("7c B replies, A reads", async () => {
  await dmsB.sendText(conv.id, "reply from B");
  const got = await dmsA.poll(conv.id);
  const texts = got.map((m) => m.content?.content ?? `ERR(${m.error?.message})`);
  must(texts.includes("reply from B"), `A read ${JSON.stringify(texts)}`);
  must(texts.filter((t) => t.startsWith("ERR")).length === 0, `A read ${JSON.stringify(texts)}`);
});
await sleep(300);
// The paired device shares A's account but has its own device key and sessions.
const peerC = await peer("smoke C");
const C = peerC.c;
const pubC = peerC.id;
const dmsC = C.dms();
let dmsD;
let convDC;
await step("7d C writes to A's account, the paired device reads", async () => {
  must(D, "no paired device client");
  dmsD = D.dms();
  await C.login();
  await C.devices().start();
  convDC = await dmsC.createConversation(pubA);
  await dmsC.sendText(convDC.id, "hi paired device");
  const got = await dmsD.messages(convDC.id);
  const texts = got.map((m) => m.content?.content ?? `ERR(${m.error?.kind ?? ""} ${m.error?.message})`);
  must(got.length === 1 && got[0].sender === pubC, `D saw ${JSON.stringify(got.map((m) => m.sender))}`);
  must(texts[0] === "hi paired device", `D read ${JSON.stringify(texts)}`);
});
await step("7e paired device replies as the identity, C reads", async () => {
  must(dmsD && convDC, "no D conversation");
  const sent = await dmsD.sendText(convDC.id, "from the paired device");
  const got = (await dmsC.poll(convDC.id)).filter((m) => m.id === sent.id);
  const texts = got.map((m) => m.content?.content ?? `ERR(${m.error?.kind ?? ""} ${m.error?.message})`);
  must(got.length === 1 && got[0].sender === pubA, `C saw ${JSON.stringify(got.map((m) => m.sender))}`);
  must(texts[0] === "from the paired device", `C read ${JSON.stringify(texts)}`);
});
await step("7f paired device reads the A<->B conversation, A's own messages included", async () => {
  must(dmsD, "no paired device client");
  const got = await dmsD.messages(conv.id);
  const summary = got.map((m) => `${m.sender === pubA ? "A" : "B"}:${m.content?.content ?? `ERR(${m.error?.kind ?? m.error?.message})`}`);
  must(got.length === 4 && got.every((m) => m.content), JSON.stringify(summary));
  const fromA = (await dmsA.messages(convDC.id)).map((m) => m.content?.content ?? `ERR(${m.error?.kind})`);
  must(fromA.includes("from the paired device"), `A read its paired device's message as ${JSON.stringify(fromA)}`);
  return JSON.stringify(summary);
});
await sleep(500);

// 9 runs last: it moves the master role to D, so A stops signing.
// 8. Events
await step("8 typed message / dm / dm_typing frames", async () => {
  const stream = B.connect();
  const seen = { message: [], dm: [], dm_typing: [] };
  const unknown = [];
  stream.on("message", (e) => seen.message.push(e));
  stream.on("dm", (e) => seen.dm.push(e));
  stream.on("dm_typing", (e) => seen.dm_typing.push(e));
  stream.on("unknown", (e) => unknown.push(e.rawType));
  await within(10_000, "the socket", new Promise((r) => (stream.state === "open" ? r() : stream.onStateChange((s) => s === "open" && r()))));
  await sleep(500);

  const channels = ok(await A.rest.GET("/channels"));
  const ch = channels.find((c) => !c.is_category && (c.channel_type ?? "text") === "text");
  must(ch, "no text channel: a fresh hub has none, and its owner makes one");
  stream.send({ type: "subscribe", channel_id: ch.id });

  const streamA = A.connect();
  await within(10_000, "A's socket", new Promise((r) => (streamA.state === "open" ? r() : streamA.onStateChange((s) => s === "open" && r()))));
  await sleep(500);

  const text = `tier2 smoke ${Date.now()}`;
  const posted = await A.rest.POST("/channels/{channel_id}/messages", { params: { path: { channel_id: ch.id } }, body: { content: text } });
  let msgNote;
  if (!posted.response.ok) msgNote = `could not post in #${ch.name}: ${posted.response.status} ${JSON.stringify(posted.error)}`;
  streamA.send({ type: "dm_typing", conversation_id: conv.id, typing: true });
  await dmsA.sendText(conv.id, "event smoke");

  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    if ((msgNote || seen.message.some((e) => e.message?.content === text)) && seen.dm.length && seen.dm_typing.length) break;
    await sleep(100);
  }
  streamA.close();
  stream.close();
  const problems = [];
  if (!msgNote && !seen.message.some((e) => e.message?.content === text && e.channel_id === ch.id))
    problems.push(`no message frame (got ${seen.message.length})`);
  const dm = seen.dm.find((e) => e.conversation_id === conv.id);
  if (!dm) problems.push(`no dm frame (got ${JSON.stringify(seen.dm).slice(0, 300)})`);
  else if (dm.sender !== pubA) problems.push(`dm frame sender ${dm.sender}`);
  const typing = seen.dm_typing.find((e) => e.conversation_id === conv.id);
  if (!typing) problems.push("no dm_typing frame");
  else if (typing.sender !== pubA || typing.typing !== true) problems.push(`dm_typing frame ${JSON.stringify(typing)}`);
  const bad = unknown.filter((t) => ["message", "dm", "dm_typing"].includes(t));
  if (bad.length) problems.push(`delivered as unknown: ${bad.join(",")}`);
  must(!problems.length, problems.join("; "));
  if (msgNote) throw new Fail(`dm/dm_typing OK; ${msgNote}`);
  return `message, dm, dm_typing all typed${unknown.length ? `; other unknown frames: ${[...new Set(unknown)].join(",")}` : ""}`;
});

// 9. Transfer: D offers to become master, A confirms, both see the new head.
await step("9 transfer of the master role to the paired device", async () => {
  must(paired, "no paired device");
  const offered = await offerToBecomeMaster(paired.keys, [HUB], http);
  must(offered.accepted.length === 1, "the hub refused the candidate");
  const waiting = await controllerCandidates(keysA, [HUB], http);
  const mine = waiting.find((c) => c.candidate_pubkey === offered.candidate.candidate_pubkey);
  must(mine, `candidates: ${JSON.stringify(waiting)}`);
  const before = keysA.chain.sequence;
  const out = await transferControl(keysA, mine, [HUB], http);
  must(out.change?.lostMaster && !keysA.isMaster, "A is still the master");
  const r = await refreshControl(paired.keys, [HUB], http);
  must(r.change?.becameMaster && paired.keys.isMaster, "D did not become the master");
  const chain = await getControlChain(HUB, idA, http);
  must(chain?.sequence === before + 1 && chain.head.kind === "transfer", `head ${chain?.sequence}`);
  must(chain.verifyCert(keysA.subkeyCert), "A's cert died with the transfer");
  return "A is a linked device, D the master, both certs live";
});

console.log(`\n${results.filter((r) => r[1] === "PASS").length}/${results.length} passed, ${requests} HTTP requests`);
process.exit(results.some((r) => r[1] === "FAIL") ? 1 : 0);
